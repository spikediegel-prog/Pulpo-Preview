"""Opportunistic group commit for bulk/evidence audit appends.

Design: docs/GROUP_COMMIT.md (2026-12-15). The fsync is 98.1% of a
durable append (Dec 10 Beta profile); callers already queue at the
service lock, each paying its own fsync. This committer makes that
queue visible and shares one fsync across the requests already
queued at commit time. It never waits: idle traffic is a batch of
one, exactly today's behavior, zero added latency by construction.

Boundaries, structural:
* Eligible classes only: bulk/evidence/sensor/ingest append events.
  Authority-shaped events (decision, permit_*, directive_*,
  policy_*) are refused at the door -- this surface must never
  become an ungoverned route to canonical state. Permit consume
  does not join (canonical-visible, Austin's call).
* No ack before fsync. WAL + synchronous=FULL unchanged.
* Dedupe keys mandatory; retry after UNKNOWN reconciles by key and
  can never double-append. Key reuse with a different payload
  refuses.
* Barriers flush first: barrier(fn) runs fn after every previously
  queued request has committed, so a revoke/policy advance executed
  through it is never overtaken. Barriers executed elsewhere must
  call flush() first -- stated, not assumed.
* Bounded queue; full = stated refusal, never silent drop.
* Sensor counters are observation-only; optional sideband publish
  carries scalars only and decides nothing.

The committer thread owns its SQLiteKernelState connection; callers
submit from any thread and block for their ack (or timeout ->
UNKNOWN, reconcile by dedupe key).
"""

from __future__ import annotations

import hashlib
import json
import re
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Callable

from .state import SQLiteKernelState

ELIGIBLE_PREFIXES = ("evidence.", "bulk.", "sensor.", "ingest.")
AUTHORITY_PREFIXES = ("decision", "permit_", "directive_", "policy_",
                      "target_", "pack_", "approval", "custody")
_KEY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$")


class GroupCommitRefusal(Exception):
    """Stated refusal before enqueue or at the door; nothing queued."""


class GroupCommitUnknown(Exception):
    """Outcome UNKNOWN (timeout/crash window). Reconcile by dedupe
    key before any retry; never assume committed or lost."""

    def __init__(self, dedupe_key: str):
        super().__init__(f"outcome UNKNOWN for dedupe key {dedupe_key!r}; "
                         "reconcile before retry")
        self.dedupe_key = dedupe_key


@dataclass
class Ack:
    dedupe_key: str
    status: str            # appended | duplicate | refused
    sequence: int | None
    hash: str | None
    reason: str | None = None
    batch_size: int = 1


@dataclass
class _Item:
    kind: str              # append | barrier | flush | reconcile | stop
    event: str = ""
    payload: dict | None = None
    dedupe_key: str = ""
    payload_digest: str = ""
    size_bytes: int = 0
    enqueued_ns: int = 0
    fn: Callable | None = None
    done: threading.Event = field(default_factory=threading.Event)
    result: Any = None
    error: BaseException | None = None


def _payload_digest(event: str, payload: dict) -> str:
    canonical = json.dumps({"event": event, "payload": payload},
                           sort_keys=True, separators=(",", ":"),
                           ensure_ascii=False).encode()
    return hashlib.sha256(canonical).hexdigest()


class GroupCommitter:
    def __init__(self, path: str, *, max_batch: int = 64,
                 max_batch_bytes: int = 1 << 20,
                 max_queue: int = 1024,
                 max_queue_bytes: int = 16 << 20,
                 eligible_prefixes: tuple[str, ...] = ELIGIBLE_PREFIXES,
                 sideband=None,
                 commit_hook: Callable[[str], None] | None = None):
        if max_batch <= 0 or max_queue <= 0:
            raise ValueError("bounds must be positive")
        self._path = path
        self._max_batch = max_batch
        self._max_batch_bytes = max_batch_bytes
        self._max_queue = max_queue
        self._max_queue_bytes = max_queue_bytes
        self._eligible = eligible_prefixes
        self._sideband = sideband
        self._commit_hook = commit_hook  # test/crash-injection seam
        self._queue: deque[_Item] = deque()
        self._queue_bytes = 0
        self._lock = threading.Lock()
        self._wake = threading.Event()
        self._failed: str | None = None
        self._closed = False
        self._counters = {
            "requests": 0, "batches": 0, "commits": 0,
            "appended": 0, "duplicates": 0, "refused": 0,
            "queue_full_refusals": 0, "validation_refusals": 0,
            "barrier_flushes": 0, "batch_failures": 0,
            "max_queue_depth": 0, "max_batch_size": 0,
        }
        self._batch_sizes: deque[int] = deque(maxlen=4096)
        self._ack_latency_ms: deque[float] = deque(maxlen=4096)
        self._thread = threading.Thread(
            target=self._run, name="pulpo-group-committer", daemon=True)
        self._thread.start()

    # -- caller surface -------------------------------------------------

    def submit(self, event: str, payload: dict, dedupe_key: str, *,
               timeout: float | None = None) -> Ack:
        """Append one eligible record; block for the post-fsync ack.

        Raises GroupCommitRefusal (never queued), GroupCommitUnknown
        (timeout; reconcile by key), or the store error (whole batch
        unacked)."""
        size = self._validate(event, payload, dedupe_key)
        item = _Item(kind="append", event=event, payload=payload,
                     dedupe_key=dedupe_key,
                     payload_digest=_payload_digest(event, payload),
                     size_bytes=size, enqueued_ns=time.monotonic_ns())
        self._enqueue(item)
        if not item.done.wait(timeout):
            raise GroupCommitUnknown(dedupe_key)
        if item.error is not None:
            raise item.error
        return item.result

    def flush(self, timeout: float | None = None) -> None:
        """Return after every previously queued request has committed
        (or failed). Barrier callers outside the committer flush
        first, then execute their barrier."""
        item = _Item(kind="flush")
        self._enqueue(item, bypass_full=True)
        if not item.done.wait(timeout):
            raise GroupCommitUnknown("flush")
        if item.error is not None:
            raise item.error

    def barrier(self, fn: Callable[[SQLiteKernelState], Any],
                timeout: float | None = None) -> Any:
        """Flush queued appends, then run fn(state) in the committer
        thread in its own transaction scope. A barrier executed here
        is never overtaken by queued appends."""
        item = _Item(kind="barrier", fn=fn)
        self._enqueue(item, bypass_full=True)
        if not item.done.wait(timeout):
            raise GroupCommitUnknown("barrier")
        if item.error is not None:
            raise item.error
        return item.result

    def reconcile(self, dedupe_key: str,
                  timeout: float | None = None) -> dict | None:
        """Original outcome for a dedupe key, or None if it provably
        never committed."""
        item = _Item(kind="reconcile", dedupe_key=dedupe_key)
        self._enqueue(item, bypass_full=True)
        if not item.done.wait(timeout):
            raise GroupCommitUnknown(dedupe_key)
        if item.error is not None:
            raise item.error
        return item.result

    def reading(self) -> dict:
        """Sensor reading: observation-only, prices the mechanism."""
        with self._lock:
            c = dict(self._counters)
            sizes = list(self._batch_sizes)
            lat = sorted(self._ack_latency_ms)
            depth = len(self._queue)
        def pct(p):
            if not lat:
                return None
            return lat[min(len(lat) - 1, int(p * len(lat)))]
        coalescing = (c["requests"] / c["commits"]) if c["commits"] else None
        return {
            "status": "FAILED" if self._failed else "RECORDED",
            "failure": self._failed,
            "queue_depth": depth,
            "coalescing_requests_per_fsync": coalescing,
            "batch_size_mean": (sum(sizes) / len(sizes)) if sizes else None,
            "ack_latency_ms_p50": pct(0.50),
            "ack_latency_ms_p95": pct(0.95),
            "stop_rule_tripped": bool(
                coalescing is not None and c["commits"] >= 20
                and coalescing < 1.2),
            **c,
        }

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
        item = _Item(kind="stop")
        with self._lock:
            self._queue.append(item)
        self._wake.set()
        self._thread.join(timeout=30)

    # -- internals ------------------------------------------------------

    def _validate(self, event, payload, dedupe_key) -> int:
        def refuse(msg):
            with self._lock:
                self._counters["validation_refusals"] += 1
            raise GroupCommitRefusal(msg)
        if not isinstance(event, str) or not event or len(event) > 128:
            refuse("event must be a non-empty string <=128 chars")
        if event.startswith(AUTHORITY_PREFIXES):
            refuse(f"authority-shaped event {event!r} never batches; "
                   "it belongs to the kernel path")
        if not event.startswith(self._eligible):
            refuse(f"event {event!r} is not an eligible bulk/evidence "
                   f"class {self._eligible}")
        if not isinstance(payload, dict):
            refuse("payload must be a dict")
        if not isinstance(dedupe_key, str) or not _KEY_RE.match(dedupe_key):
            refuse("dedupe_key format invalid")
        try:
            encoded = json.dumps(payload, sort_keys=True,
                                 ensure_ascii=False).encode()
        except (TypeError, ValueError) as exc:
            refuse(f"payload not JSON-serializable: {exc}")
        if len(encoded) > self._max_batch_bytes:
            refuse("payload exceeds max batch bytes")
        return len(encoded)

    def _enqueue(self, item: _Item, *, bypass_full: bool = False) -> None:
        with self._lock:
            if self._closed:
                raise GroupCommitRefusal("committer closed")
            if self._failed and item.kind == "append":
                raise GroupCommitRefusal(
                    f"committer failed ({self._failed}); store health "
                    "must be re-verified before accepting appends")
            if not bypass_full and (
                    len(self._queue) >= self._max_queue
                    or self._queue_bytes + item.size_bytes
                    > self._max_queue_bytes):
                self._counters["queue_full_refusals"] += 1
                raise GroupCommitRefusal("queue_full")
            self._queue.append(item)
            self._queue_bytes += item.size_bytes
            self._counters["max_queue_depth"] = max(
                self._counters["max_queue_depth"], len(self._queue))
        self._wake.set()

    def _run(self) -> None:
        state = SQLiteKernelState(self._path)
        try:
            while True:
                self._wake.wait()
                while True:
                    with self._lock:
                        if not self._queue:
                            self._wake.clear()
                            break
                        first = self._queue[0]
                    if first.kind == "stop":
                        with self._lock:
                            self._queue.popleft()
                        return
                    if first.kind in ("barrier", "flush", "reconcile"):
                        with self._lock:
                            self._queue.popleft()
                            self._queue_bytes -= first.size_bytes
                        self._run_control(state, first)
                        continue
                    batch = self._take_batch()
                    self._commit_batch(state, batch)
        finally:
            state.close()

    def _take_batch(self) -> list[_Item]:
        """Only requests already queued at this instant; never wait.
        FIFO; stops at a control item, count cap, or byte cap."""
        batch: list[_Item] = []
        total = 0
        with self._lock:
            while self._queue and self._queue[0].kind == "append":
                item = self._queue[0]
                if batch and (len(batch) >= self._max_batch
                              or total + item.size_bytes
                              > self._max_batch_bytes):
                    break
                batch.append(self._queue.popleft())
                self._queue_bytes -= item.size_bytes
                total += item.size_bytes
        return batch

    def _commit_batch(self, state, batch: list[_Item]) -> None:
        requests = [{"event": i.event, "payload": i.payload,
                     "dedupe_key": i.dedupe_key,
                     "payload_digest": i.payload_digest} for i in batch]
        try:
            if self._commit_hook:
                self._commit_hook("before_commit")
            outcomes = state.append_grouped_batch(
                requests, time.time_ns())
            if self._commit_hook:
                self._commit_hook("after_commit_before_ack")
        except BaseException as exc:  # whole batch unacked, stated
            with self._lock:
                self._counters["batch_failures"] += 1
                self._failed = f"{type(exc).__name__}: {exc}"
            for item in batch:
                item.error = exc
                item.done.set()
            return
        now = time.monotonic_ns()
        with self._lock:
            c = self._counters
            c["requests"] += len(batch)
            c["batches"] += 1
            c["commits"] += 1
            c["max_batch_size"] = max(c["max_batch_size"], len(batch))
            self._batch_sizes.append(len(batch))
            for item, outcome in zip(batch, outcomes):
                c[{"appended": "appended", "duplicate": "duplicates",
                   "refused": "refused"}[outcome["status"]]] += 1
                self._ack_latency_ms.append(
                    (now - item.enqueued_ns) / 1e6)
        for item, outcome in zip(batch, outcomes):
            item.result = Ack(
                dedupe_key=item.dedupe_key, status=outcome["status"],
                sequence=outcome.get("sequence"),
                hash=outcome.get("hash"), reason=outcome.get("reason"),
                batch_size=len(batch))
            item.done.set()
        if self._sideband is not None:
            try:
                self._sideband.publish(
                    "group_commit.batch", "group_committer",
                    {"batch_size": len(batch),
                     "requests": self._counters["requests"],
                     "commits": self._counters["commits"]})
            except Exception:
                pass  # telemetry loss never touches governance

    def _run_control(self, state, item: _Item) -> None:
        try:
            if item.kind == "flush":
                item.result = None
            elif item.kind == "reconcile":
                item.result = state.group_commit_outcome(item.dedupe_key)
            elif item.kind == "barrier":
                with self._lock:
                    self._counters["barrier_flushes"] += 1
                item.result = item.fn(state)
        except BaseException as exc:
            item.error = exc
        item.done.set()
