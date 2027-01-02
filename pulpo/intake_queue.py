"""Pulpo intake queue v1 — multiplexor + moon-clip batch queue.

Ported from Enigma queue v1 (Mike, 2027-01-01): revolver +
moon-clip paging for Pulpo intake. A moon clip is a batch
manifest with fixed slots, loaded, sealed, ejected as one
accountable unit; every intake item has an address (clip, slot)
before work starts and the sealed manifest hash binds exactly
what was loaded. The multiplexor is a bounded pool of processor
instances: assignment receipted, failure isolated per slot,
completion may interleave while eject serializes by submission
then slot order. Parallelize work, never proof.

Printer-queue discipline: bounded queue, explicit backpressure
(clip refused whole, counted, never silently dropped/partial),
accounting reconciles submitted = completed + failed +
dropped_stale, held = FAIL/UNKNOWN subset. Pool sized to
intake, hard-capped against oversubscription.

Authority boundary: this queue schedules and accounts; it never
decides authority, issues no permits, mutates no canonical
state, and is not a second router/executor/ledger. The
processor is injectable (sensor, proposal builder, checker);
its verdicts pass through unchanged PASS /
PASS_WITH_BOUNDARIES / FAIL / UNKNOWN, held hands nothing
downstream. Permit issuance remains the canonical kernel's.

Drop-not-return: clip sealed under an older policy epoch than
current is dropped at dispatch, terminal UNKNOWN/held, counted,
never returned for rescue or grandfathered. Fresh clip under
current epoch or nothing.

Boundaries: in-process threads only; multi-machine, custody/
chain integration, production intake shapes Unknown. A
processor that hangs hangs its instance; timeouts belong to
the processor. Receipts returned to caller, nothing stored.
"""

from __future__ import annotations

import hashlib
import json
import queue as _queue
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

QUEUE_VERSION = "pulpo-intake-queue-v1"
POLICY_VERSION = "pulpo-intake-queue-policy-v1"

VERDICTS = ("PASS", "PASS_WITH_BOUNDARIES", "FAIL", "UNKNOWN")
HELD_VERDICTS = ("FAIL", "UNKNOWN")

# Intake sizing bounds: pool is sized to intake, hard-capped so a
# brochure number cannot oversubscribe the box (the parallel
# runner's lesson).  Clip capacity defaults to the ~80-doc batch.
MAX_POOL_SIZE = 32
DEFAULT_CLIP_CAPACITY = 80


class QueueError(ValueError):
    """Fail-closed queue misuse / malformed manifest."""


class BackpressureError(QueueError):
    """Queue full: clip refused whole, counted, never dropped."""


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical_hash(obj) -> str:
    return hashlib.sha256(
        json.dumps(obj, sort_keys=True, separators=(",", ":"))
        .encode("utf-8")).hexdigest()


def _is_hex64(s) -> bool:
    return (isinstance(s, str) and len(s) == 64
            and all(c in "0123456789abcdef" for c in s))


# ---------------------------------------------------------------------------
# Jobs and results
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class IntakeJob:
    """One item in one slot.  Payload is opaque to the queue;
    identity is item_id + SHA-256 of payload (or a caller-supplied
    hash when the bytes live elsewhere, e.g. custody)."""

    item_id: str
    payload: bytes | None = None
    item_hash: str | None = None

    def __post_init__(self):
        if not self.item_id:
            raise QueueError("intake job requires item_id")
        if self.payload is not None:
            if not isinstance(self.payload, (bytes, bytearray)):
                raise QueueError("payload must be bytes")
            digest = _sha256_bytes(bytes(self.payload))
            if self.item_hash is not None and self.item_hash != digest:
                raise QueueError("item_hash does not match payload")
            object.__setattr__(self, "item_hash", digest)
        elif not _is_hex64(self.item_hash):
            raise QueueError(
                "intake job requires payload or hex64 item_hash")


@dataclass(frozen=True)
class IntakeResult:
    """What a processor returns.  Verdict passes through unchanged;
    receipt_ref points at the processor's own evidence."""

    verdict: str
    receipt_ref: str | None = None


def processor_from_verdict_fn(fn):
    """Adapt a gate-shaped callable payload -> result-with-.verdict
    (e.g. the Enigma gate) to the queue's processor shape, without
    importing the processor.  Receipt ref is taken from .receipt_ref
    when present."""
    def processor(job: IntakeJob) -> IntakeResult:
        result = fn(job.payload)
        return IntakeResult(
            verdict=getattr(result, "verdict", None),
            receipt_ref=getattr(result, "receipt_ref", None))
    return processor


# ---------------------------------------------------------------------------
# Moon clip: fixed slots, load / seal / eject
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class SlotResult:
    slot: int
    item_id: str
    item_hash: str
    verdict: str
    receipt_ref: str | None
    attempts: int
    failed: bool = False        # processor exhausted max_attempts
    dropped_stale: bool = False  # sealed under an old policy epoch

    @property
    def held(self) -> bool:
        return self.verdict in HELD_VERDICTS


@dataclass(frozen=True)
class EjectedClip:
    """The accountable unit out: manifest hash in, slot results in
    slot order, eject hash binding both.  Immutable."""

    clip_id: str
    manifest_hash: str
    policy_epoch: int
    slots: tuple[SlotResult, ...]
    eject_hash: str

    def accounting(self) -> dict:
        return {
            "slots": len(self.slots),
            "completed": sum(1 for s in self.slots
                             if not s.failed and not s.dropped_stale),
            "held": sum(1 for s in self.slots if s.held),
            "failed": sum(1 for s in self.slots if s.failed),
            "dropped_stale": sum(1 for s in self.slots
                                 if s.dropped_stale),
        }


class MoonClip:
    """Fixed-slot batch manifest.  Load until sealed; sealing is
    one-way and the manifest hash binds clip id, capacity, policy
    epoch, and every slot's item_id + hash (empty slots named null
    — a partial clip is legal, an empty clip is not)."""

    def __init__(self, clip_id: str,
                 capacity: int = DEFAULT_CLIP_CAPACITY,
                 policy_epoch: int = 1):
        if not clip_id:
            raise QueueError("clip requires clip_id")
        if not isinstance(capacity, int) or capacity < 1:
            raise QueueError("clip capacity must be >= 1")
        self.clip_id = clip_id
        self.capacity = capacity
        self.policy_epoch = policy_epoch
        self._jobs: list[IntakeJob] = []
        self._sealed = False
        self._manifest_hash: str | None = None

    @property
    def sealed(self) -> bool:
        return self._sealed

    @property
    def loaded(self) -> int:
        return len(self._jobs)

    @property
    def jobs(self) -> tuple[IntakeJob, ...]:
        return tuple(self._jobs)

    def load(self, job: IntakeJob) -> int:
        """Load into the next slot; returns the slot index."""
        if self._sealed:
            raise QueueError(f"clip {self.clip_id} is sealed")
        if len(self._jobs) >= self.capacity:
            raise QueueError(f"clip {self.clip_id} is full "
                             f"({self.capacity} slots)")
        if any(j.item_id == job.item_id for j in self._jobs):
            raise QueueError(f"duplicate item_id {job.item_id} in clip")
        if any(j.item_hash == job.item_hash for j in self._jobs):
            raise QueueError(f"duplicate item_hash in clip "
                             f"({job.item_id})")
        self._jobs.append(job)
        return len(self._jobs) - 1

    def seal(self) -> str:
        if self._sealed:
            raise QueueError(f"clip {self.clip_id} already sealed")
        if not self._jobs:
            raise QueueError("cannot seal an empty clip")
        self._sealed = True
        self._manifest_hash = _canonical_hash(self._manifest_body())
        return self._manifest_hash

    def _manifest_body(self) -> dict:
        slots = [{"slot": i, "item_id": j.item_id, "item_hash": j.item_hash}
                 for i, j in enumerate(self._jobs)]
        slots += [None] * (self.capacity - len(self._jobs))
        return {
            "version": QUEUE_VERSION,
            "policy_version": POLICY_VERSION,
            "clip_id": self.clip_id,
            "capacity": self.capacity,
            "policy_epoch": self.policy_epoch,
            "slots": slots,
        }

    @property
    def manifest_hash(self) -> str:
        if not self._sealed:
            raise QueueError("clip not sealed")
        return self._manifest_hash

    def manifest(self) -> dict:
        if not self._sealed:
            raise QueueError("clip not sealed")
        body = self._manifest_body()
        body["manifest_hash"] = self._manifest_hash
        return body

    @staticmethod
    def validate_manifest(manifest) -> dict:
        """Fail-closed manifest validation: shape, version, slot
        bounds, hash formats, and manifest hash recomputed over
        the body.  Returns the manifest unchanged when valid."""
        if not isinstance(manifest, dict):
            raise QueueError("manifest must be a dict")
        body = {k: v for k, v in manifest.items()
                if k != "manifest_hash"}
        if body.get("version") != QUEUE_VERSION:
            raise QueueError("manifest version mismatch")
        if body.get("policy_version") != POLICY_VERSION:
            raise QueueError("manifest policy version mismatch")
        capacity = body.get("capacity")
        slots = body.get("slots")
        if (not isinstance(capacity, int) or capacity < 1
                or not isinstance(slots, list)
                or len(slots) != capacity):
            raise QueueError("manifest capacity/slots mismatch")
        if not body.get("clip_id"):
            raise QueueError("manifest requires clip_id")
        seen_ids, seen_hashes, loaded = set(), set(), 0
        for i, slot in enumerate(slots):
            if slot is None:
                continue
            if (not isinstance(slot, dict) or slot.get("slot") != i
                    or not slot.get("item_id")
                    or not _is_hex64(slot.get("item_hash"))):
                raise QueueError(f"manifest slot {i} malformed")
            if slot["item_id"] in seen_ids or \
                    slot["item_hash"] in seen_hashes:
                raise QueueError("manifest duplicate doc in clip")
            seen_ids.add(slot["item_id"])
            seen_hashes.add(slot["item_hash"])
            loaded += 1
        if loaded == 0:
            raise QueueError("manifest clip is empty")
        if manifest.get("manifest_hash") != _canonical_hash(body):
            raise QueueError("manifest hash mismatch")
        return manifest


# ---------------------------------------------------------------------------
# Multiplexor: bounded pool, receipted assignment, serialized eject
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class AssignmentReceipt:
    seq: int            # dispatch order across the multiplexor
    clip_id: str
    slot: int
    item_id: str
    item_hash: str
    instance_id: int
    attempt: int


@dataclass
class Accounting:
    submitted: int = 0
    completed: int = 0
    held: int = 0
    failed: int = 0
    dropped_stale: int = 0
    retries: int = 0
    rejected_backpressure: int = 0
    clips_submitted: int = 0
    clips_ejected: int = 0

    def reconcile(self) -> None:
        """At rest every submitted slot is accounted exactly once.
        Raises QueueError when the books don't balance."""
        accounted = self.completed + self.failed + self.dropped_stale
        if accounted != self.submitted:
            raise QueueError(
                f"accounting does not reconcile: submitted "
                f"{self.submitted} != completed {self.completed} + "
                f"failed {self.failed} + dropped_stale "
                f"{self.dropped_stale}")
        if self.held > self.submitted:
            raise QueueError("held exceeds submitted")


class Multiplexor:
    """Bounded pool of processor instances working sealed clips.

    submit_clip refuses whole under backpressure; run() drains
    the queue and returns ejected clips in submission order, slot
    results in slot order, however completion interleaved.
    """

    def __init__(self, processor, pool_size: int, queue_capacity: int,
                 max_attempts: int = 3, policy_epoch: int = 1):
        if not callable(processor):
            raise QueueError("processor must be callable")
        if not isinstance(pool_size, int) or \
                not 1 <= pool_size <= MAX_POOL_SIZE:
            raise QueueError(
                f"pool_size must be 1..{MAX_POOL_SIZE} (size to intake)")
        if not isinstance(queue_capacity, int) or queue_capacity < 1:
            raise QueueError("queue_capacity must be >= 1")
        if not isinstance(max_attempts, int) or max_attempts < 1:
            raise QueueError("max_attempts must be >= 1")
        self._processor = processor
        self.pool_size = pool_size
        self.queue_capacity = queue_capacity
        self.max_attempts = max_attempts
        self.policy_epoch = policy_epoch
        self._pending: list[MoonClip] = []
        self._pending_slots = 0
        self._seen_clip_ids: set[str] = set()
        self._receipts: list[AssignmentReceipt] = []
        self._seq = 0
        self._lock = threading.Lock()
        self._acct = Accounting()

    @property
    def assignment_receipts(self) -> tuple[AssignmentReceipt, ...]:
        with self._lock:
            return tuple(sorted(self._receipts,
                                key=lambda r: (r.seq, r.attempt)))

    def accounting(self) -> Accounting:
        with self._lock:
            return Accounting(**vars(self._acct))

    def submit_clip(self, clip: MoonClip) -> None:
        if not isinstance(clip, MoonClip) or not clip.sealed:
            raise QueueError("only sealed clips enter the queue")
        MoonClip.validate_manifest(clip.manifest())
        with self._lock:
            if clip.clip_id in self._seen_clip_ids:
                raise QueueError(
                    f"clip {clip.clip_id} already submitted")
            if self._pending_slots + clip.loaded > self.queue_capacity:
                self._acct.rejected_backpressure += 1
                raise BackpressureError(
                    f"queue full: {self._pending_slots}/"
                    f"{self.queue_capacity} slots pending, clip "
                    f"{clip.clip_id} ({clip.loaded} slots) refused "
                    f"whole; resubmit after drain")
            self._seen_clip_ids.add(clip.clip_id)
            self._pending.append(clip)
            self._pending_slots += clip.loaded
            self._acct.submitted += clip.loaded
            self._acct.clips_submitted += 1

    def run(self) -> list[EjectedClip]:
        with self._lock:
            clips, self._pending = self._pending, []
            self._pending_slots = 0
        if not clips:
            return []
        # Instance tokens: a worker holds exactly one instance id
        # while checking, so receipts name a real bounded instance.
        tokens: _queue.Queue[int] = _queue.Queue()
        for i in range(self.pool_size):
            tokens.put(i)
        results: dict[tuple[str, int], SlotResult] = {}

        def work(clip: MoonClip, slot: int, job: IntakeJob):
            if clip.policy_epoch != self.policy_epoch:
                # Drop-not-return: stale epoch, terminal UNKNOWN,
                # never dispatched, never handed back for rescue.
                with self._lock:
                    self._acct.dropped_stale += 1
                    self._acct.held += 1
                results[(clip.clip_id, slot)] = SlotResult(
                    slot=slot, item_id=job.item_id,
                    item_hash=job.item_hash, verdict="UNKNOWN",
                    receipt_ref=None, attempts=0, dropped_stale=True)
                return
            attempt = 0
            while True:
                attempt += 1
                instance_id = tokens.get()
                try:
                    with self._lock:
                        self._seq += 1
                        seq = self._seq
                        self._receipts.append(AssignmentReceipt(
                            seq=seq, clip_id=clip.clip_id, slot=slot,
                            item_id=job.item_id, item_hash=job.item_hash,
                            instance_id=instance_id, attempt=attempt))
                    result = self._processor(job)
                    if not isinstance(result, IntakeResult) or \
                            result.verdict not in VERDICTS:
                        raise QueueError(
                            f"processor returned invalid verdict "
                            f"{getattr(result, 'verdict', result)!r}")
                except Exception:
                    tokens.put(instance_id)
                    if attempt >= self.max_attempts:
                        with self._lock:
                            self._acct.failed += 1
                            self._acct.held += 1
                        results[(clip.clip_id, slot)] = SlotResult(
                            slot=slot, item_id=job.item_id,
                            item_hash=job.item_hash, verdict="UNKNOWN",
                            receipt_ref=None, attempts=attempt,
                            failed=True)
                        return
                    with self._lock:
                        self._acct.retries += 1
                    continue
                tokens.put(instance_id)
                with self._lock:
                    self._acct.completed += 1
                    if result.verdict in HELD_VERDICTS:
                        self._acct.held += 1
                results[(clip.clip_id, slot)] = SlotResult(
                    slot=slot, item_id=job.item_id, item_hash=job.item_hash,
                    verdict=result.verdict,
                    receipt_ref=result.receipt_ref, attempts=attempt)
                return

        with ThreadPoolExecutor(max_workers=self.pool_size) as pool:
            futures = [pool.submit(work, clip, slot, job)
                       for clip in clips
                       for slot, job in enumerate(clip.jobs)]
            for f in futures:
                f.result()

        ejected = []
        for clip in clips:  # eject serializes: submission, then slot
            slots = tuple(results[(clip.clip_id, slot)]
                          for slot in range(clip.loaded))
            eject_hash = _canonical_hash({
                "version": QUEUE_VERSION,
                "policy_version": POLICY_VERSION,
                "clip_id": clip.clip_id,
                "manifest_hash": clip.manifest_hash,
                "slots": [{"slot": s.slot, "item_id": s.item_id,
                           "item_hash": s.item_hash,
                           "verdict": s.verdict,
                           "receipt_ref": s.receipt_ref,
                           "attempts": s.attempts,
                           "failed": s.failed,
                           "dropped_stale": s.dropped_stale}
                          for s in slots],
            })
            ejected.append(EjectedClip(
                clip_id=clip.clip_id,
                manifest_hash=clip.manifest_hash,
                policy_epoch=clip.policy_epoch,
                slots=slots, eject_hash=eject_hash))
            with self._lock:
                self._acct.clips_ejected += 1
        return ejected
