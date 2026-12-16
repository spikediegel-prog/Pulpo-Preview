"""Pinned hot set (zero page / scratchpad) + revocation-generation counter.

Library surface only, unwired: nothing in kernel/service/CLI/Control
Center construction imports this module. Design:
docs/PINNED_HOT_SET.md (classic-computing mine #3, Mike's direction).

Load-bearing rules, structural not advisory:

- Pin-eligibility: a value may pin only if its stale use can at worst
  cause a stated refusal or a slow canonical re-check, never a grant.
  Directive status and permit spent-state are banned by name and have
  no slot; admission of a banned or unenumerated slot refuses.
- Enumerated slot table, fixed cap, no dynamic admission, no LRU, no
  learned pinning. Adding a slot is a reviewed act.
- Pin != authority. A pin speeds comparison only; mismatch, UNKNOWN,
  or generation doubt slow-paths to canonical state, which decides.
  Permit consume is canonical and atomic and consults no pin.
- Shootdown is part of the revocation act: barrier-flush -> bump
  generation -> shoot all lanes, in that order. Incomplete shootdown
  reads UNKNOWN and refuses new evaluations until reconciled.
- In-flight verbs fail closed: decision-point generation re-check,
  no grandfathering under old policy.
- Jobs get a read-only view with no pin/shootdown/bump verb reachable.

Generation counter: Preview has no canonical revocation-generation
counter (gap inherited from workspace blocks #243). This module
provides the counter as a library component over a caller-owned
durable store. Until a counter is wired into canonical state and
ratified (Austin's call: counter ownership, slot table as canonical
surface), every reading states the counter source and gap flag; this
library does not claim canonical state.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from dataclasses import dataclass, field
from typing import Callable, Optional, Protocol

# Enumerated slot table. Reserved slots exist so the table shape is
# fixed; pinning a reserved slot refuses until a reviewed act names it.
SLOTS: tuple[str, ...] = (
    "policy_hash",
    "revocation_generation",
    "audit_head",
    "pack_set_hash",
    "policy_head_hash",
    "group_commit_head",
) + tuple(f"reserved_{i}" for i in range(6, 16))

PINNABLE_SLOTS: frozenset[str] = frozenset(SLOTS[:6])

# Never pinned: stale use of these could grant. Banned by name so an
# admission attempt refuses stated, not silently.
BANNED_SLOTS: frozenset[str] = frozenset(
    {
        "directive_status",
        "target_status",
        "permit_spent_state",
        "permit_state",
        "approval_state",
        "budget_balance",
    }
)

MAX_SLOTS = 16
MAX_CANONICAL_BYTES = 4096

SLOT_TABLE_HASH = hashlib.sha256(
    json.dumps(list(SLOTS), separators=(",", ":")).encode()
).hexdigest()

UNKNOWN = "UNKNOWN"
HIT = "HIT"
STALE = "STALE"
REFUSED = "REFUSED"


class CounterStore(Protocol):
    """Caller-owned durable store for the generation counter."""

    def load(self) -> Optional[int]:
        """Current generation, or None if uninitialized/unreadable."""
        ...

    def store(self, generation: int) -> bool:
        """Durably store generation; True only if it landed."""
        ...


class InMemoryCounterStore:
    """Reference store for tests/library use. Not durable, not canonical."""

    def __init__(self, initial: int = 0) -> None:
        self._value: Optional[int] = initial
        self._lock = threading.Lock()

    def load(self) -> Optional[int]:
        with self._lock:
            return self._value

    def store(self, generation: int) -> bool:
        with self._lock:
            self._value = generation
            return True

    def tamper(self, generation: Optional[int]) -> None:
        """Test hook: simulate rollback/corruption of the store."""
        with self._lock:
            self._value = generation


class SqliteCounterStore:
    """Reference durable store: caller-owned SQLite file, FULL sync.

    The file is the caller's; this library claims no canonical state.
    A restored/rolled-back file is detected by the counter's
    monotonicity check, never silently accepted.
    """

    def __init__(self, path: str) -> None:
        self._path = path
        self._lock = threading.Lock()
        conn = self._connect()
        try:
            conn.execute(
                "CREATE TABLE IF NOT EXISTS revocation_generation "
                "(id INTEGER PRIMARY KEY CHECK (id = 1), generation INTEGER NOT NULL)"
            )
            conn.execute(
                "INSERT OR IGNORE INTO revocation_generation (id, generation) "
                "VALUES (1, 0)"
            )
            conn.commit()
        finally:
            conn.close()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self._path, timeout=5.0)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=FULL")
        return conn

    def load(self) -> Optional[int]:
        with self._lock:
            try:
                conn = self._connect()
                try:
                    row = conn.execute(
                        "SELECT generation FROM revocation_generation WHERE id = 1"
                    ).fetchone()
                finally:
                    conn.close()
            except sqlite3.Error:
                return None
            return None if row is None else int(row[0])

    def store(self, generation: int) -> bool:
        with self._lock:
            try:
                conn = self._connect()
                try:
                    cur = conn.execute(
                        "UPDATE revocation_generation SET generation = ? "
                        "WHERE id = 1 AND generation < ?",
                        (generation, generation),
                    )
                    conn.commit()
                    return cur.rowcount == 1
                finally:
                    conn.close()
            except sqlite3.Error:
                return False


class RevocationCounter:
    """Monotonic generation counter. Rollback/crash reads UNKNOWN.

    The counter never decreases in-process: a store that loads below
    the highest generation this process has observed is rolled back
    or corrupt, and current()/bump() refuse UNKNOWN until reconciled
    by the owner. It never silently re-issues an old generation.
    """

    def __init__(self, store: CounterStore, source: str) -> None:
        self._store = store
        self.source = source
        self._lock = threading.Lock()
        self._max_seen: Optional[int] = None
        self._unknown = False
        self.bumps = 0
        self.rollback_refusals = 0

    def current(self) -> Optional[int]:
        """Current generation, or None (UNKNOWN) on rollback/error."""
        with self._lock:
            value = self._store.load()
            if value is None or value < 0:
                self._unknown = True
                return None
            if self._max_seen is not None and value < self._max_seen:
                self._unknown = True
                self.rollback_refusals += 1
                return None
            self._max_seen = value if self._max_seen is None else max(
                self._max_seen, value
            )
            return value

    def bump(self) -> Optional[int]:
        """Advance generation by one durably; None (UNKNOWN) on failure."""
        with self._lock:
            value = self._store.load()
            if value is None or value < 0:
                self._unknown = True
                return None
            if self._max_seen is not None and value < self._max_seen:
                self._unknown = True
                self.rollback_refusals += 1
                return None
            new = value + 1
            if not self._store.store(new):
                self._unknown = True
                return None
            if self._store.load() != new:
                self._unknown = True
                return None
            self._max_seen = new
            self.bumps += 1
            return new

    @property
    def unknown(self) -> bool:
        return self._unknown


@dataclass(frozen=True)
class SlotRecord:
    slot: str
    value: str
    epoch: int
    generation: int
    source_hash: str
    pinned_at_seq: int


@dataclass(frozen=True)
class PinResult:
    status: str  # HIT | UNKNOWN | STALE | REFUSED
    slot: str
    value: Optional[str] = None
    generation: Optional[int] = None
    reason: str = ""


@dataclass
class _LaneState:
    pins: dict[str, SlotRecord] = field(default_factory=dict)
    acked_generation: int = -1


class PinnedHotSet:
    """Enumerated pinned slots across lanes, generation-coherent.

    Gate callers pin/shootdown; jobs receive job_view() only.
    """

    def __init__(
        self,
        counter: RevocationCounter,
        *,
        canonical_counter_ratified: bool = False,
    ) -> None:
        self._counter = counter
        self._canonical_ratified = canonical_counter_ratified
        self._lock = threading.RLock()
        self._lanes: dict[str, _LaneState] = {}
        self._shootdown_incomplete = False
        self.hits = 0
        self.slow_path = 0
        self.stale_refusals = 0
        self.shootdowns = 0
        self.shootdown_refusals_unknown = 0
        self.admission_refusals = 0
        self.last_shootdown_generation: Optional[int] = None

    # -- gate surface -------------------------------------------------

    def pin(
        self,
        lane: str,
        slot: str,
        value: str,
        *,
        epoch: int,
        source_hash: str,
        pinned_at_seq: int = 0,
    ) -> PinResult:
        """Pin a canonical-read value. Gate verbs only; jobs have no verb."""
        with self._lock:
            if slot in BANNED_SLOTS:
                self.admission_refusals += 1
                return PinResult(
                    REFUSED, slot, reason="banned_slot_stale_could_grant"
                )
            if slot not in PINNABLE_SLOTS:
                self.admission_refusals += 1
                return PinResult(REFUSED, slot, reason="slot_not_enumerated")
            generation = self._counter.current()
            if generation is None:
                self.slow_path += 1
                return PinResult(UNKNOWN, slot, reason="generation_unknown")
            record = SlotRecord(
                slot=slot,
                value=value,
                epoch=epoch,
                generation=generation,
                source_hash=source_hash,
                pinned_at_seq=pinned_at_seq,
            )
            lane_state = self._lanes.setdefault(lane, _LaneState())
            candidate = dict(lane_state.pins)
            candidate[slot] = record
            if self._canonical_bytes(candidate) > MAX_CANONICAL_BYTES:
                self.admission_refusals += 1
                return PinResult(REFUSED, slot, reason="over_cap_never_truncate")
            lane_state.pins = candidate
            lane_state.acked_generation = generation
            return PinResult(HIT, slot, value=value, generation=generation)

    def read(self, lane: str, slot: str) -> PinResult:
        """Pinned read. Anything but a generation-current hit slow-paths."""
        with self._lock:
            if self._shootdown_incomplete:
                self.slow_path += 1
                return PinResult(UNKNOWN, slot, reason="shootdown_incomplete")
            generation = self._counter.current()
            if generation is None:
                self.slow_path += 1
                return PinResult(UNKNOWN, slot, reason="generation_unknown")
            lane_state = self._lanes.get(lane)
            record = None if lane_state is None else lane_state.pins.get(slot)
            if record is None:
                self.slow_path += 1
                return PinResult(UNKNOWN, slot, reason="cold_or_unpinned")
            if record.generation != generation:
                self.stale_refusals += 1
                self.slow_path += 1
                return PinResult(
                    STALE,
                    slot,
                    generation=record.generation,
                    reason="stale_generation_slow_path",
                )
            lane_state.acked_generation = generation
            self.hits += 1
            return PinResult(
                HIT, slot, value=record.value, generation=generation
            )

    def compare(self, lane: str, slot: str, candidate: str) -> Optional[bool]:
        """True/False on a generation-current pin; None = UNKNOWN, slow-path.

        Compare-only: True proves "same as canonical at generation G",
        never "authorized".
        """
        result = self.read(lane, slot)
        if result.status != HIT:
            return None
        return result.value == candidate

    def decision_recheck(self, generation_at_read: Optional[int]) -> bool:
        """In-flight fail-closed check at the decision point.

        True only if the generation read under is still current.
        No grandfathering under old policy.
        """
        with self._lock:
            if self._shootdown_incomplete or generation_at_read is None:
                return False
            current = self._counter.current()
            return current is not None and current == generation_at_read

    def shootdown(
        self,
        *,
        barrier_flush: Optional[Callable[[], bool]] = None,
        reason: str = "revocation",
    ) -> PinResult:
        """Barrier-flush -> bump generation -> shoot all lanes, one act.

        Incomplete shootdown reads UNKNOWN, refuses new evaluations,
        and stays incomplete until reconcile() completes it. Silence
        from a lane never blocks the revoker: an unacked lane simply
        slow-paths on stale generation.
        """
        with self._lock:
            if barrier_flush is not None:
                try:
                    flushed = barrier_flush()
                except Exception:
                    flushed = False
                if not flushed:
                    self._shootdown_incomplete = True
                    self.shootdown_refusals_unknown += 1
                    return PinResult(
                        UNKNOWN, "*", reason="barrier_flush_incomplete"
                    )
            generation = self._counter.bump()
            if generation is None:
                self._shootdown_incomplete = True
                self.shootdown_refusals_unknown += 1
                return PinResult(UNKNOWN, "*", reason="generation_bump_unknown")
            for lane_state in self._lanes.values():
                lane_state.pins.clear()
            self._shootdown_incomplete = False
            self.shootdowns += 1
            self.last_shootdown_generation = generation
            return PinResult(HIT, "*", generation=generation, reason=reason)

    def reconcile(
        self, *, barrier_flush: Optional[Callable[[], bool]] = None
    ) -> PinResult:
        """Gate act completing an incomplete shootdown."""
        return self.shootdown(barrier_flush=barrier_flush, reason="reconcile")

    def evaluations_allowed(self) -> bool:
        with self._lock:
            return not self._shootdown_incomplete

    def job_view(self, lane: str) -> "JobPinView":
        return JobPinView(self, lane)

    def reading(self) -> dict:
        with self._lock:
            generation = self._counter.current()
            pinned = sum(len(s.pins) for s in self._lanes.values())
            return {
                "slots_pinned": pinned,
                "lanes": len(self._lanes),
                "cap_slots": MAX_SLOTS,
                "cap_bytes": MAX_CANONICAL_BYTES,
                "slot_table_hash": SLOT_TABLE_HASH,
                "generation": generation,
                "generation_source": self._counter.source,
                # Gap stays loud until the counter is canonical state
                # ratified by Austin/Mike; library alone is not canonical.
                "gap_flag": not self._canonical_ratified,
                "gap": (
                    None
                    if self._canonical_ratified
                    else "counter_library_not_canonical_state"
                ),
                "hits": self.hits,
                "slow_path": self.slow_path,
                "stale_refusals": self.stale_refusals,
                "admission_refusals": self.admission_refusals,
                "shootdowns": self.shootdowns,
                "shootdown_refusals_unknown": self.shootdown_refusals_unknown,
                "shootdown_incomplete": self._shootdown_incomplete,
                "cold": pinned == 0,
                "last_shootdown_generation": self.last_shootdown_generation,
                "counter_bumps": self._counter.bumps,
                "counter_rollback_refusals": self._counter.rollback_refusals,
                "authority_effect": "none",
            }

    @staticmethod
    def _canonical_bytes(pins: dict[str, SlotRecord]) -> int:
        payload = {
            slot: [r.value, r.epoch, r.generation, r.source_hash, r.pinned_at_seq]
            for slot, r in sorted(pins.items())
        }
        return len(json.dumps(payload, separators=(",", ":")).encode())


class JobPinView:
    """Read-only job surface: no pin, shootdown, or bump verb reachable."""

    __slots__ = ("_pins", "_lane")

    def __init__(self, pins: PinnedHotSet, lane: str) -> None:
        self._pins = pins
        self._lane = lane

    def read(self, slot: str) -> PinResult:
        return self._pins.read(self._lane, slot)

    def compare(self, slot: str, candidate: str) -> Optional[bool]:
        return self._pins.compare(self._lane, slot, candidate)

    def reading(self) -> dict:
        return self._pins.reading()
