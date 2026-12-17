"""Canonical revocation-generation ownership and consumer wiring.

Austin's sequence (2026-12-16): revocation counter canonical
ownership/wire first. This module is that wire: one owner for the
generation counter, atomic bump with shootdown, and generation
providers for the consumers that previously took caller-supplied
generations (pinned hot set, workspace blocks, signer adapters,
policy banks).

Rules, structural:
- One canonical owner: CanonicalRevocationAuthority owns the durable
  counter store. Consumers read generation only through it.
- Bump is atomic and ordered: barrier-flush -> durable bump ->
  shootdown all registered consumers. Any step failing reads
  UNKNOWN and refuses new evaluations until reconciled; a bump is
  never reported that did not durably land.
- Stale refuses, never grants: generation older than current is
  REFUSED; future generation or unreadable counter is UNKNOWN.
- Evidence: every bump/shootdown/refusal appends a hash-chained
  record; the chain is verifiable and tamper-evident.
- Permit consume is untouched and never joins group commit.

Boundary: library wiring surface. Kernel/service construction adopts
the authority as its generation source; until that adoption lands in
canonical, readings state source="canonical_revocation_authority"
with wired=False. No authority is granted by this module.
"""
from __future__ import annotations

import hashlib
import json
import threading
import time
from dataclasses import dataclass, field
from typing import Callable, Optional

from .pinned_hot_set import RevocationCounter, SqliteCounterStore, InMemoryCounterStore
from .workspace_blocks import GenerationSnapshot

REFUSED = "REFUSED"
UNKNOWN = "UNKNOWN"
CURRENT = "CURRENT"


@dataclass
class EvidenceRecord:
    seq: int
    kind: str
    generation: Optional[int]
    detail: str
    prev_hash: str
    ts_ns: int = field(default_factory=time.time_ns)
    hash: str = ""

    def __post_init__(self):
        if not self.hash:
            self.hash = self.compute()

    def compute(self) -> str:
        body = json.dumps([self.seq, self.kind, self.generation,
                           self.detail, self.prev_hash, self.ts_ns],
                          separators=(",", ":")).encode()
        return hashlib.sha256(body).hexdigest()

    def as_dict(self) -> dict:
        return {"seq": self.seq, "kind": self.kind,
                "generation": self.generation, "detail": self.detail,
                "prev_hash": self.prev_hash, "hash": self.hash,
                "ts_ns": self.ts_ns}


class CanonicalRevocationAuthority:
    """Sole owner of the revocation generation; consumers read here."""

    def __init__(self, db_path: Optional[str] = None, *,
                 barrier: Optional[Callable[[], bool]] = None,
                 wired: bool = False) -> None:
        store = (SqliteCounterStore(db_path) if db_path
                 else InMemoryCounterStore())
        self._counter = RevocationCounter(
            store, source="canonical_revocation_authority")
        self._barrier = barrier or (lambda: True)
        self.wired = wired
        self._lock = threading.Lock()
        self._consumers: dict[str, Callable[[int], bool]] = {}
        self._evidence: list[EvidenceRecord] = []
        self._unknown_reason: Optional[str] = None

    # -- evidence -------------------------------------------------
    def _record(self, kind: str, generation: Optional[int],
                detail: str) -> EvidenceRecord:
        prev = self._evidence[-1].hash if self._evidence else "0" * 64
        rec = EvidenceRecord(len(self._evidence), kind, generation,
                             detail, prev)
        self._evidence.append(rec)
        return rec

    @property
    def evidence(self) -> tuple[dict, ...]:
        return tuple(r.as_dict() for r in self._evidence)

    def verify_evidence(self) -> bool:
        prev = "0" * 64
        for i, rec in enumerate(self._evidence):
            if rec.seq != i or rec.prev_hash != prev or rec.hash != rec.compute():
                return False
            prev = rec.hash
        return True

    # -- consumers ------------------------------------------------
    def register_consumer(self, name: str,
                          shootdown: Callable[[int], bool]) -> None:
        """Register pins/workspace/signer/bank shootdown hook."""
        with self._lock:
            self._consumers[name] = shootdown
            self._record("consumer_registered", self._counter.current(),
                         name)

    # -- generation -----------------------------------------------
    def current(self) -> Optional[int]:
        if self._unknown_reason:
            return None
        return self._counter.current()

    def check(self, generation: Optional[int]) -> str:
        """CURRENT / REFUSED (stale) / UNKNOWN (future/unreadable)."""
        cur = self.current()
        if cur is None or generation is None:
            verdict = UNKNOWN
        elif generation < cur:
            verdict = REFUSED
        elif generation > cur:
            verdict = UNKNOWN
        else:
            verdict = CURRENT
        if verdict != CURRENT:
            with self._lock:
                self._record("check_refused" if verdict == REFUSED
                             else "check_unknown", generation,
                             f"current={cur}")
        return verdict

    def bump(self, reason: str = "revocation") -> Optional[int]:
        """Barrier -> durable bump -> shootdown all. None=UNKNOWN."""
        with self._lock:
            if self._unknown_reason:
                self._record("bump_refused_unknown", None,
                             self._unknown_reason)
                return None
            try:
                if not self._barrier():
                    self._unknown_reason = "barrier_flush_failed"
                    self._record("bump_unknown", None, self._unknown_reason)
                    return None
            except Exception as exc:  # barrier fault = UNKNOWN
                self._unknown_reason = f"barrier_error:{type(exc).__name__}"
                self._record("bump_unknown", None, self._unknown_reason)
                return None
            new = self._counter.bump()
            if new is None:
                self._unknown_reason = "counter_bump_failed"
                self._record("bump_unknown", None, self._unknown_reason)
                return None
            self._record("generation_bumped", new, reason)
            failed = []
            for name, hook in sorted(self._consumers.items()):
                try:
                    ok = bool(hook(new))
                except Exception:
                    ok = False
                self._record("shootdown_ok" if ok else "shootdown_failed",
                             new, name)
                if not ok:
                    failed.append(name)
            if failed:
                # Generation advanced durably; incomplete shootdown
                # refuses new evaluations until reconciled.
                self._unknown_reason = (
                    "shootdown_incomplete:" + ",".join(failed))
                self._record("unknown", new, self._unknown_reason)
                return None
            return new

    def reconcile(self) -> bool:
        """Owner reconciliation after UNKNOWN: re-shoot all consumers
        at current durable generation; clears only on full ack."""
        with self._lock:
            cur = self._counter.current()
            if cur is None:
                return False
            for name, hook in sorted(self._consumers.items()):
                try:
                    if not hook(cur):
                        return False
                except Exception:
                    return False
            self._unknown_reason = None
            self._record("reconciled", cur, "shootdown_complete")
            return True

    @property
    def unknown_reason(self) -> Optional[str]:
        return self._unknown_reason

    # -- consumer generation providers ----------------------------
    def workspace_source(self, policy_hash: str,
                         policy_version: int) -> Callable[[], GenerationSnapshot]:
        """GenerationSource for workspace_blocks; gap flag now False
        when counter readable, generation None (UNKNOWN) otherwise."""
        def source() -> GenerationSnapshot:
            return GenerationSnapshot(
                policy_hash=policy_hash, policy_version=policy_version,
                revocation_generation=self.current(),
                source="canonical_revocation_authority")
        return source

    def signer_current_generation(self) -> Optional[int]:
        """For signer_adapters verify(current_generation=...);
        None means caller must read UNKNOWN, never guess."""
        return self.current()

    def bank_bump_callable(self) -> Callable[[], Optional[int]]:
        """For policy_banks flip generation bump."""
        return lambda: self.bump(reason="policy_bank_flip")

    def reading(self) -> dict:
        return {"source": "canonical_revocation_authority",
                "generation": self.current(),
                "wired": self.wired,
                "unknown_reason": self._unknown_reason,
                "consumers": sorted(self._consumers),
                "evidence_records": len(self._evidence),
                "evidence_valid": self.verify_evidence(),
                "boundary": ("library wiring surface; kernel/service "
                             "adoption is the canonical step"
                             if not self.wired else "wired")}
