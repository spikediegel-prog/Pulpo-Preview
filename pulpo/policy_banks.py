"""Bank-switching policy epochs (C64 $01 banking / ROM overlay).

Library surface only, unwired: nothing in kernel/service/CLI/Control
Center construction imports this module. Design:
docs/POLICY_BANKS.md (classic-computing mine #4, Mike's direction).

One address space -- "the rules" -- exactly one bank mapped. A bank is
an immutable signed bundle (core policy identity + pack manifest +
required-jurisdictions identity), identified by bank_hash. Slots are
enumerated: LIVE / STAGING / PREVIOUS / QUARANTINE. Staging is shadow
RAM: structurally unreadable as live rules -- no evaluate/consume/
projection path here accepts a slot parameter; the gate reads LIVE by
construction. Flip is a governed ceremony: prepare/verify -> CAS flip
intent -> barrier-flush -> commit -> generation bump + shootdown ->
readback. Permits/approvals bound to the old bank die at the flip; no
grandfathering. Rollback re-maps previous content as a new epoch with
a re-issued envelope (policy version advances); chain never rewrites.

Defaults (Mike's section-12 calls, defaults sheet 2026-12-16, flagged
in PR body): 4 slots, <=8 retained manifests, <=16 packs/bank,
<=64 KiB manifest, 60-min staging TTL, 1000-intent shadow cap, 60 s
minimum between flips (rollback exempt, still full ceremony).
Over-cap refuses stated, never truncates, never evicts LIVE/PREVIOUS.

Gaps, stated in every reading: bank manifest/flip records are not
canonical surface; revocation counter is library over caller-owned
storage (Austin's ownership call), so commit-point atomicity across
bank head + generation bump is ordering discipline with UNKNOWN
detection, not a transaction. Pack-only epoch advance is NOT
supported (safe default: full ceremony). GROM cartridge distribution
scoped in design, not built.
"""

from __future__ import annotations

import hashlib
import json
import threading
import time
from dataclasses import dataclass, field
from typing import Callable, Optional

SCHEMA = "pulpo.policy-bank.v0"
SLOTS = ("LIVE", "STAGING", "PREVIOUS", "QUARANTINE")
MAX_MANIFESTS = 8
MAX_PACKS = 16
MAX_MANIFEST_BYTES = 64 * 1024
STAGING_TTL_S = 3600.0
SHADOW_SAMPLE_CAP = 1000
MIN_FLIP_INTERVAL_S = 60.0

UNKNOWN = "UNKNOWN"
REFUSED = "REFUSED"
OK = "OK"

GAP_NOTE = (
    "library-only: bank manifest/flip records not canonical surface; "
    "counter caller-owned (Austin ownership call); commit atomicity is "
    "ordering discipline with UNKNOWN detection; pack-only epoch "
    "advance unsupported (full ceremony); GROM not built"
)


def _canon(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def _hash(obj) -> str:
    return hashlib.sha256(_canon(obj)).hexdigest()


@dataclass(frozen=True)
class PackEntry:
    pack_id: str
    version: str
    pack_hash: str
    mode: str = "enforcing"  # enforcing|shadow
    disabled_rule_ids: tuple = ()
    widens: bool = False  # widening smuggled in manifest -> rejection
    expires_ns: Optional[int] = None

    def as_dict(self):
        return {
            "pack_id": self.pack_id, "version": self.version,
            "pack_hash": self.pack_hash, "mode": self.mode,
            "disabled_rule_ids": sorted(self.disabled_rule_ids),
            "widens": self.widens, "expires_ns": self.expires_ns,
        }


@dataclass(frozen=True)
class PolicyBank:
    bank_id: str
    policy_version: int
    previous_policy_hash: Optional[str]
    policy_hash: str
    envelope_hash: str
    signer_era: str = "v1"  # v1|v2
    packs: tuple = ()
    required_jurisdictions_hash: str = ""
    required_pack_ids: tuple = ()
    prepared_at_ns: int = 0
    expires_ns: Optional[int] = None
    previous_bank_hash: Optional[str] = None
    vetoed: bool = False
    signature_valid: bool = True

    def manifest(self) -> dict:
        return {
            "schema": SCHEMA, "bank_id": self.bank_id,
            "policy": {
                "version": self.policy_version,
                "previous_policy_hash": self.previous_policy_hash,
                "policy_hash": self.policy_hash,
                "envelope_hash": self.envelope_hash,
                "signer_era": self.signer_era,
            },
            "packs": [p.as_dict() for p in
                      sorted(self.packs, key=lambda p: (p.pack_id, p.version))],
            "required_jurisdictions_hash": self.required_jurisdictions_hash,
            "required_pack_ids": sorted(self.required_pack_ids),
            "prepared_at_ns": self.prepared_at_ns,
            "expires_ns": self.expires_ns,
            "previous_bank_hash": self.previous_bank_hash,
        }

    @property
    def bank_hash(self) -> str:
        return _hash(self.manifest())

    @property
    def pack_set_hash(self) -> str:
        return _hash([p.as_dict() for p in
                      sorted(self.packs, key=lambda p: (p.pack_id, p.version))])


@dataclass
class FlipResult:
    status: str  # OK|REFUSED|UNKNOWN
    reason: str = ""
    epoch: Optional[int] = None
    bank_hash: Optional[str] = None
    generation: Optional[int] = None
    kind: str = "flip"


class BankRegistry:
    """Registry + flip ceremony state machine over caller-owned store.

    Caller supplies: barrier(fn) flush-first callable (group-commit
    shape), generation bump callable returning new generation or None
    on failure, shootdown callable returning True if complete.
    Records are kept in-memory here as evidence-shaped dicts; canonical
    append is the caller's governed verb, not this library's claim.
    """

    def __init__(self, live: PolicyBank, *, barrier=None, bump=None,
                 shootdown=None, clock=time.monotonic):
        self._lock = threading.RLock()
        self._slots: dict[str, Optional[PolicyBank]] = {s: None for s in SLOTS}
        self._slots["LIVE"] = live
        self._epoch = 1
        self._generation = 0
        self._manifests: dict[str, PolicyBank] = {live.bank_hash: live}
        self._records: list[dict] = []
        self._flip_ids: set[str] = set()
        self._last_flip_at: Optional[float] = None
        self._staging_prepared_at: Optional[float] = None
        self._unknown = False
        self._unknown_reason = ""
        self._barrier = barrier or (lambda fn: fn())
        self._bump = bump
        self._shootdown = shootdown or (lambda: True)
        self._clock = clock
        self._flip_rate_refusals = 0

    # -- read paths: LIVE only, no slot parameter anywhere --
    def live_bank(self) -> PolicyBank:
        with self._lock:
            return self._slots["LIVE"]

    def live_identity(self) -> dict:
        with self._lock:
            live = self._slots["LIVE"]
            return {"bank_hash": live.bank_hash, "epoch": self._epoch,
                    "policy_hash": live.policy_hash,
                    "pack_set_hash": live.pack_set_hash,
                    "generation": self._generation,
                    "status": UNKNOWN if self._unknown else OK}

    def decision_recheck(self, bank_hash: str, epoch: int,
                         generation: int) -> str:
        """In-flight verb re-check: fail closed, no grandfathering."""
        with self._lock:
            if self._unknown:
                return UNKNOWN
            live = self._slots["LIVE"]
            if (bank_hash == live.bank_hash and epoch == self._epoch
                    and generation == self._generation):
                return OK
            return REFUSED

    def permit_valid(self, permit_bank_hash: str, permit_epoch: int) -> bool:
        """Permits die at the flip: bound bank+epoch must still be LIVE."""
        with self._lock:
            return (not self._unknown
                    and permit_bank_hash == self._slots["LIVE"].bank_hash
                    and permit_epoch == self._epoch)

    # -- prepare / verify --
    def _verify(self, bank: PolicyBank, *, now_ns: int,
                rollback: bool = False) -> Optional[str]:
        if len(_canon(bank.manifest())) > MAX_MANIFEST_BYTES:
            return "manifest over 64 KiB cap"
        if len(bank.packs) > MAX_PACKS:
            return "packs over cap 16"
        if not bank.signature_valid:
            return "signature invalid"
        if bank.vetoed:
            return "veto exercised"
        if bank.expires_ns is not None and now_ns > bank.expires_ns:
            return "bank expired"
        live = self._slots["LIVE"]
        if bank.policy_version <= live.policy_version:
            return ("policy version does not advance "
                    "(rollback must re-issue new envelope)")
        if bank.previous_policy_hash != live.policy_hash:
            return "policy chain: previous_policy_hash != LIVE policy hash"
        ids = {p.pack_id for p in bank.packs}
        for req in bank.required_pack_ids:
            if req not in ids:
                return f"required-jurisdiction pack missing: {req}"
        for p in bank.packs:
            if p.widens:
                return f"pack widening rejected at load: {p.pack_id}"
            if p.mode not in ("enforcing", "shadow"):
                return f"pack mode invalid: {p.pack_id}"
            if p.expires_ns is not None and now_ns > p.expires_ns:
                return f"pack expired: {p.pack_id}"
        return None

    def prepare(self, bank: PolicyBank, *, operator: str = "",
                now_ns: Optional[int] = None) -> FlipResult:
        with self._lock:
            now_ns = now_ns if now_ns is not None else time.time_ns()
            if bank.bank_hash not in self._manifests \
                    and len(self._manifests) >= MAX_MANIFESTS:
                return FlipResult(REFUSED, "retained manifests over cap 8")
            reason = self._verify(bank, now_ns=now_ns)
            self._manifests[bank.bank_hash] = bank
            if reason:
                self._slots["QUARANTINE"] = bank
                self._record("policy_bank_quarantined", bank_hash=bank.bank_hash,
                             reason=reason, operator=operator)
                return FlipResult(REFUSED, reason, bank_hash=bank.bank_hash)
            self._slots["STAGING"] = bank
            self._staging_prepared_at = self._clock()
            self._record("policy_bank_prepared", bank_hash=bank.bank_hash,
                         slot="STAGING", operator=operator)
            return FlipResult(OK, bank_hash=bank.bank_hash)

    def discard_staging(self) -> None:
        with self._lock:
            self._slots["STAGING"] = None
            self._staging_prepared_at = None

    # -- shadow pricing: authority_effect none --
    def shadow_price(self, intents: list, price_fn: Callable) -> dict:
        with self._lock:
            staging = self._slots["STAGING"]
            if staging is None:
                return {"status": REFUSED, "reason": "no staging bank",
                        "authority_effect": "none"}
            sample = intents[:SHADOW_SAMPLE_CAP]
            deltas = {"would_deny": 0, "would_require_approval": 0,
                      "would_add_evidence": 0}
            for intent in sample:
                verdict = price_fn(staging, intent)
                if verdict in deltas:
                    deltas[verdict] += 1
            report = {"status": OK, "staging_hash": staging.bank_hash,
                      "sample_size": len(sample),
                      "sample_capped": len(intents) > SHADOW_SAMPLE_CAP,
                      "deltas": deltas, "authority_effect": "none"}
            self._record("policy_bank_shadow_report", **{
                k: v for k, v in report.items() if k != "status"})
            return report

    # -- flip ceremony --
    def flip(self, *, flip_id: str, expected_live_hash: str,
             expected_epoch: int, operator: str = "", reason: str = "",
             kind: str = "flip",
             now_ns: Optional[int] = None) -> FlipResult:
        with self._lock:
            if self._unknown:
                return FlipResult(UNKNOWN, self._unknown_reason)
            if flip_id in self._flip_ids:
                return FlipResult(REFUSED, "duplicate flip_id (dedupe)")
            staging = self._slots["STAGING"]
            if staging is None:
                return FlipResult(REFUSED, "no staging bank")
            live = self._slots["LIVE"]
            if expected_live_hash != live.bank_hash \
                    or expected_epoch != self._epoch:
                self._record("policy_bank_flip_aborted", flip_id=flip_id,
                             phase="cas", reason="CAS mismatch")
                return FlipResult(REFUSED, "CAS mismatch: LIVE moved")
            now = self._clock()
            if kind != "rollback" and self._last_flip_at is not None \
                    and now - self._last_flip_at < MIN_FLIP_INTERVAL_S:
                self._flip_rate_refusals += 1
                return FlipResult(REFUSED, "flip rate bound: 60 s minimum")
            if self._staging_prepared_at is not None \
                    and now - self._staging_prepared_at > STAGING_TTL_S:
                return FlipResult(REFUSED, "staging TTL expired; re-prepare")
            # Flip-time re-verify: prepare-time verification never trusted.
            now_ns = now_ns if now_ns is not None else time.time_ns()
            vreason = self._verify(staging, now_ns=now_ns,
                                   rollback=(kind == "rollback"))
            if vreason:
                self._slots["QUARANTINE"] = staging
                self._slots["STAGING"] = None
                self._record("policy_bank_quarantined",
                             bank_hash=staging.bank_hash, reason=vreason)
                return FlipResult(REFUSED, f"flip-time re-verify: {vreason}")
            self._record("policy_bank_flip_intent", flip_id=flip_id,
                         expected_hash=expected_live_hash,
                         expected_epoch=expected_epoch,
                         target_hash=staging.bank_hash,
                         operator=operator, reason=reason)
            # Barrier-flush: flip never overtaken by queued appends.
            try:
                self._barrier(lambda: None)
            except Exception as exc:  # flush failure aborts pre-commit
                self._record("policy_bank_flip_aborted", flip_id=flip_id,
                             phase="barrier", reason=str(exc))
                return FlipResult(REFUSED, f"barrier-flush failed: {exc}")
            # Commit point (ordering discipline; gap stated).
            before_hash, before_epoch = live.bank_hash, self._epoch
            gen_before = self._generation
            if self._bump is not None:
                new_gen = self._bump()
                if new_gen is None or new_gen <= gen_before:
                    self._unknown = True
                    self._unknown_reason = "generation bump lost/rolled back"
                    return FlipResult(UNKNOWN, self._unknown_reason)
                self._generation = new_gen
            else:
                self._generation = gen_before + 1
            self._slots["PREVIOUS"] = live
            self._slots["LIVE"] = staging
            self._slots["STAGING"] = None
            self._staging_prepared_at = None
            self._epoch += 1
            self._flip_ids.add(flip_id)
            self._last_flip_at = now
            # Shootdown.
            complete = True
            try:
                complete = bool(self._shootdown())
            except Exception:
                complete = False
            self._record("policy_bank_flipped", flip_id=flip_id, kind=kind,
                         before_hash=before_hash, after_hash=staging.bank_hash,
                         epoch_before=before_epoch, epoch=self._epoch,
                         generation_before=gen_before,
                         generation=self._generation,
                         shootdown_complete=complete)
            if not complete:
                self._unknown = True
                self._unknown_reason = "shootdown incomplete"
                return FlipResult(UNKNOWN, self._unknown_reason,
                                  epoch=self._epoch,
                                  bank_hash=staging.bank_hash,
                                  generation=self._generation, kind=kind)
            # Readback.
            if self._slots["LIVE"].bank_hash != staging.bank_hash:
                self._unknown = True
                self._unknown_reason = "readback mismatch"
                return FlipResult(UNKNOWN, self._unknown_reason)
            return FlipResult(OK, epoch=self._epoch,
                              bank_hash=staging.bank_hash,
                              generation=self._generation, kind=kind)

    def reconcile(self) -> str:
        """Complete incomplete shootdown / clear UNKNOWN if provable."""
        with self._lock:
            if not self._unknown:
                return OK
            try:
                if self._shootdown():
                    self._unknown = False
                    self._unknown_reason = ""
                    return OK
            except Exception:
                pass
            return UNKNOWN

    def _record(self, event: str, **fields) -> None:
        self._records.append({"event": event, **fields})

    def records(self) -> list:
        with self._lock:
            return list(self._records)

    def reading(self) -> dict:
        with self._lock:
            return {
                "status": UNKNOWN if self._unknown else OK,
                "unknown_reason": self._unknown_reason or None,
                "live": self.live_identity(),
                "slots": {s: (b.bank_hash if b else None)
                          for s, b in self._slots.items()},
                "retained_manifests": len(self._manifests),
                "flip_rate_refusals": self._flip_rate_refusals,
                "caps": {"slots": 4, "manifests": MAX_MANIFESTS,
                         "packs": MAX_PACKS,
                         "manifest_bytes": MAX_MANIFEST_BYTES,
                         "staging_ttl_s": STAGING_TTL_S,
                         "shadow_sample_cap": SHADOW_SAMPLE_CAP,
                         "min_flip_interval_s": MIN_FLIP_INTERVAL_S},
                "gap_note": GAP_NOTE,
            }
