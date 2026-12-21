"""GROM/bank canonical records (Austin sequence #3).

Canonical record shapes for the bank-switching (#245) and GROM
cartridge (#246) libraries: versioned manifest, flip, attestation,
revocation, and staging hand-off records, strict serialize/deserialize
(tamper/extra-field/wrong-schema/non-canonical = UNKNOWN, never
repaired), one hash-chained evidence chain, generation only via
CanonicalRevocationAuthority (#250; caller-supplied generation ends).

Custody resolution (Mike, 2026-12-16): Pulpo does not decide who owns
the key. Attestation records name the customer's signer (their IT
department) and carry a hash of the signature, never key material;
signature verification stays with signer adapters (#248) / existing
trusts. Three trusts stay separate: pack, envelope, attestation.

Distribution default is media-only (cartridge / local file). Network
fetch is refused unless inside signed bounds (named hosts, byte cap,
expiry, current generation, attestation present) -- and even then
this module has no fetch verb: admission records intent, transport
is a separately governed surface. No socket/urllib import exists here.

Library surface, wired=False until kernel/service adopts; grants no
authority, maps no policy, flips no bank, stages nothing itself.
Permit consume untouched, never group-commit.
"""
from __future__ import annotations

import hashlib
import json
import re
import threading
import time
from dataclasses import dataclass
from typing import Any, Optional

from .policy_banks import PolicyBank
from .revocation_wiring import CURRENT, REFUSED, UNKNOWN, CanonicalRevocationAuthority

SCHEMA_MANIFEST = "pulpo.grom-bank.manifest.v1"
SCHEMA_FLIP = "pulpo.grom-bank.flip.v1"
SCHEMA_ATTESTATION = "pulpo.grom-bank.attestation.v1"
SCHEMA_REVOCATION = "pulpo.grom-bank.revocation.v1"
SCHEMA_STAGING = "pulpo.grom-bank.staging.v1"
SCHEMA_DROP = "pulpo.grom-bank.drop.v1"
# Drop-not-route-back (Mike/Austin, 2026-12-21): a dropped act is
# recorded internally, silent externally. Refusal classes are a
# closed set; free-text reasons never enter the drop record.
REFUSAL_CLASSES = ("policy_changed", "no_accountable_home",
                   "stale_generation", "revoked", "unknown")
MAX_RECORD_BYTES = 96 * 1024
MEDIA_SOURCES = ("cartridge", "local_file", "media")
NETWORK_SOURCES = ("network", "https", "http")
SUBJECT_KINDS = ("cartridge", "bank", "attestation")
_SHA_RE = re.compile(r"^[0-9a-f]{64}$")


class GromBankRefusal(ValueError):
    """Refusal/UNKNOWN. Nothing was recorded as canonical."""


def _canon(v: Any) -> bytes:
    return json.dumps(v, sort_keys=True, separators=(",", ":")).encode()


def _sha(v: Any) -> str:
    return hashlib.sha256(_canon(v)).hexdigest()


def _is_sha(v: Any) -> bool:
    return isinstance(v, str) and _SHA_RE.match(v) is not None


def _check_fields(env: Any, fields: set) -> dict:
    if not isinstance(env, dict) or set(env) != fields:
        raise ValueError("fields")
    return env


def _int(v: Any, *, minimum: int = 0) -> int:
    if not isinstance(v, int) or isinstance(v, bool) or v < minimum:
        raise ValueError("int")
    return v


def _str(v: Any, *, nonempty: bool = True) -> str:
    if not isinstance(v, str) or (nonempty and not v):
        raise ValueError("str")
    return v


@dataclass(frozen=True)
class _Record:
    schema: str
    generation: int
    prev_record_hash: str
    recorded_ns: int
    record_hash: str = ""

    def body(self) -> dict:
        raise NotImplementedError

    def compute(self) -> str:
        return _sha(self.body())

    def verify(self) -> bool:
        return _is_sha(self.record_hash) and self.record_hash == self.compute()

    def serialize(self) -> bytes:
        raw = _canon({**self.body(), "record_hash": self.record_hash})
        if len(raw) > MAX_RECORD_BYTES:
            raise GromBankRefusal("record_over_cap")
        return raw


@dataclass(frozen=True)
class ManifestRecord(_Record):
    bank_hash: str = ""
    policy_hash: str = ""
    policy_version: int = 0
    pack_set_hash: str = ""
    manifest: Optional[dict] = None
    source_kind: str = "cartridge"
    cartridge_hash: Optional[str] = None
    attestation_hash: Optional[str] = None

    def body(self) -> dict:
        return {"schema": self.schema, "bank_hash": self.bank_hash,
                "policy_hash": self.policy_hash,
                "policy_version": self.policy_version,
                "pack_set_hash": self.pack_set_hash,
                "manifest": self.manifest, "source_kind": self.source_kind,
                "cartridge_hash": self.cartridge_hash,
                "attestation_hash": self.attestation_hash,
                "generation": self.generation,
                "prev_record_hash": self.prev_record_hash,
                "recorded_ns": self.recorded_ns}


@dataclass(frozen=True)
class FlipRecord(_Record):
    flip_id: str = ""
    kind: str = "flip"
    before_bank_hash: str = ""
    after_bank_hash: str = ""
    epoch_before: int = 0
    epoch_after: int = 0
    generation_before: int = 0
    operator: str = ""
    reason: str = ""

    def body(self) -> dict:
        return {"schema": self.schema, "flip_id": self.flip_id,
                "kind": self.kind, "before_bank_hash": self.before_bank_hash,
                "after_bank_hash": self.after_bank_hash,
                "epoch_before": self.epoch_before,
                "epoch_after": self.epoch_after,
                "generation_before": self.generation_before,
                "operator": self.operator, "reason": self.reason,
                "generation": self.generation,
                "prev_record_hash": self.prev_record_hash,
                "recorded_ns": self.recorded_ns}


@dataclass(frozen=True)
class AttestationRecord(_Record):
    signer_id: str = ""
    custody: str = "customer_it"
    subject_hash: str = ""
    signature_hash: str = ""
    issued_ns: int = 0
    expires_ns: int = 0

    def body(self) -> dict:
        return {"schema": self.schema, "signer_id": self.signer_id,
                "custody": self.custody, "subject_hash": self.subject_hash,
                "signature_hash": self.signature_hash,
                "issued_ns": self.issued_ns, "expires_ns": self.expires_ns,
                "generation": self.generation,
                "prev_record_hash": self.prev_record_hash,
                "recorded_ns": self.recorded_ns}


@dataclass(frozen=True)
class RevocationRecord(_Record):
    subject_kind: str = "cartridge"
    subject_hash: str = ""
    reason: str = ""
    operator: str = ""

    def body(self) -> dict:
        return {"schema": self.schema, "subject_kind": self.subject_kind,
                "subject_hash": self.subject_hash, "reason": self.reason,
                "operator": self.operator, "generation": self.generation,
                "prev_record_hash": self.prev_record_hash,
                "recorded_ns": self.recorded_ns}


@dataclass(frozen=True)
class StagingRecord(_Record):
    cartridge_hash: str = ""
    staging_bank_hash: str = ""
    attestation_hash: Optional[str] = None
    source_kind: str = "cartridge"

    def body(self) -> dict:
        return {"schema": self.schema, "cartridge_hash": self.cartridge_hash,
                "staging_bank_hash": self.staging_bank_hash,
                "attestation_hash": self.attestation_hash,
                "source_kind": self.source_kind,
                "generation": self.generation,
                "prev_record_hash": self.prev_record_hash,
                "recorded_ns": self.recorded_ns}


@dataclass(frozen=True)
class DropRecord(_Record):
    """Internal evidence of a dropped act. Never routed back to the
    proposer; a prior receipt cited from it inherits no authority.
    Fresh proposal, fresh exact act, fresh approval, fresh permit,
    or nothing."""
    act_hash: str = ""
    bank_hash: str = ""
    refusal_class: str = "unknown"

    def body(self) -> dict:
        return {"schema": self.schema, "act_hash": self.act_hash,
                "bank_hash": self.bank_hash,
                "refusal_class": self.refusal_class,
                "generation": self.generation,
                "prev_record_hash": self.prev_record_hash,
                "recorded_ns": self.recorded_ns}


_SCHEMAS = {SCHEMA_MANIFEST: ManifestRecord, SCHEMA_FLIP: FlipRecord,
            SCHEMA_ATTESTATION: AttestationRecord,
            SCHEMA_REVOCATION: RevocationRecord, SCHEMA_STAGING: StagingRecord,
            SCHEMA_DROP: DropRecord}


def refusal_surface(reason: str, *, channel: str) -> dict:
    """Split refusal explanation at the seam (drop-not-route-back).

    Enrolled operator channel gets the reason. Every other surface
    -- proposer, unknown, unrecognized -- gets silence: an empty,
    indistinguishable mapping, so bounces/reason codes cannot be
    used as recon (who owns what, who is awake, where approval
    lives). Silence is not a verdict; internally the drop record
    and UNKNOWN state remain.
    """
    if channel == "enrolled_operator":
        return {"status": "refused", "reason": str(reason)}
    return {}


def deserialize_record(raw: bytes) -> _Record:
    """Strict: any deviation raises GromBankRefusal('unknown_record')."""
    try:
        if not isinstance(raw, (bytes, bytearray)) \
                or not raw or len(raw) > MAX_RECORD_BYTES:
            raise ValueError("size")
        env = json.loads(bytes(raw).decode())
        if not isinstance(env, dict):
            raise ValueError("type")
        cls = _SCHEMAS.get(env.get("schema"))
        if cls is None:
            raise ValueError("schema")
        probe = cls(schema=env["schema"], generation=0,
                    prev_record_hash="", recorded_ns=0)
        _check_fields(env, set(probe.body()) | {"record_hash"})
        _int(env["generation"]); _int(env["recorded_ns"])
        if not _is_sha(env["prev_record_hash"]) or not _is_sha(env["record_hash"]):
            raise ValueError("hash_fields")
        kwargs = {k: env[k] for k in probe.body()}
        rec = cls(**kwargs, record_hash=env["record_hash"])
        if not rec.verify():
            raise ValueError("record_hash")
        if rec.serialize() != bytes(raw):
            raise ValueError("noncanonical")
        return rec
    except GromBankRefusal:
        raise
    except Exception as exc:
        raise GromBankRefusal("unknown_record", str(exc)) from exc


def signed_bounds_hash(bounds: dict) -> str:
    """Integrity hash over network-admission bounds. Signature
    verification itself stays with signer adapters; the attestation
    record naming the signer must accompany network admission."""
    body = {k: bounds[k] for k in
            ("allowed_hosts", "max_bytes", "expires_ns", "generation")}
    return _sha(body)


class CanonicalGromBankGate:
    """Records canonical shapes; grants/maps/flips/stages nothing."""

    def __init__(self, authority: CanonicalRevocationAuthority, *,
                 wired: bool = False):
        self._authority = authority
        self.wired = wired
        self._lock = threading.Lock()
        self._records: list[_Record] = []
        self._manifests: dict[str, ManifestRecord] = {}
        self._attestations: dict[str, AttestationRecord] = {}
        self._revoked: set[tuple[str, str]] = set()
        self._flip_ids: set[str] = set()

    # -- chain ----------------------------------------------------
    def _append(self, rec: _Record) -> _Record:
        object.__setattr__(rec, "record_hash", rec.compute())
        self._records.append(rec)
        return rec

    def _prev(self) -> str:
        return self._records[-1].record_hash if self._records else "0" * 64

    @property
    def records(self) -> tuple:
        return tuple(self._records)

    def verify_chain(self) -> bool:
        prev = "0" * 64
        for rec in self._records:
            if rec.prev_record_hash != prev or not rec.verify():
                return False
            prev = rec.record_hash
        return True

    def _generation(self) -> int:
        gen = self._authority.current()
        if gen is None:
            raise GromBankRefusal("unknown_generation",
                                  "revocation authority UNKNOWN; fail closed")
        return gen

    # -- source admission: media-only default ---------------------
    def admit_source(self, source_kind: str, *,
                     signed_bounds: Optional[dict] = None,
                     attestation_hash: Optional[str] = None,
                     now_ns: Optional[int] = None) -> str:
        """CURRENT admitted / REFUSED / UNKNOWN. Records nothing;
        no fetch verb exists in this module."""
        now = now_ns if now_ns is not None else time.time_ns()
        if source_kind in MEDIA_SOURCES:
            return CURRENT
        if source_kind not in NETWORK_SOURCES:
            return UNKNOWN
        # Network: refused unless inside signed bounds + attestation.
        if not signed_bounds or not attestation_hash:
            return REFUSED
        if attestation_hash not in self._attestations:
            return UNKNOWN
        try:
            hosts = signed_bounds["allowed_hosts"]
            if not isinstance(hosts, list) or not hosts \
                    or not all(isinstance(h, str) and h for h in hosts):
                return REFUSED
            if _int(signed_bounds["max_bytes"], minimum=1) > 1024 * 1024:
                return REFUSED
            if _int(signed_bounds["expires_ns"]) <= now:
                return REFUSED
            if signed_bounds.get("bounds_hash") != signed_bounds_hash(signed_bounds):
                return UNKNOWN
        except Exception:
            return UNKNOWN
        return self._authority.check(signed_bounds.get("generation")) \
            if isinstance(signed_bounds.get("generation"), int) else UNKNOWN

    # -- attestation (custody: customer's signer, named) ----------
    def record_attestation(self, *, signer_id: str, subject_hash: str,
                           signature_hash: str, issued_ns: int,
                           expires_ns: int, custody: str = "customer_it",
                           now_ns: Optional[int] = None) -> AttestationRecord:
        now = now_ns if now_ns is not None else time.time_ns()
        _str(signer_id); _str(custody)
        if not _is_sha(subject_hash) or not _is_sha(signature_hash):
            raise GromBankRefusal("unknown_attestation_hash")
        if issued_ns > now or expires_ns <= now or expires_ns <= issued_ns:
            raise GromBankRefusal("attestation_expired_or_future")
        with self._lock:
            rec = self._append(AttestationRecord(
                schema=SCHEMA_ATTESTATION, generation=self._generation(),
                prev_record_hash=self._prev(), recorded_ns=now,
                signer_id=signer_id, custody=custody,
                subject_hash=subject_hash, signature_hash=signature_hash,
                issued_ns=issued_ns, expires_ns=expires_ns))
            self._attestations[rec.record_hash] = rec
            return rec

    # -- manifest ---------------------------------------------------
    def record_manifest(self, bank: PolicyBank, *,
                        source_kind: str = "cartridge",
                        cartridge_hash: Optional[str] = None,
                        attestation_hash: Optional[str] = None,
                        signed_bounds: Optional[dict] = None,
                        now_ns: Optional[int] = None) -> ManifestRecord:
        now = now_ns if now_ns is not None else time.time_ns()
        verdict = self.admit_source(source_kind, signed_bounds=signed_bounds,
                                    attestation_hash=attestation_hash,
                                    now_ns=now)
        if verdict != CURRENT:
            raise GromBankRefusal("source_refused" if verdict == REFUSED
                                  else "unknown_source")
        if cartridge_hash is not None and not _is_sha(cartridge_hash):
            raise GromBankRefusal("unknown_cartridge_hash")
        if ("cartridge", cartridge_hash) in self._revoked \
                or ("bank", bank.bank_hash) in self._revoked:
            raise GromBankRefusal("revoked_subject")
        if attestation_hash is not None:
            att = self._attestations.get(attestation_hash)
            if att is None or att.subject_hash not in (bank.bank_hash,
                                                       cartridge_hash):
                raise GromBankRefusal("unknown_attestation")
            if att.expires_ns <= now:
                raise GromBankRefusal("attestation_expired")
        with self._lock:
            rec = self._append(ManifestRecord(
                schema=SCHEMA_MANIFEST, generation=self._generation(),
                prev_record_hash=self._prev(), recorded_ns=now,
                bank_hash=bank.bank_hash, policy_hash=bank.policy_hash,
                policy_version=bank.policy_version,
                pack_set_hash=bank.pack_set_hash, manifest=bank.manifest(),
                source_kind=source_kind, cartridge_hash=cartridge_hash,
                attestation_hash=attestation_hash))
            self._manifests[bank.bank_hash] = rec
            return rec

    # -- staging hand-off -------------------------------------------
    def record_staging(self, *, cartridge_hash: str,
                       staging_bank_hash: str,
                       attestation_hash: Optional[str] = None,
                       source_kind: str = "cartridge",
                       now_ns: Optional[int] = None) -> StagingRecord:
        now = now_ns if now_ns is not None else time.time_ns()
        if not _is_sha(cartridge_hash) or not _is_sha(staging_bank_hash):
            raise GromBankRefusal("unknown_staging_hash")
        if ("cartridge", cartridge_hash) in self._revoked:
            raise GromBankRefusal("revoked_subject")
        if staging_bank_hash not in self._manifests:
            raise GromBankRefusal("unknown_manifest",
                                  "staging bank has no canonical manifest")
        if self.admit_source(source_kind,
                             attestation_hash=attestation_hash,
                             now_ns=now) != CURRENT:
            raise GromBankRefusal("source_refused")
        with self._lock:
            return self._append(StagingRecord(
                schema=SCHEMA_STAGING, generation=self._generation(),
                prev_record_hash=self._prev(), recorded_ns=now,
                cartridge_hash=cartridge_hash,
                staging_bank_hash=staging_bank_hash,
                attestation_hash=attestation_hash, source_kind=source_kind))

    # -- flip ---------------------------------------------------------
    def record_flip(self, *, flip_id: str, kind: str = "flip",
                    before_bank_hash: str, after_bank_hash: str,
                    epoch_before: int, epoch_after: int,
                    generation_before: int, operator: str = "",
                    reason: str = "",
                    now_ns: Optional[int] = None) -> FlipRecord:
        """Record a completed flip ceremony. Generation must be the
        authority's current generation (the flip bumped it); epoch
        advances exactly one; target manifest must be recorded."""
        now = now_ns if now_ns is not None else time.time_ns()
        _str(flip_id)
        if kind not in ("flip", "rollback"):
            raise GromBankRefusal("unknown_flip_kind")
        if not _is_sha(before_bank_hash) or not _is_sha(after_bank_hash) \
                or before_bank_hash == after_bank_hash:
            raise GromBankRefusal("unknown_flip_banks")
        if epoch_after != epoch_before + 1:
            raise GromBankRefusal("epoch_must_advance_one")
        if after_bank_hash not in self._manifests:
            raise GromBankRefusal("unknown_manifest")
        if ("bank", after_bank_hash) in self._revoked:
            raise GromBankRefusal("revoked_subject")
        gen = self._generation()
        if generation_before >= gen:
            raise GromBankRefusal("generation_did_not_advance")
        with self._lock:
            if flip_id in self._flip_ids:
                raise GromBankRefusal("duplicate_flip_id")
            self._flip_ids.add(flip_id)
            return self._append(FlipRecord(
                schema=SCHEMA_FLIP, generation=gen,
                prev_record_hash=self._prev(), recorded_ns=now,
                flip_id=flip_id, kind=kind,
                before_bank_hash=before_bank_hash,
                after_bank_hash=after_bank_hash, epoch_before=epoch_before,
                epoch_after=epoch_after, generation_before=generation_before,
                operator=operator, reason=reason))

    # -- revocation ---------------------------------------------------
    def revoke(self, *, subject_kind: str, subject_hash: str,
               reason: str = "", operator: str = "",
               now_ns: Optional[int] = None) -> RevocationRecord:
        """Record revocation and bump generation: permits bound to the
        old generation die; no grandfathering. Bump failure = UNKNOWN,
        subject still recorded revoked locally (fail closed)."""
        now = now_ns if now_ns is not None else time.time_ns()
        if subject_kind not in SUBJECT_KINDS or not _is_sha(subject_hash):
            raise GromBankRefusal("unknown_revocation_subject")
        with self._lock:
            self._revoked.add((subject_kind, subject_hash))
            new_gen = self._authority.bump(
                reason=f"grom_bank_revocation:{subject_kind}")
            if new_gen is None:
                raise GromBankRefusal("unknown_generation",
                                      "revocation bump UNKNOWN; fail closed")
            return self._append(RevocationRecord(
                schema=SCHEMA_REVOCATION, generation=new_gen,
                prev_record_hash=self._prev(), recorded_ns=now,
                subject_kind=subject_kind, subject_hash=subject_hash,
                reason=reason, operator=operator))

    def record_drop(self, *, act_hash: str, bank_hash: str,
                    refusal_class: str,
                    now_ns: Optional[int] = None) -> DropRecord:
        """Chain the drop: act hash, bank, generation (authority's,
        never caller-supplied), refusal class. Internal only; this
        grants nothing and routes nothing back."""
        now = now_ns if now_ns is not None else time.time_ns()
        if not _is_sha(act_hash) or not _is_sha(bank_hash):
            raise GromBankRefusal("unknown_drop_hash")
        if refusal_class not in REFUSAL_CLASSES:
            raise GromBankRefusal("unknown_refusal_class")
        with self._lock:
            return self._append(DropRecord(
                schema=SCHEMA_DROP, generation=self._generation(),
                prev_record_hash=self._prev(), recorded_ns=now,
                act_hash=act_hash, bank_hash=bank_hash,
                refusal_class=refusal_class))

    def check_subject(self, subject_kind: str,
                      subject_hash: Optional[str]) -> str:
        """CURRENT / REFUSED revoked / UNKNOWN unreadable-or-malformed."""
        if subject_kind not in SUBJECT_KINDS or not _is_sha(subject_hash):
            return UNKNOWN
        if self._authority.current() is None:
            return UNKNOWN
        if (subject_kind, subject_hash) in self._revoked:
            return REFUSED
        return CURRENT

    def reading(self) -> dict:
        return {"schemas": sorted(_SCHEMAS), "wired": self.wired,
                "generation_source": "canonical_revocation_authority",
                "generation": self._authority.current(),
                "records": len(self._records),
                "chain_valid": self.verify_chain(),
                "manifests": len(self._manifests),
                "attestations": len(self._attestations),
                "revoked_subjects": len(self._revoked),
                "drops": sum(1 for r in self._records
                             if isinstance(r, DropRecord)),
                "distribution_default": "media_only",
                "network_fetch_verb": "none",
                "authority_effect": "none",
                "boundary": ("library surface; kernel/service adoption "
                             "canonical step" if not self.wired else "wired")}
