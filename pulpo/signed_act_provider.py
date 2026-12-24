"""Signed-act provider: the deployment intake for presented signed acts.

The signer lane in kernel_wiring asks a provider callable for the
SignedAct behind an intent and re-verifies it against the enrolled
registry. Until now that callable was deployment-supplied, so an
assembled deployment read UNKNOWN and denied. This module is the
provider Deployment.build() constructs from config + enrollment.

Doctrine, stated plain:

- This provider NEVER signs and never holds private key material.
  No governed agent may create, derive, invoke, or impersonate a
  human signing credential. Signing happens outside Pulpo (the
  operator's key, smart card, KMS, HSM); the finished signed act is
  PRESENTED to submit(), verified here, and consumed exactly once
  by the kernel gate. Callback/KMS/PKCS#11 signers keep their
  deployment-supplied interface: they present acts the same way.
- Subject and purpose live INSIDE the signed act payload, so a
  caller cannot choose an arbitrary subject after signing and imply
  a human authenticated who did not (subject binding, #262).
- Authentication establishes identity; it never authorizes. A
  verified signed act only narrows: the permit remains the
  authority boundary, issued or denied by the kernel.
- Step-up composition is necessary-not-sufficient: when deployment
  requires it, an authenticator token bound to subject + purpose
  "signed-act" + exact act hash + generation is consumed at
  submit(). It never substitutes for the signature.
- Failure reads UNKNOWN/refuse, never silent allow. An act burned
  at the gate stays burned even if another lane then denies:
  fail closed, present a fresh act.
"""
from __future__ import annotations

import hashlib
import json
import os
import time
from pathlib import Path
from typing import Any, Callable, Optional

from .signer_adapters import Bounds, SignedAct

SCHEMA = "pulpo.signed-act-provider.v1"
PASS_WITH_BOUNDARIES = "PASS_WITH_BOUNDARIES"
UNKNOWN = "UNKNOWN"
FAIL = "FAIL"
REFUSED = "REFUSED"
STEPUP_PURPOSE = "signed-act"

_ACT_KEYS = {"verb", "target", "amount", "subject", "purpose", "nonce"}
_WIRE_KEYS = {"act", "signer_id", "adapter_kind", "key_id",
              "bounds_hash", "issued_at_ns", "expires_at_ns",
              "generation", "signature"}


class SignedActProviderError(ValueError):
    def __init__(self, reason: str, verdict: str = FAIL):
        super().__init__(reason)
        self.reason = reason
        self.verdict = verdict


def _refuse(reason: str) -> SignedActProviderError:
    return SignedActProviderError(reason, verdict=REFUSED)


def _unknown(reason: str) -> SignedActProviderError:
    return SignedActProviderError(reason, verdict=UNKNOWN)


def _text(value, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise _refuse(f"signed act {field} must be non-empty text")
    return value


def validate_act_shape(act) -> dict:
    """Exact act shape. Subject/purpose/nonce are signed, not chosen."""
    if not isinstance(act, dict):
        raise _refuse("signed act payload must be a table")
    keys = set(act)
    if keys != _ACT_KEYS:
        raise _refuse(
            f"signed act keys must be exactly {sorted(_ACT_KEYS)}; "
            f"got {sorted(keys)} -- subject, purpose and nonce are "
            "inside the signature, never added by the caller")
    _text(act["verb"], "verb")
    _text(act["target"], "target")
    _text(act["subject"], "subject")
    _text(act["purpose"], "purpose")
    _text(act["nonce"], "nonce")
    amount = act["amount"]
    if isinstance(amount, bool) or not isinstance(amount, (int, float)) \
            or amount < 0:
        raise _refuse("signed act amount must be a non-negative number")
    return act


def signed_act_to_wire(signed: SignedAct) -> dict:
    """Transport form a signer/service presents to submit_wire()."""
    return {
        "act": dict(signed.act),
        "signer_id": signed.signer_id,
        "adapter_kind": signed.adapter_kind,
        "key_id": signed.key_id,
        "bounds_hash": signed.bounds.bounds_hash,
        "issued_at_ns": signed.issued_at_ns,
        "expires_at_ns": signed.expires_at_ns,
        "generation": signed.generation,
        "signature": signed.signature,
    }


class SignedActProvider:
    """Verify-only intake + one-use consumption at the kernel gate."""

    def __init__(self, *, enrollment_store, authority,
                 stepup_store=None, require_stepup: bool = False,
                 max_ttl_seconds: int = 300, replay_path=None,
                 clock: Optional[Callable[[], int]] = None):
        if enrollment_store is None or authority is None:
            raise _unknown(
                "signed-act provider needs the enrollment store and "
                "revocation authority; without them the signer lane "
                "denies UNKNOWN")
        if not isinstance(require_stepup, bool):
            raise _refuse("require_stepup must be true or false")
        if isinstance(max_ttl_seconds, bool) \
                or not isinstance(max_ttl_seconds, int) \
                or not 10 <= max_ttl_seconds <= 3600:
            raise _refuse("max_ttl_seconds must be 10..3600")
        self._enrollment = enrollment_store
        self._authority = authority
        self._stepup = stepup_store
        self._require_stepup = require_stepup
        self._max_ttl_ns = max_ttl_seconds * 10 ** 9
        self._clock = clock or time.time_ns
        self._pending: dict = {}   # act_hash -> SignedAct
        self._replay_path = Path(replay_path) if replay_path else None
        self._seen: set = self._load_replay()

    # -- replay ledger (hashes only, append + fsync) -------------------
    def _load_replay(self) -> set:
        if self._replay_path is None or not self._replay_path.exists():
            return set()
        seen = set()
        try:
            for line in self._replay_path.read_text().splitlines():
                if line.strip():
                    seen.add(json.loads(line)["act_hash"])
        except Exception as exc:
            raise _unknown(
                f"signed-act replay ledger unreadable: {exc}; "
                "refusing rather than forgetting consumed acts")
        return seen

    def _record_seen(self, act_hash: str) -> None:
        self._seen.add(act_hash)
        if self._replay_path is None:
            return
        self._replay_path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(self._replay_path,
                     os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.write(fd, (json.dumps({"act_hash": act_hash}) + "\n")
                     .encode())
            os.fsync(fd)
        finally:
            os.close(fd)

    # -- enrollment resolution ------------------------------------------
    def _signer_record(self, signer_id: str) -> dict:
        try:
            signers = self._enrollment.reading()["signers"]
        except Exception as exc:
            raise _unknown(f"enrollment store UNKNOWN: {exc}")
        record = signers.get(signer_id)
        if record is None:
            raise _unknown(
                f"signer {signer_id!r} is not enrolled; UNKNOWN, "
                "never implied")
        if record.get("status") != "active":
            raise _refuse(
                f"signer {signer_id!r} is {record.get('status')}; "
                "revoked signers present no acts")
        return record

    def bounds_for(self, signer_id: str) -> Bounds:
        record = self._signer_record(signer_id)
        raw = record["bounds"]
        return Bounds(
            verbs=tuple(raw.get("verbs") or ()),
            target_prefixes=tuple(raw.get("target_prefixes") or ()),
            max_amount=raw.get("max_amount"),
            envelope_hash=raw.get("envelope_hash") or "")

    def from_wire(self, data) -> SignedAct:
        """Strict transport deserialize. Bounds come from enrollment,
        never from the wire; a bounds_hash mismatch refuses."""
        if not isinstance(data, dict) or set(data) != _WIRE_KEYS:
            raise _refuse(
                f"presented signed act must carry exactly "
                f"{sorted(_WIRE_KEYS)}")
        act = validate_act_shape(data["act"])
        signer_id = _text(data["signer_id"], "signer_id")
        bounds = self.bounds_for(signer_id)
        if data["bounds_hash"] != bounds.bounds_hash:
            raise _refuse(
                "presented bounds_hash does not match the enrolled "
                "bounds; bounds are pinned at enrollment, never "
                "chosen by the presenter")
        for field in ("issued_at_ns", "expires_at_ns", "generation"):
            if isinstance(data[field], bool) \
                    or not isinstance(data[field], int):
                raise _refuse(f"signed act {field} must be a whole number")
        signature = data["signature"]
        if not isinstance(signature, str) or not signature \
                or signature != signature.lower():
            raise _refuse("signed act signature must be lowercase hex")
        try:
            bytes.fromhex(signature)
        except ValueError:
            raise _refuse("signed act signature must be lowercase hex")
        return SignedAct(
            act=dict(act), signer_id=signer_id,
            adapter_kind=_text(data["adapter_kind"], "adapter_kind"),
            key_id=_text(data["key_id"], "key_id"), bounds=bounds,
            issued_at_ns=data["issued_at_ns"],
            expires_at_ns=data["expires_at_ns"],
            generation=data["generation"], signature=signature)

    # -- intake -----------------------------------------------------------
    def submit(self, signed: SignedAct, *, subject: str, purpose: str,
               stepup_token: Optional[str] = None) -> dict:
        """Present a finished signed act. Verify everything, queue once."""
        if not isinstance(signed, SignedAct):
            raise _refuse("presented act is not a SignedAct")
        act = validate_act_shape(signed.act)
        if subject != act["subject"]:
            raise _refuse(
                "presenter subject does not match the subject inside "
                "the signed act; the caller does not get to name a "
                "different human than the one who signed")
        if purpose != act["purpose"]:
            raise _refuse(
                "presenter purpose does not match the purpose inside "
                "the signed act")
        record = self._signer_record(signed.signer_id)
        if signed.bounds.bounds_hash != record["bounds_hash"]:
            raise _refuse("signed bounds are not the enrolled bounds")
        generation = self._authority.current()
        if signed.generation != generation:
            raise _refuse(
                f"signed act generation {signed.generation} is not "
                f"the current generation {generation}; revocation "
                "bump invalidates presented acts")
        now = self._clock()
        if now < signed.issued_at_ns:
            raise _refuse("signed act is not yet valid")
        if now >= signed.expires_at_ns:
            raise _refuse("signed act is expired; present a fresh act")
        if signed.expires_at_ns - signed.issued_at_ns > self._max_ttl_ns:
            raise _refuse(
                "signed act lifetime exceeds the deployment maximum; "
                "short-lived acts only")
        if signed.act_hash in self._seen or signed.act_hash in self._pending:
            raise _refuse(
                "signed act already presented; replay refused, "
                "present a fresh act with a fresh nonce")
        # Signature + bounds + revocation, verified against the
        # enrolled registry (x509 / webauthn / ed25519 / callback
        # adapters alike). The kernel re-verifies at the gate.
        try:
            verdict = self._enrollment.registry().verify_act(
                signed, current_generation=generation, now_ns=now)
        except Exception as exc:
            raise _unknown(f"signer verification UNKNOWN: {exc}")
        if verdict.status == UNKNOWN:
            raise _unknown(
                f"signer verification UNKNOWN: {verdict.reason}")
        if verdict.status != "OK":
            raise _refuse(
                f"signed act refused: {verdict.reason}")
        if self._require_stepup:
            if self._stepup is None:
                raise _unknown(
                    "deployment requires authenticator step-up for "
                    "signed acts but no step-up store is wired; "
                    "UNKNOWN, never skipped")
            if not self._stepup.has_active(subject):
                # Explicit deployment requirement beats bootstrap:
                # require_stepup=true with no enrolled operator is
                # UNKNOWN, never a silent skip.
                raise _unknown(
                    "deployment requires authenticator step-up for "
                    f"signed acts but {subject!r} has no active "
                    "authenticator; enroll one or turn the "
                    "requirement off deliberately")
            # Consumes the token: subject + purpose + exact act hash
            # + generation. Necessary-not-sufficient.
            self._stepup.require_stepup(
                subject=subject, purpose=STEPUP_PURPOSE,
                token=stepup_token, action_hash=signed.act_hash,
                generation=generation)
        self._record_seen(signed.act_hash)
        self._pending[signed.act_hash] = signed
        return {
            "verdict": PASS_WITH_BOUNDARIES,
            "act_hash": signed.act_hash,
            "signer_id": signed.signer_id,
            "subject": subject,
            "purpose": purpose,
            "generation": generation,
            "detail": ("signed act verified and queued for exactly "
                       "one kernel decision; authentication is not "
                       "authorization, the permit gate still decides"),
        }

    def submit_wire(self, data, *, subject: str, purpose: str,
                    stepup_token: Optional[str] = None) -> dict:
        return self.submit(self.from_wire(data), subject=subject,
                           purpose=purpose, stepup_token=stepup_token)

    # -- kernel gate consumption -----------------------------------------
    def __call__(self, intent, presenter=None) -> SignedAct:
        """Provider callable for kernel_wiring. One-use, exact match.

        No matching presented act raises UNKNOWN; the wiring gate
        turns that into a denial. A matched act is burned here even
        if a later lane denies -- fail closed.
        """
        now = self._clock()
        generation = self._authority.current()
        for act_hash, signed in list(self._pending.items()):
            act = signed.act
            if act["subject"] != intent.principal:
                continue
            if act["verb"] != intent.action \
                    or act["target"] != intent.resource \
                    or act["amount"] != intent.cost:
                continue
            if presenter is not None and presenter not in (
                    act["subject"], signed.signer_id):
                continue
            del self._pending[act_hash]
            if signed.generation != generation:
                raise _refuse(
                    "generation bumped since presentation; act burned")
            if now >= signed.expires_at_ns:
                raise _refuse("signed act expired before decision; "
                              "act burned")
            self._signer_record(signed.signer_id)  # revoked since?
            return signed
        raise _unknown(
            "no presented signed act matches this exact intent "
            "(subject + verb + target + amount); signer lane denies "
            "UNKNOWN until the signer presents one")

    def drop_pending(self, reason: str = "revocation") -> int:
        """Drop every queued act without return (drop-not-return).

        Queued acts were already recorded in the replay ledger at
        submit, so a dropped act cannot be resubmitted; the signer
        presents a fresh act under the new generation or nothing.
        Used when a CRL refresh revokes a chain certificate.
        """
        dropped = len(self._pending)
        self._pending.clear()
        return dropped

    def reading(self) -> dict:
        return {
            "schema": SCHEMA,
            "verdict": PASS_WITH_BOUNDARIES,
            "state": "wired",
            "pending": len(self._pending),
            "presented_total": len(self._seen),
            "require_stepup": self._require_stepup,
            "boundary": (
                "verify-only intake: this provider never signs and "
                "holds no private key material; signing happens "
                "outside Pulpo and the finished act is presented; "
                "a verified act narrows only, the permit remains "
                "the authority boundary"),
        }
