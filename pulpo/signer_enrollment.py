"""Durable signer enrollment store: pinned public material + bounds.

This is deployment configuration for the flag-off signer lane, not a
second canonical audit chain and not an authority plane. Enrollment
records who a named human pinned, with what bounds; it grants nothing.
The four signer checks and the permit gate still decide every act.

The store is an append-only, hash-chained JSON ledger rewritten
atomically (temp file, fsync, rename, directory fsync) with a pinned
manifest hash in a sidecar file. Load verifies the chain, the pin,
and every fingerprint derived from the pinned key/certificate itself.
Tamper, truncation, malformed records, duplicate or substituted
signers read UNKNOWN and refuse load -- never repaired, never
partially trusted.

Only serializable public-material kinds enroll durably:
x509_certificate, webauthn_passkey, local_ed25519. Callback-shaped
kinds (cloud KMS, PKCS#11, workload identity, hardware-key callback)
refuse explicitly: their verifier lives in deployment code, so a
durable record here would be a claim without the mechanism.

No private key material is accepted anywhere. A PEM that parses as
a private key refuses by name. No agent enrolls a human credential:
every entry names the human who enrolled/revoked/rotated it, and the
surfaces that call this (CLI, Control Center) are operator surfaces.

Boundaries: local file store, mode 0600 in a 0700 directory; not
HSM-backed, not tamper-proof (tamper-evident against the pin), no
live CA/OCSP/FIDO call, signer lane still flag-off by default.
"""

from __future__ import annotations

import base64
import contextlib
import copy
import datetime
import hashlib
import json
import os
import tempfile
import threading
import time
from pathlib import Path
from typing import Optional

from .signer_adapters import (
    Bounds, EnrolledWebAuthnCredential, LocalEd25519Adapter,
    SignerRegistry, WebAuthnPolicy, X509CertificateAdapter,
    _load_x509_cert, _load_x509_crl, _signature_hash_allowed,
)

SCHEMA = "pulpo.signer-enrollment.v1"
LEDGER_NAME = "signer-enrollment.json"
PIN_NAME = "signer-enrollment.pin"
LOCK_NAME = "signer-enrollment.lock"
DURABLE_KINDS = ("x509_certificate", "webauthn_passkey", "local_ed25519")
MAX_CONFIG_BYTES = 262144
MAX_ENTRIES = 100000
GENESIS_HASH = "0" * 64

GAP_NOTE = (
    "durable enrollment is deployment configuration, not authority: "
    "signer lane flag-off by default (#254), four checks + permit "
    "gate decide; local file store 0600/0700, tamper-evident against "
    "pinned manifest, not HSM-backed or tamper-proof; callback/KMS/"
    "PKCS#11/workload kinds are deployment-constructed and refuse "
    "durable enrollment; CRL refresh is narrow-only (monotonic per "
    "issuer, revoked serials latch and never resurrect); durable "
    "OCSP enrollment still refused UNKNOWN; no live CA/OCSP/FIDO "
    "ceremony proof"
)

CRL_CLOCK_SKEW_SECONDS = 300
MAX_CRL_REVOKED_SERIALS = 100000


class EnrollmentStoreError(ValueError):
    """Refusal with a plain verdict class for operator surfaces."""

    def __init__(self, reason: str, verdict: str = "FAIL"):
        super().__init__(reason)
        self.reason = reason
        self.verdict = verdict


def _unknown(reason: str) -> EnrollmentStoreError:
    return EnrollmentStoreError(reason, verdict="UNKNOWN")


def _canonical(value) -> bytes:
    return json.dumps(value, sort_keys=True,
                      separators=(",", ":")).encode()


def _hash(value) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


def _b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _b64u_decode(text: str) -> bytes:
    if not isinstance(text, str):
        raise EnrollmentStoreError("base64url value must be text")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _pem_text(value, what: str) -> str:
    if isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
        try:
            text = raw.decode("ascii")
        except UnicodeDecodeError:
            # DER input: store as PEM so the record is inspectable.
            label = "X509 CRL" if "crl" in what.lower() else "CERTIFICATE"
            body = base64.encodebytes(raw).decode()
            return f"-----BEGIN {label}-----\n{body}-----END {label}-----\n"
    elif isinstance(value, str):
        text = value
    else:
        raise EnrollmentStoreError(f"{what} must be PEM text or DER bytes")
    if len(text.encode()) > MAX_CONFIG_BYTES:
        raise EnrollmentStoreError(f"{what} too large")
    return text


def _crl_number(crl):
    """CRLNumber extension value, or None when the CA omitted it."""
    try:
        from cryptography import x509
        ext = crl.extensions.get_extension_for_class(x509.CRLNumber)
        return int(ext.value.crl_number)
    except Exception:
        return None


def _crl_revoked_serials(crl) -> list:
    serials = sorted(int(entry.serial_number) for entry in crl)
    if len(serials) > MAX_CRL_REVOKED_SERIALS:
        raise _unknown("CRL lists too many revoked serials; "
                       "refusing rather than truncating revocation")
    return serials


def _crl_hash(crl) -> str:
    from cryptography.hazmat.primitives import serialization
    return hashlib.sha256(
        crl.public_bytes(serialization.Encoding.DER)).hexdigest()


def _parse_crl_value(value):
    try:
        return _load_x509_crl(_pem_text(value, "CRL").encode())
    except EnrollmentStoreError:
        raise
    except Exception as exc:
        raise _unknown(f"CRL unparseable: {exc}; previous pin "
                       "retained") from exc


def _parse_cert_value(value, what):
    try:
        return _load_x509_cert(_pem_text(value, what).encode())
    except EnrollmentStoreError:
        raise
    except Exception as exc:
        raise _unknown(f"{what} unparseable: {exc}") from exc


def _normalize_latch(value) -> dict:
    """Revoked-serial latch: {issuer RFC4514: [serial, ...]}.

    Narrow-only state. A serial a verified CRL once listed stays
    refused for this enrollment even if a later CRL drops it (the
    usual case is cert expiry pruning); only operator rotate /
    re-enroll with a fresh certificate clears it.
    """
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise _unknown("crl_revoked_serials malformed")
    latch = {}
    total = 0
    for issuer, serials in value.items():
        if not isinstance(issuer, str) or not issuer \
                or not isinstance(serials, (list, tuple)):
            raise _unknown("crl_revoked_serials malformed")
        cleaned = []
        for serial in serials:
            if isinstance(serial, bool) \
                    or not isinstance(serial, int) or serial < 0:
                raise _unknown("crl_revoked_serials malformed")
            cleaned.append(serial)
        total += len(cleaned)
        if total > MAX_CRL_REVOKED_SERIALS:
            raise _unknown("crl_revoked_serials too large")
        latch[issuer] = sorted(set(cleaned))
    return latch


def _refuse_private_material(value, path: str = "config") -> None:
    """Private keys refuse by name, anywhere in the config tree."""
    if isinstance(value, dict):
        for key, item in value.items():
            if "private" in str(key).lower():
                raise EnrollmentStoreError(
                    f"private key material refused at {path}.{key}: "
                    "Pulpo pins public material only")
            _refuse_private_material(item, f"{path}.{key}")
    elif isinstance(value, (list, tuple)):
        for i, item in enumerate(value):
            _refuse_private_material(item, f"{path}[{i}]")
    elif isinstance(value, (str, bytes)):
        text = value if isinstance(value, str) else value.decode(
            "ascii", "ignore")
        if "PRIVATE KEY-----" in text:
            raise EnrollmentStoreError(
                f"private key material refused at {path}: "
                "Pulpo pins public material only; keep the private "
                "key in your CA/HSM/device")
        # A PEM that parses as a private key under another label.
        if "-----BEGIN " in text:
            try:
                from cryptography.hazmat.primitives.serialization import (
                    load_pem_private_key)
                load_pem_private_key(text.encode(), password=None)
            except Exception:
                pass
            else:
                raise EnrollmentStoreError(
                    f"private key material refused at {path}: "
                    "Pulpo pins public material only")


def _require_text(value, what: str, max_len: int = 256) -> str:
    if not isinstance(value, str) or not value.strip() \
            or len(value) > max_len:
        raise EnrollmentStoreError(f"{what} required (named, bounded)")
    return value.strip()


def _bounds_to_dict(bounds: Bounds) -> dict:
    return {
        "verbs": list(bounds.verbs),
        "target_prefixes": list(bounds.target_prefixes),
        "max_amount": bounds.max_amount,
        "envelope_hash": bounds.envelope_hash,
    }


def _bounds_from_dict(data) -> Bounds:
    if not isinstance(data, dict):
        raise _unknown("bounds record malformed")
    verbs = data.get("verbs")
    prefixes = data.get("target_prefixes", [])
    max_amount = data.get("max_amount")
    envelope_hash = data.get("envelope_hash", "")
    if not isinstance(verbs, list) or not verbs or not all(
            isinstance(v, str) and v for v in verbs):
        raise EnrollmentStoreError(
            "bounds.verbs required: at least one verb, narrow only")
    if not isinstance(prefixes, list) or not all(
            isinstance(p, str) and p for p in prefixes):
        raise EnrollmentStoreError("bounds.target_prefixes invalid")
    if max_amount is not None and (
            not isinstance(max_amount, (int, float))
            or isinstance(max_amount, bool) or max_amount < 0):
        raise EnrollmentStoreError("bounds.max_amount invalid")
    if not isinstance(envelope_hash, str):
        raise EnrollmentStoreError("bounds.envelope_hash invalid")
    return Bounds(verbs=tuple(verbs), target_prefixes=tuple(prefixes),
                  max_amount=max_amount, envelope_hash=envelope_hash)


def bounds_within_ceiling(bounds: Bounds, ceiling: Bounds) -> Optional[str]:
    """None if bounds sit inside ceiling, else the widening named."""
    extra = set(bounds.verbs) - set(ceiling.verbs)
    if extra:
        return f"verb outside ceiling: {sorted(extra)[0]}"
    if ceiling.target_prefixes:
        if not bounds.target_prefixes:
            return "target prefixes removed (wider than ceiling)"
        for prefix in bounds.target_prefixes:
            if not any(prefix.startswith(c)
                       for c in ceiling.target_prefixes):
                return f"target prefix outside ceiling: {prefix}"
    if ceiling.max_amount is not None:
        if bounds.max_amount is None or bounds.max_amount > ceiling.max_amount:
            return "amount cap wider than ceiling"
    if ceiling.envelope_hash and bounds.envelope_hash != ceiling.envelope_hash:
        return "envelope hash differs from ceiling"
    return None


def _validate_validity(validity, now_ns: int) -> dict:
    if not isinstance(validity, dict):
        raise EnrollmentStoreError(
            "validity required: not_before_ns and not_after_ns "
            "(NULL expiry refused)")
    not_before = validity.get("not_before_ns", now_ns)
    not_after = validity.get("not_after_ns")
    for label, value in (("not_before_ns", not_before),
                         ("not_after_ns", not_after)):
        if not isinstance(value, int) or isinstance(value, bool):
            raise EnrollmentStoreError(
                f"validity.{label} required as integer ns "
                "(NULL expiry refused)")
    if not_after <= not_before:
        raise EnrollmentStoreError(
            "validity window empty: not_after must follow not_before")
    return {"not_before_ns": not_before, "not_after_ns": not_after}


class _ValidityAdapter:
    """Delegates verify, refusing outside the enrollment window."""

    def __init__(self, inner, validity: dict, clock):
        self._inner = inner
        self._validity = validity
        self._clock = clock
        self.kind = inner.kind
        self.key_id = inner.key_id
        self.key_fingerprint = inner.key_fingerprint

    def reading(self) -> dict:
        base = self._inner.reading() if hasattr(
            self._inner, "reading") else {"kind": self.kind}
        return {**base, "enrollment_validity": dict(self._validity)}

    def verify(self, payload: bytes, signature: str):
        return self.verify_detailed(payload, signature)[0]

    def verify_detailed(self, payload: bytes, signature: str):
        now = self._clock()
        if now < self._validity["not_before_ns"]:
            return False, "enrollment_not_yet_valid"
        if now >= self._validity["not_after_ns"]:
            return False, "enrollment_expired"
        detailed = getattr(self._inner, "verify_detailed", None)
        if callable(detailed):
            return detailed(payload, signature)
        result = self._inner.verify(payload, signature)
        return result, ("valid" if result else
                        "adapter_unavailable" if result is None
                        else "invalid_signature")


class SignerEnrollmentStore:
    """Append-only hash-chained enrollment ledger in one directory.

    Enrollment consults the signer conformance harness by default:
    a kind whose conformance class reads FAIL or UNKNOWN cannot
    enroll (narrow-only; the gate can refuse, never widen).
    Disabling is explicit: conformance_gate=False here, or
    PULPO_SIGNER_CONFORMANCE_GATE=off in the deployment environment.
    `conformance_verdict_provider` is injectable for tests and the
    harness's own gate cases.
    """

    def __init__(self, directory, clock=None, *,
                 conformance_gate: bool = True,
                 conformance_verdict_provider=None):
        self.directory = Path(directory)
        self.ledger_path = self.directory / LEDGER_NAME
        self.pin_path = self.directory / PIN_NAME
        self._clock = clock or time.time_ns
        self._conformance_gate = conformance_gate
        self._conformance_verdict_provider = \
            conformance_verdict_provider
        self._lock = threading.RLock()
        self._entries: list = []
        self._records: dict = {}
        self._loaded = False

    def _check_conformance_gate(self, kind: str) -> None:
        if not self._conformance_gate:
            return
        if os.environ.get("PULPO_SIGNER_CONFORMANCE_GATE") == "off":
            return
        # Lazy import: the harness imports this store for its
        # durable-store battery; the gate must not create a cycle.
        from .signer_conformance import check_enrollment_gate
        result = check_enrollment_gate(
            kind,
            verdict_provider=self._conformance_verdict_provider)
        if not result["allowed"]:
            raise EnrollmentStoreError(
                result["reason"], verdict=result["verdict"])

    # -- time ---------------------------------------------------------
    def _now_ns(self) -> int:
        value = self._clock()
        if isinstance(value, (int, float)):
            return int(value)
        return int(value.timestamp() * 1_000_000_000)

    # -- persistence --------------------------------------------------
    @contextlib.contextmanager
    def _file_lock(self):
        self.directory.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.directory, 0o700)
        except OSError:
            pass
        lock_path = self.directory / LOCK_NAME
        fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            try:
                import fcntl
                fcntl.flock(fd, fcntl.LOCK_EX)
            except (ImportError, OSError):
                pass
            yield
        finally:
            os.close(fd)

    def _atomic_write(self, path: Path, data: bytes) -> None:
        fd, tmp_name = tempfile.mkstemp(
            dir=self.directory, prefix=path.name + ".", suffix=".tmp")
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_name, path)
            os.chmod(path, 0o600)
            dir_fd = os.open(self.directory, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except BaseException:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise

    def _manifest_hash(self, entries) -> str:
        head = entries[-1]["entry_hash"] if entries else GENESIS_HASH
        return _hash({"schema": SCHEMA, "head_hash": head,
                      "entry_count": len(entries)})

    def _persist(self, entries) -> None:
        document = {"schema": SCHEMA, "entries": entries}
        self._atomic_write(self.ledger_path, _canonical(document) + b"\n")
        pin = {"schema": SCHEMA,
               "manifest_hash": self._manifest_hash(entries),
               "entry_count": len(entries)}
        self._atomic_write(self.pin_path, _canonical(pin) + b"\n")

    def _read_entries(self) -> list:
        if not self.ledger_path.exists() and not self.pin_path.exists():
            return []
        if not self.ledger_path.exists() or not self.pin_path.exists():
            raise _unknown(
                "enrollment store incomplete: ledger or pin missing; "
                "refusing partial trust")
        try:
            document = json.loads(self.ledger_path.read_bytes())
            pin = json.loads(self.pin_path.read_bytes())
        except (OSError, ValueError) as exc:
            raise _unknown(
                f"enrollment store unreadable/malformed: {exc}") from exc
        if not isinstance(document, dict) \
                or document.get("schema") != SCHEMA \
                or not isinstance(document.get("entries"), list):
            raise _unknown("enrollment ledger schema malformed")
        entries = document["entries"]
        if len(entries) > MAX_ENTRIES:
            raise _unknown("enrollment ledger too large")
        if not isinstance(pin, dict) or pin.get("schema") != SCHEMA \
                or pin.get("manifest_hash") != self._manifest_hash(entries) \
                or pin.get("entry_count") != len(entries):
            raise _unknown(
                "enrollment manifest pin mismatch: store tampered, "
                "truncated, or crash-interrupted; refusing load, "
                "never repairing")
        prev = GENESIS_HASH
        for index, entry in enumerate(entries):
            if not isinstance(entry, dict) \
                    or entry.get("seq") != index \
                    or entry.get("prev_hash") != prev \
                    or entry.get("type") not in (
                        "enroll", "revoke", "rotate", "counter_update",
                        "crl_refresh"):
                raise _unknown(
                    f"enrollment ledger chain broken at entry {index}")
            body = {k: v for k, v in entry.items() if k != "entry_hash"}
            if entry.get("entry_hash") != _hash(body):
                raise _unknown(
                    f"enrollment ledger entry {index} hash mismatch: "
                    "tampered record refused")
            prev = entry["entry_hash"]
        return entries

    # -- state reconstruction -----------------------------------------
    def load(self) -> "SignerEnrollmentStore":
        with self._lock:
            entries = self._read_entries()
            records: dict = {}
            for entry in entries:
                self._apply(records, entry)
            self._entries = entries
            self._records = records
            self._loaded = True
            return self

    def _ensure_loaded(self):
        if not self._loaded:
            self.load()

    def _apply(self, records: dict, entry: dict) -> None:
        kind = entry["type"]
        payload = entry.get("payload")
        if not isinstance(payload, dict):
            raise _unknown("enrollment entry payload malformed")
        if kind == "enroll":
            record = self._validate_record(payload.get("record"))
            self._check_new_record(records, record)
            records[record["signer_id"]] = record
        elif kind == "revoke":
            signer_id = payload.get("signer_id")
            record = records.get(signer_id)
            if record is None or record["status"] != "active":
                raise _unknown(
                    f"revoke of unknown/inactive signer: {signer_id}")
            record["status"] = "revoked"
            record["revoked"] = {
                "by": payload.get("revoked_by"),
                "reason": payload.get("reason"),
                "at_ns": entry.get("at_ns"),
            }
        elif kind == "rotate":
            old_id = payload.get("old_signer_id")
            old = records.get(old_id)
            if old is None or old["status"] != "active":
                raise _unknown(
                    f"rotate of unknown/inactive signer: {old_id}")
            record = self._validate_record(payload.get("record"))
            self._check_new_record(records, record,
                                   exempt_signer_id=old_id)
            widening = self._rotation_widening(old, record)
            if widening:
                raise _unknown(
                    f"rotation widens bounds in ledger: {widening}")
            old["status"] = "revoked"
            old["revoked"] = {
                "by": payload.get("rotated_by"),
                "reason": f"rotated to {record['signer_id']}",
                "at_ns": entry.get("at_ns"),
            }
            records[record["signer_id"]] = record
        elif kind == "crl_refresh":
            signer_id = payload.get("signer_id")
            record = records.get(signer_id)
            if record is None or record["status"] != "active" \
                    or record["kind"] != "x509_certificate":
                raise _unknown(
                    f"CRL refresh for unknown/inactive signer: "
                    f"{signer_id}")
            crl = _parse_crl_value(payload.get("crl_pem"))
            info = self._validate_crl_refresh(
                record, crl, at_ns=entry.get("at_ns"))
            if info["identical"]:
                return
            config = record["config"]
            latch = _normalize_latch(
                config.get("crl_revoked_serials"))
            before = self._chain_revoked(config, latch)
            issuer = info["issuer"]
            latch[issuer] = sorted(
                set(latch.get(issuer, []))
                | set(info["revoked_serials"]))
            config["crl_revoked_serials"] = latch
            crl_pem = _pem_text(payload.get("crl_pem"), "CRL")
            replaced = False
            pins = []
            for pinned_pem in config.get("crls_pem") or []:
                pinned = _parse_crl_value(pinned_pem)
                if pinned.issuer.rfc4514_string() == issuer \
                        and not replaced:
                    pins.append(crl_pem)
                    replaced = True
                else:
                    pins.append(pinned_pem)
            if not replaced:
                pins.append(crl_pem)
            config["crls_pem"] = pins
            record["crl_last_refresh"] = {
                "issuer": issuer,
                "crl_number": info["crl_number"],
                "next_update": info["next_update"],
                "source": payload.get("source"),
                "refreshed_by": payload.get("refreshed_by"),
                "at_ns": entry.get("at_ns"),
            }
            if self._chain_revoked(config, latch) and not before:
                # Revocation-state change. The enrollment
                # generation deliberately does NOT move: rotation
                # (the remedy) checks generation never goes
                # backward, and conflating the two counters would
                # block it. Deployment bumps the revocation
                # authority generation so acts/permits bound to
                # the old generation drop (drop-not-return).
                record["crl_revoked_at_ns"] = entry.get("at_ns")
                record["_crl_newly_revoked_seq"] = entry.get("seq")
        elif kind == "counter_update":
            signer_id = payload.get("signer_id")
            record = records.get(signer_id)
            if record is None or record["status"] != "active" \
                    or record["kind"] != "webauthn_passkey":
                raise _unknown(
                    f"counter update for unknown signer: {signer_id}")
            count = payload.get("sign_count")
            current = record["config"].get("sign_count", 0)
            if not isinstance(count, int) or count <= current:
                raise _unknown(
                    "counter update does not advance: possible clone "
                    "or tampered ledger")
            record["config"]["sign_count"] = count

    def _check_new_record(self, records: dict, record: dict,
                          exempt_signer_id=None) -> None:
        if record["signer_id"] in records:
            raise _unknown(
                f"duplicate signer enrollment refused: "
                f"{record['signer_id']} (substitution never replaces "
                "a pinned signer)")
        for existing in records.values():
            if existing["fingerprint"] == record["fingerprint"]:
                raise _unknown(
                    "duplicate credential fingerprint refused: "
                    f"{record['fingerprint'][:16]}… already enrolled "
                    f"as {existing['signer_id']}")
            if record["kind"] == "webauthn_passkey" \
                    and existing["kind"] == "webauthn_passkey" \
                    and existing["config"].get("credential_id") == \
                    record["config"].get("credential_id"):
                raise _unknown(
                    "duplicate WebAuthn credential refused")
            # Ambiguous identity: two active certificates claiming
            # the same pinned identity would make presenter binding
            # ambiguous. Refuse; rotation exempts the signer being
            # rotated away from, revoked records do not block.
            if record["kind"] == "x509_certificate" \
                    and existing["kind"] == "x509_certificate" \
                    and existing.get("status") == "active" \
                    and existing["signer_id"] != exempt_signer_id:
                claimed = set(record["config"].get(
                    "expected_identities") or [])
                held = set(existing["config"].get(
                    "expected_identities") or [])
                overlap = claimed & held
                if overlap:
                    raise _unknown(
                        "ambiguous identity refused: "
                        f"{sorted(overlap)[0]} already enrolled as "
                        f"{existing['signer_id']}")

    @staticmethod
    def _rotation_widening(old: dict, new: dict) -> Optional[str]:
        widening = bounds_within_ceiling(
            _bounds_from_dict(new["bounds"]),
            _bounds_from_dict(old["bounds"]))
        if widening:
            return widening
        if new["validity"]["not_after_ns"] > \
                old["validity"]["not_after_ns"]:
            return "validity extends past the old enrollment"
        if new["generation"] < old["generation"]:
            return "generation goes backward"
        return None

    # -- record validation / adapter construction ----------------------
    def _validate_record(self, record, *, enrollment_time=False) -> dict:
        if not isinstance(record, dict):
            raise _unknown("enrollment record malformed")
        _refuse_private_material(record)
        if len(_canonical(record)) > MAX_CONFIG_BYTES:
            raise _unknown("enrollment record too large")
        signer_id = record.get("signer_id")
        kind = record.get("kind")
        if not isinstance(signer_id, str) or not signer_id:
            raise _unknown("enrollment record signer_id malformed")
        if kind not in DURABLE_KINDS:
            raise _unknown(
                f"durable enrollment refused for kind {kind!r}: "
                "callback/KMS/PKCS#11/workload verifiers are "
                "deployment-constructed, not durably enrollable")
        config = record.get("config")
        if not isinstance(config, dict):
            raise _unknown("enrollment record config malformed")
        bounds = _bounds_from_dict(record.get("bounds"))
        validity = _validate_validity(
            record.get("validity"), self._now_ns())
        generation = record.get("generation")
        if not isinstance(generation, int) \
                or isinstance(generation, bool) or generation < 0:
            raise _unknown("enrollment generation malformed")
        enrolled_by = record.get("enrolled_by")
        if not isinstance(enrolled_by, str) or not enrolled_by:
            raise _unknown(
                "enrollment record must name the human who enrolled it")
        adapter = self._build_adapter(signer_id, kind, config)
        if enrollment_time and kind == "x509_certificate":
            ok, reason = adapter.enrollment_check()
            if ok is not True:
                raise EnrollmentStoreError(
                    f"certificate enrollment refused: {reason}",
                    verdict="UNKNOWN" if ok is None else "FAIL")
        derived = adapter.key_fingerprint
        if record.get("fingerprint") != derived:
            raise _unknown(
                "enrollment fingerprint substitution refused: record "
                "claims a fingerprint the pinned key/certificate "
                "does not derive")
        normalized = copy.deepcopy(record)
        if kind == "x509_certificate":
            latch = _normalize_latch(
                config.get("crl_revoked_serials"))
            seen_issuers = set()
            for pinned_pem in config.get("crls_pem") or []:
                pinned = _parse_crl_value(pinned_pem)
                issuer = pinned.issuer.rfc4514_string()
                if issuer in seen_issuers:
                    raise _unknown(
                        "duplicate pinned CRLs for issuer "
                        f"{issuer} refused: one pin per issuer, "
                        "refresh advances it monotonically")
                seen_issuers.add(issuer)
                latch[issuer] = sorted(
                    set(latch.get(issuer, []))
                    | set(_crl_revoked_serials(pinned)))
            normalized["config"]["crl_revoked_serials"] = latch
        normalized["bounds"] = _bounds_to_dict(bounds)
        normalized["validity"] = validity
        normalized["status"] = "active"
        normalized["identity"] = self._identity_of(kind, config, adapter)
        normalized["boundaries"] = self._boundaries_of(kind, config)
        return normalized

    @staticmethod
    def _identity_of(kind: str, config: dict, adapter) -> str:
        if kind == "x509_certificate":
            return ", ".join(config.get("expected_identities") or [])
        if kind == "webauthn_passkey":
            return (f"credential {str(config.get('credential_id'))[:16]}… "
                    f"rp={config.get('rp_id')}")
        return f"ed25519 key {adapter.key_id}"

    @staticmethod
    def _boundaries_of(kind: str, config: dict) -> list:
        boundaries = []
        if kind == "x509_certificate" \
                and config.get("revocation_mode") == "none_explicit":
            boundaries.append(
                "no-revocation-explicit: operator chose no CRL/OCSP "
                "checking for this certificate")
        if kind == "webauthn_passkey":
            if not config.get("attestation_verified"):
                boundaries.append(
                    "attestation-unverified: authenticator model / "
                    "device-bound claims unverified")
            if config.get("backup_eligible"):
                boundaries.append(
                    "synced-passkey: credential may sync across the "
                    "user's devices; device-bound proof does not hold")
            boundaries.append(
                "UV proves biometric-or-PIN unlock on device, not "
                "which; template never leaves the device")
        return boundaries

    def _build_adapter(self, signer_id: str, kind: str, config: dict,
                       counter_callbacks=None):
        key_id = config.get("key_id") or signer_id
        if kind == "local_ed25519":
            public = _b64u_decode(config.get("public_key_b64url", ""))
            return LocalEd25519Adapter(key_id=key_id, public_key=public)
        if kind == "x509_certificate":
            return X509CertificateAdapter(
                key_id=key_id,
                leaf_certificate=_pem_text(
                    config.get("leaf_pem"), "leaf certificate").encode(),
                trust_anchors=[_pem_text(a, "trust anchor").encode()
                               for a in config.get("trust_anchors_pem")
                               or []],
                intermediates=[_pem_text(c, "intermediate").encode()
                               for c in config.get("intermediates_pem")
                               or []],
                expected_identities=config.get("expected_identities"),
                revocation_mode=config.get("revocation_mode",
                                           "crl_or_ocsp"),
                crls=[_pem_text(c, "CRL").encode()
                      for c in config.get("crls_pem") or []],
                revoked_serials_by_issuer=_normalize_latch(
                    config.get("crl_revoked_serials")),
                required_eku=tuple(config.get("required_eku")
                                   or ("clientAuth", "codeSigning")),
                signature_scheme=config.get("signature_scheme"),
                allow_cn_identity=bool(config.get("allow_cn_identity")),
                allow_self_signed_leaf=bool(
                    config.get("allow_self_signed_leaf")),
                clock=lambda: datetime.datetime.fromtimestamp(
                    self._now_ns() / 1_000_000_000,
                    tz=datetime.timezone.utc),
            )
        if kind == "webauthn_passkey":
            policy_data = config.get("policy") or {}
            policy = WebAuthnPolicy(
                require_user_verified=policy_data.get(
                    "require_user_verified", True),
                require_device_bound=policy_data.get(
                    "require_device_bound", False),
                allow_synced_passkey=policy_data.get(
                    "allow_synced_passkey", False),
                require_attestation=policy_data.get(
                    "require_attestation", False),
                aaguid_allowlist=tuple(
                    policy_data.get("aaguid_allowlist") or ()),
                attestation_roots=tuple(
                    _pem_text(r, "attestation root").encode()
                    for r in policy_data.get("attestation_roots_pem")
                    or ()),
            )
            counter_read = counter_record = None
            if counter_callbacks is not None:
                counter_read, counter_record = counter_callbacks
            from .signer_adapters import WebAuthnAdapter
            return WebAuthnAdapter(
                key_id=key_id,
                credential_id=config.get("credential_id"),
                rp_id=config.get("rp_id"),
                origin=config.get("origin"),
                public_key=_b64u_decode(
                    config.get("public_key_b64url", "")),
                algorithm=config.get("algorithm", "es256"),
                policy=policy,
                aaguid=config.get("aaguid"),
                initial_sign_count=config.get("sign_count"),
                enrolled_backup_eligible=config.get("backup_eligible"),
                enrolled_backup_state=config.get("backup_state"),
                attestation_format=config.get("attestation_format"),
                attestation_verified=config.get("attestation_verified"),
                counter_read=counter_read,
                counter_record=counter_record,
                expected_user_handle=config.get("user_handle"),
            )
        raise _unknown(f"durable enrollment refused for kind {kind!r}")

    # -- append ---------------------------------------------------------
    def _append(self, entry_type: str, actor: str, payload: dict) -> dict:
        with self._lock, self._file_lock():
            # Re-read under the file lock: another process may have
            # appended; never fork the chain from stale state.
            entries = self._read_entries()
            records: dict = {}
            for existing in entries:
                self._apply(records, existing)
            entry = {
                "seq": len(entries),
                "type": entry_type,
                "at_ns": self._now_ns(),
                "actor": actor,
                "payload": payload,
                "prev_hash": entries[-1]["entry_hash"] if entries
                else GENESIS_HASH,
            }
            entry["entry_hash"] = _hash(entry)
            # Validate the transition before persisting anything.
            self._apply(records, entry)
            entries.append(entry)
            self._persist(entries)
            self._entries = entries
            self._records = records
            self._loaded = True
            return entry

    def _new_record(self, *, signer_id, kind, config, bounds,
                    validity, generation, enrolled_by) -> dict:
        signer_id = _require_text(signer_id, "signer_id", 128)
        enrolled_by = _require_text(enrolled_by, "enrolled_by")
        if kind not in DURABLE_KINDS:
            raise EnrollmentStoreError(
                f"durable enrollment refused for kind {kind!r}: "
                "callback/KMS/PKCS#11/workload verifiers are "
                "deployment-constructed, not durably enrollable")
        _refuse_private_material(config)
        if not isinstance(bounds, Bounds):
            bounds = _bounds_from_dict(bounds)
        validity = _validate_validity(validity, self._now_ns())
        if not isinstance(generation, int) \
                or isinstance(generation, bool) or generation < 0:
            raise EnrollmentStoreError("generation must be an integer >= 0")
        adapter = self._build_adapter(signer_id, kind, config)
        record = {
            "signer_id": signer_id,
            "kind": kind,
            "config": config,
            "bounds": _bounds_to_dict(bounds),
            "validity": validity,
            "generation": generation,
            "enrolled_by": enrolled_by,
            "enrolled_at_ns": self._now_ns(),
            "fingerprint": adapter.key_fingerprint,
        }
        return self._validate_record(record, enrollment_time=True)

    # -- public enrollment API ------------------------------------------
    def enroll_config(self, *, signer_id, kind, config, bounds,
                      validity, generation=0, enrolled_by) -> dict:
        self._check_conformance_gate(kind)
        record = self._new_record(
            signer_id=signer_id, kind=kind, config=config,
            bounds=bounds, validity=validity, generation=generation,
            enrolled_by=enrolled_by)
        self._append("enroll", enrolled_by, {"record": _record_payload(record)})
        return self.reading()["signers"][signer_id]

    def enroll_adapter(self, *, signer_id, adapter, bounds, validity,
                       generation=0, enrolled_by) -> dict:
        """Refuse callback kinds by name; serializable kinds need the
        explicit config methods so nothing is silently half-pinned."""
        kind = getattr(adapter, "kind", None)
        if kind not in DURABLE_KINDS:
            raise EnrollmentStoreError(
                f"durable enrollment refused for kind {kind!r}: "
                "callback/KMS/PKCS#11/workload verifiers are "
                "deployment-constructed, not durably enrollable")
        raise EnrollmentStoreError(
            f"use the explicit enroll method for {kind} so the full "
            "pinned config is recorded, never extracted silently")

    def enroll_x509(self, *, signer_id, leaf_certificate, trust_anchors,
                    expected_identities, bounds, validity,
                    intermediates=(), revocation_mode="crl_or_ocsp",
                    crls=(), required_eku=("clientAuth", "codeSigning"),
                    signature_scheme=None, allow_cn_identity=False,
                    allow_self_signed_leaf=False, generation=0,
                    enrolled_by, key_id=None) -> dict:
        _refuse_private_material(
            {"leaf": leaf_certificate, "anchors": list(trust_anchors or []),
             "intermediates": list(intermediates or []),
             "crls": list(crls or [])})
        config = {
            "key_id": key_id or signer_id,
            "leaf_pem": _pem_text(leaf_certificate, "leaf certificate"),
            "trust_anchors_pem": [_pem_text(a, "trust anchor")
                                  for a in trust_anchors or []],
            "intermediates_pem": [_pem_text(c, "intermediate")
                                  for c in intermediates or []],
            "expected_identities": list(
                (expected_identities,) if isinstance(
                    expected_identities, str) else expected_identities),
            "revocation_mode": revocation_mode,
            "crls_pem": [_pem_text(c, "CRL") for c in crls or []],
            "required_eku": list(required_eku),
            "signature_scheme": signature_scheme,
            "allow_cn_identity": bool(allow_cn_identity),
            "allow_self_signed_leaf": bool(allow_self_signed_leaf),
        }
        return self.enroll_config(
            signer_id=signer_id, kind="x509_certificate", config=config,
            bounds=bounds, validity=validity, generation=generation,
            enrolled_by=enrolled_by)

    def enroll_webauthn(self, *, signer_id,
                        credential: EnrolledWebAuthnCredential,
                        bounds, validity, policy: Optional[WebAuthnPolicy] = None,
                        user_handle: Optional[str] = None,
                        generation=0, enrolled_by, key_id=None) -> dict:
        policy = policy or WebAuthnPolicy()
        config = {
            "key_id": key_id or signer_id,
            "credential_id": credential.credential_id,
            "public_key_b64url": _b64u_encode(credential.public_key),
            "algorithm": credential.algorithm,
            "aaguid": credential.aaguid,
            "sign_count": credential.sign_count,
            "backup_eligible": credential.backup_eligible,
            "backup_state": credential.backup_state,
            "attestation_format": credential.attestation_format,
            "attestation_verified": credential.attestation_verified,
            "rp_id": credential.rp_id,
            "origin": credential.origin,
            "user_handle": user_handle,
            "policy": {
                "require_user_verified": policy.require_user_verified,
                "require_device_bound": policy.require_device_bound,
                "allow_synced_passkey": policy.allow_synced_passkey,
                "require_attestation": policy.require_attestation,
                "aaguid_allowlist": list(policy.aaguid_allowlist),
                "attestation_roots_pem": [
                    _pem_text(r, "attestation root")
                    for r in policy.attestation_roots],
            },
        }
        return self.enroll_config(
            signer_id=signer_id, kind="webauthn_passkey", config=config,
            bounds=bounds, validity=validity, generation=generation,
            enrolled_by=enrolled_by)

    def enroll_ed25519(self, *, signer_id, public_key: bytes, bounds,
                       validity, generation=0, enrolled_by,
                       key_id=None) -> dict:
        config = {"key_id": key_id or signer_id,
                  "public_key_b64url": _b64u_encode(bytes(public_key))}
        return self.enroll_config(
            signer_id=signer_id, kind="local_ed25519", config=config,
            bounds=bounds, validity=validity, generation=generation,
            enrolled_by=enrolled_by)

    def revoke(self, signer_id: str, *, revoked_by: str,
               reason: str) -> dict:
        revoked_by = _require_text(revoked_by, "revoked_by")
        reason = _require_text(reason, "revoke reason", 512)
        self._append("revoke", revoked_by, {
            "signer_id": signer_id, "revoked_by": revoked_by,
            "reason": reason})
        return self.reading()["signers"][signer_id]

    def rotate(self, old_signer_id: str, *, signer_id, kind, config,
               bounds, validity, generation=0, rotated_by) -> dict:
        rotated_by = _require_text(rotated_by, "rotated_by")
        self._check_conformance_gate(kind)
        record = self._new_record(
            signer_id=signer_id, kind=kind, config=config,
            bounds=bounds, validity=validity, generation=generation,
            enrolled_by=rotated_by)
        self._append("rotate", rotated_by, {
            "old_signer_id": old_signer_id, "rotated_by": rotated_by,
            "record": _record_payload(record)})
        return self.reading()["signers"][signer_id]


    # -- CRL refresh (narrow-only) --------------------------------------
    @staticmethod
    def _x509_chain(config: dict) -> list:
        chain = [_parse_cert_value(config.get("leaf_pem"),
                                   "leaf certificate")]
        chain += [_parse_cert_value(c, "intermediate")
                  for c in config.get("intermediates_pem") or []]
        chain += [_parse_cert_value(a, "trust anchor")
                  for a in config.get("trust_anchors_pem") or []]
        return chain

    def _crl_issuer_candidates(self, config: dict) -> dict:
        """{issuer RFC4514: issuer cert} for every CA in the pinned
        chain that issues another chain cert (root -> intermediate,
        intermediate -> leaf, or root -> leaf). Each is refreshable
        independently."""
        chain = self._x509_chain(config)
        issued_by = {cert.issuer.rfc4514_string() for cert in chain}
        candidates = {}
        for cert in chain[1:]:
            subject = cert.subject.rfc4514_string()
            if subject in issued_by:
                candidates[subject] = cert
        leaf = chain[0]
        if config.get("allow_self_signed_leaf") \
                and leaf.subject == leaf.issuer:
            candidates[leaf.subject.rfc4514_string()] = leaf
        return candidates

    def _chain_revoked(self, config: dict, latch: dict) -> bool:
        for cert in self._x509_chain(config):
            issuer = cert.issuer.rfc4514_string()
            if cert.serial_number in latch.get(issuer, []):
                return True
        return False

    def _validate_crl_refresh(self, record: dict, crl, *,
                              at_ns) -> dict:
        """Verify a candidate CRL against the pinned chain.

        Issuer must be a CA in the pinned chain, signature must
        verify under that issuer, freshness must hold at refresh
        time, and the CRL must strictly advance the pinned CRL for
        that issuer (CRL number monotonic; thisUpdate never goes
        backward). Rollback -- replaying an older CRL to un-revoke
        -- refuses. Failures retain the old pin; nothing here widens.
        """
        config = record["config"]
        if config.get("revocation_mode") not in ("crl", "crl_or_ocsp"):
            raise EnrollmentStoreError(
                "CRL refresh refused: signer revocation_mode is "
                f"{config.get('revocation_mode')!r}; changing "
                "revocation mode is a re-enrollment, not a refresh")
        issuer = crl.issuer.rfc4514_string()
        candidates = self._crl_issuer_candidates(config)
        issuer_cert = candidates.get(issuer)
        if issuer_cert is None:
            raise EnrollmentStoreError(
                f"CRL issuer {issuer} is not an issuer in the "
                "pinned chain; substituted CRL refused, previous "
                "pin retained")
        try:
            from cryptography import x509 as _x509_ext
            crl.extensions.get_extension_for_class(
                _x509_ext.DeltaCRLIndicator)
            raise _unknown(
                "delta CRL refused: publish a full CRL for this "
                "issuer; previous pin retained, revocation state "
                "UNKNOWN after pinned nextUpdate")
        except EnrollmentStoreError:
            raise
        except Exception:
            pass
        try:
            from cryptography import x509 as _x509_ext
            idp = crl.extensions.get_extension_for_class(
                _x509_ext.IssuingDistributionPoint).value
            if idp.only_contains_user_certs \
                    or idp.only_contains_ca_certs \
                    or idp.only_some_reasons is not None \
                    or idp.indirect_crl:
                raise _unknown(
                    "scoped CRL refused (IssuingDistributionPoint "
                    "limits coverage); publish a full CRL for this "
                    "issuer, previous pin retained")
        except EnrollmentStoreError:
            raise
        except Exception:
            pass
        if not _signature_hash_allowed(getattr(
                crl.signature_hash_algorithm, "name", None)):
            raise EnrollmentStoreError(
                "CRL signature hash refused (SHA-1/MD5 never); "
                "previous pin retained")
        try:
            from cryptography import x509 as _x509
            key_usage = issuer_cert.extensions.get_extension_for_class(
                _x509.KeyUsage).value
        except Exception:
            key_usage = None
        if key_usage is not None and not key_usage.crl_sign:
            raise EnrollmentStoreError(
                f"pinned issuer {issuer} is not authorized to sign "
                "CRLs (KeyUsage crl_sign absent); refresh refused")
        try:
            signature_ok = crl.is_signature_valid(
                issuer_cert.public_key())
        except Exception:
            signature_ok = False
        if not signature_ok:
            raise EnrollmentStoreError(
                "CRL signature invalid against the pinned issuer; "
                "substituted CRL refused, previous pin retained")
        if not isinstance(at_ns, int) or isinstance(at_ns, bool):
            raise _unknown("CRL refresh time malformed")
        at = datetime.datetime.fromtimestamp(
            at_ns / 1_000_000_000, tz=datetime.timezone.utc)
        this_update = crl.last_update_utc
        next_update = crl.next_update_utc
        if next_update is None or next_update <= this_update:
            raise _unknown(
                "CRL freshness window malformed (nextUpdate does "
                "not follow thisUpdate); previous pin retained, "
                "revocation state UNKNOWN after pinned nextUpdate")
        if this_update > at + datetime.timedelta(
                seconds=CRL_CLOCK_SKEW_SECONDS):
            raise _unknown(
                f"CRL thisUpdate {this_update.isoformat()} is in "
                "the future beyond clock skew; previous pin "
                "retained, revocation state UNKNOWN")
        if next_update <= at:
            raise _unknown(
                f"CRL already stale (nextUpdate "
                f"{next_update.isoformat()}); previous pin "
                "retained and its staleness stands -- freshness is "
                "never extended by a failed refresh")
        pinned = None
        for pinned_pem in config.get("crls_pem") or []:
            candidate = _parse_crl_value(pinned_pem)
            if candidate.issuer.rfc4514_string() == issuer:
                pinned = candidate
                break
        number = _crl_number(crl)
        identical = pinned is not None \
            and _crl_hash(pinned) == _crl_hash(crl)
        if pinned is not None and not identical:
            pinned_number = _crl_number(pinned)
            if pinned_number is not None and number is None:
                raise _unknown(
                    "CRL carries no CRLNumber while the pinned CRL "
                    f"is number {pinned_number}; monotonic advance "
                    "unprovable, rollback cannot be excluded -- "
                    "previous pin retained, revocation UNKNOWN")
            if pinned_number is not None and number < pinned_number:
                raise EnrollmentStoreError(
                    f"CRL rollback refused: number {number} is "
                    f"older than pinned number {pinned_number} for "
                    f"{issuer}; replaying an older CRL never "
                    "un-revokes, previous pin retained")
            if pinned_number is not None and number == pinned_number:
                raise EnrollmentStoreError(
                    f"CRL substitution refused: number {number} "
                    "already pinned for this issuer with different "
                    "content; previous pin retained")
            if this_update < pinned.last_update_utc:
                raise EnrollmentStoreError(
                    "CRL rollback refused: thisUpdate goes backward "
                    f"({this_update.isoformat()} < pinned "
                    f"{pinned.last_update_utc.isoformat()}); "
                    "previous pin retained")
            if pinned_number is None \
                    and this_update == pinned.last_update_utc:
                raise EnrollmentStoreError(
                    "CRL substitution refused: same thisUpdate as "
                    "the pinned CRL with different content and no "
                    "CRLNumber to order them; previous pin retained")
        return {
            "issuer": issuer,
            "crl_number": number,
            "this_update": this_update.isoformat(),
            "next_update": next_update.isoformat(),
            "revoked_serials": _crl_revoked_serials(crl),
            "identical": identical,
        }

    def refresh_crl(self, signer_id: str, crl, *, refreshed_by: str,
                    source: Optional[str] = None) -> dict:
        """Pin a newer CRL for an enrolled x509 signer.

        Append-only ledger event, narrow-only: refresh can add
        revocations and shorten freshness; it never widens bounds
        and never resurrects a latched serial. A refresh that newly
        revokes a chain cert bumps the signer generation; the
        deployment layer bumps the revocation authority so pending
        acts/permits bound to the old generation drop.
        """
        refreshed_by = _require_text(refreshed_by, "refreshed_by")
        if source is not None:
            source = _require_text(source, "CRL source", 512)
        _refuse_private_material({"crl": crl})
        self._ensure_loaded()
        record = self._records.get(signer_id)
        if record is None:
            raise _unknown(f"CRL refresh for unknown signer: "
                           f"{signer_id}")
        if record["kind"] != "x509_certificate":
            raise EnrollmentStoreError(
                f"CRL refresh refused: signer {signer_id} is "
                f"{record['kind']}, not x509_certificate")
        if record["status"] != "active":
            raise EnrollmentStoreError(
                f"CRL refresh refused: signer {signer_id} is "
                f"{record['status']}; rotate/re-enroll a fresh "
                "certificate instead")
        parsed = _parse_crl_value(crl)
        info = self._validate_crl_refresh(
            record, parsed, at_ns=self._now_ns())
        latch = _normalize_latch(
            record["config"].get("crl_revoked_serials"))
        if info["identical"]:
            return {
                "verdict": "PASS", "changed": False,
                "signer_id": signer_id, "issuer": info["issuer"],
                "crl_number": info["crl_number"],
                "next_update": info["next_update"],
                "chain_revoked": self._chain_revoked(
                    record["config"], latch),
                "generation": record["generation"],
                "generation_bump_required": False,
                "detail": ("CRL already pinned for this issuer; "
                           "no-change refresh is idempotent, no "
                           "ledger entry appended"),
            }
        entry = self._append("crl_refresh", refreshed_by, {
            "signer_id": signer_id,
            "refreshed_by": refreshed_by,
            "source": source,
            "issuer": info["issuer"],
            "crl_pem": _pem_text(crl, "CRL"),
            "crl_number": info["crl_number"],
            "this_update": info["this_update"],
            "next_update": info["next_update"],
        })
        updated = self._records[signer_id]
        latch = _normalize_latch(
            updated["config"].get("crl_revoked_serials"))
        chain_revoked = self._chain_revoked(
            updated["config"], latch)
        bump_required = updated.get(
            "_crl_newly_revoked_seq") == entry["seq"]
        return {
            "verdict": "PASS_WITH_BOUNDARIES" if chain_revoked
            else "PASS",
            "changed": True,
            "signer_id": signer_id, "issuer": info["issuer"],
            "crl_number": info["crl_number"],
            "next_update": info["next_update"],
            "revoked_serials": info["revoked_serials"],
            "chain_revoked": chain_revoked,
            "generation": updated["generation"],
            "generation_bump_required": bump_required,
            "detail": (
                "certificate revoked by refreshed CRL; signer "
                "refuses certificate_revoked and the serial latches "
                "-- a later CRL dropping it does not resurrect; "
                "rotate/re-enroll a fresh certificate"
                if chain_revoked else
                "CRL pin advanced; bounds unchanged, refresh "
                "narrows only"),
        }

    def crl_refresh_targets(self) -> list:
        """Public-material targets for deployment CRL refresh: one
        per (active x509 signer, chain issuer)."""
        self._ensure_loaded()
        targets = []
        for signer_id, record in sorted(self._records.items()):
            if record["status"] != "active" \
                    or record["kind"] != "x509_certificate":
                continue
            config = record["config"]
            if config.get("revocation_mode") not in (
                    "crl", "crl_or_ocsp"):
                continue
            pinned = {}
            for pinned_pem in config.get("crls_pem") or []:
                parsed = _parse_crl_value(pinned_pem)
                pinned[parsed.issuer.rfc4514_string()] = parsed
            for issuer, issuer_cert in sorted(
                    self._crl_issuer_candidates(config).items()):
                pin = pinned.get(issuer)
                from cryptography.hazmat.primitives import (
                    serialization)
                targets.append({
                    "signer_id": signer_id,
                    "issuer": issuer,
                    "issuer_pem": issuer_cert.public_bytes(
                        serialization.Encoding.PEM).decode(),
                    "pinned_crl_number":
                        _crl_number(pin) if pin else None,
                    "pinned_this_update":
                        pin.last_update_utc.isoformat()
                        if pin else None,
                    "pinned_next_update":
                        pin.next_update_utc.isoformat()
                        if pin and pin.next_update_utc else None,
                })
        return targets

    def record_counter(self, credential_id: str, sign_count: int) -> None:
        self._ensure_loaded()
        for record in self._records.values():
            if record["kind"] == "webauthn_passkey" \
                    and record["config"].get("credential_id") == credential_id \
                    and record["status"] == "active":
                if sign_count <= record["config"].get("sign_count", 0):
                    raise EnrollmentStoreError(
                        "sign counter does not advance: possible clone")
                self._append("counter_update", "webauthn-counter", {
                    "signer_id": record["signer_id"],
                    "sign_count": int(sign_count)})
                return
        raise EnrollmentStoreError(
            "counter update for unknown credential")

    def counter_for(self, credential_id: str) -> Optional[int]:
        self._ensure_loaded()
        for record in self._records.values():
            if record["kind"] == "webauthn_passkey" \
                    and record["config"].get("credential_id") == credential_id:
                return record["config"].get("sign_count")
        return None

    # -- registry / reading ---------------------------------------------
    def registry(self) -> SignerRegistry:
        self._ensure_loaded()
        registry = SignerRegistry()
        for signer_id, record in sorted(self._records.items()):
            if record["status"] != "active":
                continue
            callbacks = None
            if record["kind"] == "webauthn_passkey":
                callbacks = (self.counter_for, self.record_counter)
            adapter = self._build_adapter(
                signer_id, record["kind"], record["config"],
                counter_callbacks=callbacks)
            registry.register(
                signer_id,
                _ValidityAdapter(adapter, record["validity"],
                                 self._now_ns),
                _bounds_from_dict(record["bounds"]))
        return registry

    def reading(self) -> dict:
        self._ensure_loaded()
        signers = {}
        any_boundary = False
        for signer_id, record in sorted(self._records.items()):
            boundaries = list(record.get("boundaries") or [])
            crl_reading = None
            if record["kind"] == "x509_certificate":
                config = record["config"]
                latch = _normalize_latch(
                    config.get("crl_revoked_serials"))
                chain_revoked = self._chain_revoked(config, latch)
                if chain_revoked:
                    boundaries.append(
                        "certificate-revoked-by-crl: a verified CRL "
                        "revoked a chain certificate; the serial "
                        "latches and a later CRL dropping it does "
                        "not resurrect -- rotate/re-enroll")
                now = datetime.datetime.fromtimestamp(
                    self._now_ns() / 1_000_000_000,
                    tz=datetime.timezone.utc)
                pins = []
                for pinned_pem in config.get("crls_pem") or []:
                    pinned = _parse_crl_value(pinned_pem)
                    next_update = pinned.next_update_utc
                    pins.append({
                        "issuer":
                            pinned.issuer.rfc4514_string(),
                        "crl_number": _crl_number(pinned),
                        "this_update":
                            pinned.last_update_utc.isoformat(),
                        "next_update": next_update.isoformat()
                        if next_update else None,
                        "stale": bool(next_update)
                        and now >= next_update,
                    })
                crl_reading = {
                    "revocation_mode":
                        config.get("revocation_mode"),
                    "pins": pins,
                    "latched_revoked_serials": latch,
                    "chain_revoked": chain_revoked,
                    "last_refresh": record.get("crl_last_refresh"),
                }
            any_boundary = any_boundary or bool(boundaries)
            signers[signer_id] = {
                "signer_id": signer_id,
                "kind": record["kind"],
                "identity": record.get("identity"),
                "fingerprint": record["fingerprint"],
                "fingerprint_short": record["fingerprint"][:16] + "…",
                "bounds": record["bounds"],
                "bounds_hash": _bounds_from_dict(
                    record["bounds"]).bounds_hash,
                "validity": record["validity"],
                "generation": record["generation"],
                "enrolled_by": record["enrolled_by"],
                "enrolled_at_ns": record.get("enrolled_at_ns"),
                "status": record["status"],
                "revoked": record.get("revoked"),
                "boundaries": boundaries,
                **({"crl": crl_reading}
                   if crl_reading is not None else {}),
            }
        verdict = "PASS_WITH_BOUNDARIES" if any_boundary else "PASS"
        if not signers:
            verdict = "PASS_WITH_BOUNDARIES"
        return {
            "schema": SCHEMA,
            "verdict": verdict,
            "store_health": verdict,
            "entry_count": len(self._entries),
            "manifest_hash": self._manifest_hash(self._entries),
            "signers": signers,
            "gap_note": GAP_NOTE,
        }

    @classmethod
    def inspect(cls, directory, clock=None) -> dict:
        """Health reading that reports UNKNOWN instead of raising."""
        store = cls(directory, clock=clock)
        try:
            return store.load().reading()
        except EnrollmentStoreError as exc:
            return {
                "schema": SCHEMA,
                "verdict": exc.verdict,
                "store_health": exc.verdict,
                "detail": exc.reason,
                "signers": {},
                "gap_note": GAP_NOTE,
            }
        except Exception as exc:  # malformed beyond our taxonomy
            return {
                "schema": SCHEMA,
                "verdict": "UNKNOWN",
                "store_health": "UNKNOWN",
                "detail": f"enrollment store unreadable: {exc}",
                "signers": {},
                "gap_note": GAP_NOTE,
            }


def _record_payload(record: dict) -> dict:
    """Persisted form: derived fields are recomputed on load."""
    return {k: record[k] for k in (
        "signer_id", "kind", "config", "bounds", "validity",
        "generation", "enrolled_by", "enrolled_at_ns", "fingerprint")}


def default_store_directory() -> Path:
    override = os.environ.get("PULPO_SIGNER_STORE")
    if override:
        return Path(override)
    return Path.home() / ".config" / "pulpo" / "signer-enrollment"
