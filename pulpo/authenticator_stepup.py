"""Authenticator step-up: Microsoft/Google Authenticator + IdP MFA.

Mike's doctrine (2026-12-16/17): integrate the enterprise's existing
verification instead of making our own. An authenticator is STEP-UP
ONLY -- widening bounds, break-glass, enrolling/revoking a signer,
Control Center session, portal handoff completion. It is never a
daily-work signer and never authority alone: a satisfied step-up is
necessary-not-sufficient, and the signature, the four checks, and
the permit gate still decide every act. Step-up can only add a
requirement; it can never widen authority. Narrow-only, like every
adapter.

Honest TOTP limits, stated here and in every reading: TOTP is a
shared secret and a clock. A code proves somebody held the phone in
that 30-second window; it does not bind to an exact act, and it is
phishable in real time. Verifying TOTP means holding a copy of the
secret, which cuts against Pulpo's no-key-material custody -- so
local TOTP is the fallback for a box with no IdP, sealed at rest,
and the enterprise route is verifying IdP MFA at the seam (Entra ID
with Microsoft Authenticator push + number matching, Okta Verify,
Google Workspace) where Pulpo holds no secret at all.

HMAC-SHA1 note: RFC 4226/6238 authenticator codes are constructed
with HMAC-SHA1 because that is what Microsoft/Google Authenticator
implement. That is the authenticator standard construction, a
different thing from the SHA-1 certificate signatures the X.509
adapter refuses. SHA-256 TOTP is supported for authenticators that
offer it.

Storage: a sibling hash-chained ledger next to the signer
enrollment store, deliberately NOT the signer ledger -- a step-up
credential is not a signer, and keeping the ledgers separate means
a step-up record can never construct a signer registry entry.
Same discipline: append-only, fsync before ack, 0600/0700,
pinned manifest, tamper/truncation reads UNKNOWN and refuses,
never repairs. Ledger format v2 is JSONL (header line + one entry
per line) so a verify appends O(1) bytes instead of rewriting the
whole store -- v1 whole-document stores are read and migrated on
first append. The pin records head+count of the last acked append;
chain-valid entries beyond the pin are a crash-interrupted append
whose replay record is already durable, so they are accepted and
re-pinned on next append, while anything at or below the pin that
is missing, torn, or altered reads UNKNOWN. A torn final line
beyond the pin was never acked and is dropped on recovery. TOTP secrets are stored AES-GCM-sealed under a
local sealing key file (0600, separate from the ledger). Boundary,
plain: a local sealing key file is not HSM/KMS custody; deployment
can supply the sealing key from its own custody via constructor or
key-file path. Codes and secrets are never logged, never in
readings or evidence, and compared in constant time.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import json
import os
import secrets as _secrets
import struct
import tempfile
import threading
import time
from pathlib import Path
from typing import Optional
from urllib.parse import quote

SCHEMA = "pulpo.authenticator-stepup.v1"
SCHEMA_V2 = "pulpo.authenticator-stepup.v2"
LEDGER_NAME = "stepup-ledger.json"
PIN_NAME = "stepup-pin.json"
LOCK_NAME = ".stepup.lock"
SEALING_KEY_NAME = "stepup-sealing.key"
GENESIS_HASH = "0" * 64
MAX_ENTRIES = 100_000

PURPOSES = (
    "widen-bounds",
    "break-glass",
    "enroll-signer",
    "revoke-signer",
    "cc-session",
    "portal-handoff",
    "signed-act",
    "view-accounts",
)

PURPOSE_LABELS = {
    "widen-bounds": "widen signer bounds",
    "break-glass": "use break-glass access",
    "enroll-signer": "enroll a signer",
    "revoke-signer": "revoke a signer",
    "cc-session": "open a Control Center session",
    "portal-handoff": "complete portal enrollment handoff",
    "signed-act": "present a signed act",
    "view-accounts": "view the accounts roster",
}

GAP_NOTE = (
    "step-up only: necessary-not-sufficient, never authority alone, "
    "never widens; TOTP is a shared secret with a 30-second window, "
    "no exact-act binding, phishable in real time; local TOTP secret "
    "sealed under a local key file (not HSM/KMS custody) is the "
    "fallback, IdP MFA verification at the seam is the enterprise "
    "route; no live Entra/Okta/Google call has been made from this "
    "library; signer lane stays flag-off until deployment enables it"
)

_ALGORITHMS = {"SHA1": hashlib.sha1, "SHA256": hashlib.sha256,
               "SHA512": hashlib.sha512}

# Provider claim-shape presets for IdP MFA evidence. amr values that
# count as MFA evidence per provider; acr values deployment may add.
# These are documented claim shapes, not live-provider proof.
IDP_PROFILES = {
    "entra": {"amr_mfa": ("mfa",), "acr_mfa": ()},
    "okta": {"amr_mfa": ("mfa", "otp", "push", "swk", "hwk"),
             "acr_mfa": ()},
    "google": {"amr_mfa": ("mfa", "otp"), "acr_mfa": ()},
    "generic": {"amr_mfa": ("mfa",), "acr_mfa": ()},
}


class StepUpError(ValueError):
    """Refusal with a verdict class: FAIL or UNKNOWN, never a pass."""

    def __init__(self, reason: str, verdict: str = "FAIL"):
        super().__init__(reason)
        self.reason = reason
        self.verdict = verdict


def _unknown(reason: str) -> StepUpError:
    return StepUpError(reason, verdict="UNKNOWN")


def _canonical(value) -> bytes:
    return json.dumps(value, sort_keys=True,
                      separators=(",", ":")).encode()


def _hash(value) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


def _b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _b64u_decode(text: str) -> bytes:
    if not isinstance(text, str):
        raise StepUpError("base64url value malformed")
    padded = text + "=" * (-len(text) % 4)
    try:
        return base64.urlsafe_b64decode(padded.encode())
    except Exception as exc:
        raise StepUpError("base64url value malformed") from exc


def _require_text(value, what: str, max_len: int = 256) -> str:
    if not isinstance(value, str) or not value.strip() \
            or len(value) > max_len:
        raise StepUpError(f"{what} must be non-empty text")
    return value.strip()


def _require_purpose(purpose) -> str:
    if purpose not in PURPOSES:
        raise StepUpError(
            f"unknown step-up purpose {purpose!r}: must be one of "
            + ", ".join(PURPOSES))
    return purpose


# ------------------------------------------------------------------ TOTP
def hotp(secret: bytes, counter: int, *, digits: int = 6,
         algorithm: str = "SHA1") -> str:
    """RFC 4226 HOTP. Microsoft/Google Authenticator compatible."""
    if algorithm not in _ALGORITHMS:
        raise StepUpError(f"authenticator algorithm invalid: {algorithm}")
    if digits not in (6, 7, 8):
        raise StepUpError("authenticator digits must be 6, 7, or 8")
    if counter < 0:
        raise StepUpError("HOTP counter must not be negative")
    digest = hmac.new(secret, struct.pack(">Q", counter),
                      _ALGORITHMS[algorithm]).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset:offset + 4])[0] \
        & 0x7FFFFFFF
    return str(value % (10 ** digits)).zfill(digits)


def totp(secret: bytes, *, at_seconds: Optional[float] = None,
         period: int = 30, digits: int = 6,
         algorithm: str = "SHA1") -> str:
    """RFC 6238 TOTP for the timestep containing at_seconds."""
    if period <= 0 or period > 300:
        raise StepUpError("TOTP period must be 1..300 seconds")
    at = time.time() if at_seconds is None else float(at_seconds)
    return hotp(secret, int(at // period), digits=digits,
                algorithm=algorithm)


def otpauth_uri(secret: bytes, *, account: str, issuer: str = "Pulpo",
                digits: int = 6, period: int = 30,
                algorithm: str = "SHA1") -> str:
    """otpauth:// URI Microsoft/Google Authenticator scan or paste.

    Label keeps the literal issuer:account colon authenticator
    parsers expect; default algorithm/digits/period are omitted so
    the QR payload stays short and less dense to scan. Non-default
    values are always spelled out.
    """
    label = f"{quote(issuer, safe='')}:{quote(account, safe='')}"
    secret_b32 = base64.b32encode(secret).decode().rstrip("=")
    uri = (f"otpauth://totp/{label}?secret={secret_b32}"
           f"&issuer={quote(issuer, safe='')}")
    if algorithm != "SHA1":
        uri += f"&algorithm={algorithm}"
    if digits != 6:
        uri += f"&digits={digits}"
    if period != 30:
        uri += f"&period={period}"
    return uri


def _normalize_code(code) -> str:
    hint = ("authenticator code malformed: enter the current "
            "6-digit code from the authenticator app -- not a "
            "recovery code")
    if not isinstance(code, str):
        raise StepUpError(hint)
    cleaned = code.replace(" ", "").replace("-", "").strip()
    if not cleaned.isdigit() or len(cleaned) not in (6, 7, 8):
        raise StepUpError(hint)
    return cleaned


# ------------------------------------------------------------------ store
class AuthenticatorStepUpStore:
    """Hash-chained step-up ledger. Grants nothing by itself."""

    def __init__(self, directory, clock=None, sealing_key=None,
                 sealing_key_path=None, lockout_threshold: int = 5,
                 lockout_seconds: int = 300, token_ttl_seconds: int = 300,
                 window: int = 1):
        if window < 0 or window > 2:
            raise StepUpError(
                "TOTP acceptance window hard-capped at ±2 timesteps")
        self.directory = Path(directory)
        self.ledger_path = self.directory / LEDGER_NAME
        self.pin_path = self.directory / PIN_NAME
        self._clock = clock or time.time
        self._sealing_key = sealing_key
        self._sealing_key_path = Path(sealing_key_path) \
            if sealing_key_path else self.directory / SEALING_KEY_NAME
        self.lockout_threshold = int(lockout_threshold)
        self.lockout_seconds = int(lockout_seconds)
        self.token_ttl_seconds = int(token_ttl_seconds)
        self.window = int(window)
        self._lock = threading.RLock()
        self._entries: list = []
        self._credentials: dict = {}
        self._tokens: dict = {}
        self._loaded = False
        # Cache of on-disk state as last read/written by this process.
        # Freshness is decided by pin (count+manifest) and ledger size
        # -- both O(1) -- never by re-reading the whole ledger. Any
        # mismatch falls back to a full validating reload.
        self._disk_format = None  # None (empty) | "v1" | "v2"
        self._disk_ledger_size = 0
        self._disk_pin = (0, None)  # (entry_count, manifest_hash)
        self._torn_tail_bytes = 0

    def _now(self) -> float:
        value = self._clock()
        if isinstance(value, (int, float)):
            # Accept ns clocks (signer store style) by magnitude.
            return value / 1e9 if value > 1e12 else float(value)
        return float(value.timestamp())

    # -- persistence (same discipline as signer enrollment) -----------
    @contextlib.contextmanager
    def _file_lock(self):
        self.directory.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.directory, 0o700)
        except OSError:
            pass
        fd = os.open(self.directory / LOCK_NAME,
                     os.O_CREAT | os.O_RDWR, 0o600)
        try:
            try:
                import fcntl
                fcntl.flock(fd, fcntl.LOCK_EX)
            except (ImportError, OSError):
                pass
            yield
        finally:
            os.close(fd)

    def _atomic_write(self, path: Path, data: bytes,
                      dir_fsync: bool = True) -> None:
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
            if dir_fsync:
                self._fsync_dir()
        except BaseException:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise

    def _fsync_dir(self) -> None:
        dir_fd = os.open(self.directory, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)

    def _manifest_hash(self, entries) -> str:
        head = entries[-1]["entry_hash"] if entries else GENESIS_HASH
        return _hash({"schema": SCHEMA, "head_hash": head,
                      "entry_count": len(entries)})

    def _write_pin(self, entries) -> None:
        """Atomically pin head+count. The directory fsync here also
        covers the ledger replace/append that preceded it, so one
        append batch costs three fsyncs total (ledger, pin, dir)
        and ack happens only after all three."""
        self._atomic_write(self.pin_path, _canonical({
            "schema": SCHEMA_V2,
            "manifest_hash": self._manifest_hash(entries),
            "entry_count": len(entries)}) + b"\n")
        self._disk_pin = (len(entries), self._manifest_hash(entries))

    def _persist_full(self, entries) -> None:
        """Whole-ledger v2 write: first creation and v1 migration."""
        lines = [_canonical({"schema": SCHEMA_V2})]
        lines += [_canonical(entry) for entry in entries]
        data = b"\n".join(lines) + b"\n"
        self._atomic_write(self.ledger_path, data, dir_fsync=False)
        self._disk_format = "v2"
        self._disk_ledger_size = len(data)
        self._write_pin(entries)

    def _persist_append(self, new_entries, entries) -> None:
        """Append-only v2 write: O(1) bytes regardless of store
        size. Ledger fsync first (replay record durable), then pin;
        ack only after both plus the directory fsync in _write_pin.
        A crash between ledger fsync and pin leaves chain-valid
        entries beyond the pin, accepted on recovery -- the replay
        record is already durable, so acceptance is the safe side."""
        data = b"".join(_canonical(entry) + b"\n"
                        for entry in new_entries)
        fd = os.open(self.ledger_path,
                     os.O_WRONLY | os.O_APPEND, 0o600)
        try:
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view):]
            os.fsync(fd)
        finally:
            os.close(fd)
        self._disk_ledger_size += len(data)
        self._write_pin(entries)

    _ENTRY_TYPES = ("enroll_totp", "activate_totp", "enroll_idp",
                    "revoke", "verify_ok", "verify_fail",
                    "recovery_used", "token_mint", "token_consume")

    def _read_pin(self):
        try:
            pin = json.loads(self.pin_path.read_bytes())
        except (OSError, ValueError) as exc:
            raise _unknown(
                f"step-up pin unreadable/malformed: {exc}") from exc
        if not isinstance(pin, dict) \
                or pin.get("schema") not in (SCHEMA, SCHEMA_V2) \
                or not isinstance(pin.get("entry_count"), int) \
                or pin["entry_count"] < 0 \
                or not isinstance(pin.get("manifest_hash"), str):
            raise _unknown("step-up pin malformed")
        return pin

    def _validate_chain(self, entries) -> None:
        if len(entries) > MAX_ENTRIES:
            raise _unknown("step-up ledger too large")
        prev = GENESIS_HASH
        for index, entry in enumerate(entries):
            if not isinstance(entry, dict) \
                    or entry.get("seq") != index \
                    or entry.get("prev_hash") != prev \
                    or entry.get("type") not in self._ENTRY_TYPES:
                raise _unknown(
                    f"step-up ledger chain broken at entry {index}")
            body = {k: v for k, v in entry.items() if k != "entry_hash"}
            if entry.get("entry_hash") != _hash(body):
                raise _unknown(
                    f"step-up ledger entry {index} hash mismatch: "
                    "tampered record refused")
            prev = entry["entry_hash"]

    def _read_entries(self) -> list:
        """Full validating read. Sets the on-disk cache fields.
        Hot paths avoid this via the pin+size freshness check."""
        if not self.ledger_path.exists() and not self.pin_path.exists():
            self._disk_format = None
            self._disk_ledger_size = 0
            self._disk_pin = (0, self._manifest_hash([]))
            self._torn_tail_bytes = 0
            return []
        if not self.ledger_path.exists() or not self.pin_path.exists():
            raise _unknown(
                "step-up store incomplete: ledger or pin missing; "
                "refusing partial trust")
        pin = self._read_pin()
        try:
            raw = self.ledger_path.read_bytes()
        except OSError as exc:
            raise _unknown(
                f"step-up store unreadable: {exc}") from exc
        first_line = raw.split(b"\n", 1)[0]
        try:
            header = json.loads(first_line)
        except ValueError:
            header = None
        if isinstance(header, dict) \
                and header.get("schema") == SCHEMA_V2 \
                and "entries" not in header:
            entries = self._read_entries_v2(raw, pin)
            disk_format = "v2"
        else:
            entries = self._read_entries_v1(raw, pin)
            disk_format = "v1"
            self._torn_tail_bytes = 0
        self._validate_chain(entries)
        self._disk_format = disk_format
        self._disk_ledger_size = len(raw)
        self._disk_pin = (pin["entry_count"], pin["manifest_hash"])
        return entries

    def _read_entries_v1(self, raw: bytes, pin: dict) -> list:
        try:
            document = json.loads(raw)
        except ValueError as exc:
            raise _unknown(
                f"step-up store malformed: {exc}") from exc
        if not isinstance(document, dict) \
                or document.get("schema") != SCHEMA \
                or not isinstance(document.get("entries"), list) \
                or pin.get("schema") != SCHEMA:
            raise _unknown("step-up ledger schema malformed")
        entries = document["entries"]
        if pin["manifest_hash"] != self._manifest_hash(entries) \
                or pin["entry_count"] != len(entries):
            raise _unknown(
                "step-up manifest pin mismatch: store tampered, "
                "truncated, or crash-interrupted; refusing load, "
                "never repairing")
        return entries

    def _read_entries_v2(self, raw: bytes, pin: dict) -> list:
        lines = raw.split(b"\n")
        torn_tail = None
        if lines and lines[-1] == b"":
            lines.pop()
        elif lines:
            # No trailing newline: final segment may be a torn,
            # never-acked append. Decided after pin comparison.
            torn_tail = lines.pop()
        entries = []
        for line in lines[1:]:
            try:
                entries.append(json.loads(line))
            except ValueError as exc:
                raise _unknown(
                    "step-up ledger line malformed: tampered or "
                    f"truncated record refused ({exc})") from exc
        if torn_tail is not None:
            try:
                entries.append(json.loads(torn_tail))
            except ValueError:
                if len(entries) < pin["entry_count"]:
                    raise _unknown(
                        "step-up ledger torn within pinned entries: "
                        "truncated record refused")
                # Torn beyond the pin: never acked, drop it. The
                # next append rewrites from the accepted prefix --
                # see _append_batch recovery note.
                self._torn_tail_bytes = len(torn_tail)
            else:
                self._torn_tail_bytes = 0
        else:
            self._torn_tail_bytes = 0
        if len(entries) < pin["entry_count"]:
            raise _unknown(
                "step-up ledger truncated below pinned entry count; "
                "refusing load, never repairing")
        if self._manifest_hash(entries[:pin["entry_count"]]) \
                != pin["manifest_hash"]:
            raise _unknown(
                "step-up manifest pin mismatch: pinned prefix "
                "tampered or substituted; refusing load")
        return entries

    def _disk_unchanged(self) -> bool:
        """O(1) freshness: pin (count+manifest) and ledger size
        match what this process last read or wrote. Every acked
        append updates the pin, so a matching pin means no other
        writer has acked since; a size change catches a
        crash-interrupted append that never reached the pin. Any
        doubt returns False and the caller reloads with full
        validation."""
        try:
            if not self.ledger_path.exists() \
                    and not self.pin_path.exists():
                return not self._entries
            if self.ledger_path.stat().st_size \
                    != self._disk_ledger_size:
                return False
            pin = self._read_pin()
        except (OSError, StepUpError):
            return False
        return (pin["entry_count"], pin["manifest_hash"]) \
            == self._disk_pin

    def _reload_locked(self) -> None:
        entries = self._read_entries()
        credentials: dict = {}
        tokens: dict = {}
        for entry in entries:
            self._apply(credentials, tokens, entry)
        self._entries = entries
        self._credentials = credentials
        self._tokens = tokens
        self._loaded = True

    def load(self) -> "AuthenticatorStepUpStore":
        with self._lock:
            self._reload_locked()
            return self

    def _ensure_loaded(self):
        if not self._loaded:
            self.load()

    def _apply(self, credentials: dict, tokens: dict, entry: dict,
               for_append: bool = False):
        kind = entry["type"]
        payload = entry.get("payload")
        if not isinstance(payload, dict):
            raise _unknown("step-up entry payload malformed")
        subject = payload.get("subject")
        if kind in ("enroll_totp", "enroll_idp"):
            if not isinstance(subject, str) or not subject:
                raise _unknown("step-up enrollment subject malformed")
            existing = credentials.get(subject)
            if existing and existing["status"] != "revoked":
                raise _unknown(
                    f"duplicate step-up enrollment refused: {subject}")
            record = dict(payload["record"])
            record["status"] = "pending" if kind == "enroll_totp" \
                else "active"
            record.setdefault("failed_attempts", 0)
            record.setdefault("locked_until", 0)
            record.setdefault("last_timestep", -1)
            record.setdefault("last_stepup_at", None)
            credentials[subject] = record
            return
        if kind == "token_mint":
            token_hash = payload.get("token_hash")
            if not isinstance(token_hash, str) or token_hash in tokens:
                raise _unknown("step-up token mint malformed/duplicate")
            tokens[token_hash] = {
                "subject": subject, "purpose": payload.get("purpose"),
                "action_hash": payload.get("action_hash"),
                "generation": payload.get("generation"),
                "method": payload.get("method"),
                "expires_at": payload.get("expires_at"),
                "consumed": False}
            return
        if kind == "token_consume":
            token = tokens.get(payload.get("token_hash"))
            if token is None or token["consumed"]:
                raise _unknown("step-up token consume of unknown/"
                               "reused token in ledger")
            token["consumed"] = True
            return
        record = credentials.get(subject)
        if record is None:
            raise _unknown(f"step-up entry for unknown subject {subject}")
        if kind == "activate_totp":
            if record["status"] != "pending":
                raise _unknown("activate of non-pending step-up "
                               "credential in ledger")
            record["status"] = "active"
            record["last_timestep"] = payload.get("timestep", -1)
            record["failed_attempts"] = 0
        elif kind == "revoke":
            if record["status"] == "revoked":
                raise _unknown("revoke of revoked step-up credential")
            record["status"] = "revoked"
            record["revoked"] = {"by": payload.get("revoked_by"),
                                 "reason": payload.get("reason"),
                                 "at": entry.get("at")}
        elif kind == "verify_ok":
            timestep = payload.get("timestep", -1)
            if timestep >= 0 and timestep <= record.get(
                    "last_timestep", -1):
                # Replay guard at the ledger seam: a second process
                # that decided from stale state cannot land a
                # duplicate verify_ok, because append validation
                # runs against freshly reloaded state under the
                # file lock. In a loaded ledger this is tamper or
                # corruption, hence UNKNOWN there.
                if for_append:
                    raise StepUpError(
                        "authenticator code already used "
                        "(replay refused)")
                raise _unknown(
                    "step-up ledger replayed timestep in verify_ok")
            record["last_timestep"] = max(
                record.get("last_timestep", -1),
                payload.get("timestep", -1))
            record["failed_attempts"] = 0
            record["locked_until"] = 0
            record["last_stepup_at"] = entry.get("at")
            record["last_purpose"] = payload.get("purpose")
        elif kind == "verify_fail":
            record["failed_attempts"] = payload.get(
                "failed_attempts", record.get("failed_attempts", 0) + 1)
            record["locked_until"] = payload.get("locked_until", 0)
        elif kind == "recovery_used":
            hashes = record.get("recovery_hashes") or []
            used = payload.get("recovery_hash")
            if used not in hashes:
                raise _unknown("recovery code reuse in ledger")
            record["recovery_hashes"] = [h for h in hashes if h != used]
            record["failed_attempts"] = 0
            record["locked_until"] = 0
            record["last_stepup_at"] = entry.get("at")
            record["last_purpose"] = payload.get("purpose")

    def _append_batch(self, items) -> list:
        """Append entries as one durable batch under the file lock.

        Freshness first: pin+size check (O(1)); on any mismatch a
        full validating reload, so replay/lockout state is never
        decided from a stale copy. Entries are validated against
        current state (including the verify_ok replay guard) before
        anything is written. Ack only after ledger fsync + pin +
        directory fsync. This is step-up evidence, not permit
        consume; no group-commit waiting is introduced -- a batch
        is exactly the entries of one verify (verify_ok +
        token_mint), already-queued together by construction."""
        with self._lock, self._file_lock():
            if not self._loaded or not self._disk_unchanged():
                self._reload_locked()
            entries = list(self._entries)
            new_entries = []
            try:
                for entry_type, payload in items:
                    entry = {
                        "seq": len(entries), "type": entry_type,
                        "prev_hash": entries[-1]["entry_hash"]
                        if entries else GENESIS_HASH,
                        "at": self._now(), "payload": payload}
                    entry["entry_hash"] = _hash(entry)
                    self._apply(self._credentials, self._tokens,
                                entry, for_append=True)
                    entries.append(entry)
                    new_entries.append(entry)
            except BaseException:
                self._loaded = False
                raise
            try:
                if self._disk_format == "v2":
                    if self._torn_tail_bytes:
                        # Drop the never-acked torn tail before
                        # appending after it would corrupt the line.
                        keep = self._disk_ledger_size \
                            - self._torn_tail_bytes
                        fd = os.open(self.ledger_path, os.O_WRONLY)
                        try:
                            os.ftruncate(fd, keep)
                            os.fsync(fd)
                        finally:
                            os.close(fd)
                        self._disk_ledger_size = keep
                        self._torn_tail_bytes = 0
                    self._persist_append(new_entries, entries)
                else:
                    # Empty store or v1 migration: one full v2 write.
                    self._persist_full(entries)
            except BaseException:
                self._loaded = False
                raise
            self._entries = entries
            self._loaded = True
            return new_entries

    def _append(self, entry_type: str, payload: dict) -> dict:
        return self._append_batch([(entry_type, payload)])[0]

    def _fresh(self):
        with self._lock, self._file_lock():
            if not self._loaded or not self._disk_unchanged():
                self._reload_locked()

    # -- sealing --------------------------------------------------------
    def _sealing(self) -> bytes:
        if self._sealing_key is not None:
            key = bytes(self._sealing_key)
            if len(key) != 32:
                raise _unknown("step-up sealing key must be 32 bytes")
            return key
        path = self._sealing_key_path
        if path.exists():
            key = path.read_bytes().strip()
            try:
                key = base64.b64decode(key, validate=True)
            except Exception:
                pass  # raw bytes key file
            if len(key) != 32:
                raise _unknown(
                    "step-up sealing key file malformed; refusing "
                    "to guess or regenerate over enrolled secrets")
            return key
        self.directory.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.directory, 0o700)
        except OSError:
            pass
        key = _secrets.token_bytes(32)
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        try:
            os.write(fd, base64.b64encode(key) + b"\n")
            os.fsync(fd)
        finally:
            os.close(fd)
        return key

    def _seal(self, subject: str, secret: bytes) -> dict:
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        except ImportError as exc:
            raise _unknown(
                "cryptography extra unavailable: cannot seal "
                "authenticator secret; UNKNOWN, never plaintext") from exc
        nonce = _secrets.token_bytes(12)
        ciphertext = AESGCM(self._sealing()).encrypt(
            nonce, secret, b"pulpo-stepup:" + subject.encode())
        return {"nonce": _b64u_encode(nonce),
                "ciphertext": _b64u_encode(ciphertext)}

    def _unseal(self, subject: str, sealed: dict) -> bytes:
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        except ImportError as exc:
            raise _unknown(
                "cryptography extra unavailable: cannot unseal "
                "authenticator secret; UNKNOWN") from exc
        try:
            return AESGCM(self._sealing()).decrypt(
                _b64u_decode(sealed["nonce"]),
                _b64u_decode(sealed["ciphertext"]),
                b"pulpo-stepup:" + subject.encode())
        except StepUpError:
            raise
        except Exception as exc:
            raise _unknown(
                "sealed authenticator secret does not open under "
                "this sealing key; UNKNOWN, refusing") from exc

    # -- enrollment -----------------------------------------------------
    def enroll_totp(self, *, subject, account=None, issuer="Pulpo",
                    digits: int = 6, algorithm: str = "SHA1",
                    period: int = 30, recovery_count: int = 8,
                    secret: Optional[bytes] = None) -> dict:
        """Begin TOTP enrollment. Secret/URI/recovery codes are
        returned ONCE here and never stored in plaintext or shown
        again. Credential cannot step up until confirm_totp."""
        subject = _require_text(subject, "subject")
        account = _require_text(account or subject, "account")
        issuer = _require_text(issuer, "issuer", 64)
        if algorithm not in _ALGORITHMS:
            raise StepUpError(f"authenticator algorithm invalid: {algorithm}")
        if digits not in (6, 7, 8) or period <= 0 or period > 300:
            raise StepUpError("authenticator digits/period invalid")
        secret = bytes(secret) if secret is not None \
            else _secrets.token_bytes(20)  # 160-bit
        if len(secret) < 16:
            raise StepUpError("authenticator secret too short")
        recovery_codes = [
            "-".join(_secrets.token_hex(2).upper() for _ in range(3))
            for _ in range(max(0, min(int(recovery_count), 16)))]
        record = {
            "subject": subject, "method": "totp", "account": account,
            "issuer": issuer, "algorithm": algorithm, "digits": digits,
            "period": period, "sealed_secret": self._seal(subject, secret),
            "recovery_hashes": [
                hashlib.sha256(c.replace("-", "").encode()).hexdigest()
                for c in recovery_codes],
            "enrolled_at": self._now(),
        }
        self._append("enroll_totp",
                     {"subject": subject, "record": record})
        return {
            "verdict": "PASS_WITH_BOUNDARIES", "subject": subject,
            "method": "totp", "status": "pending-confirmation",
            "otpauth_uri": otpauth_uri(
                secret, account=account, issuer=issuer, digits=digits,
                period=period, algorithm=algorithm),
            "manual_key": base64.b32encode(secret).decode().rstrip("="),
            "recovery_codes": recovery_codes,
            "detail": "Shown once. Scan the QR code with Microsoft "
                      "or Google Authenticator, save recovery codes "
                      "offline, then confirm with a current code. "
                      "Step-up only: this never signs an act.",
        }

    def _credential(self, subject, *, active=True) -> dict:
        self._fresh()
        record = self._credentials.get(subject)
        if record is None:
            raise StepUpError(
                f"no authenticator enrolled for {subject!r}")
        if record["status"] == "revoked":
            raise StepUpError(
                f"authenticator for {subject!r} is revoked")
        if active and record["status"] != "active":
            raise StepUpError(
                f"authenticator for {subject!r} is not confirmed yet; "
                "unconfirmed credentials cannot step up")
        return record

    def _check_lockout(self, record):
        locked_until = record.get("locked_until") or 0
        if locked_until > self._now():
            raise StepUpError(
                "authenticator locked after repeated failures; "
                f"retry after {int(locked_until - self._now())}s "
                "or use a recovery code")

    def _match_totp(self, record, code: str):
        """Return matched timestep or None. Constant-time compare."""
        secret = self._unseal(record["subject"],
                              record["sealed_secret"])
        period = record["period"]
        current = int(self._now() // period)
        matched = None
        for step in range(current - self.window,
                          current + self.window + 1):
            candidate = hotp(secret, step, digits=record["digits"],
                             algorithm=record["algorithm"])
            if hmac.compare_digest(candidate, code):
                matched = step
        return matched

    def _record_failure(self, subject, record):
        attempts = record.get("failed_attempts", 0) + 1
        locked_until = 0
        if attempts >= self.lockout_threshold:
            locked_until = self._now() + self.lockout_seconds
            attempts = 0
        self._append("verify_fail", {
            "subject": subject, "failed_attempts": attempts,
            "locked_until": locked_until})
        return locked_until

    def confirm_totp(self, *, subject, code) -> dict:
        subject = _require_text(subject, "subject")
        code = _normalize_code(code)
        record = self._credential(subject, active=False)
        if record["method"] != "totp":
            raise StepUpError("credential is not a TOTP authenticator")
        if record["status"] == "active":
            raise StepUpError("authenticator already confirmed")
        self._check_lockout(record)
        matched = self._match_totp(record, code)
        if matched is None:
            self._record_failure(subject, record)
            raise StepUpError(
                "confirmation code does not match; authenticator "
                "stays unconfirmed")
        self._append("activate_totp",
                     {"subject": subject, "timestep": matched})
        return {"verdict": "PASS", "subject": subject, "method": "totp",
                "status": "active",
                "detail": "Authenticator confirmed. Step-up only: "
                          "necessary-not-sufficient, never authority."}

    def enroll_idp(self, *, subject, issuer, audience, provider="generic",
                   expected_subject=None, jwks=None,
                   accepted_acr=(), max_auth_age_seconds: int = 300) -> dict:
        """Pin an IdP MFA identity. No secret held by Pulpo; JWKS is
        public key material supplied/pinned by deployment."""
        subject = _require_text(subject, "subject")
        if provider not in IDP_PROFILES:
            raise StepUpError(f"IdP provider profile invalid: {provider}")
        if jwks is not None and not isinstance(jwks, dict):
            raise StepUpError("pinned JWKS must be an object")
        record = {
            "subject": subject, "method": "idp-mfa",
            "issuer": _require_text(issuer, "issuer"),
            "audience": _require_text(audience, "audience"),
            "provider": provider,
            "expected_subject": expected_subject or subject,
            "jwks": jwks, "accepted_acr": list(accepted_acr),
            "max_auth_age_seconds": int(max_auth_age_seconds),
            "enrolled_at": self._now(),
        }
        self._append("enroll_idp", {"subject": subject, "record": record})
        return {"verdict": "PASS_WITH_BOUNDARIES", "subject": subject,
                "method": "idp-mfa", "status": "active",
                "detail": "IdP MFA pinned; Pulpo holds no secret and "
                          "makes no live IdP call. Step-up only."}

    def revoke(self, *, subject, revoked_by, reason) -> dict:
        subject = _require_text(subject, "subject")
        self._credential(subject, active=False)
        self._append("revoke", {
            "subject": subject,
            "revoked_by": _require_text(revoked_by, "revoked_by"),
            "reason": _require_text(reason, "reason")})
        return {"verdict": "PASS", "subject": subject,
                "status": "revoked"}

    # -- token mint/consume ---------------------------------------------
    def _token_entry(self, *, subject, purpose, method, action_hash,
                     generation):
        """Build (minted dict, ledger payload); caller appends the
        token_mint entry in the same batch as its verify entry, so
        one verify costs one durable append, not two."""
        token = _secrets.token_urlsafe(32)
        expires_at = self._now() + self.token_ttl_seconds
        payload = {
            "subject": subject,
            "token_hash": hashlib.sha256(token.encode()).hexdigest(),
            "purpose": purpose, "action_hash": action_hash,
            "generation": int(generation), "method": method,
            "expires_at": expires_at}
        minted = {"token": token, "purpose": purpose,
                  "subject": subject, "method": method,
                  "expires_at": expires_at,
                  "action_hash": action_hash,
                  "generation": int(generation)}
        return minted, payload

    def _mint_token(self, *, subject, purpose, method, action_hash,
                    generation) -> dict:
        minted, payload = self._token_entry(
            subject=subject, purpose=purpose, method=method,
            action_hash=action_hash, generation=generation)
        self._append("token_mint", payload)
        return minted

    def consume_token(self, token, *, purpose, subject,
                      action_hash=None, generation: int = 0) -> dict:
        """Consume a step-up token exactly once, bound to purpose +
        subject + action hash + generation. Necessary-not-
        sufficient: caller still needs signature + four checks +
        permit gate."""
        purpose = _require_purpose(purpose)
        subject = _require_text(subject, "subject")
        if not isinstance(token, str) or not token:
            raise StepUpError(
                "step-up required: confirm it's you to "
                + PURPOSE_LABELS[purpose])
        self._fresh()
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        record = self._tokens.get(token_hash)
        if record is None:
            raise StepUpError("step-up token unknown; refused")
        if record["consumed"]:
            raise StepUpError("step-up token already used; refused")
        if record["expires_at"] <= self._now():
            raise StepUpError("step-up token expired; confirm again")
        if record["purpose"] != purpose \
                or record["subject"] != subject \
                or record["action_hash"] != action_hash \
                or record["generation"] != int(generation):
            raise StepUpError(
                "step-up token does not match this purpose/subject/"
                "action/generation; refused, token not consumed")
        self._append("token_consume",
                     {"subject": subject, "token_hash": token_hash,
                      "purpose": purpose})
        return {"verdict": "PASS", "subject": subject,
                "purpose": purpose, "method": record["method"],
                "detail": "Step-up satisfied for this purpose only. "
                          "Necessary-not-sufficient: signature, four "
                          "checks, and permit gate still decide."}

    def has_active(self, subject) -> bool:
        try:
            self._fresh()
        except StepUpError:
            raise
        record = self._credentials.get(subject)
        return bool(record and record["status"] == "active")

    def active_subjects(self) -> tuple:
        """Subjects with an active credential, sorted. Subject
        binding rule (lifecycle examination 2026-12-17): once ANY
        operator is enrolled, a caller may not name an unenrolled
        subject to skip step-up or to imply that human
        authenticated."""
        self._fresh()
        return tuple(sorted(
            subject for subject, record in self._credentials.items()
            if record["status"] == "active"))

    def any_active(self) -> bool:
        return bool(self.active_subjects())

    def require_stepup(self, *, subject, purpose, token=None,
                       action_hash=None, generation: int = 0,
                       policy_enabled: bool = True) -> dict:
        """Gate helper: default ON once a credential is enrolled,
        off until enrolled so first setup is not bricked.

        Bootstrap boundary, stated plain: the off state exists only
        while NO operator credential is active. Once any operator
        is enrolled, naming a subject with no active credential
        refuses -- the caller does not get to choose an arbitrary
        subject and skip, or imply, authentication."""
        if not policy_enabled:
            return {"verdict": "PASS_WITH_BOUNDARIES",
                    "detail": "step-up policy disabled by deployment"}
        if not self.has_active(subject):
            if self.any_active():
                raise StepUpError(
                    f"no active authenticator for {subject!r} while "
                    "other operators are enrolled; step-up subject "
                    "must be an enrolled operator, refusing "
                    "caller-chosen subject")
            return {"verdict": "PASS_WITH_BOUNDARIES",
                    "detail": "no authenticator enrolled for "
                              f"{subject!r}; step-up not yet required "
                              "(enroll one to turn it on)"}
        return self.consume_token(
            token, purpose=purpose, subject=subject,
            action_hash=action_hash, generation=generation)

    # -- verify -----------------------------------------------------------
    def verify_totp(self, *, subject, code, purpose, action_hash=None,
                    generation: int = 0) -> dict:
        subject = _require_text(subject, "subject")
        purpose = _require_purpose(purpose)
        code = _normalize_code(code)
        record = self._credential(subject)
        if record["method"] != "totp":
            raise StepUpError("credential is not a TOTP authenticator")
        self._check_lockout(record)
        matched = self._match_totp(record, code)
        if matched is None:
            locked = self._record_failure(subject, record)
            raise StepUpError(
                "authenticator code does not match"
                + ("; locked after repeated failures" if locked else ""))
        if matched <= record.get("last_timestep", -1):
            self._record_failure(subject, record)
            raise StepUpError(
                "authenticator code already used (replay refused)")
        minted, token_payload = self._token_entry(
            subject=subject, purpose=purpose, method="totp",
            action_hash=action_hash, generation=generation)
        self._append_batch([
            ("verify_ok", {"subject": subject, "timestep": matched,
                           "purpose": purpose}),
            ("token_mint", token_payload)])
        minted["evidence"] = self._evidence(subject, purpose, "totp")
        minted["verdict"] = "PASS"
        return minted

    def verify_recovery(self, *, subject, code, purpose,
                        action_hash=None, generation: int = 0) -> dict:
        subject = _require_text(subject, "subject")
        purpose = _require_purpose(purpose)
        if not isinstance(code, str) or not code.strip():
            raise StepUpError("recovery code malformed")
        record = self._credential(subject)
        if record["method"] != "totp":
            raise StepUpError("recovery codes belong to TOTP enrollment")
        digest = hashlib.sha256(
            code.replace("-", "").replace(" ", "").upper()
            .encode()).hexdigest()
        matched = None
        for stored in record.get("recovery_hashes") or []:
            if hmac.compare_digest(stored, digest):
                matched = stored
        if matched is None:
            self._record_failure(subject, record)
            raise StepUpError("recovery code does not match")
        minted, token_payload = self._token_entry(
            subject=subject, purpose=purpose, method="recovery-code",
            action_hash=action_hash, generation=generation)
        self._append_batch([
            ("recovery_used", {"subject": subject,
                               "recovery_hash": matched,
                               "purpose": purpose}),
            ("token_mint", token_payload)])
        minted["evidence"] = self._evidence(
            subject, purpose, "recovery-code")
        minted["verdict"] = "PASS_WITH_BOUNDARIES"
        minted["detail"] = ("Recovery code consumed (single-use). "
                            "Re-enroll an authenticator soon.")
        return minted

    def _evidence(self, subject, purpose, method) -> dict:
        return {"schema": "pulpo.stepup-evidence.v1",
                "subject": subject, "purpose": purpose,
                "method_class": method, "verdict": "PASS",
                "at": self._now(),
                "boundary": "step-up only; no exact-act binding from "
                            "authenticator code; necessary-not-"
                            "sufficient"}

    # -- IdP MFA ------------------------------------------------------------
    def verify_idp(self, *, subject, id_token, purpose, nonce=None,
                   action_hash=None, generation: int = 0,
                   jwks=None) -> dict:
        subject = _require_text(subject, "subject")
        purpose = _require_purpose(purpose)
        record = self._credential(subject)
        if record["method"] != "idp-mfa":
            raise StepUpError("credential is not an IdP MFA identity")
        claims = verify_idp_id_token(
            id_token, issuer=record["issuer"],
            audience=record["audience"],
            jwks=jwks if jwks is not None else record.get("jwks"),
            provider=record["provider"],
            accepted_acr=tuple(record.get("accepted_acr") or ()),
            nonce=nonce, now=self._now(),
            max_auth_age_seconds=record.get(
                "max_auth_age_seconds", 300))
        if claims.get("sub") != record.get("expected_subject"):
            raise StepUpError(
                "IdP subject does not match enrolled identity; "
                "step-up not satisfied")
        minted, token_payload = self._token_entry(
            subject=subject, purpose=purpose, method="idp-mfa",
            action_hash=action_hash, generation=generation)
        self._append_batch([
            ("verify_ok", {"subject": subject, "timestep": -1,
                           "purpose": purpose}),
            ("token_mint", token_payload)])
        minted["evidence"] = self._evidence(subject, purpose, "idp-mfa")
        minted["verdict"] = "PASS"
        return minted

    # -- reading ------------------------------------------------------------
    def reading(self) -> dict:
        try:
            self._fresh()
        except StepUpError as exc:
            return {"verdict": exc.verdict, "store_health": exc.verdict,
                    "detail": exc.reason, "credentials": {},
                    "gap_note": GAP_NOTE}
        credentials = {}
        for subject, record in sorted(self._credentials.items()):
            credentials[subject] = {
                "subject": subject, "method": record["method"],
                "status": record["status"],
                "provider": record.get("provider"),
                "issuer": record.get("issuer"),
                "locked": bool((record.get("locked_until") or 0)
                               > self._now()),
                "recovery_codes_remaining": len(
                    record.get("recovery_hashes") or []),
                "last_stepup_at": record.get("last_stepup_at"),
                "last_purpose": record.get("last_purpose"),
                "boundaries": [
                    "step-up only; never authority alone",
                    "TOTP: shared secret, 30s window, no exact-act "
                    "binding, phishable"
                    if record["method"] == "totp" else
                    "IdP MFA verified at seam; Pulpo holds no secret",
                ],
            }
        return {"verdict": "PASS", "store_health": "PASS",
                "credentials": credentials,
                "entry_count": len(self._entries),
                "gap_note": GAP_NOTE}

    @classmethod
    def inspect(cls, directory) -> dict:
        return cls(directory).reading()


def default_stepup_directory() -> Path:
    env = os.environ.get("PULPO_STEPUP_STORE")
    if env:
        return Path(env)
    config = Path(os.environ.get(
        "XDG_CONFIG_HOME", Path.home() / ".config"))
    return config / "pulpo" / "authenticator-stepup"


# ------------------------------------------------------------------ IdP JWT
def _jwk_public_key(jwk: dict):
    try:
        from cryptography.hazmat.primitives.asymmetric import ec, rsa
    except ImportError as exc:
        raise _unknown(
            "cryptography extra unavailable: cannot verify IdP "
            "token; UNKNOWN") from exc
    kty = jwk.get("kty")
    try:
        if kty == "RSA":
            n = int.from_bytes(_b64u_decode(jwk["n"]), "big")
            e = int.from_bytes(_b64u_decode(jwk["e"]), "big")
            if n.bit_length() < 2048:
                raise StepUpError("IdP RSA key too weak (<2048)")
            return rsa.RSAPublicNumbers(e, n).public_key()
        if kty == "EC":
            if jwk.get("crv") != "P-256":
                raise StepUpError("IdP EC curve must be P-256 for ES256")
            x = int.from_bytes(_b64u_decode(jwk["x"]), "big")
            y = int.from_bytes(_b64u_decode(jwk["y"]), "big")
            return ec.EllipticCurvePublicNumbers(
                x, y, ec.SECP256R1()).public_key()
    except StepUpError:
        raise
    except Exception as exc:
        raise _unknown(f"pinned JWKS key malformed: {exc}") from exc
    raise _unknown(f"pinned JWKS key type unsupported: {kty!r}")


def verify_idp_id_token(id_token, *, issuer, audience, jwks,
                        provider="generic", accepted_acr=(),
                        nonce=None, now=None,
                        max_auth_age_seconds: int = 300) -> dict:
    """Verify an OIDC ID token against deployment-pinned JWKS.

    No network fetch: JWKS is supplied/pinned data. Missing MFA
    evidence = step-up NOT satisfied (FAIL). Unknown kid or missing
    JWKS = UNKNOWN. Returns claims on success.
    """
    if provider not in IDP_PROFILES:
        raise StepUpError(f"IdP provider profile invalid: {provider}")
    if not isinstance(id_token, str) or id_token.count(".") != 2:
        raise StepUpError("IdP ID token malformed")
    if not isinstance(jwks, dict) or not isinstance(
            jwks.get("keys"), list) or not jwks["keys"]:
        raise _unknown(
            "no pinned JWKS supplied: cannot verify IdP token; "
            "UNKNOWN, never a pass")
    header_b64, payload_b64, signature_b64 = id_token.split(".")
    try:
        header = json.loads(_b64u_decode(header_b64))
        claims = json.loads(_b64u_decode(payload_b64))
        signature = _b64u_decode(signature_b64)
    except StepUpError:
        raise
    except Exception as exc:
        raise StepUpError("IdP ID token malformed") from exc
    if not isinstance(header, dict) or not isinstance(claims, dict):
        raise StepUpError("IdP ID token malformed")
    alg = header.get("alg")
    if alg not in ("RS256", "ES256"):
        raise StepUpError(f"IdP token algorithm refused: {alg!r}")
    kid = header.get("kid")
    jwk = next((k for k in jwks["keys"]
                if isinstance(k, dict) and k.get("kid") == kid), None)
    if jwk is None:
        raise _unknown(
            "IdP token kid not in pinned JWKS; UNKNOWN, refusing")
    key = _jwk_public_key(jwk)
    signed = f"{header_b64}.{payload_b64}".encode()
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec, padding
        from cryptography.hazmat.primitives.asymmetric.utils import (
            encode_dss_signature)
    except ImportError as exc:
        raise _unknown(
            "cryptography extra unavailable: cannot verify IdP "
            "token; UNKNOWN") from exc
    try:
        if alg == "RS256":
            key.verify(signature, signed, padding.PKCS1v15(),
                       hashes.SHA256())
        else:
            if len(signature) != 64:
                raise StepUpError("ES256 signature malformed")
            r = int.from_bytes(signature[:32], "big")
            s = int.from_bytes(signature[32:], "big")
            key.verify(encode_dss_signature(r, s), signed,
                       ec.ECDSA(hashes.SHA256()))
    except StepUpError:
        raise
    except InvalidSignature as exc:
        raise StepUpError(
            "IdP token signature invalid; step-up not satisfied") from exc
    except Exception as exc:
        raise _unknown(f"IdP token verification unavailable: {exc}") from exc

    at = time.time() if now is None else float(now)
    if claims.get("iss") != issuer:
        raise StepUpError("IdP issuer mismatch; step-up not satisfied")
    aud = claims.get("aud")
    audiences = aud if isinstance(aud, list) else [aud]
    if audience not in audiences:
        raise StepUpError("IdP audience mismatch; step-up not satisfied")
    exp = claims.get("exp")
    if not isinstance(exp, (int, float)) or exp <= at:
        raise StepUpError("IdP token expired; step-up not satisfied")
    iat = claims.get("iat")
    if isinstance(iat, (int, float)) and iat > at + 300:
        raise StepUpError("IdP token issued in the future; refused")
    if nonce is not None and claims.get("nonce") != nonce:
        raise StepUpError("IdP nonce mismatch; step-up not satisfied")
    auth_time = claims.get("auth_time")
    if not isinstance(auth_time, (int, float)):
        raise StepUpError(
            "IdP token has no auth_time: fresh MFA cannot be "
            "proven; step-up not satisfied")
    if at - auth_time > max_auth_age_seconds or auth_time > at + 300:
        raise StepUpError(
            "IdP authentication too old for step-up; authenticate "
            "again with MFA")
    profile = IDP_PROFILES[provider]
    amr = claims.get("amr") or []
    if isinstance(amr, str):
        amr = [amr]
    acr = claims.get("acr")
    accepted = set(accepted_acr) | set(profile["acr_mfa"])
    mfa_evidence = bool(set(amr) & set(profile["amr_mfa"])) \
        or (acr is not None and acr in accepted)
    if not mfa_evidence:
        raise StepUpError(
            "IdP token carries no MFA evidence (amr/acr); step-up "
            "NOT satisfied — password-only authentication does not "
            "count")
    if not claims.get("sub"):
        raise StepUpError("IdP token has no subject")
    return claims
