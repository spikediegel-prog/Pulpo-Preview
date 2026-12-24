"""Signer adapters: integrate popular key options, custody is customer's.

Library surface: the kernel/service signer lane (#254) can adopt this
registry behind a feature flag that defaults off; nothing enables it
by default and no CLI/Control Center enrollment surface exists yet.
Mike's direction 2026-12-16: "we can integrate that into pulpo
instead of asking who owns the key" -- Pulpo won't care as long as
it has a valid key. 2026-12-17: adopt the enterprise certificate
stack the same way (X.509/RSA/ECDSA below).

Pulpo verifies exactly four things, whoever holds the key:
  1. signature valid for the exact canonical act payload;
  2. act inside the signed bounds (verbs, target prefixes, amount cap);
  3. not expired (and not before its validity window);
  4. generation current -- a revocation generation bump kills every
     act signed under an older generation, no grandfathering.

Custody is the customer's choice, integrated as adapters:
  - local Ed25519 sealed key reference (locator + pinned public key;
    signing stays in the caller's sealed store, verify-only here);
  - WebAuthn / passkey enrollment + assertion verification
    (ES256/EdDSA/RS256; attestation fmt none/packed; sign-counter
    clone detection; backup-eligibility policy). The UV flag proves
    biometric-or-PIN user verification on the device and does not
    identify which -- no reading here claims a biometric was used,
    the template never leaves the device, and UV is an unlock for
    the credential, never authority by itself;
  - hardware key via PKCS#11 API shape (tap-to-sign);
  - cloud KMS real API shapes: AWS KMS Sign/Verify, Azure Key Vault
    CryptographyClient, GCP KMS AsymmetricSign/Verify -- SDK imports
    optional/lazy, clients injected, caller's credential chain;
  - workload-identity interface (cloud IAM / OIDC token verifier);
  - X.509 certificate (RSA/ECDSA leaf under the customer's pinned CA:
    chain, identity, key-usage/EKU, and CRL/OCSP-callback revocation
    verified here; the certificate is identity/bounds input, never
    authority by itself -- the four checks and permit gate decide).

No raw-key copying API exists in this module, by construction and by
test: no function accepts, returns, derives, or exports private key
material. No agent holds keys: adapters verify only; signing clients
are caller-owned interfaces outside the agent boundary.

Fail discipline: invalid signature / out-of-bounds / expired /
revoked generation read REFUSED. Unknown signer, adapter unavailable,
future generation, or malformed act read UNKNOWN -- never a guess,
never a grant. Every verdict carries an evidence record shape for
the canonical chain to project (this library appends nothing).

Gaps, stated in every reading: the signer lane is flag-off by
default (#254 wiring; deployment supplies registry + signed acts);
provider adapters speak real API shapes with mock-transport tests;
no live provider, CA, OCSP, or FIDO MDS network call has been made
from this library (no credentials configured in tests, none asked
for or stored; X.509 tests use an ephemeral in-memory test CA and
WebAuthn tests a synthetic authenticator only -- no live
authenticator ceremony has been run); attestation formats beyond
none/packed refuse explicitly; WebAuthn and X.509 crypto need the
cryptography extra; Beta verify latency is UNKNOWN; evidence
records are shapes, not canonical.
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass, field
from typing import Callable, Optional, Protocol

SCHEMA = "pulpo.signer-adapter.v0"
OK = "OK"
REFUSED = "REFUSED"
UNKNOWN = "UNKNOWN"

ADAPTER_KINDS = (
    "local_ed25519",
    "webauthn_passkey",
    "hardware_key",
    "cloud_kms",
    "workload_identity",
    "x509_certificate",
)
KMS_PROVIDERS = ("aws", "azure", "gcp")

GAP_NOTE = (
    "signer lane flag-off by default (#254 wiring, deployment-supplied "
    "registry); provider adapters real API shapes, mock/test-CA/"
    "synthetic-authenticator tested, no live provider/CA/OCSP/FIDO-MDS "
    "network call or live authenticator ceremony made; WebAuthn UV "
    "proves biometric-or-PIN unlock, not which; Beta latency UNKNOWN; "
    "evidence record is a shape, not canonical surface"
)


def _canonical(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def _hash(value) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


# --- Pure-Python Ed25519 (RFC 8032), verify + reference sign -----------
# Used when the optional `cryptography` extra is absent.
# Verification only -- this module never signs.

_Q = 2 ** 255 - 19
_L = 2 ** 252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _Q - 2, _Q)) % _Q
_I = pow(2, (_Q - 1) // 4, _Q)


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * pow(_D * y * y + 1, _Q - 2, _Q) % _Q
    x = pow(xx, (_Q + 3) // 8, _Q)
    if (x * x - xx) % _Q != 0:
        x = (x * _I) % _Q
    if x % 2 != 0:
        x = _Q - x
    return x


_BY = (4 * pow(5, _Q - 2, _Q)) % _Q
_BX = _xrecover(_BY)
_B = (_BX, _BY)


def _edwards(P, Q):
    x1, y1 = P
    x2, y2 = Q
    denom = pow(1 + _D * x1 * x2 * y1 * y2, _Q - 2, _Q)
    x3 = (x1 * y2 + x2 * y1) * denom % _Q
    denom2 = pow(1 - _D * x1 * x2 * y1 * y2, _Q - 2, _Q)
    y3 = (y1 * y2 + x1 * x2) * denom2 % _Q
    return x3, y3


def _scalarmult(P, e: int):
    if e == 0:
        return (0, 1)
    Q = _scalarmult(P, e // 2)
    Q = _edwards(Q, Q)
    if e & 1:
        Q = _edwards(Q, P)
    return Q


def _encode_point(P) -> bytes:
    x, y = P
    bits = [(y >> i) & 1 for i in range(255)] + [x & 1]
    return bytes(
        sum(bits[i * 8 + j] << j for j in range(8)) for i in range(32))


def _decode_point(s: bytes):
    if len(s) != 32:
        raise ValueError("point length")
    y = sum(((s[i // 8] >> (i % 8)) & 1) << i for i in range(255))
    sign = (s[31] >> 7) & 1
    if y >= _Q:
        raise ValueError("point out of range")
    x = _xrecover(y)
    if x & 1 != sign:
        x = _Q - x
    # On-curve check: -x^2 + y^2 = 1 + d x^2 y^2
    if (-x * x + y * y - 1 - _D * x * x * y * y) % _Q != 0:
        raise ValueError("point not on curve")
    return (x, y)


def _hint(m: bytes) -> int:
    h = hashlib.sha512(m).digest()
    return sum(2 ** i * ((h[i // 8] >> (i % 8)) & 1) for i in range(512))


def _ed25519_verify(public: bytes, msg: bytes, sig: bytes) -> bool:
    if len(public) != 32 or len(sig) != 64:
        return False
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PublicKey)
        Ed25519PublicKey.from_public_bytes(public).verify(sig, msg)
        return True
    except ImportError:
        pass
    except Exception:
        return False
    try:
        R = _decode_point(sig[:32])
        A = _decode_point(public)
        S = int.from_bytes(sig[32:], "little")
        if S >= _L:
            return False
        h = _hint(sig[:32] + public + msg) % _L
        return _scalarmult(_B, S) == _edwards(R, _scalarmult(A, h))
    except Exception:
        return False


# --- Bounds, act, verdict ----------------------------------------------


@dataclass(frozen=True)
class Bounds:
    """Signed bounds an act must sit inside. Narrow only, by shape."""

    verbs: tuple
    target_prefixes: tuple = ()
    max_amount: Optional[float] = None
    envelope_hash: str = ""

    def contains(self, act: dict) -> Optional[str]:
        """None if inside, else the refusal reason."""
        verb = act.get("verb")
        if verb not in self.verbs:
            return f"verb_out_of_bounds:{verb}"
        if self.target_prefixes:
            target = act.get("target", "")
            if not any(isinstance(target, str)
                       and target.startswith(p)
                       for p in self.target_prefixes):
                return f"target_out_of_bounds:{target}"
        if self.max_amount is not None:
            amount = act.get("amount")
            if not isinstance(amount, (int, float)) \
                    or isinstance(amount, bool) \
                    or amount < 0 or amount > self.max_amount:
                return f"amount_out_of_bounds:{amount}"
        return None

    @property
    def bounds_hash(self) -> str:
        return _hash({
            "verbs": sorted(self.verbs),
            "target_prefixes": sorted(self.target_prefixes),
            "max_amount": self.max_amount,
            "envelope_hash": self.envelope_hash,
        })


@dataclass(frozen=True)
class SignedAct:
    act: dict
    signer_id: str
    adapter_kind: str
    key_id: str
    bounds: Bounds
    issued_at_ns: int
    expires_at_ns: int
    generation: int
    signature: str  # lowercase hex

    def payload(self) -> bytes:
        return _canonical({
            "schema": SCHEMA,
            "act": self.act,
            "signer_id": self.signer_id,
            "adapter_kind": self.adapter_kind,
            "key_id": self.key_id,
            "bounds_hash": self.bounds.bounds_hash,
            "issued_at_ns": self.issued_at_ns,
            "expires_at_ns": self.expires_at_ns,
            "generation": self.generation,
        })

    @property
    def act_hash(self) -> str:
        return hashlib.sha256(self.payload()).hexdigest()


@dataclass(frozen=True)
class Verdict:
    status: str
    reason: str
    evidence: dict


# --- Adapter interface ---------------------------------------------------


class SignerAdapter(Protocol):
    kind: str
    key_id: str
    key_fingerprint: str

    def verify(self, payload: bytes, signature: str) -> Optional[bool]:
        """True valid, False invalid, None unavailable (-> UNKNOWN)."""


def _hex_sig(signature: str) -> Optional[bytes]:
    if not isinstance(signature, str) or len(signature) % 2 \
            or signature != signature.lower():
        return None
    try:
        return bytes.fromhex(signature)
    except ValueError:
        return None


class LocalEd25519Adapter:
    """Verification-only adapter for a pinned local Ed25519 public key."""

    kind = "local_ed25519"

    def __init__(self, *, key_id: str, public_key: bytes):
        if len(public_key) != 32:
            raise ValueError("Ed25519 public_key must be exactly 32 bytes")
        self.key_id = key_id
        self.key_fingerprint = hashlib.sha256(public_key).hexdigest()
        self._public_key = bytes(public_key)


    def verify(self, payload: bytes, signature: str) -> Optional[bool]:
        sig = _hex_sig(signature)
        if sig is None:
            return False
        return _ed25519_verify(self._public_key, payload, sig)


class SealedKeyReference:
    """Reference to a sealed local key: locator + pinned public key.

    The private key never enters Pulpo, this library, or any agent.
    Signing happens in the caller's sealed store / OS keychain behind
    an ExternalSigner client; Pulpo only verifies.
    """

    kind = "local_ed25519"

    def __init__(self, *, key_id: str, public_key: bytes,
                 sealed_locator: str):
        if len(public_key) != 32:
            raise ValueError("Ed25519 public_key must be exactly 32 bytes")
        self.key_id = key_id
        self.sealed_locator = sealed_locator
        self.__public = bytes(public_key)

    def adapter(self) -> LocalEd25519Adapter:
        return LocalEd25519Adapter(key_id=self.key_id,
                                   public_key=self.__public)


class ExternalSigner(Protocol):
    """Caller-owned signing client (sealed store, KMS, hardware).

    Interface only: implementations live outside the agent boundary.
    Pulpo sends the exact payload; it never sees key material.
    """

    def sign(self, payload: bytes) -> str:
        """Return lowercase-hex signature over exact payload."""


class CallbackAdapter:
    """Verifier-interface adapter (WebAuthn / hardware / KMS / workload).

    The platform ceremony or network call lives behind `verifier`,
    supplied by the caller's integration. Returning None means the
    platform is unavailable and the verdict reads UNKNOWN.
    """

    def __init__(self, *, kind: str, key_id: str, key_fingerprint: str,
                 verifier: Callable[[bytes, str], Optional[bool]],
                 context: Optional[dict] = None):
        if kind not in ADAPTER_KINDS \
                or kind in ("local_ed25519", "x509_certificate"):
            # Those two have real verify implementations; a callback
            # must not be able to impersonate them.
            raise ValueError(f"callback kind invalid: {kind}")
        self.kind = kind
        self.key_id = key_id
        self.key_fingerprint = key_fingerprint
        self.context = dict(context or {})
        self._verifier = verifier

    def verify(self, payload: bytes, signature: str) -> Optional[bool]:
        try:
            result = self._verifier(payload, signature)
        except Exception:
            return None
        return None if result is None else bool(result)


def webauthn_adapter(*, key_id: str, credential_id: str, rp_id: str,
                     origin: str, verifier) -> CallbackAdapter:
    """Passkey/WebAuthn verifier interface; ceremony is caller's."""
    return CallbackAdapter(
        kind="webauthn_passkey", key_id=key_id,
        key_fingerprint=hashlib.sha256(credential_id.encode()).hexdigest(),
        verifier=verifier,
        context={"credential_id": credential_id, "rp_id": rp_id,
                 "origin": origin})


def hardware_key_adapter(*, key_id: str, serial: str, verifier,
                         touch_required: bool = True) -> CallbackAdapter:
    """Hardware-key (tap-to-sign) verifier interface."""
    return CallbackAdapter(
        kind="hardware_key", key_id=key_id,
        key_fingerprint=hashlib.sha256(serial.encode()).hexdigest(),
        verifier=verifier,
        context={"serial": serial, "touch_required": touch_required})


def cloud_kms_adapter(*, provider: str, key_id: str, key_resource: str,
                      verifier) -> CallbackAdapter:
    """Cloud KMS verifier interface (AWS/Azure/GCP); network is caller's."""
    if provider not in KMS_PROVIDERS:
        raise ValueError(f"kms provider invalid: {provider}")
    return CallbackAdapter(
        kind="cloud_kms", key_id=key_id,
        key_fingerprint=hashlib.sha256(key_resource.encode()).hexdigest(),
        verifier=verifier,
        context={"provider": provider, "key_resource": key_resource})


def workload_identity_adapter(*, key_id: str, issuer: str, subject: str,
                              audience: str, verifier) -> CallbackAdapter:
    """Workload-identity (cloud IAM/OIDC) verifier interface."""
    return CallbackAdapter(
        kind="workload_identity", key_id=key_id,
        key_fingerprint=hashlib.sha256(
            f"{issuer}|{subject}".encode()).hexdigest(),
        verifier=verifier,
        context={"issuer": issuer, "subject": subject,
                 "audience": audience})


def mock_kms_adapter(*, provider: str, key_id: str, key_resource: str,
                     verifier) -> CallbackAdapter:
    """Labelled mock/reference KMS adapter. NOT a network client.

    Register with mock=True so evidence carries mock=true and it can
    never pass as a real KMS verification in a reading.
    """
    return cloud_kms_adapter(provider=provider, key_id=key_id,
                             key_resource=key_resource, verifier=verifier)


# --- Real provider API shapes (optional imports, injected clients) -----
# Mike 2026-12-16: "the infrastructure is there with the APIs so lets
# add them to pulpo". Each adapter below speaks the provider's real
# API shape. SDK imports are optional and lazy; clients are injected
# by the caller (their credential chain, their account) -- no
# credentials in code, tests use mock transports, and no live call
# happens unless the caller configured one. Sign methods are
# ExternalSigner clients living outside the agent boundary; Pulpo's
# registry only ever calls verify().


def _b64url_decode(text: str) -> bytes:
    import base64
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _b64url_encode(raw: bytes) -> str:
    import base64
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


# --- WebAuthn / passkey: biometric-or-PIN unlock, never authority -------
#
# Mike's direction 2026-12-17: adopt the enterprise identity stack --
# biometrics included -- the same way as certificates. Honest naming,
# non-negotiable: the WebAuthn user-verified (UV) flag proves user
# verification happened ON THE DEVICE (biometric or PIN); it does not
# identify which method, and this module never claims otherwise. The
# biometric template never leaves the device; Pulpo never sees
# biometric data. UV unlocks the credential; the four checks and the
# permit gate still decide authority.

_WEBAUTHN_ALG_BY_COSE = {-7: "es256", -8: "eddsa", -257: "rs256"}
_WEBAUTHN_COSE_BY_ALG = {v: k for k, v in _WEBAUTHN_ALG_BY_COSE.items()}
_CBOR_MAX_BYTES = 65536
_CBOR_MAX_DEPTH = 16
_CBOR_MAX_ITEMS = 1024


def _cbor_decode(data: bytes, offset: int = 0, _depth: int = 0):
    """Strict minimal CBOR decoder for attestation objects / COSE keys.

    Bounded input, depth, and item counts; indefinite lengths, floats,
    tags, duplicate map keys, and trailing garbage all refuse. No new
    dependency for one bounded format. Returns (value, next_offset).
    Raises ValueError on anything malformed.
    """
    if _depth > _CBOR_MAX_DEPTH:
        raise ValueError("cbor nesting too deep")
    if len(data) > _CBOR_MAX_BYTES:
        raise ValueError("cbor input too large")
    if offset >= len(data):
        raise ValueError("cbor truncated")
    initial = data[offset]
    offset += 1
    major, info = initial >> 5, initial & 0x1F
    if info < 24:
        arg = info
    elif info == 24:
        if offset >= len(data):
            raise ValueError("cbor truncated")
        arg = data[offset]
        offset += 1
        if arg < 24:
            raise ValueError("cbor non-canonical integer")
    elif info in (25, 26, 27):
        width = {25: 2, 26: 4, 27: 8}[info]
        if major == 7:
            raise ValueError("cbor floats not accepted")
        if offset + width > len(data):
            raise ValueError("cbor truncated")
        arg = int.from_bytes(data[offset:offset + width], "big")
        offset += width
        if arg < {2: 256, 4: 65536, 8: 2 ** 32}[width]:
            raise ValueError("cbor non-canonical integer")
    else:
        raise ValueError("cbor indefinite/reserved length refused")
    if major == 0:
        return arg, offset
    if major == 1:
        return -1 - arg, offset
    if major in (2, 3):
        if arg > _CBOR_MAX_BYTES or offset + arg > len(data):
            raise ValueError("cbor string truncated")
        raw = data[offset:offset + arg]
        offset += arg
        if major == 2:
            return raw, offset
        try:
            return raw.decode("utf-8"), offset
        except UnicodeDecodeError:
            raise ValueError("cbor text not utf-8")
    if major == 4:
        if arg > _CBOR_MAX_ITEMS:
            raise ValueError("cbor array too large")
        items = []
        for _ in range(arg):
            value, offset = _cbor_decode(data, offset, _depth + 1)
            items.append(value)
        return items, offset
    if major == 5:
        if arg > _CBOR_MAX_ITEMS:
            raise ValueError("cbor map too large")
        out = {}
        for _ in range(arg):
            key, offset = _cbor_decode(data, offset, _depth + 1)
            if not isinstance(key, (int, str)):
                raise ValueError("cbor map key type refused")
            if key in out:
                raise ValueError("cbor duplicate map key")
            value, offset = _cbor_decode(data, offset, _depth + 1)
            out[key] = value
        return out, offset
    if major == 7:
        if info == 20:
            return False, offset
        if info == 21:
            return True, offset
        if info == 22:
            return None, offset
        raise ValueError("cbor simple value refused")
    raise ValueError("cbor tag refused")


def _cbor_decode_exact(data: bytes):
    value, offset = _cbor_decode(data)
    if offset != len(data):
        raise ValueError("cbor trailing bytes")
    return value


@dataclass(frozen=True)
class _AuthenticatorData:
    rp_id_hash: bytes
    flags: int
    sign_count: int
    aaguid: Optional[bytes] = None
    credential_id: Optional[bytes] = None
    cose_key: Optional[dict] = None

    @property
    def user_present(self) -> bool:
        return bool(self.flags & 0x01)

    @property
    def user_verified(self) -> bool:
        return bool(self.flags & 0x04)

    @property
    def backup_eligible(self) -> bool:
        return bool(self.flags & 0x08)

    @property
    def backup_state(self) -> bool:
        return bool(self.flags & 0x10)


def _parse_authenticator_data(raw: bytes) -> _AuthenticatorData:
    """Strict authenticator-data parser (enrollment + assertion)."""
    if not isinstance(raw, (bytes, bytearray)) or len(raw) < 37:
        raise ValueError("authenticator data truncated")
    raw = bytes(raw)
    flags = raw[32]
    if flags & 0x22:  # reserved bits must be zero
        raise ValueError("authenticator data reserved flag set")
    sign_count = int.from_bytes(raw[33:37], "big")
    offset = 37
    aaguid = credential_id = cose_key = None
    if flags & 0x40:  # AT: attested credential data
        if len(raw) < offset + 18:
            raise ValueError("attested credential data truncated")
        aaguid = raw[offset:offset + 16]
        cred_len = int.from_bytes(raw[offset + 16:offset + 18], "big")
        offset += 18
        if cred_len == 0 or cred_len > 1023 \
                or len(raw) < offset + cred_len:
            raise ValueError("credential id length invalid")
        credential_id = raw[offset:offset + cred_len]
        offset += cred_len
        cose_key, offset = _cbor_decode(raw, offset)
        if not isinstance(cose_key, dict):
            raise ValueError("cose key not a map")
    if flags & 0x80:  # ED: extensions, must parse and consume the rest
        _extensions, offset = _cbor_decode(raw, offset)
    if offset != len(raw):
        raise ValueError("authenticator data trailing bytes")
    parsed = _AuthenticatorData(
        rp_id_hash=raw[:32], flags=flags, sign_count=sign_count,
        aaguid=aaguid, credential_id=credential_id, cose_key=cose_key)
    if parsed.backup_state and not parsed.backup_eligible:
        raise ValueError("backup state without backup eligibility")
    return parsed


def _der_length(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _der_tlv(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + _der_length(len(body)) + body


def _der_integer(value: int) -> bytes:
    raw = value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return _der_tlv(0x02, raw)


def _cose_key_to_pinned(cose: dict):
    """COSE public key -> (algorithm, pinned public key bytes).

    ES256/RS256 produce DER SubjectPublicKeyInfo; EdDSA keeps the raw
    32-byte form the existing adapter expects. RSA < 2048 refuses.
    """
    if not isinstance(cose, dict):
        raise ValueError("cose key not a map")
    kty, alg = cose.get(1), cose.get(3)
    if alg not in _WEBAUTHN_ALG_BY_COSE:
        raise ValueError(f"webauthn cose algorithm unsupported: {alg}")
    algorithm = _WEBAUTHN_ALG_BY_COSE[alg]
    if algorithm == "es256":
        if kty != 2 or cose.get(-1) != 1:
            raise ValueError("es256 cose key must be EC2 P-256")
        x, y = cose.get(-2), cose.get(-3)
        if not (isinstance(x, bytes) and len(x) == 32
                and isinstance(y, bytes) and len(y) == 32):
            raise ValueError("es256 cose coordinates invalid")
        # SPKI: id-ecPublicKey + prime256v1, uncompressed point.
        prefix = bytes.fromhex(
            "3059301306072a8648ce3d020106082a8648ce3d030107034200")
        return algorithm, prefix + b"\x04" + x + y
    if algorithm == "eddsa":
        if kty != 1 or cose.get(-1) != 6:
            raise ValueError("eddsa cose key must be OKP Ed25519")
        x = cose.get(-2)
        if not (isinstance(x, bytes) and len(x) == 32):
            raise ValueError("eddsa cose key invalid")
        return algorithm, x
    # rs256
    if kty != 3:
        raise ValueError("rs256 cose key must be RSA")
    n_raw, e_raw = cose.get(-1), cose.get(-2)
    if not (isinstance(n_raw, bytes) and isinstance(e_raw, bytes)
            and n_raw and e_raw):
        raise ValueError("rs256 cose key invalid")
    modulus = int.from_bytes(n_raw, "big")
    exponent = int.from_bytes(e_raw, "big")
    if modulus.bit_length() < 2048:
        raise ValueError("rs256 modulus below 2048 bits refused")
    if exponent < 3 or exponent % 2 == 0:
        raise ValueError("rs256 exponent invalid")
    rsa_public = _der_tlv(0x30, _der_integer(modulus)
                          + _der_integer(exponent))
    alg_id = _der_tlv(0x30, bytes.fromhex("06092a864886f70d010101")
                      + b"\x05\x00")
    spki = _der_tlv(0x30, alg_id + _der_tlv(0x03, b"\x00" + rsa_public))
    return algorithm, spki


def _webauthn_crypto_verify(algorithm: str, public_key: bytes,
                            signed: bytes, signature: bytes):
    """True/False, or None when the cryptography extra is absent."""
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec, padding
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PublicKey)
        from cryptography.hazmat.primitives.serialization import (
            load_der_public_key)
    except ImportError:
        return None
    try:
        if algorithm == "eddsa":
            Ed25519PublicKey.from_public_bytes(
                public_key).verify(signature, signed)
        elif algorithm == "es256":
            load_der_public_key(public_key).verify(
                signature, signed, ec.ECDSA(hashes.SHA256()))
        elif algorithm == "rs256":
            load_der_public_key(public_key).verify(
                signature, signed, padding.PKCS1v15(), hashes.SHA256())
        else:
            return False
    except InvalidSignature:
        return False
    except Exception:
        return None
    return True


@dataclass(frozen=True)
class WebAuthnPolicy:
    """Enrollment + assertion policy for a WebAuthn credential.

    require_user_verified: UV flag required (biometric-or-PIN unlock
    on the device; method not identified). require_device_bound:
    backup-eligible (synced) credentials refused. allow_synced_passkey:
    synced credentials accepted explicitly, boundary stated in every
    reading. Default refuses synced credentials -- adoption of a
    synced passkey is an explicit operator choice, never silent.
    """

    require_user_verified: bool = True
    require_device_bound: bool = False
    allow_synced_passkey: bool = False
    require_attestation: bool = False
    aaguid_allowlist: tuple = ()
    attestation_roots: tuple = ()  # PEM/DER bytes, pinned by operator

    def __post_init__(self):
        if self.require_device_bound and self.allow_synced_passkey:
            raise ValueError(
                "webauthn policy contradictory: device-bound and "
                "synced-passkey both set")
        normalized = []
        for entry in self.aaguid_allowlist:
            text = str(entry).replace("-", "").lower()
            if len(text) != 32 or any(
                    c not in "0123456789abcdef" for c in text):
                raise ValueError(f"aaguid allowlist entry invalid: {entry}")
            normalized.append(text)
        object.__setattr__(self, "aaguid_allowlist", tuple(normalized))


def _check_backup_policy(backup_eligible: bool, backup_state: bool,
                         policy: WebAuthnPolicy) -> Optional[str]:
    """None if inside policy, else refusal reason."""
    if backup_state and not backup_eligible:
        return "backup_state_without_eligibility"
    if backup_eligible and policy.require_device_bound:
        return "synced_credential_refused_device_bound_required"
    if backup_eligible and not policy.allow_synced_passkey:
        return "synced_credential_not_explicitly_allowed"
    return None


@dataclass(frozen=True)
class EnrolledWebAuthnCredential:
    """Pinned enrollment record. Public material only, never authority."""

    credential_id: str          # base64url
    public_key: bytes           # DER SPKI (ES256/RS256) or raw Ed25519
    algorithm: str              # es256 | eddsa | rs256
    aaguid: str                 # hex
    sign_count: int
    backup_eligible: bool
    backup_state: bool
    user_present: bool
    user_verified: bool
    attestation_format: str
    attestation_verified: bool
    attestation_boundary: Optional[str]
    rp_id: str
    origin: str

    @property
    def credential_fingerprint(self) -> str:
        return hashlib.sha256(self.credential_id.encode()).hexdigest()

    def reading(self) -> dict:
        return {
            "kind": "webauthn_passkey",
            "credential_fingerprint": self.credential_fingerprint,
            "algorithm": self.algorithm,
            "aaguid": self.aaguid,
            "sign_count_at_enrollment": self.sign_count,
            "backup_eligible": self.backup_eligible,
            "backup_state": self.backup_state,
            "synced_passkey_boundary": (
                "backup-eligible (synced) credential: private key may "
                "sync across the user's devices; device-bound proof "
                "does not hold" if self.backup_eligible else None),
            "user_present_at_enrollment": self.user_present,
            "user_verified_at_enrollment": self.user_verified,
            "user_verification_method":
                "not_identified_by_webauthn_uv_flag",
            "biometric_claim": "none: UV proves biometric-or-PIN "
                               "unlock on device, not which",
            "attestation_format": self.attestation_format,
            "attestation_verified": self.attestation_verified,
            "attestation_boundary": self.attestation_boundary,
            "gap_note": GAP_NOTE,
        }

    def adapter(self, *, key_id: str, policy: Optional[WebAuthnPolicy] = None,
                counter_read=None, counter_record=None,
                expected_user_handle: Optional[str] = None,
                signature_verifier=None) -> "WebAuthnAdapter":
        return WebAuthnAdapter(
            key_id=key_id, credential_id=self.credential_id,
            rp_id=self.rp_id, origin=self.origin,
            public_key=self.public_key, algorithm=self.algorithm,
            policy=policy, aaguid=self.aaguid,
            initial_sign_count=self.sign_count,
            enrolled_backup_eligible=self.backup_eligible,
            enrolled_backup_state=self.backup_state,
            attestation_format=self.attestation_format,
            attestation_verified=self.attestation_verified,
            counter_read=counter_read, counter_record=counter_record,
            expected_user_handle=expected_user_handle,
            signature_verifier=signature_verifier)


def _webauthn_bytes(value, what: str) -> bytes:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    if isinstance(value, str):
        try:
            return _b64url_decode(value)
        except Exception:
            raise ValueError(f"webauthn {what} not base64url")
    raise ValueError(f"webauthn {what} type invalid")


def _check_client_data(raw: bytes, *, expected_type: str,
                       expected_challenge_b64: str, origin: str) -> dict:
    try:
        client_data = json.loads(raw.decode("utf-8"))
    except Exception:
        raise ValueError("webauthn client data malformed")
    if not isinstance(client_data, dict):
        raise ValueError("webauthn client data malformed")
    if client_data.get("type") != expected_type:
        raise ValueError("webauthn client data type mismatch")
    if client_data.get("challenge") != expected_challenge_b64:
        raise ValueError("webauthn challenge mismatch")
    if client_data.get("origin") != origin:
        raise ValueError("webauthn origin mismatch")
    if client_data.get("crossOrigin") is True:
        raise ValueError("webauthn cross-origin ceremony refused")
    if client_data.get("crossOrigin") not in (False, None):
        raise ValueError("webauthn crossOrigin malformed")
    return client_data


def _verify_packed_x5c_chain(x5c: list, roots: tuple, clock) -> None:
    """Verify packed-attestation x5c chain to a pinned root. No network.

    Raises ValueError on any failure. FIDO MDS is never fetched; the
    operator pins roots or the chain reads unverified.
    """
    try:
        from cryptography import x509
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric import ec, padding
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PublicKey)
        from cryptography.hazmat.primitives.asymmetric.rsa import (
            RSAPublicKey)
    except ImportError:
        raise ValueError(
            "cryptography extra required to verify attestation chain")
    import datetime

    def load(raw):
        raw = bytes(raw)
        try:
            return x509.load_der_x509_certificate(raw)
        except Exception:
            return x509.load_pem_x509_certificate(raw)

    try:
        chain = [load(c) for c in x5c]
        pinned = [load(r) for r in roots]
    except Exception:
        raise ValueError("attestation certificate malformed")
    if not chain or not pinned:
        raise ValueError("attestation chain empty")
    now = clock() if clock is not None else datetime.datetime.now(
        datetime.timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=datetime.timezone.utc)
    for cert in chain:
        if not (cert.not_valid_before_utc <= now
                < cert.not_valid_after_utc):
            raise ValueError("attestation certificate outside validity")

    def signed_by(cert, issuer) -> bool:
        pub = issuer.public_key()
        try:
            if isinstance(pub, RSAPublicKey):
                pub.verify(cert.signature, cert.tbs_certificate_bytes,
                           padding.PKCS1v15(), cert.signature_hash_algorithm)
            elif isinstance(pub, Ed25519PublicKey):
                pub.verify(cert.signature, cert.tbs_certificate_bytes)
            else:
                pub.verify(cert.signature, cert.tbs_certificate_bytes,
                           ec.ECDSA(cert.signature_hash_algorithm))
        except InvalidSignature:
            return False
        except Exception:
            return False
        return True

    def is_ca(cert) -> bool:
        try:
            return cert.extensions.get_extension_for_class(
                x509.BasicConstraints).value.ca
        except Exception:
            return False

    # Leaf attestation cert must not itself be a CA.
    if is_ca(chain[0]):
        raise ValueError("attestation leaf must not be a CA")
    for child, issuer in zip(chain, chain[1:]):
        if child.issuer != issuer.subject or not is_ca(issuer) \
                or not signed_by(child, issuer):
            raise ValueError("attestation chain broken")
    top = chain[-1]
    for root in pinned:
        if top.fingerprint(root.signature_hash_algorithm) == \
                root.fingerprint(root.signature_hash_algorithm) \
                and top.issuer == top.subject and signed_by(top, top):
            return
        if top.issuer == root.subject and is_ca(root) \
                and signed_by(top, root):
            return
    raise ValueError("attestation chain does not reach a pinned root")


def enroll_webauthn_credential(*, attestation_object, client_data_json,
                               expected_challenge, rp_id: str, origin: str,
                               policy: Optional[WebAuthnPolicy] = None,
                               clock=None) -> EnrolledWebAuthnCredential:
    """Verify a registration ceremony and pin the credential.

    attestation_object / client_data_json: raw bytes or base64url.
    expected_challenge: raw bytes or base64url string, caller-supplied.
    Formats: "none" (attestation_verified=False boundary) and "packed"
    (self-attestation signature, or x5c with optional pinned-root
    chain). Every other format refuses explicitly. No network, no
    FIDO MDS fetch. Raises ValueError on any refusal -- enrollment
    fails closed, nothing is pinned on failure.
    """
    policy = policy or WebAuthnPolicy()
    att_raw = _webauthn_bytes(attestation_object, "attestation object")
    client_raw = _webauthn_bytes(client_data_json, "client data")
    if isinstance(expected_challenge, (bytes, bytearray)):
        challenge_b64 = _b64url_encode(bytes(expected_challenge))
    else:
        challenge_b64 = str(expected_challenge)
    _check_client_data(client_raw, expected_type="webauthn.create",
                       expected_challenge_b64=challenge_b64, origin=origin)
    attestation = _cbor_decode_exact(att_raw)
    if not isinstance(attestation, dict):
        raise ValueError("webauthn attestation object malformed")
    fmt = attestation.get("fmt")
    auth_raw = attestation.get("authData")
    att_stmt = attestation.get("attStmt")
    if not isinstance(fmt, str) or not isinstance(auth_raw, bytes) \
            or not isinstance(att_stmt, dict):
        raise ValueError("webauthn attestation object malformed")
    auth = _parse_authenticator_data(auth_raw)
    if auth.rp_id_hash != hashlib.sha256(rp_id.encode()).digest():
        raise ValueError("webauthn rp id hash mismatch")
    if not auth.user_present:
        raise ValueError("webauthn user presence required at enrollment")
    if policy.require_user_verified and not auth.user_verified:
        raise ValueError(
            "webauthn user verification required at enrollment "
            "(biometric-or-PIN unlock; method not identified)")
    if auth.credential_id is None or auth.cose_key is None \
            or auth.aaguid is None:
        raise ValueError("webauthn attested credential data missing")
    aaguid_hex = auth.aaguid.hex()
    if policy.aaguid_allowlist \
            and aaguid_hex not in policy.aaguid_allowlist:
        raise ValueError(f"webauthn aaguid not allowlisted: {aaguid_hex}")
    backup_refusal = _check_backup_policy(
        auth.backup_eligible, auth.backup_state, policy)
    if backup_refusal:
        raise ValueError(f"webauthn enrollment refused: {backup_refusal}")
    algorithm, public_key = _cose_key_to_pinned(auth.cose_key)
    signed = auth_raw + hashlib.sha256(client_raw).digest()

    attestation_verified = False
    attestation_boundary = None
    if fmt == "none":
        if att_stmt:
            raise ValueError("webauthn fmt=none with non-empty attStmt")
        if policy.require_attestation:
            raise ValueError(
                "webauthn attestation required by policy; fmt=none refused")
        attestation_boundary = (
            "fmt=none: no attestation; authenticator model and "
            "device-bound claims are unverified")
    elif fmt == "packed":
        sig = att_stmt.get("sig")
        alg = att_stmt.get("alg")
        if not isinstance(sig, bytes) or alg not in _WEBAUTHN_ALG_BY_COSE:
            raise ValueError("webauthn packed attStmt malformed")
        if "ecdaaKeyId" in att_stmt:
            raise ValueError("webauthn packed ECDAA unsupported")
        x5c = att_stmt.get("x5c")
        if x5c is None:
            if alg != _WEBAUTHN_COSE_BY_ALG[algorithm]:
                raise ValueError(
                    "webauthn packed self-attestation alg mismatch")
            result = _webauthn_crypto_verify(
                algorithm, public_key, signed, sig)
            if result is None:
                raise ValueError(
                    "cryptography extra required to verify attestation")
            if not result:
                raise ValueError(
                    "webauthn packed self-attestation signature invalid")
            attestation_verified = True
            attestation_boundary = (
                "packed self-attestation: key possession proven, "
                "authenticator model not attested")
        else:
            if not isinstance(x5c, list) or not x5c or not all(
                    isinstance(c, bytes) for c in x5c):
                raise ValueError("webauthn packed x5c malformed")
            try:
                from cryptography import x509
                from cryptography.hazmat.primitives.serialization import (
                    Encoding, PublicFormat)
                leaf = x509.load_der_x509_certificate(x5c[0])
                leaf_spki = leaf.public_key().public_bytes(
                    Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
            except ImportError:
                raise ValueError(
                    "cryptography extra required to verify attestation")
            except Exception:
                raise ValueError("webauthn packed x5c leaf malformed")
            # Ed25519 SPKI wraps the raw key; strip to raw for the
            # shared verifier when the attestation alg is EdDSA.
            verify_key = leaf_spki[-32:] if alg == -8 else leaf_spki
            result = _webauthn_crypto_verify(
                _WEBAUTHN_ALG_BY_COSE[alg], verify_key, signed, sig)
            if result is None:
                raise ValueError(
                    "cryptography extra required to verify attestation")
            if not result:
                raise ValueError(
                    "webauthn packed x5c attestation signature invalid")
            if policy.attestation_roots:
                _verify_packed_x5c_chain(
                    x5c, policy.attestation_roots, clock)
                attestation_verified = True
                attestation_boundary = (
                    "packed x5c chain verified to operator-pinned "
                    "root; no FIDO MDS lookup performed")
            else:
                if policy.require_attestation:
                    raise ValueError(
                        "webauthn attestation required by policy but no "
                        "pinned attestation roots supplied; x5c chain "
                        "cannot be verified")
                attestation_boundary = (
                    "packed x5c signature valid but chain unverified: "
                    "no pinned attestation roots; no FIDO MDS lookup")
    else:
        raise ValueError(
            f"webauthn attestation format unsupported: {fmt}")
    return EnrolledWebAuthnCredential(
        credential_id=_b64url_encode(auth.credential_id),
        public_key=public_key, algorithm=algorithm, aaguid=aaguid_hex,
        sign_count=auth.sign_count,
        backup_eligible=auth.backup_eligible,
        backup_state=auth.backup_state,
        user_present=auth.user_present, user_verified=auth.user_verified,
        attestation_format=fmt, attestation_verified=attestation_verified,
        attestation_boundary=attestation_boundary,
        rp_id=rp_id, origin=origin)


def webauthn_act_challenge(payload: bytes) -> str:
    """Challenge binding an assertion to the exact act payload."""
    return _b64url_encode(hashlib.sha256(payload).digest())


def webauthn_registration_options(*, rp_id: str, rp_name: str,
                                  user_handle: bytes, user_name: str,
                                  challenge: bytes,
                                  user_display_name: Optional[str] = None,
                                  attestation: str = "none",
                                  policy: Optional[WebAuthnPolicy] = None,
                                  timeout_ms: Optional[int] = None) -> dict:
    """Pure registration-options dict builder. No network.

    Caller supplies the enrollment challenge (>=16 bytes) and user
    handle (1..64 bytes, opaque, never a username/email by itself).
    userVerification is required whenever policy requires UV.
    """
    policy = policy or WebAuthnPolicy()
    if not isinstance(challenge, (bytes, bytearray)) \
            or len(challenge) < 16:
        raise ValueError("webauthn enrollment challenge must be >=16 bytes")
    if not isinstance(user_handle, (bytes, bytearray)) \
            or not 1 <= len(user_handle) <= 64:
        raise ValueError("webauthn user handle must be 1..64 bytes")
    if attestation not in ("none", "indirect", "direct", "enterprise"):
        raise ValueError(f"webauthn attestation conveyance invalid: "
                         f"{attestation}")
    options = {
        "challenge": _b64url_encode(bytes(challenge)),
        "rp": {"id": rp_id, "name": rp_name},
        "user": {
            "id": _b64url_encode(bytes(user_handle)),
            "name": user_name,
            "displayName": user_display_name or user_name,
        },
        "pubKeyCredParams": [
            {"type": "public-key", "alg": -7},    # ES256
            {"type": "public-key", "alg": -8},    # EdDSA
            {"type": "public-key", "alg": -257},  # RS256 (Windows Hello)
        ],
        "authenticatorSelection": {
            "userVerification":
                "required" if policy.require_user_verified else "preferred",
            "residentKey": "preferred",
        },
        "attestation": attestation,
        "extensions": {"credProps": True},
    }
    if timeout_ms is not None:
        options["timeout"] = int(timeout_ms)
    return options


def webauthn_authentication_options(*, rp_id: str, payload: bytes,
                                    credential_id,
                                    transports: Optional[tuple] = None,
                                    policy: Optional[WebAuthnPolicy] = None,
                                    timeout_ms: Optional[int] = None) -> dict:
    """Pure authentication-options dict, challenge bound to exact act."""
    policy = policy or WebAuthnPolicy()
    if isinstance(credential_id, (bytes, bytearray)):
        credential_id = _b64url_encode(bytes(credential_id))
    allow = {"type": "public-key", "id": str(credential_id)}
    if transports:
        allow["transports"] = list(transports)
    options = {
        "challenge": webauthn_act_challenge(payload),
        "rpId": rp_id,
        "allowCredentials": [allow],
        "userVerification":
            "required" if policy.require_user_verified else "preferred",
    }
    if timeout_ms is not None:
        options["timeout"] = int(timeout_ms)
    return options


class WebAuthnAdapter:
    """WebAuthn assertion verification: UV unlock, never authority.

    Signature field carries hex of a JSON envelope:
    {credential_id, authenticator_data, client_data_json, signature}
    (base64url values; optional user_handle). Checks: credential_id
    matches the pinned credential, type=webauthn.get, challenge ==
    b64url(sha256(payload)), origin pinned, crossOrigin false,
    rpIdHash == sha256(rp_id), user-present flag, user-verified flag
    when policy requires it, backup-eligibility/state inside policy,
    then signature over authenticator_data || sha256(client_data_json)
    with the pinned credential public key (ES256/RS256 DER SPKI or
    Ed25519 raw, via the optional cryptography extra; absent extra
    reads UNKNOWN, never a guess). Sign-counter clone detection runs
    when counter store callbacks are supplied; without them the gap
    is stated in reading(), never silent.

    The UV flag proves biometric-or-PIN user verification on the
    device. It does not identify the method, and no reading from
    this adapter claims a biometric was used.
    """

    kind = "webauthn_passkey"

    def __init__(self, *, key_id: str, credential_id: str, rp_id: str,
                 origin: str, public_key: bytes, algorithm: str = "es256",
                 require_user_verified: bool = True,
                 policy: Optional[WebAuthnPolicy] = None,
                 aaguid: Optional[str] = None,
                 initial_sign_count: Optional[int] = None,
                 enrolled_backup_eligible: Optional[bool] = None,
                 enrolled_backup_state: Optional[bool] = None,
                 attestation_format: Optional[str] = None,
                 attestation_verified: Optional[bool] = None,
                 counter_read=None, counter_record=None,
                 expected_user_handle: Optional[str] = None,
                 signature_verifier=None):
        if algorithm not in ("es256", "eddsa", "rs256"):
            raise ValueError(f"webauthn algorithm invalid: {algorithm}")
        if (counter_read is None) != (counter_record is None):
            raise ValueError(
                "webauthn counter store half-configured: supply both "
                "counter_read and counter_record or neither")
        if policy is None:
            policy = WebAuthnPolicy(
                require_user_verified=require_user_verified)
        self.key_id = key_id
        self.credential_id = credential_id
        self.rp_id = rp_id
        self.origin = origin
        self.algorithm = algorithm
        self.policy = policy
        self.require_user_verified = policy.require_user_verified
        self.aaguid = aaguid
        self.initial_sign_count = initial_sign_count
        self.enrolled_backup_eligible = enrolled_backup_eligible
        self.enrolled_backup_state = enrolled_backup_state
        self.attestation_format = attestation_format
        self.attestation_verified = attestation_verified
        self.expected_user_handle = expected_user_handle
        self.key_fingerprint = hashlib.sha256(
            credential_id.encode()).hexdigest()
        self._public_key = bytes(public_key)
        if algorithm == "eddsa" and len(self._public_key) != 32:
            raise ValueError("webauthn eddsa public key must be 32 bytes")
        self._signature_verifier = signature_verifier
        self._counter_read = counter_read
        self._counter_record = counter_record
        self._last_assertion: Optional[dict] = None
        if signature_verifier is None:
            self._validate_pinned_key()

    def _validate_pinned_key(self) -> None:
        """Refuse weak/mismatched pinned keys when crypto is present."""
        try:
            from cryptography.hazmat.primitives.asymmetric.ec import (
                EllipticCurvePublicKey, SECP256R1)
            from cryptography.hazmat.primitives.asymmetric.rsa import (
                RSAPublicKey)
            from cryptography.hazmat.primitives.serialization import (
                load_der_public_key)
        except ImportError:
            return  # verify reads UNKNOWN without the extra
        if self.algorithm == "eddsa":
            return
        try:
            key = load_der_public_key(self._public_key)
        except Exception:
            raise ValueError("webauthn pinned public key malformed")
        if self.algorithm == "es256":
            if not isinstance(key, EllipticCurvePublicKey) \
                    or not isinstance(key.curve, SECP256R1):
                raise ValueError("webauthn es256 key must be P-256")
        elif self.algorithm == "rs256":
            if not isinstance(key, RSAPublicKey) \
                    or key.key_size < 2048:
                raise ValueError(
                    "webauthn rs256 key must be RSA >= 2048 bits")

    def _crypto_verify(self, signed: bytes, signature: bytes):
        if self._signature_verifier is not None:
            return self._signature_verifier(
                self._public_key, signed, signature)
        return _webauthn_crypto_verify(
            self.algorithm, self._public_key, signed, signature)

    def reading(self) -> dict:
        return {
            "kind": self.kind,
            "key_id": self.key_id,
            "key_fingerprint": self.key_fingerprint,
            "credential_fingerprint": self.key_fingerprint,
            "algorithm": self.algorithm,
            "aaguid": self.aaguid,
            "rp_id": self.rp_id,
            "origin": self.origin,
            "require_user_verified": self.policy.require_user_verified,
            "require_device_bound": self.policy.require_device_bound,
            "allow_synced_passkey": self.policy.allow_synced_passkey,
            "enrolled_backup_eligible": self.enrolled_backup_eligible,
            "enrolled_backup_state": self.enrolled_backup_state,
            "attestation_format": self.attestation_format,
            "attestation_verified": self.attestation_verified,
            "sign_counter_clone_detection": (
                "configured" if self._counter_read is not None else
                "NOT CONFIGURED: cloned-authenticator counter "
                "regression cannot be detected"),
            "user_verification_method":
                "not_identified_by_webauthn_uv_flag",
            "biometric_claim": "none: UV proves biometric-or-PIN "
                               "unlock on device, not which",
            "last_assertion": self._last_assertion,
            "gap_note": GAP_NOTE,
        }

    def verify(self, payload: bytes, signature: str) -> Optional[bool]:
        raw = _hex_sig(signature)
        if raw is None:
            return False
        try:
            envelope = json.loads(raw.decode())
            if not isinstance(envelope, dict):
                return False
            if envelope.get("credential_id") != self.credential_id:
                return False
            if self.expected_user_handle is not None and \
                    envelope.get("user_handle") != self.expected_user_handle:
                return False
            auth_data = _b64url_decode(envelope["authenticator_data"])
            client_data_raw = _b64url_decode(envelope["client_data_json"])
            sig = _b64url_decode(envelope["signature"])
            _check_client_data(
                client_data_raw, expected_type="webauthn.get",
                expected_challenge_b64=webauthn_act_challenge(payload),
                origin=self.origin)
            auth = _parse_authenticator_data(auth_data)
        except Exception:
            return False
        if auth.flags & 0x40:  # AT belongs to enrollment, not assertion
            return False
        if auth.rp_id_hash != hashlib.sha256(self.rp_id.encode()).digest():
            return False
        if not auth.user_present:
            return False
        if self.policy.require_user_verified and not auth.user_verified:
            return False
        if _check_backup_policy(auth.backup_eligible, auth.backup_state,
                                self.policy):
            return False
        signed = auth_data + hashlib.sha256(client_data_raw).digest()
        result = self._crypto_verify(signed, sig)
        if result is not True:
            return result
        # Sign-counter clone detection, only on a valid signature.
        if self._counter_read is not None:
            counter_result = self._check_and_record_counter(auth)
            if counter_result is not True:
                return counter_result
        boundary = None
        if auth.backup_eligible:
            boundary = ("backup-eligible (synced) credential accepted "
                        "under explicit synced-passkey policy; "
                        "device-bound proof does not hold")
            if self.enrolled_backup_state is not None and \
                    auth.backup_state != self.enrolled_backup_state:
                boundary += ("; backup state changed since enrollment "
                             f"({self.enrolled_backup_state} -> "
                             f"{auth.backup_state})")
        self._last_assertion = {
            "user_present": auth.user_present,
            "user_verified": auth.user_verified,
            "user_verification_method":
                "not_identified_by_webauthn_uv_flag",
            "biometric_claim": "none",
            "backup_eligible": auth.backup_eligible,
            "backup_state": auth.backup_state,
            "synced_passkey_boundary": boundary,
            "sign_count": auth.sign_count,
            "sign_counter_clone_detection": (
                "configured" if self._counter_read is not None
                else "not_configured"),
            "aaguid": self.aaguid,
            "algorithm": self.algorithm,
            "credential_fingerprint": self.key_fingerprint,
        }
        return True

    def _check_and_record_counter(self, auth: _AuthenticatorData):
        try:
            last = self._counter_read(self.credential_id)
        except Exception:
            return None  # store unavailable: UNKNOWN, never a grant
        if last is None:
            last = self.initial_sign_count
        if auth.sign_count == 0:
            # Synced passkeys commonly report 0. Accept only under the
            # explicit synced policy with BE set; a device-bound
            # credential reporting 0 under a configured counter store
            # refuses -- clone detection cannot run on it.
            if self.policy.allow_synced_passkey and auth.backup_eligible:
                return True
            return False
        if last is not None and auth.sign_count <= int(last):
            return False  # regression / equal-nonzero: possible clone
        try:
            self._counter_record(self.credential_id, auth.sign_count)
        except Exception:
            return None
        return True


class AwsKmsAdapter:
    """AWS KMS Sign/Verify API shape (boto3, optional, injected)."""

    kind = "cloud_kms"
    provider = "aws"

    def __init__(self, *, key_id: str, key_resource: str,
                 signing_algorithm: str = "ECDSA_SHA_256", client=None):
        self.key_id = key_id
        self.key_resource = key_resource
        self.signing_algorithm = signing_algorithm
        self.key_fingerprint = hashlib.sha256(
            key_resource.encode()).hexdigest()
        self._client = client

    def _kms(self):
        if self._client is None:
            import boto3  # optional; caller's credential chain
            self._client = boto3.client("kms")
        return self._client

    def verify(self, payload: bytes, signature: str) -> Optional[bool]:
        sig = _hex_sig(signature)
        if sig is None:
            return False
        try:
            response = self._kms().verify(
                KeyId=self.key_resource, Message=payload,
                MessageType="RAW", Signature=sig,
                SigningAlgorithm=self.signing_algorithm)
        except Exception as exc:
            if type(exc).__name__ == "InvalidSignatureException" \
                    or "InvalidSignature" in str(exc):
                return False
            return None
        return bool(response.get("SignatureValid"))

    def sign(self, payload: bytes) -> str:
        response = self._kms().sign(
            KeyId=self.key_resource, Message=payload, MessageType="RAW",
            SigningAlgorithm=self.signing_algorithm)
        return response["Signature"].hex()


class AzureKeyVaultAdapter:
    """Azure Key Vault CryptographyClient shape (optional, injected).

    Azure signs digests: payload is SHA-256 hashed here, matching the
    SDK's sign/verify(algorithm, digest, signature) contract.
    """

    kind = "cloud_kms"
    provider = "azure"

    def __init__(self, *, key_id: str, key_resource: str,
                 algorithm: str = "ES256", client=None):
        self.key_id = key_id
        self.key_resource = key_resource
        self.algorithm = algorithm
        self.key_fingerprint = hashlib.sha256(
            key_resource.encode()).hexdigest()
        self._client = client

    def _crypto(self):
        if self._client is None:
            from azure.identity import DefaultAzureCredential
            from azure.keyvault.keys.crypto import CryptographyClient
            self._client = CryptographyClient(
                self.key_resource, DefaultAzureCredential())
        return self._client

    def _sdk_algorithm(self):
        try:
            from azure.keyvault.keys.crypto import SignatureAlgorithm
            return getattr(SignatureAlgorithm, self.algorithm)
        except Exception:
            return self.algorithm  # mock transports accept the name

    def verify(self, payload: bytes, signature: str) -> Optional[bool]:
        sig = _hex_sig(signature)
        if sig is None:
            return False
        try:
            result = self._crypto().verify(
                self._sdk_algorithm(),
                hashlib.sha256(payload).digest(), sig)
        except Exception:
            return None
        return bool(getattr(result, "is_valid", result))

    def sign(self, payload: bytes) -> str:
        result = self._crypto().sign(
            self._sdk_algorithm(), hashlib.sha256(payload).digest())
        return result.signature.hex()


class GcpKmsAdapter:
    """GCP Cloud KMS AsymmetricSign/Verify shape (optional, injected)."""

    kind = "cloud_kms"
    provider = "gcp"

    def __init__(self, *, key_id: str, key_resource: str, client=None):
        self.key_id = key_id
        self.key_resource = key_resource
        self.key_fingerprint = hashlib.sha256(
            key_resource.encode()).hexdigest()
        self._client = client

    def _kms(self):
        if self._client is None:
            from google.cloud import kms
            self._client = kms.KeyManagementServiceClient()
        return self._client

    def verify(self, payload: bytes, signature: str) -> Optional[bool]:
        sig = _hex_sig(signature)
        if sig is None:
            return False
        try:
            response = self._kms().asymmetric_verify(request={
                "name": self.key_resource,
                "digest": {"sha256": hashlib.sha256(payload).digest()},
                "signature": sig,
            })
        except Exception:
            return None
        return bool(getattr(response, "verified", False))

    def sign(self, payload: bytes) -> str:
        response = self._kms().asymmetric_sign(request={
            "name": self.key_resource,
            "digest": {"sha256": hashlib.sha256(payload).digest()},
        })
        return response.signature.hex()


class Pkcs11Adapter:
    """PKCS#11 hardware-key shape (python-pkcs11 optional, injected).

    `key` is a session key object with verify(data, signature) /
    sign(data) as python-pkcs11 exposes; token session and PIN stay
    with the caller. Factory loads a real library only when asked.
    """

    kind = "hardware_key"

    def __init__(self, *, key_id: str, serial: str, key=None,
                 touch_required: bool = True):
        self.key_id = key_id
        self.serial = serial
        self.touch_required = touch_required
        self.key_fingerprint = hashlib.sha256(serial.encode()).hexdigest()
        self._key = key

    @classmethod
    def from_library(cls, *, key_id: str, serial: str, library_path: str,
                     token_label: str, key_label: str, pin: str):
        """Open a real PKCS#11 token. PIN is caller's, never stored."""
        import pkcs11  # optional
        lib = pkcs11.lib(library_path)
        token = lib.get_token(token_label=token_label)
        session = token.open(user_pin=pin)
        key = session.get_key(label=key_label)
        return cls(key_id=key_id, serial=serial, key=key)

    def verify(self, payload: bytes, signature: str) -> Optional[bool]:
        sig = _hex_sig(signature)
        if sig is None:
            return False
        if self._key is None:
            return None
        try:
            self._key.verify(payload, sig)
        except Exception as exc:
            if type(exc).__name__ in ("SignatureInvalid", "InvalidSignature"):
                return False
            return None
        return True

    def sign(self, payload: bytes) -> str:
        if self._key is None:
            raise RuntimeError("pkcs11 key not opened")
        return self._key.sign(payload).hex()


# --- X.509 certificate adapter (enterprise CA stack) --------------------
# Mike 2026-12-17: biometrics, RSA, certs, service accounts -- IT
# already runs this stack; Pulpo plugs into it and verifies at the
# seam. The certificate proves identity inside signed bounds; it
# never grants authority. Verify-only: the leaf private key stays in
# the customer's store/HSM/service account, exactly like every other
# adapter here. No network: CRLs are pinned by the caller, OCSP is a
# caller-supplied callback. Requires the cryptography extra.

X509_REVOCATION_MODES = ("crl", "ocsp", "crl_or_ocsp", "none_explicit")
X509_SIGNATURE_SCHEMES = (
    "rsa_pkcs1_sha256", "rsa_pkcs1_sha384", "rsa_pkcs1_sha512",
    "rsa_pss_sha256", "ecdsa_sha256", "ecdsa_sha384",
)
_EKU_NAMES = {
    "serverauth": "1.3.6.1.5.5.7.3.1",
    "clientauth": "1.3.6.1.5.5.7.3.2",
    "codesigning": "1.3.6.1.5.5.7.3.3",
    "emailprotection": "1.3.6.1.5.5.7.3.4",
    "timestamping": "1.3.6.1.5.5.7.3.8",
    "ocspsigning": "1.3.6.1.5.5.7.3.9",
}
_UPN_OID = "1.3.6.1.4.1.311.20.2.3"
_ALLOWED_CERT_HASHES = ("sha256", "sha384", "sha512")


def _signature_hash_allowed(name) -> bool:
    """SHA-1/MD5 (and anything unlisted) refused anywhere in a chain."""
    return name in _ALLOWED_CERT_HASHES


def _load_x509_cert(data: bytes):
    from cryptography import x509
    if not isinstance(data, (bytes, bytearray)):
        raise ValueError("certificate must be PEM or DER bytes")
    raw = bytes(data)
    try:
        if b"-----BEGIN CERTIFICATE-----" in raw:
            return x509.load_pem_x509_certificate(raw)
        return x509.load_der_x509_certificate(raw)
    except Exception as exc:
        raise ValueError(f"certificate parse failed: {exc}") from exc


def _load_x509_crl(data: bytes):
    from cryptography import x509
    if not isinstance(data, (bytes, bytearray)):
        raise ValueError("CRL must be PEM or DER bytes")
    raw = bytes(data)
    try:
        if b"-----BEGIN X509 CRL-----" in raw:
            return x509.load_pem_x509_crl(raw)
        return x509.load_der_x509_crl(raw)
    except Exception as exc:
        raise ValueError(f"CRL parse failed: {exc}") from exc


def _cert_der(cert) -> bytes:
    from cryptography.hazmat.primitives import serialization
    return cert.public_bytes(serialization.Encoding.DER)


def _asn1_utf8(value: bytes) -> Optional[str]:
    """Decode a DER UTF8String (UPN otherName value), else None."""
    try:
        if len(value) < 2 or value[0] != 0x0C:
            return None
        length = value[1]
        offset = 2
        if length & 0x80:
            count = length & 0x7F
            if count == 0 or count > 2 or len(value) < 2 + count:
                return None
            length = int.from_bytes(value[2:2 + count], "big")
            offset = 2 + count
        raw = value[offset:offset + length]
        if len(raw) != length:
            return None
        return raw.decode("utf-8")
    except Exception:
        return None


class X509CertificateAdapter:
    """Verify-only adapter for an RSA/ECDSA leaf under a customer CA.

    Enrollment pins: the leaf certificate, the trust anchors (customer
    CA certs), any intermediates, and at least one expected identity
    (SAN URI/SPIFFE, DNS, email, or UPN; subject CN only with
    allow_cn_identity=True). Revocation mode is explicit:
    "crl" (pinned CRLs), "ocsp" (caller callback, no network here),
    "crl_or_ocsp", or "none_explicit" (named in reading(), never
    silent). Required revocation data missing/stale/unusable reads
    UNKNOWN (None); revoked reads False.

    Signature scheme is pinned at enrollment (default RSA PKCS#1
    v1.5 SHA-256, ECDSA SHA-256 / SHA-384 on P-384) so a signature
    cannot downgrade itself. RSA < 2048, non-P-256/P-384 EC, and
    SHA-1/MD5 anywhere in the chain are refused.
    """

    kind = "x509_certificate"

    def __init__(self, *, key_id: str, leaf_certificate: bytes,
                 trust_anchors, expected_identities,
                 intermediates=(), revocation_mode: str = "crl_or_ocsp",
                 crls=(), ocsp_checker=None,
                 revoked_serials_by_issuer=None,
                 required_eku=("clientAuth", "codeSigning"),
                 signature_scheme: Optional[str] = None,
                 allow_cn_identity: bool = False,
                 allow_self_signed_leaf: bool = False,
                 clock=None):
        try:
            import cryptography  # noqa: F401
        except ImportError as exc:
            raise ImportError(
                "x509_certificate adapter needs the cryptography "
                "extra (authority)") from exc
        if revocation_mode not in X509_REVOCATION_MODES:
            raise ValueError(
                f"revocation_mode invalid: {revocation_mode} "
                f"(one of {X509_REVOCATION_MODES})")
        if isinstance(expected_identities, str):
            expected_identities = (expected_identities,)
        identities = tuple(expected_identities or ())
        if not identities or not all(
                isinstance(i, str) and i for i in identities):
            raise ValueError(
                "expected_identities required: enrollment fails "
                "closed without at least one pinned identity")
        anchors = [_load_x509_cert(a) for a in (trust_anchors or ())]
        if not anchors:
            raise ValueError(
                "trust_anchors required: pin the customer CA")
        self.key_id = key_id
        self._leaf = _load_x509_cert(leaf_certificate)
        self._anchors = anchors
        self._anchor_ders = {_cert_der(a) for a in anchors}
        self._intermediates = [_load_x509_cert(c)
                                for c in (intermediates or ())]
        self.expected_identities = identities
        self.revocation_mode = revocation_mode
        self._crls = [_load_x509_crl(c) for c in (crls or ())]
        self._ocsp_checker = ocsp_checker
        # Narrow-only revocation latch: serials a verified CRL once
        # listed stay refused even if a later CRL drops them (e.g.
        # after cert expiry). Keyed by issuer RFC4514 name. Only the
        # enrollment store's CRL refresh populates this; it can only
        # refuse, never grant.
        self._revoked_serials_by_issuer = {
            str(issuer): frozenset(int(serial) for serial in serials)
            for issuer, serials in
            (revoked_serials_by_issuer or {}).items()}
        self.allow_cn_identity = allow_cn_identity
        self.allow_self_signed_leaf = allow_self_signed_leaf
        self._clock = clock
        self.key_fingerprint = hashlib.sha256(
            _cert_der(self._leaf)).hexdigest()
        self._check_leaf_key()
        self.signature_scheme = self._resolve_scheme(signature_scheme)
        self.required_eku = self._resolve_eku(required_eku)

    # -- enrollment checks -------------------------------------------
    def _check_leaf_key(self):
        from cryptography.hazmat.primitives.asymmetric import ec, rsa
        key = self._leaf.public_key()
        if isinstance(key, rsa.RSAPublicKey):
            if key.key_size < 2048:
                raise ValueError(
                    f"RSA leaf key too small: {key.key_size} < 2048")
        elif isinstance(key, ec.EllipticCurvePublicKey):
            if key.curve.name not in ("secp256r1", "secp384r1"):
                raise ValueError(
                    f"EC leaf curve refused: {key.curve.name} "
                    "(P-256/P-384 only)")
        else:
            raise ValueError(
                f"leaf key type refused: {type(key).__name__} "
                "(RSA/ECDSA only)")

    def _resolve_scheme(self, scheme):
        from cryptography.hazmat.primitives.asymmetric import ec, rsa
        key = self._leaf.public_key()
        if scheme is None:
            if isinstance(key, rsa.RSAPublicKey):
                return "rsa_pkcs1_sha256"
            return "ecdsa_sha384" if key.curve.name == "secp384r1" \
                else "ecdsa_sha256"
        if scheme not in X509_SIGNATURE_SCHEMES:
            raise ValueError(f"signature_scheme invalid: {scheme}")
        if scheme.startswith("rsa_") \
                and not isinstance(key, rsa.RSAPublicKey):
            raise ValueError("RSA scheme pinned for a non-RSA leaf")
        if scheme.startswith("ecdsa_") \
                and not isinstance(key, ec.EllipticCurvePublicKey):
            raise ValueError("ECDSA scheme pinned for a non-EC leaf")
        return scheme

    @staticmethod
    def _resolve_eku(required_eku):
        resolved = []
        for item in (required_eku or ()):
            if not isinstance(item, str) or not item:
                raise ValueError(f"required_eku entry invalid: {item!r}")
            oid = _EKU_NAMES.get(item.replace("_", "").lower(), item)
            if not all(part.isdigit() for part in oid.split(".")):
                raise ValueError(f"required_eku unknown: {item}")
            resolved.append(oid)
        return tuple(resolved)

    def reading(self) -> dict:
        leaf = self._leaf
        return {
            "kind": self.kind,
            "key_id": self.key_id,
            "key_fingerprint": self.key_fingerprint,
            "subject": leaf.subject.rfc4514_string(),
            "issuer": leaf.issuer.rfc4514_string(),
            "serial_number": leaf.serial_number,
            "not_valid_after": leaf.not_valid_after_utc.isoformat(),
            "expected_identities": list(self.expected_identities),
            "signature_scheme": self.signature_scheme,
            "revocation_mode": self.revocation_mode,
            "revocation_gap": (
                "NO REVOCATION CHECKING (explicit operator choice)"
                if self.revocation_mode == "none_explicit" else None),
            "trust_anchors": len(self._anchors),
            "gap_note": GAP_NOTE,
        }

    # -- helpers -------------------------------------------------------
    def _now(self):
        import datetime
        if self._clock is None:
            return datetime.datetime.now(datetime.timezone.utc)
        value = self._clock()
        if isinstance(value, (int, float)):
            return datetime.datetime.fromtimestamp(
                value, tz=datetime.timezone.utc)
        if value.tzinfo is None:
            return value.replace(tzinfo=datetime.timezone.utc)
        return value

    def _identities(self):
        from cryptography import x509
        from cryptography.x509.oid import NameOID
        found = set()
        try:
            san = self._leaf.extensions.get_extension_for_class(
                x509.SubjectAlternativeName).value
        except x509.ExtensionNotFound:
            san = None
        if san is not None:
            for name in san:
                if isinstance(name, x509.UniformResourceIdentifier):
                    found.add(name.value)
                    found.add(f"uri:{name.value}")
                elif isinstance(name, x509.DNSName):
                    found.add(name.value)
                    found.add(f"dns:{name.value}")
                elif isinstance(name, x509.RFC822Name):
                    found.add(name.value)
                    found.add(f"email:{name.value}")
                elif isinstance(name, x509.OtherName) \
                        and name.type_id.dotted_string == _UPN_OID:
                    upn = _asn1_utf8(name.value)
                    if upn:
                        found.add(upn)
                        found.add(f"upn:{upn}")
        if self.allow_cn_identity:
            for attr in self._leaf.subject.get_attributes_for_oid(
                    NameOID.COMMON_NAME):
                found.add(attr.value)
                found.add(f"cn:{attr.value}")
        return found

    @staticmethod
    def _extension(cert, cls):
        from cryptography import x509
        try:
            return cert.extensions.get_extension_for_class(cls).value
        except x509.ExtensionNotFound:
            return None

    def _leaf_usable(self, now) -> bool:
        from cryptography import x509
        leaf = self._leaf
        if not (leaf.not_valid_before_utc <= now
                < leaf.not_valid_after_utc):
            return False
        if not _signature_hash_allowed(
                getattr(leaf.signature_hash_algorithm, "name", None)):
            return False
        key_usage = self._extension(leaf, x509.KeyUsage)
        if key_usage is not None and not key_usage.digital_signature:
            return False
        eku = self._extension(leaf, x509.ExtendedKeyUsage)
        if eku is not None and self.required_eku:
            present = {oid.dotted_string for oid in eku}
            if not present.intersection(self.required_eku):
                return False
        return bool(set(self.expected_identities)
                    .intersection(self._identities()))

    def _issuer_usable(self, cert, now) -> bool:
        from cryptography import x509
        from cryptography.hazmat.primitives.asymmetric import rsa
        if not (cert.not_valid_before_utc <= now
                < cert.not_valid_after_utc):
            return False
        basic = self._extension(cert, x509.BasicConstraints)
        if basic is None or not basic.ca:
            return False
        key_usage = self._extension(cert, x509.KeyUsage)
        if key_usage is not None and not key_usage.key_cert_sign:
            return False
        key = cert.public_key()
        if isinstance(key, rsa.RSAPublicKey) and key.key_size < 2048:
            return False
        return True

    @staticmethod
    def _signed_by(cert, issuer) -> bool:
        """Signature on cert verifies under issuer; SHA-1 refused."""
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric import (
            ec, ed25519, padding, rsa)
        hash_alg = cert.signature_hash_algorithm
        if isinstance(issuer.public_key(), ed25519.Ed25519PublicKey):
            if hash_alg is not None:
                return False
        elif not _signature_hash_allowed(
                getattr(hash_alg, "name", None)):
            return False
        try:
            params = cert.signature_algorithm_parameters
        except Exception:
            params = None
        try:
            if isinstance(issuer.public_key(), rsa.RSAPublicKey):
                # signature_algorithm_parameters is the padding
                # (PKCS1v15/PSS); the hash is passed separately.
                issuer.public_key().verify(
                    cert.signature, cert.tbs_certificate_bytes,
                    params if params is not None
                    else padding.PKCS1v15(), hash_alg)
            elif isinstance(issuer.public_key(),
                            ec.EllipticCurvePublicKey):
                issuer.public_key().verify(
                    cert.signature, cert.tbs_certificate_bytes,
                    params if params is not None
                    else ec.ECDSA(hash_alg))
            else:
                issuer.public_key().verify(
                    cert.signature, cert.tbs_certificate_bytes)
        except InvalidSignature:
            return False
        except Exception:
            return False
        return True

    def _paths(self, now):
        """All valid paths leaf -> ... -> pinned anchor (lists)."""
        from cryptography import x509
        leaf = self._leaf
        results = []
        if _cert_der(leaf) in self._anchor_ders:
            # Leaf pinned as its own anchor: only with the explicit
            # flag, and only if genuinely self-signed.
            if self.allow_self_signed_leaf \
                    and leaf.subject == leaf.issuer \
                    and self._signed_by(leaf, leaf):
                results.append([leaf])
                return results
            # Pinned-but-not-allowed as own anchor: fall through and
            # still try a normal chain to another pinned anchor.
        pool = self._intermediates + self._anchors

        def walk(path):
            if len(path) > 8:
                return
            current = path[-1]
            for candidate in pool:
                if _cert_der(candidate) in {_cert_der(c) for c in path}:
                    continue
                if candidate.subject != current.issuer:
                    continue
                if not self._issuer_usable(candidate, now):
                    continue
                if not self._signed_by(current, candidate):
                    continue
                extended = path + [candidate]
                if _cert_der(candidate) in self._anchor_ders:
                    if self._path_len_ok(extended):
                        results.append(extended)
                else:
                    walk(extended)

        walk([leaf])
        return results

    def _path_len_ok(self, path) -> bool:
        from cryptography import x509
        for index in range(1, len(path)):
            basic = self._extension(path[index], x509.BasicConstraints)
            if basic is not None and basic.path_length is not None:
                ca_below = index - 1  # intermediates under this CA
                if ca_below > basic.path_length:
                    return False
        return True

    # -- revocation ----------------------------------------------------
    def _crl_result(self, cert, issuer, now) -> Optional[bool]:
        """True good, False revoked, None no usable CRL."""
        from cryptography import x509
        usable = False
        for crl in self._crls:
            crl_issuer = getattr(crl, "issuer", None) \
                or getattr(crl, "issuer_name", None)
            if crl_issuer != cert.issuer:
                continue
            if not _signature_hash_allowed(getattr(
                    crl.signature_hash_algorithm, "name", None)):
                continue
            key_usage = self._extension(issuer, x509.KeyUsage)
            if key_usage is not None and not key_usage.crl_sign:
                continue
            try:
                if not crl.is_signature_valid(issuer.public_key()):
                    continue
            except Exception:
                continue
            next_update = crl.next_update_utc
            if next_update is None or now >= next_update \
                    or now < crl.last_update_utc:
                continue  # stale/not-yet-valid CRL: UNKNOWN, not good
            usable = True
            if crl.get_revoked_certificate_by_serial_number(
                    cert.serial_number) is not None:
                return False
        return True if usable else None

    def _ocsp_result(self, cert, issuer) -> Optional[bool]:
        if self._ocsp_checker is None:
            return None
        try:
            result = self._ocsp_checker(cert, issuer)
        except Exception:
            return None
        return None if result is None else bool(result)

    def _revocation_result(self, path, now) -> Optional[bool]:
        if self.revocation_mode == "none_explicit":
            return True
        pairs = [(path[i], path[i + 1]) for i in range(len(path) - 1)]
        if len(path) == 1:  # self-signed leaf pinned as own anchor
            pairs = [(path[0], path[0])]
        unknown = False
        for cert, issuer in pairs:
            latched = self._revoked_serials_by_issuer.get(
                issuer.subject.rfc4514_string(), frozenset())
            if cert.serial_number in latched:
                return False
            results = []
            if self.revocation_mode in ("crl", "crl_or_ocsp"):
                results.append(self._crl_result(cert, issuer, now))
            if self.revocation_mode in ("ocsp", "crl_or_ocsp"):
                results.append(self._ocsp_result(cert, issuer))
            if any(r is False for r in results):
                return False
            if not any(r is True for r in results):
                unknown = True
        return None if unknown else True

    # -- verify ----------------------------------------------------------
    def _payload_signature_ok(self, payload, sig: bytes) -> bool:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import (
            ec, padding)
        hash_by_name = {"sha256": hashes.SHA256,
                        "sha384": hashes.SHA384,
                        "sha512": hashes.SHA512}
        scheme = self.signature_scheme
        key = self._leaf.public_key()
        try:
            if scheme.startswith("rsa_pkcs1_"):
                key.verify(sig, payload, padding.PKCS1v15(),
                           hash_by_name[scheme.rsplit("_", 1)[1]]())
            elif scheme == "rsa_pss_sha256":
                key.verify(
                    sig, payload,
                    padding.PSS(mgf=padding.MGF1(hashes.SHA256()),
                                salt_length=padding.PSS.MAX_LENGTH),
                    hashes.SHA256())
            else:  # ecdsa_sha256 / ecdsa_sha384
                key.verify(sig, payload,
                           ec.ECDSA(hash_by_name[
                               scheme.rsplit("_", 1)[1]]()))
        except InvalidSignature:
            return False
        except Exception:
            return False
        return True

    def enrollment_check(self):
        """Enrollment-time verdict: (True, "valid") or (False/None, reason).

        Chain, identity, leaf usability, and revocation data are
        checked when a human pins the certificate, so a wrong CA or
        identity mismatch refuses at enrollment instead of surfacing
        as a mysterious refusal on the first act. None = UNKNOWN
        (required revocation data missing/stale).
        """
        now = self._now()
        leaf = self._leaf
        if not (leaf.not_valid_before_utc <= now
                < leaf.not_valid_after_utc):
            return False, (
                "certificate expired or not yet valid: "
                f"{leaf.not_valid_before_utc.isoformat()} .. "
                f"{leaf.not_valid_after_utc.isoformat()}")
        if not set(self.expected_identities).intersection(
                self._identities()):
            return False, (
                "identity mismatch: certificate SAN does not carry "
                f"{list(self.expected_identities)}")
        if not self._leaf_usable(now):
            return False, (
                "leaf not usable: check KeyUsage digital_signature, "
                "EKU, and signature hash (SHA-1/MD5 refused)")
        paths = self._paths(now)
        if not paths:
            return False, (
                "chain does not reach a pinned trust anchor: wrong "
                "CA, missing intermediate, or path_len violation")
        unknown = False
        for path in paths:
            result = self._revocation_result(path, now)
            if result is True:
                return True, "valid"
            if result is None:
                unknown = True
        if unknown:
            return None, (
                "revocation UNKNOWN: required CRL/OCSP data missing "
                "or stale; enrollment refuses until usable "
                "revocation data is pinned")
        return False, "certificate revoked"

    def verify(self, payload: bytes, signature: str) -> Optional[bool]:
        return self.verify_detailed(payload, signature)[0]

    def verify_detailed(self, payload: bytes, signature: str):
        """(result, reason): True/False/None plus the exact refusal
        name. A revoked certificate reads certificate_revoked, never
        invalid_signature (Lane 2a deny-reason finding)."""
        sig = _hex_sig(signature)
        if sig is None:
            return False, "invalid_signature"
        now = self._now()
        leaf = self._leaf
        if now >= leaf.not_valid_after_utc:
            return False, "certificate_expired"
        if now < leaf.not_valid_before_utc:
            return False, "certificate_not_yet_valid"
        if not self._leaf_usable(now):
            return False, "certificate_not_usable"
        if not self._payload_signature_ok(payload, sig):
            return False, "invalid_signature"
        paths = self._paths(now)
        if not paths:
            return False, "chain_untrusted"
        unknown = False
        for path in paths:
            result = self._revocation_result(path, now)
            if result is True:
                return True, "valid"
            if result is None:
                unknown = True
        if unknown:
            return None, "revocation_unknown"
        return False, "certificate_revoked"


# --- Registry: the four checks ------------------------------------------


@dataclass
class _Registration:
    adapter: SignerAdapter
    bounds: Bounds
    mock: bool = False


class SignerRegistry:
    """Registered signers + their signed bounds. Verify-only surface."""

    def __init__(self):
        self._signers: dict = {}

    def register(self, signer_id: str, adapter: SignerAdapter,
                 bounds: Bounds, *, mock: bool = False) -> None:
        if adapter.kind not in ADAPTER_KINDS:
            raise ValueError(f"adapter kind invalid: {adapter.kind}")
        if signer_id in self._signers:
            # Duplicate/ambiguous enrollment refuses; a substituted
            # adapter must never silently replace a pinned signer.
            raise ValueError(f"signer already registered: {signer_id}")
        self._signers[signer_id] = _Registration(adapter, bounds, mock)

    def reading(self) -> dict:
        return {
            "schema": SCHEMA,
            "signers": {
                sid: {"kind": r.adapter.kind, "key_id": r.adapter.key_id,
                      "key_fingerprint": r.adapter.key_fingerprint,
                      "bounds_hash": r.bounds.bounds_hash, "mock": r.mock,
                      **({"adapter_reading": r.adapter.reading()}
                         if hasattr(r.adapter, "reading") else {})}
                for sid, r in sorted(self._signers.items())
            },
            "gap_note": GAP_NOTE,
        }

    def verify_act(self, signed: SignedAct, *,
                   current_generation: int,
                   now_ns: Optional[int] = None) -> Verdict:
        now = time.time_ns() if now_ns is None else now_ns

        def verdict(status: str, reason: str) -> Verdict:
            return Verdict(status, reason, {
                "schema": "pulpo.signer-verdict.v0",
                "act_hash": signed.act_hash,
                "signer_id": signed.signer_id,
                "adapter_kind": signed.adapter_kind,
                "key_id": signed.key_id,
                "bounds_hash": signed.bounds.bounds_hash,
                "generation": signed.generation,
                "current_generation": current_generation,
                "issued_at_ns": signed.issued_at_ns,
                "expires_at_ns": signed.expires_at_ns,
                "verdict": status,
                "reason": reason,
                "verified_at_ns": now,
                "gap_note": GAP_NOTE,
            })

        reg = self._signers.get(signed.signer_id)
        if reg is None:
            return verdict(UNKNOWN, "unknown_signer")
        if signed.adapter_kind != reg.adapter.kind \
                or signed.key_id != reg.adapter.key_id:
            return verdict(REFUSED, "signer_binding_mismatch")
        if signed.bounds.bounds_hash != reg.bounds.bounds_hash:
            return verdict(REFUSED, "bounds_not_registered")
        if not isinstance(signed.act, dict) or "verb" not in signed.act:
            return verdict(UNKNOWN, "malformed_act")
        # 4. generation / revocation
        if signed.generation < current_generation:
            return verdict(REFUSED, "revoked_generation")
        if signed.generation > current_generation:
            return verdict(UNKNOWN, "future_generation")
        # 3. expiry window
        if now < signed.issued_at_ns:
            return verdict(REFUSED, "not_yet_valid")
        if now >= signed.expires_at_ns:
            return verdict(REFUSED, "expired")
        # 2. inside signed bounds
        outside = reg.bounds.contains(signed.act)
        if outside is not None:
            return verdict(REFUSED, outside)
        # 1. signature valid over exact payload
        detailed = getattr(reg.adapter, "verify_detailed", None)
        if callable(detailed):
            result, reason = detailed(
                signed.payload(), signed.signature)
        else:
            result = reg.adapter.verify(
                signed.payload(), signed.signature)
            reason = ("adapter_unavailable" if result is None
                      else "invalid_signature")
        if result is None:
            return verdict(UNKNOWN, reason or "adapter_unavailable")
        if not result:
            return verdict(REFUSED, reason or "invalid_signature")
        v = verdict(OK, "valid")
        if reg.mock:
            v.evidence["mock"] = True
        return v
