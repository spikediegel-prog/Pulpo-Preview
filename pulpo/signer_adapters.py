"""Signer adapters: integrate popular key options, custody is customer's.

Library surface only, unwired: nothing in kernel/service/CLI/Control
Center construction imports this module. Mike's direction 2026-12-16:
"we can integrate that into pulpo instead of asking who owns the key"
-- Pulpo won't care as long as it has a valid key.

Pulpo verifies exactly four things, whoever holds the key:
  1. signature valid for the exact canonical act payload;
  2. act inside the signed bounds (verbs, target prefixes, amount cap);
  3. not expired (and not before its validity window);
  4. generation current -- a revocation generation bump kills every
     act signed under an older generation, no grandfathering.

Custody is the customer's choice, integrated as adapters:
  - local Ed25519 sealed key reference (locator + pinned public key;
    signing stays in the caller's sealed store, verify-only here);
  - WebAuthn / passkey assertion verification (real envelope checks);
  - hardware key via PKCS#11 API shape (tap-to-sign);
  - cloud KMS real API shapes: AWS KMS Sign/Verify, Azure Key Vault
    CryptographyClient, GCP KMS AsymmetricSign/Verify -- SDK imports
    optional/lazy, clients injected, caller's credential chain;
  - workload-identity interface (cloud IAM / OIDC token verifier).

No raw-key copying API exists in this module, by construction and by
test: no function accepts, returns, derives, or exports private key
material. No agent holds keys: adapters verify only; signing clients
are caller-owned interfaces outside the agent boundary.

Fail discipline: invalid signature / out-of-bounds / expired /
revoked generation read REFUSED. Unknown signer, adapter unavailable,
future generation, or malformed act read UNKNOWN -- never a guess,
never a grant. Every verdict carries an evidence record shape for
the canonical chain to project (this library appends nothing).

Gaps, stated in every reading: revocation generation is
caller-supplied until the canonical counter is wired (Austin's
sequence 2026-12-16: revocation wiring first, workspace second,
GROM/bank third, bytecode last, permit consume never group-commit);
provider adapters speak real API shapes with mock-transport tests;
no live provider call has been made from this library (no credentials
configured in tests, none asked for or stored); WebAuthn crypto needs
the cryptography extra; evidence records are shapes, not canonical.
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
)
KMS_PROVIDERS = ("aws", "azure", "gcp")

GAP_NOTE = (
    "library-only, unwired; generation caller-supplied until canonical "
    "revocation counter wired (Austin sequence: revocation first); "
    "provider adapters real API shapes, mock-tested, no live call made; "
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
        if kind not in ADAPTER_KINDS or kind == "local_ed25519":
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


class WebAuthnAdapter:
    """Real WebAuthn assertion verification shape.

    Signature field carries hex of a JSON envelope:
    {authenticator_data, client_data_json, signature} (base64url).
    Checks: type=webauthn.get, challenge == b64url(sha256(payload)),
    origin pinned, rpIdHash == sha256(rp_id), user-present flag,
    user-verified flag when required, then signature over
    authenticator_data || sha256(client_data_json) with the pinned
    credential public key (ES256 DER or Ed25519 raw, via the optional
    cryptography extra; absent extra reads UNKNOWN, never a guess).
    """

    kind = "webauthn_passkey"

    def __init__(self, *, key_id: str, credential_id: str, rp_id: str,
                 origin: str, public_key: bytes, algorithm: str = "es256",
                 require_user_verified: bool = True,
                 signature_verifier=None):
        if algorithm not in ("es256", "eddsa"):
            raise ValueError(f"webauthn algorithm invalid: {algorithm}")
        self.key_id = key_id
        self.credential_id = credential_id
        self.rp_id = rp_id
        self.origin = origin
        self.algorithm = algorithm
        self.require_user_verified = require_user_verified
        self.key_fingerprint = hashlib.sha256(
            credential_id.encode()).hexdigest()
        self._public_key = bytes(public_key)
        self._signature_verifier = signature_verifier

    def _crypto_verify(self, signed: bytes, signature: bytes):
        if self._signature_verifier is not None:
            return self._signature_verifier(
                self._public_key, signed, signature)
        try:
            from cryptography.exceptions import InvalidSignature
            from cryptography.hazmat.primitives import hashes
            from cryptography.hazmat.primitives.asymmetric import ec
            from cryptography.hazmat.primitives.asymmetric.ed25519 import (
                Ed25519PublicKey)
            from cryptography.hazmat.primitives.serialization import (
                load_der_public_key)
        except ImportError:
            return None
        try:
            if self.algorithm == "eddsa":
                Ed25519PublicKey.from_public_bytes(
                    self._public_key).verify(signature, signed)
            else:
                load_der_public_key(self._public_key).verify(
                    signature, signed, ec.ECDSA(hashes.SHA256()))
        except InvalidSignature:
            return False
        except Exception:
            return None
        return True

    def verify(self, payload: bytes, signature: str) -> Optional[bool]:
        raw = _hex_sig(signature)
        if raw is None:
            return False
        try:
            envelope = json.loads(raw.decode())
            auth_data = _b64url_decode(envelope["authenticator_data"])
            client_data_raw = _b64url_decode(envelope["client_data_json"])
            sig = _b64url_decode(envelope["signature"])
            client_data = json.loads(client_data_raw.decode())
        except Exception:
            return False
        if client_data.get("type") != "webauthn.get":
            return False
        if client_data.get("origin") != self.origin:
            return False
        import base64
        expected_challenge = base64.urlsafe_b64encode(
            hashlib.sha256(payload).digest()).rstrip(b"=").decode()
        if client_data.get("challenge") != expected_challenge:
            return False
        if len(auth_data) < 37:
            return False
        if auth_data[:32] != hashlib.sha256(self.rp_id.encode()).digest():
            return False
        flags = auth_data[32]
        if not flags & 0x01:  # user present
            return False
        if self.require_user_verified and not flags & 0x04:
            return False
        signed = auth_data + hashlib.sha256(client_data_raw).digest()
        return self._crypto_verify(signed, sig)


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
        self._signers[signer_id] = _Registration(adapter, bounds, mock)

    def reading(self) -> dict:
        return {
            "schema": SCHEMA,
            "signers": {
                sid: {"kind": r.adapter.kind, "key_id": r.adapter.key_id,
                      "key_fingerprint": r.adapter.key_fingerprint,
                      "bounds_hash": r.bounds.bounds_hash, "mock": r.mock}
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
        result = reg.adapter.verify(signed.payload(), signed.signature)
        if result is None:
            return verdict(UNKNOWN, "adapter_unavailable")
        if not result:
            return verdict(REFUSED, "invalid_signature")
        v = verdict(OK, "valid")
        if reg.mock:
            v.evidence["mock"] = True
        return v
