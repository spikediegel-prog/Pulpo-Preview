"""Ported from PSAT wire v1.1 (private repo spikediegel-prog/PSAT, commit cff1e1ca; local beta-poc-v1/). No wire change: the wire format, check order, and refusal names are exactly as in v1.1.
Only the import paths changed, to live under pulpo.psat.
"""
"""Ed25519 keys — real Ed25519 via the ``cryptography`` package.

No HMAC fallback: if ``cryptography`` is unavailable the import fails
loudly and nothing is signed. A fingerprint is SHA-256 of the raw
public key bytes, hex. It is checked against the roster on every seal.
"""
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from pulpo.psat.canonical import canonical_bytes, sha256_hex


class NodeKey:
    def __init__(self, private_key: Ed25519PrivateKey):
        self.private = private_key
        self.public = private_key.public_key()

    @classmethod
    def generate(cls) -> "NodeKey":
        return cls(Ed25519PrivateKey.generate())

    @property
    def public_bytes(self) -> bytes:
        return self.public.public_bytes_raw()

    @property
    def public_hex(self) -> str:
        return self.public_bytes.hex()

    @property
    def fingerprint(self) -> str:
        """Issuer / signer fingerprint: SHA-256 of the raw public key."""
        return sha256_hex(self.public_bytes)

    def sign(self, obj) -> str:
        """Sign the canonical form of ``obj``; returns 128-char hex."""
        return self.private.sign(canonical_bytes(obj)).hex()

    def sign_bytes(self, data: bytes) -> str:
        return self.private.sign(data).hex()

    @staticmethod
    def verify(public_hex: str, obj, signature_hex: str) -> bool:
        try:
            pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_hex))
            pub.verify(bytes.fromhex(signature_hex), canonical_bytes(obj))
            return True
        except Exception:
            return False

    @staticmethod
    def verify_bytes(public_hex: str, data: bytes, signature_hex: str) -> bool:
        try:
            pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_hex))
            pub.verify(bytes.fromhex(signature_hex), data)
            return True
        except Exception:
            return False
