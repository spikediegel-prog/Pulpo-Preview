"""Adversarial tests: signer adapters library (mock transports only).

No credentials, no private key material, no live provider calls.
Local Ed25519 validity uses the RFC 8032 public test vector.
"""
import ast
import base64
import hashlib
import json
import unittest
from pathlib import Path
from types import SimpleNamespace

from pulpo.signer_adapters import (
    OK, REFUSED, UNKNOWN, AwsKmsAdapter, AzureKeyVaultAdapter, Bounds,
    GcpKmsAdapter, LocalEd25519Adapter, Pkcs11Adapter, SealedKeyReference,
    SignedAct, SignerRegistry, WebAuthnAdapter, cloud_kms_adapter,
    hardware_key_adapter, mock_kms_adapter, webauthn_adapter,
    workload_identity_adapter,
)

NOW = 1_000_000_000_000
BOUNDS = Bounds(verbs=("evaluate", "append"),
                target_prefixes=("audit/",), max_amount=100.0,
                envelope_hash="env1")
ACT = {"verb": "append", "target": "audit/chain", "amount": 5}


def signed(**kw):
    base = dict(act=dict(ACT), signer_id="svc-1",
                adapter_kind="cloud_kms", key_id="k1", bounds=BOUNDS,
                issued_at_ns=NOW - 10, expires_at_ns=NOW + 10 ** 12,
                generation=3, signature="ab" * 32)
    base.update(kw)
    return SignedAct(**base)


def registry(verifier=lambda payload, sig: True, **kw):
    reg = SignerRegistry()
    reg.register("svc-1", cloud_kms_adapter(
        provider="aws", key_id="k1", key_resource="arn:key",
        verifier=verifier), BOUNDS, **kw)
    return reg


class TestFourChecks(unittest.TestCase):
    def test_valid_ok_evidence_shape(self):
        v = registry().verify_act(signed(), current_generation=3, now_ns=NOW)
        self.assertEqual((v.status, v.reason), (OK, "valid"))
        self.assertEqual(v.evidence["schema"], "pulpo.signer-verdict.v0")
        self.assertIn("gap_note", v.evidence)

    def test_invalid_signature_refused(self):
        v = registry(lambda p, s: False).verify_act(
            signed(), current_generation=3, now_ns=NOW)
        self.assertEqual((v.status, v.reason),
                         (REFUSED, "invalid_signature"))

    def test_adapter_unavailable_unknown(self):
        v = registry(lambda p, s: None).verify_act(
            signed(), current_generation=3, now_ns=NOW)
        self.assertEqual(v.status, UNKNOWN)

    def test_adapter_exception_unknown(self):
        def boom(p, s):
            raise ConnectionError("kms down")
        v = registry(boom).verify_act(signed(), current_generation=3,
                                      now_ns=NOW)
        self.assertEqual(v.status, UNKNOWN)

    def test_revoked_generation_refused_no_grandfathering(self):
        v = registry().verify_act(signed(generation=2),
                                  current_generation=3, now_ns=NOW)
        self.assertEqual((v.status, v.reason),
                         (REFUSED, "revoked_generation"))

    def test_future_generation_unknown(self):
        v = registry().verify_act(signed(generation=4),
                                  current_generation=3, now_ns=NOW)
        self.assertEqual(v.status, UNKNOWN)

    def test_expired_and_not_yet_valid_refused(self):
        reg = registry()
        self.assertEqual(reg.verify_act(
            signed(expires_at_ns=NOW), current_generation=3,
            now_ns=NOW).reason, "expired")
        self.assertEqual(reg.verify_act(
            signed(issued_at_ns=NOW + 1), current_generation=3,
            now_ns=NOW).reason, "not_yet_valid")

    def test_out_of_bounds_verb_target_amount(self):
        reg = registry()
        for act in ({"verb": "delete", "target": "audit/x", "amount": 1},
                    {"verb": "append", "target": "policy/x", "amount": 1},
                    {"verb": "append", "target": "audit/x", "amount": 101},
                    {"verb": "append", "target": "audit/x", "amount": -1}):
            v = reg.verify_act(signed(act=act), current_generation=3,
                               now_ns=NOW)
            self.assertEqual(v.status, REFUSED, act)

    def test_unknown_signer_unknown_binding_and_bounds_refused(self):
        reg = registry()
        self.assertEqual(reg.verify_act(
            signed(signer_id="nope"), current_generation=3,
            now_ns=NOW).status, UNKNOWN)
        self.assertEqual(reg.verify_act(
            signed(key_id="other"), current_generation=3,
            now_ns=NOW).reason, "signer_binding_mismatch")
        wider = Bounds(verbs=("append", "delete"),
                       target_prefixes=("audit/",), max_amount=100.0,
                       envelope_hash="env1")
        self.assertEqual(reg.verify_act(
            signed(bounds=wider), current_generation=3,
            now_ns=NOW).reason, "bounds_not_registered")

    def test_mock_flagged_in_evidence(self):
        reg = SignerRegistry()
        reg.register("svc-1", mock_kms_adapter(
            provider="gcp", key_id="k1", key_resource="projects/p/keys/k",
            verifier=lambda p, s: True), BOUNDS, mock=True)
        v = reg.verify_act(signed(), current_generation=3, now_ns=NOW)
        self.assertTrue(v.evidence["mock"])


class TestLocalEd25519(unittest.TestCase):
    # RFC 8032 TEST 1 (public key + signature over empty message)
    PUB = bytes.fromhex(
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    SIG = bytes.fromhex(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")

    def test_rfc8032_vector_valid_tamper_refused(self):
        adapter = LocalEd25519Adapter(key_id="k", public_key=self.PUB)
        self.assertTrue(adapter.verify(b"", self.SIG.hex()))
        self.assertFalse(adapter.verify(b"x", self.SIG.hex()))
        bad = bytearray(self.SIG)
        bad[0] ^= 1
        self.assertFalse(adapter.verify(b"", bytes(bad).hex()))

    def test_sealed_reference_adapter_only(self):
        ref = SealedKeyReference(key_id="k", public_key=self.PUB,
                                 sealed_locator="os-keychain:pulpo")
        self.assertTrue(ref.adapter().verify(b"", self.SIG.hex()))


def b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


class TestWebAuthnShape(unittest.TestCase):
    def envelope(self, payload=b"payload", origin="https://pulpo.example",
                 rp="pulpo.example", flags=0x05, challenge=None):
        if challenge is None:
            challenge = b64u(hashlib.sha256(payload).digest())
        client = json.dumps({
            "type": "webauthn.get", "challenge": challenge,
            "origin": origin}).encode()
        auth = hashlib.sha256(rp.encode()).digest() + bytes([flags]) \
            + (1).to_bytes(4, "big")
        return json.dumps({
            "credential_id": "cred",
            "authenticator_data": b64u(auth),
            "client_data_json": b64u(client),
            "signature": b64u(b"\x01" * 64)}).encode().hex()

    def adapter(self, verifier=lambda pub, signed, sig: True):
        return WebAuthnAdapter(
            key_id="k", credential_id="cred", rp_id="pulpo.example",
            origin="https://pulpo.example", public_key=b"\x02" * 33,
            signature_verifier=verifier)

    def test_valid_envelope(self):
        self.assertTrue(self.adapter().verify(b"payload", self.envelope()))

    def test_wrong_challenge_origin_rp_flags_refused(self):
        a = self.adapter()
        self.assertFalse(a.verify(b"payload",
                                  self.envelope(challenge=b64u(b"x" * 32))))
        self.assertFalse(a.verify(
            b"payload", self.envelope(origin="https://evil.example")))
        self.assertFalse(a.verify(b"payload",
                                  self.envelope(rp="evil.example")))
        self.assertFalse(a.verify(b"payload", self.envelope(flags=0x01)))
        self.assertFalse(a.verify(b"payload", self.envelope(flags=0x04)))

    def test_crypto_failure_refused_unavailable_unknown(self):
        env = self.envelope()
        self.assertFalse(self.adapter(
            lambda pub, s, sig: False).verify(b"payload", env))
        self.assertIsNone(self.adapter(
            lambda pub, s, sig: None).verify(b"payload", env))


class MockAws:
    def __init__(self, valid=True):
        self.valid = valid
        self.calls = []

    def verify(self, **kw):
        self.calls.append(("verify", kw))
        return {"SignatureValid": self.valid}

    def sign(self, **kw):
        self.calls.append(("sign", kw))
        return {"Signature": b"\xab" * 64}


class TestProviderShapes(unittest.TestCase):
    def test_aws_kms_verify_sign_shape(self):
        mock = MockAws()
        a = AwsKmsAdapter(key_id="k", key_resource="arn:key", client=mock)
        self.assertTrue(a.verify(b"payload", "ab" * 64))
        self.assertEqual(mock.calls[0][1]["MessageType"], "RAW")
        self.assertEqual(a.sign(b"payload"), "ab" * 64)

    def test_aws_invalid_signature_false_outage_unknown(self):
        class InvalidSignatureException(Exception):
            pass

        class Bad:
            def verify(self, **kw):
                raise InvalidSignatureException()

        class Down:
            def verify(self, **kw):
                raise ConnectionError("down")

        self.assertFalse(AwsKmsAdapter(
            key_id="k", key_resource="r", client=Bad()).verify(
                b"p", "ab" * 64))
        self.assertIsNone(AwsKmsAdapter(
            key_id="k", key_resource="r", client=Down()).verify(
                b"p", "ab" * 64))

    def test_azure_shape_digest(self):
        seen = {}

        class Client:
            def verify(self, alg, digest, sig):
                seen.update(alg=alg, digest=digest)
                return SimpleNamespace(is_valid=True)

            def sign(self, alg, digest):
                return SimpleNamespace(signature=b"\xcd" * 64)

        a = AzureKeyVaultAdapter(key_id="k", key_resource="https://v/keys/k",
                                 client=Client())
        self.assertTrue(a.verify(b"payload", "ab" * 64))
        self.assertEqual(seen["digest"],
                         hashlib.sha256(b"payload").digest())
        self.assertEqual(a.sign(b"payload"), "cd" * 64)

    def test_gcp_shape_digest(self):
        seen = {}

        class Client:
            def asymmetric_verify(self, request):
                seen.update(request)
                return SimpleNamespace(verified=True)

            def asymmetric_sign(self, request):
                return SimpleNamespace(signature=b"\xef" * 64)

        a = GcpKmsAdapter(key_id="k", key_resource="projects/p/keys/k",
                          client=Client())
        self.assertTrue(a.verify(b"payload", "ab" * 64))
        self.assertEqual(seen["digest"]["sha256"],
                         hashlib.sha256(b"payload").digest())
        self.assertEqual(a.sign(b"payload"), "ef" * 64)

    def test_pkcs11_shape(self):
        class SignatureInvalid(Exception):
            pass

        class Key:
            def __init__(self, ok):
                self.ok = ok

            def verify(self, data, sig):
                if not self.ok:
                    raise SignatureInvalid()

            def sign(self, data):
                return b"\x11" * 64

        self.assertTrue(Pkcs11Adapter(
            key_id="k", serial="s", key=Key(True)).verify(b"p", "ab" * 64))
        self.assertFalse(Pkcs11Adapter(
            key_id="k", serial="s", key=Key(False)).verify(b"p", "ab" * 64))
        self.assertIsNone(Pkcs11Adapter(
            key_id="k", serial="s").verify(b"p", "ab" * 64))

    def test_interface_factories(self):
        for adapter in (
                webauthn_adapter(key_id="k", credential_id="c",
                                 rp_id="r", origin="o",
                                 verifier=lambda p, s: True),
                hardware_key_adapter(key_id="k", serial="s",
                                     verifier=lambda p, s: True),
                workload_identity_adapter(
                    key_id="k", issuer="i", subject="s", audience="a",
                    verifier=lambda p, s: True)):
            self.assertTrue(adapter.verify(b"p", "ab"))


class TestNoKeyMaterial(unittest.TestCase):
    def test_no_private_key_api_or_imports_of_authority(self):
        path = Path(__file__).parent.parent / "pulpo" / "signer_adapters.py"
        with open(path) as fh:
            source = fh.read()
        tree = ast.parse(source)
        names = {n.name for n in ast.walk(tree)
                 if isinstance(n, (ast.FunctionDef, ast.ClassDef))}
        for banned in ("export_key", "private_key", "derive_key",
                       "generate_key", "load_private"):
            self.assertNotIn(banned, names)
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module)
            if isinstance(node, ast.Import):
                imported.update(a.name for a in node.names)
        for banned in ("pulpo.kernel", "pulpo.state", "pulpo.service",
                       "pulpo.authority"):
            self.assertNotIn(banned, imported)


if __name__ == "__main__":
    unittest.main()
