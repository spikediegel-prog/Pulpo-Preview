"""Adversarial tests: WebAuthn biometric-or-PIN unlock enrollment.

Synthetic authenticator only: ephemeral keys generated per run, never
committed, no live authenticator ceremony, no biometric data anywhere.
The UV flag proves user verification on the device; these tests assert
the module never claims which method (biometric vs PIN) was used.
"""
import base64
import dataclasses
import hashlib
import json
import unittest

try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey)
    from cryptography.x509.oid import NameOID
    HAS_CRYPTO = True
except ImportError:
    HAS_CRYPTO = False

from pulpo.signer_adapters import (
    OK, REFUSED, Bounds, SignedAct, SignerRegistry, WebAuthnAdapter,
    WebAuthnPolicy, enroll_webauthn_credential,
    webauthn_act_challenge, webauthn_authentication_options,
    webauthn_registration_options,
)

RP = "pulpo.example"
ORIGIN = "https://pulpo.example"
CHALLENGE = b"\x11" * 32
AAGUID = bytes.fromhex("00112233445566778899aabbccddeeff")
NOW = 1_000_000_000_000
BOUNDS = Bounds(verbs=("append",), target_prefixes=("audit/",),
                max_amount=100.0, envelope_hash="env1")


def b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


# --- minimal CBOR encoder (test-side synthetic authenticator) ----------

def cbor(value) -> bytes:
    if value is False:
        return b"\xf4"
    if value is True:
        return b"\xf5"
    if value is None:
        return b"\xf6"
    if isinstance(value, int):
        if value >= 0:
            return _cbor_head(0, value)
        return _cbor_head(1, -1 - value)
    if isinstance(value, bytes):
        return _cbor_head(2, len(value)) + value
    if isinstance(value, str):
        raw = value.encode()
        return _cbor_head(3, len(raw)) + raw
    if isinstance(value, list):
        return _cbor_head(4, len(value)) + b"".join(cbor(v) for v in value)
    if isinstance(value, dict):
        out = _cbor_head(5, len(value))
        for key, item in value.items():
            out += cbor(key) + cbor(item)
        return out
    raise TypeError(value)


def _cbor_head(major: int, arg: int) -> bytes:
    if arg < 24:
        return bytes([(major << 5) | arg])
    if arg < 256:
        return bytes([(major << 5) | 24, arg])
    if arg < 65536:
        return bytes([(major << 5) | 25]) + arg.to_bytes(2, "big")
    return bytes([(major << 5) | 26]) + arg.to_bytes(4, "big")


class SyntheticAuthenticator:
    """Ephemeral credential key + ceremony byte builders."""

    def __init__(self, algorithm="es256", credential_id=b"cred-id-1",
                 aaguid=AAGUID, rsa_bits=2048):
        self.algorithm = algorithm
        self.credential_id = credential_id
        self.aaguid = aaguid
        if algorithm == "es256":
            self.key = ec.generate_private_key(ec.SECP256R1())
        elif algorithm == "rs256":
            self.key = rsa.generate_private_key(
                public_exponent=65537, key_size=rsa_bits)
        elif algorithm == "eddsa":
            self.key = Ed25519PrivateKey.generate()
        else:
            raise ValueError(algorithm)

    def cose_key(self) -> dict:
        pub = self.key.public_key()
        if self.algorithm == "es256":
            numbers = pub.public_numbers()
            return {1: 2, 3: -7, -1: 1,
                    -2: numbers.x.to_bytes(32, "big"),
                    -3: numbers.y.to_bytes(32, "big")}
        if self.algorithm == "rs256":
            numbers = pub.public_numbers()
            return {1: 3, 3: -257,
                    -1: numbers.n.to_bytes(
                        (numbers.n.bit_length() + 7) // 8, "big"),
                    -2: numbers.e.to_bytes(
                        (numbers.e.bit_length() + 7) // 8, "big")}
        raw = pub.public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw)
        return {1: 1, 3: -8, -1: 6, -2: raw}

    def sign(self, data: bytes) -> bytes:
        if self.algorithm == "es256":
            return self.key.sign(data, ec.ECDSA(hashes.SHA256()))
        if self.algorithm == "rs256":
            return self.key.sign(data, padding.PKCS1v15(), hashes.SHA256())
        return self.key.sign(data)

    def auth_data(self, flags=0x45, sign_count=5, rp=RP,
                  attested=True) -> bytes:
        # default flags: UP | UV | AT
        raw = hashlib.sha256(rp.encode()).digest() \
            + bytes([flags]) + sign_count.to_bytes(4, "big")
        if attested:
            raw += self.aaguid \
                + len(self.credential_id).to_bytes(2, "big") \
                + self.credential_id + cbor(self.cose_key())
        return raw

    def client_data(self, ceremony="create", challenge=CHALLENGE,
                    origin=ORIGIN, cross_origin=False) -> bytes:
        return json.dumps({
            "type": f"webauthn.{ceremony}",
            "challenge": b64u(challenge) if isinstance(
                challenge, bytes) else challenge,
            "origin": origin,
            "crossOrigin": cross_origin,
        }).encode()

    def attestation(self, fmt="none", flags=0x45, sign_count=5,
                    challenge=CHALLENGE, origin=ORIGIN, rp=RP,
                    cross_origin=False, att_stmt=None, tamper_sig=False):
        auth = self.auth_data(flags=flags, sign_count=sign_count, rp=rp)
        client = self.client_data("create", challenge, origin, cross_origin)
        if att_stmt is None:
            if fmt == "none":
                att_stmt = {}
            elif fmt == "packed":
                sig = self.sign(auth + hashlib.sha256(client).digest())
                if tamper_sig:
                    sig = bytes([sig[0] ^ 1]) + sig[1:]
                att_stmt = {"alg": {"es256": -7, "eddsa": -8,
                                    "rs256": -257}[self.algorithm],
                            "sig": sig}
            else:
                att_stmt = {}
        obj = cbor({"fmt": fmt, "attStmt": att_stmt, "authData": auth})
        return obj, client

    def assertion_envelope(self, payload=b"payload", flags=0x05,
                           sign_count=6, origin=ORIGIN, rp=RP,
                           cross_origin=False, credential_id=None,
                           challenge=None, tamper_sig=False) -> str:
        if challenge is None:
            challenge = hashlib.sha256(payload).digest()
        client = self.client_data("get", challenge, origin, cross_origin)
        auth = self.auth_data(flags=flags, sign_count=sign_count, rp=rp,
                              attested=False)
        sig = self.sign(auth + hashlib.sha256(client).digest())
        if tamper_sig:
            sig = bytes([sig[0] ^ 1]) + sig[1:]
        envelope = {
            "credential_id": b64u(
                self.credential_id if credential_id is None
                else credential_id),
            "authenticator_data": b64u(auth),
            "client_data_json": b64u(client),
            "signature": b64u(sig),
        }
        return json.dumps(envelope).encode().hex()


def enroll(authenticator, policy=None, **kw):
    obj, client = authenticator.attestation(**kw)
    return enroll_webauthn_credential(
        attestation_object=obj, client_data_json=client,
        expected_challenge=CHALLENGE, rp_id=RP, origin=ORIGIN,
        policy=policy)


@unittest.skipUnless(HAS_CRYPTO, "cryptography extra required")
class TestEnrollment(unittest.TestCase):
    def test_none_es256_enrolls_with_boundary(self):
        record = enroll(SyntheticAuthenticator())
        self.assertEqual(record.algorithm, "es256")
        self.assertEqual(record.credential_id, b64u(b"cred-id-1"))
        self.assertEqual(record.aaguid, AAGUID.hex())
        self.assertEqual(record.sign_count, 5)
        self.assertFalse(record.attestation_verified)
        self.assertIn("fmt=none", record.attestation_boundary)
        reading = record.reading()
        self.assertEqual(reading["user_verification_method"],
                         "not_identified_by_webauthn_uv_flag")
        self.assertIn("none", reading["biometric_claim"])

    def test_packed_self_attestation_ok_tampered_refused(self):
        auth = SyntheticAuthenticator()
        record = enroll(auth, fmt="packed")
        self.assertTrue(record.attestation_verified)
        self.assertIn("self-attestation", record.attestation_boundary)
        with self.assertRaises(ValueError):
            enroll(auth, fmt="packed", tamper_sig=True)

    def test_none_refused_when_attestation_required(self):
        with self.assertRaises(ValueError):
            enroll(SyntheticAuthenticator(),
                   policy=WebAuthnPolicy(require_attestation=True))

    def test_unsupported_fmt_explicit_refusal(self):
        for fmt in ("tpm", "android-key", "apple", "fido-u2f"):
            with self.assertRaisesRegex(ValueError, "unsupported"):
                enroll(SyntheticAuthenticator(), fmt=fmt)

    def test_rs256_windows_hello_shape_enrolls_and_asserts(self):
        auth = SyntheticAuthenticator("rs256")
        record = enroll(auth, fmt="packed")
        self.assertEqual(record.algorithm, "rs256")
        adapter = record.adapter(key_id="k1")
        self.assertTrue(adapter.verify(
            b"payload", auth.assertion_envelope()))
        self.assertEqual(adapter.reading()["last_assertion"]["algorithm"],
                         "rs256")

    def test_eddsa_enrolls_and_asserts(self):
        auth = SyntheticAuthenticator("eddsa")
        record = enroll(auth)
        self.assertTrue(record.adapter(key_id="k").verify(
            b"payload", auth.assertion_envelope()))

    def test_weak_rsa_refused(self):
        with self.assertRaisesRegex(ValueError, "2048"):
            enroll(SyntheticAuthenticator("rs256", rsa_bits=1024))

    def test_uv_up_required_at_enrollment(self):
        with self.assertRaises(ValueError):
            enroll(SyntheticAuthenticator(), flags=0x41)  # UP+AT, no UV
        with self.assertRaises(ValueError):
            enroll(SyntheticAuthenticator(), flags=0x44)  # UV+AT, no UP
        # UV not required by explicit policy: enrolls, boundary is policy.
        record = enroll(SyntheticAuthenticator(), flags=0x41,
                        policy=WebAuthnPolicy(require_user_verified=False))
        self.assertFalse(record.user_verified)

    def test_wrong_origin_rp_challenge_cross_origin_refused(self):
        auth = SyntheticAuthenticator()
        with self.assertRaises(ValueError):
            enroll(auth, origin="https://evil.example")
        with self.assertRaises(ValueError):
            enroll(auth, rp="evil.example")
        with self.assertRaises(ValueError):
            enroll(auth, challenge=b"\x22" * 32)
        with self.assertRaises(ValueError):
            enroll(auth, cross_origin=True)

    def test_aaguid_allowlist(self):
        auth = SyntheticAuthenticator()
        record = enroll(auth, policy=WebAuthnPolicy(
            aaguid_allowlist=(AAGUID.hex(),)))
        self.assertEqual(record.aaguid, AAGUID.hex())
        with self.assertRaisesRegex(ValueError, "aaguid"):
            enroll(auth, policy=WebAuthnPolicy(
                aaguid_allowlist=("00" * 16,)))

    def test_synced_credential_policy_at_enrollment(self):
        auth = SyntheticAuthenticator()
        synced = 0x45 | 0x08 | 0x10  # UP|UV|AT|BE|BS
        with self.assertRaises(ValueError):  # default: not explicit
            enroll(auth, flags=synced)
        with self.assertRaises(ValueError):  # device-bound required
            enroll(auth, flags=synced,
                   policy=WebAuthnPolicy(require_device_bound=True))
        record = enroll(auth, flags=synced, policy=WebAuthnPolicy(
            allow_synced_passkey=True))
        self.assertTrue(record.backup_eligible)
        self.assertIn("synced", record.reading()
                      ["synced_passkey_boundary"])

    def test_malformed_cbor_refused(self):
        auth = SyntheticAuthenticator()
        obj, client = auth.attestation()
        for bad in (obj[:10], obj + b"\x00", b"\xff" * 8, b""):
            with self.assertRaises(ValueError):
                enroll_webauthn_credential(
                    attestation_object=bad, client_data_json=client,
                    expected_challenge=CHALLENGE, rp_id=RP, origin=ORIGIN)

    def test_packed_x5c_chain_to_pinned_root(self):
        import datetime
        auth = SyntheticAuthenticator()
        root_key = ec.generate_private_key(ec.SECP256R1())
        att_key = ec.generate_private_key(ec.SECP256R1())
        now = datetime.datetime.now(datetime.timezone.utc)

        def name(cn):
            return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])

        root = (x509.CertificateBuilder()
                .subject_name(name("Attestation Root"))
                .issuer_name(name("Attestation Root"))
                .public_key(root_key.public_key())
                .serial_number(1)
                .not_valid_before(now - datetime.timedelta(days=1))
                .not_valid_after(now + datetime.timedelta(days=30))
                .add_extension(x509.BasicConstraints(True, 0), True)
                .sign(root_key, hashes.SHA256()))
        leaf = (x509.CertificateBuilder()
                .subject_name(name("Attestation Leaf"))
                .issuer_name(name("Attestation Root"))
                .public_key(att_key.public_key())
                .serial_number(2)
                .not_valid_before(now - datetime.timedelta(days=1))
                .not_valid_after(now + datetime.timedelta(days=30))
                .add_extension(x509.BasicConstraints(False, None), True)
                .sign(root_key, hashes.SHA256()))
        auth_data = auth.auth_data()
        client = auth.client_data("create")
        sig = att_key.sign(auth_data + hashlib.sha256(client).digest(),
                           ec.ECDSA(hashes.SHA256()))
        stmt = {"alg": -7, "sig": sig, "x5c": [
            leaf.public_bytes(serialization.Encoding.DER)]}
        obj = cbor({"fmt": "packed", "attStmt": stmt,
                    "authData": auth_data})
        root_der = root.public_bytes(serialization.Encoding.DER)
        record = enroll_webauthn_credential(
            attestation_object=obj, client_data_json=client,
            expected_challenge=CHALLENGE, rp_id=RP, origin=ORIGIN,
            policy=WebAuthnPolicy(require_attestation=True,
                                  attestation_roots=(root_der,)))
        self.assertTrue(record.attestation_verified)
        self.assertIn("pinned", record.attestation_boundary)
        # Without pinned roots + require_attestation: refuse.
        with self.assertRaises(ValueError):
            enroll_webauthn_credential(
                attestation_object=obj, client_data_json=client,
                expected_challenge=CHALLENGE, rp_id=RP, origin=ORIGIN,
                policy=WebAuthnPolicy(require_attestation=True))
        # Without roots and without requirement: boundary, not verified.
        record = enroll_webauthn_credential(
            attestation_object=obj, client_data_json=client,
            expected_challenge=CHALLENGE, rp_id=RP, origin=ORIGIN)
        self.assertFalse(record.attestation_verified)
        self.assertIn("unverified", record.attestation_boundary)


@unittest.skipUnless(HAS_CRYPTO, "cryptography extra required")
class TestAssertion(unittest.TestCase):
    def setUp(self):
        self.auth = SyntheticAuthenticator()
        self.record = enroll(self.auth)
        self.store = {}
        self.adapter = self.record.adapter(
            key_id="k1",
            counter_read=lambda cid: self.store.get(cid),
            counter_record=lambda cid, n: self.store.__setitem__(cid, n))

    def test_valid_assertion_and_reading_never_claims_biometric(self):
        self.assertTrue(self.adapter.verify(
            b"payload", self.auth.assertion_envelope(sign_count=6)))
        last = self.adapter.reading()["last_assertion"]
        self.assertTrue(last["user_verified"])
        self.assertEqual(last["user_verification_method"],
                         "not_identified_by_webauthn_uv_flag")
        self.assertEqual(last["biometric_claim"], "none")
        self.assertEqual(last["sign_count"], 6)
        self.assertEqual(self.store[self.record.credential_id], 6)

    def test_uv_up_missing_refused(self):
        self.assertFalse(self.adapter.verify(
            b"payload", self.auth.assertion_envelope(flags=0x01)))
        self.assertFalse(self.adapter.verify(
            b"payload", self.auth.assertion_envelope(flags=0x04)))

    def test_wrong_origin_rp_challenge_cross_origin_credential(self):
        a, auth = self.adapter, self.auth
        self.assertFalse(a.verify(b"payload", auth.assertion_envelope(
            origin="https://evil.example")))
        self.assertFalse(a.verify(b"payload", auth.assertion_envelope(
            rp="evil.example")))
        self.assertFalse(a.verify(b"payload", auth.assertion_envelope(
            challenge=b"\x99" * 32)))
        self.assertFalse(a.verify(b"payload", auth.assertion_envelope(
            cross_origin=True)))
        self.assertFalse(a.verify(b"payload", auth.assertion_envelope(
            credential_id=b"other-cred")))
        self.assertFalse(a.verify(b"payload", auth.assertion_envelope(
            tamper_sig=True)))
        self.assertFalse(a.verify(b"other", auth.assertion_envelope()))

    def test_counter_regression_and_equal_refused(self):
        self.assertTrue(self.adapter.verify(
            b"payload", self.auth.assertion_envelope(sign_count=6)))
        # Replay of the same count and a regression both refuse (clone).
        self.assertFalse(self.adapter.verify(
            b"payload", self.auth.assertion_envelope(sign_count=6)))
        self.assertFalse(self.adapter.verify(
            b"payload", self.auth.assertion_envelope(sign_count=3)))
        self.assertTrue(self.adapter.verify(
            b"payload", self.auth.assertion_envelope(sign_count=7)))

    def test_counter_at_enrollment_value_refused(self):
        # Enrollment pinned count 5; first assertion must exceed it.
        self.assertFalse(self.adapter.verify(
            b"payload", self.auth.assertion_envelope(sign_count=5)))

    def test_zero_counter_device_bound_refused_synced_ok(self):
        self.assertFalse(self.adapter.verify(
            b"payload", self.auth.assertion_envelope(sign_count=0)))
        synced_auth = SyntheticAuthenticator()
        record = enroll(synced_auth, flags=0x45 | 0x08 | 0x10,
                        policy=WebAuthnPolicy(allow_synced_passkey=True))
        store = {}
        adapter = record.adapter(
            key_id="k", policy=WebAuthnPolicy(allow_synced_passkey=True),
            counter_read=lambda cid: store.get(cid),
            counter_record=lambda cid, n: store.__setitem__(cid, n))
        self.assertTrue(adapter.verify(
            b"payload", synced_auth.assertion_envelope(
                flags=0x05 | 0x08 | 0x10, sign_count=0)))
        self.assertIn("synced", adapter.reading()["last_assertion"]
                      ["synced_passkey_boundary"])

    def test_synced_assertion_refused_under_device_bound(self):
        adapter = self.record.adapter(
            key_id="k",
            policy=WebAuthnPolicy(require_device_bound=True))
        self.assertFalse(adapter.verify(
            b"payload", self.auth.assertion_envelope(
                flags=0x05 | 0x08 | 0x10, sign_count=6)))

    def test_backup_state_flip_under_synced_policy_boundary(self):
        auth = SyntheticAuthenticator()
        record = enroll(auth, flags=0x45 | 0x08,  # BE, not yet backed up
                        policy=WebAuthnPolicy(allow_synced_passkey=True))
        adapter = record.adapter(
            key_id="k", policy=WebAuthnPolicy(allow_synced_passkey=True))
        self.assertTrue(adapter.verify(
            b"payload", auth.assertion_envelope(
                flags=0x05 | 0x08 | 0x10, sign_count=6)))
        boundary = adapter.reading()["last_assertion"][
            "synced_passkey_boundary"]
        self.assertIn("backup state changed", boundary)

    def test_counter_store_unavailable_unknown(self):
        def down(cid):
            raise ConnectionError("store down")
        adapter = self.record.adapter(
            key_id="k", counter_read=down,
            counter_record=lambda cid, n: None)
        self.assertIsNone(adapter.verify(
            b"payload", self.auth.assertion_envelope(sign_count=6)))

    def test_no_counter_store_boundary_stated(self):
        adapter = self.record.adapter(key_id="k")
        self.assertIn("NOT CONFIGURED",
                      adapter.reading()["sign_counter_clone_detection"])
        self.assertTrue(adapter.verify(
            b"payload", self.auth.assertion_envelope(sign_count=6)))

    def test_half_configured_counter_store_refused(self):
        with self.assertRaises(ValueError):
            self.record.adapter(key_id="k",
                                counter_read=lambda cid: None)

    def test_malformed_envelope_no_exception(self):
        for bad in ("zz", "00", json.dumps({}).encode().hex(),
                    json.dumps({"credential_id": self.record.credential_id,
                                "authenticator_data": "!!",
                                "client_data_json": "!!",
                                "signature": "!!"}).encode().hex()):
            self.assertFalse(self.adapter.verify(b"payload", bad))

    def test_registry_four_checks_end_to_end(self):
        reg = SignerRegistry()
        reg.register("alice", self.adapter, BOUNDS)
        act = SignedAct(
            act={"verb": "append", "target": "audit/chain", "amount": 5},
            signer_id="alice", adapter_kind="webauthn_passkey",
            key_id="k1", bounds=BOUNDS, issued_at_ns=NOW - 10,
            expires_at_ns=NOW + 10 ** 12, generation=3, signature="00")
        envelope = self.auth.assertion_envelope(
            payload=act.payload(), sign_count=6)
        act = dataclasses.replace(act, signature=envelope)
        verdict = reg.verify_act(act, current_generation=3, now_ns=NOW)
        self.assertEqual((verdict.status, verdict.reason), (OK, "valid"))
        # Same envelope replayed: counter regression refuses at registry.
        verdict = reg.verify_act(act, current_generation=3, now_ns=NOW)
        self.assertEqual(verdict.status, REFUSED)
        # Out-of-bounds act refuses before signature is even consulted.
        bad = dataclasses.replace(
            act, act={"verb": "append", "target": "audit/chain",
                      "amount": 5000})
        verdict = reg.verify_act(bad, current_generation=3, now_ns=NOW)
        self.assertEqual(verdict.status, REFUSED)


@unittest.skipUnless(HAS_CRYPTO, "cryptography extra required")
class TestCeremonyOptions(unittest.TestCase):
    def test_registration_options(self):
        options = webauthn_registration_options(
            rp_id=RP, rp_name="Pulpo", user_handle=b"\x01" * 16,
            user_name="alice", challenge=CHALLENGE)
        self.assertEqual(options["challenge"], b64u(CHALLENGE))
        self.assertEqual(
            [p["alg"] for p in options["pubKeyCredParams"]],
            [-7, -8, -257])
        self.assertEqual(options["authenticatorSelection"]
                         ["userVerification"], "required")
        with self.assertRaises(ValueError):
            webauthn_registration_options(
                rp_id=RP, rp_name="Pulpo", user_handle=b"\x01" * 16,
                user_name="alice", challenge=b"short")

    def test_authentication_options_bound_to_payload(self):
        options = webauthn_authentication_options(
            rp_id=RP, payload=b"payload", credential_id=b"cred-id-1")
        self.assertEqual(options["challenge"],
                         webauthn_act_challenge(b"payload"))
        self.assertEqual(options["allowCredentials"][0]["id"],
                         b64u(b"cred-id-1"))
        self.assertEqual(options["userVerification"], "required")
        self.assertNotEqual(
            options["challenge"],
            webauthn_authentication_options(
                rp_id=RP, payload=b"other",
                credential_id=b"cred-id-1")["challenge"])


if __name__ == "__main__":
    unittest.main()
