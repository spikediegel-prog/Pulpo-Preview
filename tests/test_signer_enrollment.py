"""Adversarial tests: durable signer enrollment + captive portal.

Ephemeral test CA / synthetic authenticator only; keys generated per
run, never committed. No live CA, OCSP, FIDO, or authenticator
ceremony. Portal tests assert the unauthenticated surface leaks no
signer data and sessions stay enroll-only/narrow-only.
"""
import base64
import datetime
import hashlib
import json
import os
import stat
import tempfile
import unittest
from pathlib import Path

try:
    import cryptography  # noqa: F401
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey)
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
    HAVE_CRYPTO = True
except ImportError:
    HAVE_CRYPTO = False

from pulpo.captive_portal import (
    CaptivePortal, PortalError, validate_setup_bind)
from pulpo.signer_adapters import (
    OK, REFUSED, UNKNOWN, Bounds, SignedAct, WebAuthnPolicy,
    enroll_webauthn_credential)
from pulpo.signer_enrollment import (
    EnrollmentStoreError, SignerEnrollmentStore)

NOW = datetime.datetime(2026, 12, 17, 12, 0,
                        tzinfo=datetime.timezone.utc)
NOW_NS = int(NOW.timestamp() * 1_000_000_000)
DAY = datetime.timedelta(days=1)
BOUNDS = Bounds(verbs=("append",), target_prefixes=("audit/",),
                max_amount=100.0, envelope_hash="env1")
ACT = {"verb": "append", "target": "audit/chain", "amount": 5}
IDENTITY = "spiffe://customer.example/svc-1"
RP = "pulpo.example"
ORIGIN = "https://pulpo.example"
CHALLENGE = b"\x11" * 32
AAGUID = bytes.fromhex("00112233445566778899aabbccddeeff")
VALIDITY = {"not_before_ns": NOW_NS - 1_000_000_000,
            "not_after_ns": NOW_NS + 90 * 86400 * 1_000_000_000}


def pem_cert(cert):
    return cert.public_bytes(serialization.Encoding.PEM)


def der_cert(cert):
    return cert.public_bytes(serialization.Encoding.DER)


def name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def make_ca(cn="Customer CA", key=None, issuer=None, issuer_key=None,
            path_length=None, not_before=NOW - DAY,
            not_after=NOW + 365 * DAY, serial=1000):
    key = key or rsa.generate_private_key(65537, 2048)
    builder = (x509.CertificateBuilder()
               .subject_name(name(cn))
               .issuer_name(issuer.subject if issuer else name(cn))
               .public_key(key.public_key())
               .serial_number(serial)
               .not_valid_before(not_before)
               .not_valid_after(not_after)
               .add_extension(x509.BasicConstraints(
                   ca=True, path_length=path_length), critical=True)
               .add_extension(x509.KeyUsage(
                   digital_signature=False, content_commitment=False,
                   key_encipherment=False, data_encipherment=False,
                   key_agreement=False, key_cert_sign=True,
                   crl_sign=True, encipher_only=False,
                   decipher_only=False), critical=True))
    cert = builder.sign(issuer_key or key, hashes.SHA256())
    return cert, key


def make_leaf(ca_cert, ca_key, key=None, cn="svc-1", san=None,
              eku="default",
              digital_signature=True, not_before=NOW - DAY,
              not_after=NOW + 90 * DAY, serial=2000):
    key = key or rsa.generate_private_key(65537, 2048)
    builder = (x509.CertificateBuilder()
               .subject_name(name(cn))
               .issuer_name(ca_cert.subject)
               .public_key(key.public_key())
               .serial_number(serial)
               .not_valid_before(not_before)
               .not_valid_after(not_after)
               .add_extension(x509.BasicConstraints(
                   ca=False, path_length=None), critical=True)
               .add_extension(x509.KeyUsage(
                   digital_signature=digital_signature,
                   content_commitment=False, key_encipherment=False,
                   data_encipherment=False, key_agreement=False,
                   key_cert_sign=False, crl_sign=False,
                   encipher_only=False, decipher_only=False),
                   critical=True))
    if san is None:
        san = [x509.UniformResourceIdentifier(IDENTITY)]
    if san:
        builder = builder.add_extension(
            x509.SubjectAlternativeName(san), critical=False)
    if eku == "default":
        eku = (ExtendedKeyUsageOID.CLIENT_AUTH,)
    if eku:
        builder = builder.add_extension(
            x509.ExtendedKeyUsage(list(eku)), critical=False)
    return builder.sign(ca_key, hashes.SHA256()), key


def make_crl(ca_cert, ca_key, revoked_serials=(),
             last_update=NOW - DAY, next_update=NOW + 30 * DAY):
    builder = (x509.CertificateRevocationListBuilder()
               .issuer_name(ca_cert.subject)
               .last_update(last_update)
               .next_update(next_update))
    for serial in revoked_serials:
        builder = builder.add_revoked_certificate(
            x509.RevokedCertificateBuilder()
            .serial_number(serial)
            .revocation_date(NOW - datetime.timedelta(hours=1))
            .build())
    return builder.sign(ca_key, hashes.SHA256())


def sign_rsa(key, payload, scheme="pkcs1"):
    if scheme == "pss":
        return key.sign(payload, padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=32), hashes.SHA256()).hex()
    return key.sign(payload, padding.PKCS1v15(),
                    hashes.SHA256()).hex()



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


def enroll_credential(authenticator, policy=None, **kw):
    obj, client = authenticator.attestation(**kw)
    return enroll_webauthn_credential(
        attestation_object=obj, client_data_json=client,
        expected_challenge=CHALLENGE, rp_id=RP, origin=ORIGIN,
        policy=policy)




@unittest.skipUnless(HAVE_CRYPTO, "cryptography extra absent")
class StoreBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ca, cls.ca_key = make_ca()
        cls.leaf, cls.leaf_key = make_leaf(cls.ca, cls.ca_key)
        cls.crl = make_crl(cls.ca, cls.ca_key)

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name) / "store"
        self.store = SignerEnrollmentStore(
            self.dir, clock=lambda: NOW_NS)

    def enroll_x509(self, signer_id="svc-1", **kw):
        kw.setdefault("leaf_certificate", pem_cert(self.leaf))
        kw.setdefault("trust_anchors", [pem_cert(self.ca)])
        kw.setdefault("expected_identities", [IDENTITY])
        kw.setdefault("bounds", BOUNDS)
        kw.setdefault("validity", dict(VALIDITY))
        kw.setdefault("revocation_mode", "crl")
        kw.setdefault("crls", [self.crl.public_bytes(
            serialization.Encoding.PEM)])
        kw.setdefault("enrolled_by", "Mike Diegel")
        return self.store.enroll_x509(signer_id=signer_id, **kw)

    def signed_act(self, signer_id="svc-1", kind="x509_certificate",
                   key_id=None, signature="00"):
        return SignedAct(
            act=dict(ACT), signer_id=signer_id, adapter_kind=kind,
            key_id=key_id or signer_id, bounds=BOUNDS,
            issued_at_ns=NOW_NS - 1000,
            expires_at_ns=NOW_NS + 10_000_000_000,
            generation=0, signature=signature)


class TestStoreRoundtrip(StoreBase):
    def test_x509_roundtrip_verify_ok(self):
        record = self.enroll_x509()
        self.assertEqual(record["status"], "active")
        reopened = SignerEnrollmentStore(
            self.dir, clock=lambda: NOW_NS).load()
        registry = reopened.registry()
        act = self.signed_act()
        act = SignedAct(**{**act.__dict__,
                           "signature": sign_rsa(
                               self.leaf_key, act.payload())})
        verdict = registry.verify_act(act, current_generation=0,
                                      now_ns=NOW_NS)
        self.assertEqual(verdict.status, OK, verdict.reason)
        reading = reopened.reading()
        self.assertTrue(reading["verdict"].startswith("PASS"))
        self.assertEqual(reading["entry_count"], 1)

    def test_ed25519_roundtrip(self):
        key = Ed25519PrivateKey.generate()
        public = key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.store.enroll_ed25519(
            signer_id="local-1", public_key=public, bounds=BOUNDS,
            validity=dict(VALIDITY), enrolled_by="Mike Diegel")
        registry = SignerEnrollmentStore(
            self.dir, clock=lambda: NOW_NS).load().registry()
        act = self.signed_act("local-1", "local_ed25519")
        act = SignedAct(**{**act.__dict__,
                           "signature": key.sign(act.payload()).hex()})
        self.assertEqual(
            registry.verify_act(act, current_generation=0,
                                now_ns=NOW_NS).status, OK)

    def test_webauthn_counter_persists_and_regression_refuses(self):
        auth = SyntheticAuthenticator()
        credential = enroll_credential(auth)
        self.store.enroll_webauthn(
            signer_id="passkey-1", credential=credential,
            bounds=BOUNDS, validity=dict(VALIDITY),
            enrolled_by="Mike Diegel")
        reopened = SignerEnrollmentStore(
            self.dir, clock=lambda: NOW_NS).load()
        registry = reopened.registry()
        act = self.signed_act("passkey-1", "webauthn_passkey")
        envelope = auth.assertion_envelope(
            payload=act.payload(), sign_count=6)
        act = SignedAct(**{**act.__dict__, "signature": envelope})
        self.assertEqual(
            registry.verify_act(act, current_generation=0,
                                now_ns=NOW_NS).status, OK)
        # Reopen: counter survived; replaying count 6 refuses.
        registry2 = SignerEnrollmentStore(
            self.dir, clock=lambda: NOW_NS).load().registry()
        verdict = registry2.verify_act(act, current_generation=0,
                                       now_ns=NOW_NS)
        self.assertEqual(verdict.status, REFUSED)

    def test_modes_0600_0700(self):
        self.enroll_x509()
        self.assertEqual(
            stat.S_IMODE(os.stat(self.dir).st_mode), 0o700)
        for name in ("signer-enrollment.json",
                     "signer-enrollment.pin"):
            self.assertEqual(
                stat.S_IMODE(os.stat(self.dir / name).st_mode), 0o600)

    def test_empty_store_reading(self):
        reading = SignerEnrollmentStore.inspect(self.dir)
        self.assertEqual(reading["signers"], {})
        self.assertTrue(reading["verdict"].startswith("PASS"))


class TestStoreRefusals(StoreBase):
    def test_tamper_unknown_refuse(self):
        self.enroll_x509()
        ledger = self.dir / "signer-enrollment.json"
        data = json.loads(ledger.read_text())
        data["entries"][0]["payload"]["record"]["bounds"]["verbs"] = [
            "append", "delete"]
        ledger.write_text(json.dumps(data))
        reading = SignerEnrollmentStore.inspect(self.dir)
        self.assertEqual(reading["verdict"], "UNKNOWN")
        with self.assertRaises(EnrollmentStoreError):
            SignerEnrollmentStore(self.dir).load()

    def test_pin_mismatch_and_truncation_unknown(self):
        self.enroll_x509()
        pin = self.dir / "signer-enrollment.pin"
        pin.write_text(json.dumps(
            {"schema": "pulpo.signer-enrollment.v1",
             "manifest_hash": "0" * 64, "entry_count": 1}))
        self.assertEqual(
            SignerEnrollmentStore.inspect(self.dir)["verdict"],
            "UNKNOWN")
        ledger = self.dir / "signer-enrollment.json"
        ledger.write_bytes(ledger.read_bytes()[:40])
        self.assertEqual(
            SignerEnrollmentStore.inspect(self.dir)["verdict"],
            "UNKNOWN")

    def test_duplicate_signer_and_credential_refuse(self):
        self.enroll_x509()
        with self.assertRaises(EnrollmentStoreError):
            self.enroll_x509()
        with self.assertRaises(EnrollmentStoreError):
            self.enroll_x509(signer_id="svc-2")

    def test_substituted_fingerprint_refuse(self):
        self.enroll_x509()
        # Rebuild a ledger whose record fingerprint lies, with chain
        # and pin recomputed: derived-fingerprint check must refuse.
        ledger = self.dir / "signer-enrollment.json"
        data = json.loads(ledger.read_text())
        entry = data["entries"][0]
        entry["payload"]["record"]["fingerprint"] = "f" * 64
        body = {k: v for k, v in entry.items() if k != "entry_hash"}
        from pulpo.signer_enrollment import _hash
        entry["entry_hash"] = _hash(body)
        ledger.write_text(json.dumps(data))
        store = SignerEnrollmentStore(self.dir, clock=lambda: NOW_NS)
        manifest = store._manifest_hash(data["entries"])
        (self.dir / "signer-enrollment.pin").write_text(json.dumps(
            {"schema": "pulpo.signer-enrollment.v1",
             "manifest_hash": manifest, "entry_count": 1}))
        self.assertEqual(
            SignerEnrollmentStore.inspect(self.dir)["verdict"],
            "UNKNOWN")

    def test_private_key_pem_refused(self):
        private_pem = self.leaf_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption())
        with self.assertRaises(EnrollmentStoreError) as ctx:
            self.enroll_x509(leaf_certificate=private_pem)
        self.assertIn("private key", str(ctx.exception).lower())

    def test_callback_kind_refuses_durable(self):
        from pulpo.signer_adapters import cloud_kms_adapter
        adapter = cloud_kms_adapter(
            provider="aws", key_id="k", key_resource="arn:x",
            verifier=lambda payload, sig: True)
        with self.assertRaises(EnrollmentStoreError) as ctx:
            self.store.enroll_adapter(
                signer_id="kms-1", adapter=adapter, bounds=BOUNDS,
                validity=dict(VALIDITY), enrolled_by="Mike Diegel")
        self.assertIn("deployment-constructed", str(ctx.exception))

    def test_wrong_ca_and_identity_refuse(self):
        other_ca, _ = make_ca(cn="Other CA", serial=3000)
        with self.assertRaises(Exception):
            self.enroll_x509(trust_anchors=[pem_cert(other_ca)])
        with self.assertRaises(Exception):
            self.enroll_x509(
                expected_identities=["spiffe://customer.example/nope"])

    def test_null_expiry_refused(self):
        with self.assertRaises(EnrollmentStoreError):
            self.enroll_x509(validity={"not_before_ns": NOW_NS,
                                       "not_after_ns": None})


class TestRevokeRotate(StoreBase):
    def test_revoke_blocks_verify(self):
        self.enroll_x509()
        record = self.store.revoke(
            "svc-1", revoked_by="Mike Diegel", reason="key retired")
        self.assertEqual(record["status"], "revoked")
        registry = SignerEnrollmentStore(
            self.dir, clock=lambda: NOW_NS).load().registry()
        act = self.signed_act()
        act = SignedAct(**{**act.__dict__,
                           "signature": sign_rsa(
                               self.leaf_key, act.payload())})
        self.assertEqual(
            registry.verify_act(act, current_generation=0,
                                now_ns=NOW_NS).status, UNKNOWN)

    def _rotate_config(self, leaf, identity=IDENTITY):
        return {
            "key_id": "svc-1b",
            "leaf_pem": pem_cert(leaf).decode(),
            "trust_anchors_pem": [pem_cert(self.ca).decode()],
            "intermediates_pem": [],
            "expected_identities": [identity],
            "revocation_mode": "crl",
            "crls_pem": [self.crl.public_bytes(
                serialization.Encoding.PEM).decode()],
            "required_eku": ["clientAuth", "codeSigning"],
            "signature_scheme": None,
            "allow_cn_identity": False,
            "allow_self_signed_leaf": False,
        }

    def test_rotation_narrower_ok_wider_refuses(self):
        self.enroll_x509()
        leaf2, _ = make_leaf(self.ca, self.ca_key, serial=2001)
        narrower = Bounds(verbs=("append",),
                          target_prefixes=("audit/chain",),
                          max_amount=50.0, envelope_hash="env1")
        record = self.store.rotate(
            "svc-1", signer_id="svc-1b", kind="x509_certificate",
            config=self._rotate_config(leaf2), bounds=narrower,
            validity=dict(VALIDITY), rotated_by="Mike Diegel")
        self.assertEqual(record["status"], "active")
        reading = self.store.reading()
        self.assertEqual(reading["signers"]["svc-1"]["status"],
                         "revoked")
        leaf3, _ = make_leaf(self.ca, self.ca_key, serial=2002)
        wider = Bounds(verbs=("append", "delete"),
                       target_prefixes=("audit/",),
                       max_amount=50.0, envelope_hash="env1")
        config = self._rotate_config(leaf3)
        config["key_id"] = "svc-1c"
        with self.assertRaises(EnrollmentStoreError):
            self.store.rotate(
                "svc-1b", signer_id="svc-1c", kind="x509_certificate",
                config=config, bounds=wider,
                validity=dict(VALIDITY), rotated_by="Mike Diegel")


class TestPortal(unittest.TestCase):
    def setUp(self):
        self.now = [1_000_000.0]
        self.generation = [0]
        self.portal = CaptivePortal(
            box_name="Pulpo Test Box",
            trusted_origin="https://pulpo.example",
            setup_state=lambda: "setup",
            store_health=lambda: "PASS_WITH_BOUNDARIES",
            generation=lambda: self.generation[0],
            clock=lambda: self.now[0])

    def test_disabled_by_default_and_bind_refusals(self):
        self.assertFalse(self.portal.enabled)
        with self.assertRaises(PortalError):
            validate_setup_bind("192.168.50.1",
                                explicitly_enabled=False)
        with self.assertRaises(PortalError):
            validate_setup_bind("0.0.0.0", explicitly_enabled=True)
        self.assertEqual(
            validate_setup_bind("192.168.50.1",
                                explicitly_enabled=True),
            "192.168.50.1")
        code, _, _ = self.portal.probe_response("/generate_204")
        self.assertEqual(code, 204)

    def test_probes_redirect_when_enabled(self):
        self.portal.issue_code(issued_by="Mike Diegel")
        for path in ("/hotspot-detect.html", "/generate_204",
                     "/connecttest.txt", "/ncsi.txt",
                     "/canonical.html"):
            code, headers, _ = self.portal.probe_response(path)
            self.assertEqual(code, 302, path)
            self.assertEqual(headers["Location"], "/portal")

    def test_public_surface_leaks_nothing(self):
        self.portal.issue_code(issued_by="Mike Diegel")
        public = json.dumps(self.portal.public_status())
        page = self.portal.portal_page().decode()
        for forbidden in ("fp=", "signer_id", "bounds",
                          "PRIVATE", "token"):
            self.assertNotIn(forbidden, public)
            self.assertNotIn(forbidden, page)

    def test_code_single_use_and_session_enroll_only(self):
        issued = self.portal.issue_code(
            issued_by="Mike Diegel", ceiling=BOUNDS)
        result = self.portal.verify_code(issued["code"],
                                         client_id="phone")
        token = result["enrollment_session"]
        with self.assertRaises(PortalError):
            self.portal.verify_code(issued["code"], client_id="phone")
        self.portal.authorize(token, "enroll_x509", BOUNDS)
        for action in ("list_signers", "revoke", "widen_bounds"):
            with self.assertRaises(PortalError):
                self.portal.authorize(token, action, BOUNDS)
        wider = Bounds(verbs=("append", "delete"),
                       target_prefixes=("audit/",),
                       max_amount=100.0, envelope_hash="env1")
        with self.assertRaises(PortalError):
            self.portal.authorize(token, "enroll_x509", wider)
        self.portal.complete_session(token)
        self.assertFalse(self.portal.enabled)
        with self.assertRaises(PortalError):
            self.portal.authorize(token, "enroll_x509", BOUNDS)

    def test_wrong_code_attempt_limit_locks_and_portal_off(self):
        self.portal.issue_code(issued_by="Mike Diegel")
        for _ in range(5):
            with self.assertRaises(PortalError):
                self.portal.verify_code("AAAA-AAAA",
                                        client_id="attacker")
        self.assertFalse(self.portal.enabled)

    def test_expired_code_and_generation_bump_invalidate(self):
        issued = self.portal.issue_code(issued_by="Mike Diegel")
        self.now[0] += 601
        with self.assertRaises(PortalError):
            self.portal.verify_code(issued["code"], client_id="phone")
        issued = self.portal.issue_code(issued_by="Mike Diegel")
        result = self.portal.verify_code(issued["code"],
                                         client_id="phone")
        self.generation[0] += 1
        with self.assertRaises(PortalError):
            self.portal.authorize(
                result["enrollment_session"], "enroll_x509", BOUNDS)


if __name__ == "__main__":
    unittest.main()
