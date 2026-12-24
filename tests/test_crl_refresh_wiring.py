"""CRL refresh wiring: Lane 2a defect reproduction + closure.

Defect (live, 2026-12-23): enrolled x509 signer pinned CRL v1; CA
revoked the leaf and published CRL v2; a fresh signed act still
passed because no in-place CRL refresh reached the enrollment store.
These tests pin the closure: refresh is a hash-chained ledger event,
monotonic per issuer, narrow-only (revoked stays revoked even if a
later CRL drops the serial), and the registry names the refusal
certificate_revoked instead of invalid_signature.

Ephemeral in-memory test CA only; no live CA call.
"""
import datetime
import tempfile
import unittest

try:
    import cryptography  # noqa: F401
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding, rsa
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
    HAVE_CRYPTO = True
except ImportError:
    HAVE_CRYPTO = False

from pulpo.signer_adapters import Bounds, SignedAct
from pulpo.signer_enrollment import (
    EnrollmentStoreError, SignerEnrollmentStore)

NOW = datetime.datetime(2026, 12, 23, 12, 0,
                        tzinfo=datetime.timezone.utc)
NOW_NS = int(NOW.timestamp()) * 10 ** 9
DAY = datetime.timedelta(days=1)
BOUNDS = Bounds(verbs=("append",), target_prefixes=("audit/",),
                max_amount=10.0, envelope_hash="env1")
IDENTITY = "spiffe://customer.example/svc-1"
VALIDITY = {"not_before_ns": NOW_NS - 10 ** 9,
            "not_after_ns": NOW_NS + 10 ** 12}


def _name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _pem(obj):
    return obj.public_bytes(serialization.Encoding.PEM)


def make_ca(cn="Customer CA", issuer=None, issuer_key=None,
            path_length=None, serial=1000):
    key = rsa.generate_private_key(65537, 2048)
    cert = (x509.CertificateBuilder()
            .subject_name(_name(cn))
            .issuer_name(issuer.subject if issuer else _name(cn))
            .public_key(key.public_key())
            .serial_number(serial)
            .not_valid_before(NOW - DAY)
            .not_valid_after(NOW + 365 * DAY)
            .add_extension(x509.BasicConstraints(
                ca=True, path_length=path_length), critical=True)
            .add_extension(x509.KeyUsage(
                digital_signature=False, content_commitment=False,
                key_encipherment=False, data_encipherment=False,
                key_agreement=False, key_cert_sign=True,
                crl_sign=True, encipher_only=False,
                decipher_only=False), critical=True)
            .sign(issuer_key or key, hashes.SHA256()))
    return cert, key


def make_leaf(ca_cert, ca_key, serial=2000):
    key = rsa.generate_private_key(65537, 2048)
    cert = (x509.CertificateBuilder()
            .subject_name(_name("svc-1"))
            .issuer_name(ca_cert.subject)
            .public_key(key.public_key())
            .serial_number(serial)
            .not_valid_before(NOW - DAY)
            .not_valid_after(NOW + 90 * DAY)
            .add_extension(x509.BasicConstraints(
                ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(
                digital_signature=True, content_commitment=False,
                key_encipherment=False, data_encipherment=False,
                key_agreement=False, key_cert_sign=False,
                crl_sign=False, encipher_only=False,
                decipher_only=False), critical=True)
            .add_extension(x509.ExtendedKeyUsage(
                [ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
            .add_extension(x509.SubjectAlternativeName(
                [x509.UniformResourceIdentifier(IDENTITY)]),
                critical=False)
            .sign(ca_key, hashes.SHA256()))
    return cert, key


def make_crl(ca_cert, ca_key, *, number, revoked_serials=(),
             last_update=NOW - datetime.timedelta(hours=1),
             next_update=NOW + 30 * DAY):
    builder = (x509.CertificateRevocationListBuilder()
               .issuer_name(ca_cert.subject)
               .last_update(last_update)
               .next_update(next_update)
               .add_extension(x509.CRLNumber(number), critical=False))
    for serial in revoked_serials:
        builder = builder.add_revoked_certificate(
            x509.RevokedCertificateBuilder()
            .serial_number(serial)
            .revocation_date(NOW - datetime.timedelta(minutes=30))
            .build())
    return builder.sign(ca_key, hashes.SHA256())


@unittest.skipUnless(HAVE_CRYPTO, "cryptography extra absent")
class CrlRefreshBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ca, cls.ca_key = make_ca()
        cls.leaf, cls.leaf_key = make_leaf(cls.ca, cls.ca_key)
        cls.crl_v1 = make_crl(cls.ca, cls.ca_key, number=1)
        cls.crl_v2_revoked = make_crl(
            cls.ca, cls.ca_key, number=2, revoked_serials=(2000,))

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = SignerEnrollmentStore(
            self.tmp.name, clock=lambda: NOW_NS,
            conformance_gate=False)
        self.store.enroll_x509(
            signer_id="svc-1", leaf_certificate=_pem(self.leaf),
            trust_anchors=[_pem(self.ca)],
            expected_identities=[IDENTITY], bounds=BOUNDS,
            validity=VALIDITY, generation=0, revocation_mode="crl",
            crls=[_pem(self.crl_v1)], enrolled_by="operator")

    def signed_act(self, generation=0):
        unsigned = SignedAct(
            act={"verb": "append", "target": "audit/chain",
                 "amount": 5},
            signer_id="svc-1", adapter_kind="x509_certificate",
            key_id="svc-1", bounds=BOUNDS,
            issued_at_ns=NOW_NS - 10 ** 9,
            expires_at_ns=NOW_NS + 10 ** 12,
            generation=generation, signature="")
        signature = self.leaf_key.sign(
            unsigned.payload(), padding.PKCS1v15(),
            hashes.SHA256()).hex()
        return SignedAct(
            act=dict(unsigned.act), signer_id="svc-1",
            adapter_kind="x509_certificate", key_id="svc-1",
            bounds=BOUNDS, issued_at_ns=unsigned.issued_at_ns,
            expires_at_ns=unsigned.expires_at_ns,
            generation=generation, signature=signature)

    def verdict(self, store=None, generation=0):
        registry = (store or self.store).registry()
        return registry.verify_act(
            self.signed_act(generation),
            current_generation=generation, now_ns=NOW_NS)


class TestLane2aDefectClosure(CrlRefreshBase):
    def test_enrolled_act_passes_before_revocation(self):
        v = self.verdict()
        self.assertEqual((v.status, v.reason), ("OK", "valid"))

    def test_refresh_revokes_enrolled_signer(self):
        result = self.store.refresh_crl(
            "svc-1", _pem(self.crl_v2_revoked),
            refreshed_by="operator", source="test-cdp")
        self.assertTrue(result["changed"])
        self.assertTrue(result["chain_revoked"])
        self.assertTrue(result["generation_bump_required"])
        v = self.verdict()
        self.assertEqual((v.status, v.reason),
                         ("REFUSED", "certificate_revoked"))

    def test_refresh_survives_reload(self):
        self.store.refresh_crl(
            "svc-1", _pem(self.crl_v2_revoked),
            refreshed_by="operator")
        reloaded = SignerEnrollmentStore(
            self.tmp.name, clock=lambda: NOW_NS,
            conformance_gate=False).load()
        v = self.verdict(store=reloaded)
        self.assertEqual((v.status, v.reason),
                         ("REFUSED", "certificate_revoked"))

    def test_later_crl_dropping_serial_never_resurrects(self):
        self.store.refresh_crl(
            "svc-1", _pem(self.crl_v2_revoked),
            refreshed_by="operator")
        crl_v3 = make_crl(self.ca, self.ca_key, number=3)
        self.store.refresh_crl(
            "svc-1", _pem(crl_v3), refreshed_by="operator")
        v = self.verdict()
        self.assertEqual((v.status, v.reason),
                         ("REFUSED", "certificate_revoked"))

    def test_rollback_crl_refused_old_pin_retained(self):
        self.store.refresh_crl(
            "svc-1", _pem(self.crl_v2_revoked),
            refreshed_by="operator")
        with self.assertRaises(EnrollmentStoreError):
            self.store.refresh_crl(
                "svc-1", _pem(self.crl_v1), refreshed_by="operator")
        v = self.verdict()
        self.assertEqual((v.status, v.reason),
                         ("REFUSED", "certificate_revoked"))

    def test_wrong_issuer_crl_refused(self):
        other_ca, other_key = make_ca(cn="Other CA", serial=1001)
        foreign = make_crl(other_ca, other_key, number=9)
        with self.assertRaises(EnrollmentStoreError):
            self.store.refresh_crl(
                "svc-1", _pem(foreign), refreshed_by="operator")
        v = self.verdict()
        self.assertEqual((v.status, v.reason), ("OK", "valid"))

    def test_stale_crl_refresh_unknown_old_pin_retained(self):
        stale = make_crl(
            self.ca, self.ca_key, number=2,
            revoked_serials=(2000,),
            last_update=NOW - 60 * DAY, next_update=NOW - DAY)
        with self.assertRaises(EnrollmentStoreError) as ctx:
            self.store.refresh_crl(
                "svc-1", _pem(stale), refreshed_by="operator")
        self.assertEqual(ctx.exception.verdict, "UNKNOWN")

    def test_no_change_refresh_idempotent(self):
        before = self.store.reading()["entry_count"]
        result = self.store.refresh_crl(
            "svc-1", _pem(self.crl_v1), refreshed_by="operator")
        self.assertFalse(result["changed"])
        self.assertEqual(self.store.reading()["entry_count"], before)
        v = self.verdict()
        self.assertEqual((v.status, v.reason), ("OK", "valid"))


if __name__ == "__main__":
    unittest.main()


class TestIntermediateIssuerRefresh(CrlRefreshBase):
    def test_root_crl_revoking_intermediate_refuses(self):
        # Fresh store: leaf under intermediate under root, CRLs from
        # both issuers pinned (Lane 2a chain shape).
        root, root_key = make_ca(cn="Root CA", serial=1000,
                                 path_length=1)
        inter, inter_key = make_ca(
            cn="Issuing CA", issuer=root, issuer_key=root_key,
            path_length=0, serial=1001)
        leaf, leaf_key = make_leaf(inter, inter_key)
        self.leaf_key = leaf_key
        store = SignerEnrollmentStore(
            self.tmp.name + "-chain", clock=lambda: NOW_NS,
            conformance_gate=False)
        store.enroll_x509(
            signer_id="svc-1", leaf_certificate=_pem(leaf),
            trust_anchors=[_pem(root)], intermediates=[_pem(inter)],
            expected_identities=[IDENTITY], bounds=BOUNDS,
            validity=VALIDITY, generation=0, revocation_mode="crl",
            crls=[_pem(make_crl(inter, inter_key, number=1)),
                  _pem(make_crl(root, root_key, number=1))],
            enrolled_by="operator")
        self.assertEqual(self.verdict(store=store).status, "OK")
        result = store.refresh_crl(
            "svc-1",
            _pem(make_crl(root, root_key, number=2,
                          revoked_serials=(1001,))),
            refreshed_by="operator")
        self.assertTrue(result["chain_revoked"])
        v = self.verdict(store=store)
        self.assertEqual((v.status, v.reason),
                         ("REFUSED", "certificate_revoked"))
        targets = store.crl_refresh_targets()
        self.assertEqual(len(targets), 2)

    def test_same_number_different_content_refused(self):
        substituted = make_crl(
            self.ca, self.ca_key, number=1,
            revoked_serials=(2000,))
        with self.assertRaises(EnrollmentStoreError):
            self.store.refresh_crl(
                "svc-1", _pem(substituted), refreshed_by="operator")
        self.assertEqual(self.verdict().status, "OK")

    def test_bad_signature_crl_refused(self):
        # Issuer name matches the pinned CA but the signing key is
        # a different key: substituted CRL must refuse.
        impostor, impostor_key = make_ca(
            cn="Customer CA", serial=1000)
        forged = make_crl(impostor, impostor_key, number=2,
                          revoked_serials=(2000,))
        with self.assertRaises(EnrollmentStoreError):
            self.store.refresh_crl(
                "svc-1", _pem(forged), refreshed_by="operator")
        self.assertEqual(self.verdict().status, "OK")

    def test_reading_names_crl_state_generation_unchanged(self):
        before = self.store.reading()["signers"]["svc-1"]
        self.assertEqual(before["generation"], 0)
        self.assertFalse(before["crl"]["chain_revoked"])
        self.assertEqual(before["crl"]["pins"][0]["crl_number"], 1)
        self.store.refresh_crl(
            "svc-1", _pem(self.crl_v2_revoked),
            refreshed_by="operator")
        after = self.store.reading()["signers"]["svc-1"]
        # Enrollment generation must not move: rotation checks it
        # never goes backward, and rotation is the remedy.
        self.assertEqual(after["generation"], 0)
        self.assertTrue(after["crl"]["chain_revoked"])
        self.assertEqual(after["crl"]["pins"][0]["crl_number"], 2)
        self.assertTrue(any("certificate-revoked-by-crl" in b
                            for b in after["boundaries"]))


class TestDeploymentRefreshCycle(CrlRefreshBase):
    def _deployment(self, points):
        from pulpo.deployment import Deployment, parse_config
        config = parse_config({
            "deployment": {"state_dir": self.tmp.name + "-state"},
            "lanes": {"signer": True, "revocation": True},
            "stores": {"signer_enrollment": self.tmp.name},
            "identity": {
                "crl_refresh_seconds": 3600,
                "crl_distribution_points": points,
            },
        })
        return Deployment.build(
            config, crl_refresh_background=False,
            clock=lambda: NOW_NS)

    def test_refresh_from_distribution_point_bumps_generation(self):
        import pathlib
        crl_path = pathlib.Path(self.tmp.name + "-v2.crl.pem")
        crl_path.write_bytes(_pem(self.crl_v2_revoked))
        deployment = self._deployment([str(crl_path)])
        generation_before = deployment.authority.current()
        state = deployment.refresh_crls()
        self.assertEqual(state["verdict"], "PASS_WITH_BOUNDARIES")
        self.assertEqual(state["generation"],
                         generation_before + 1)
        self.assertTrue(state["results"][0]["chain_revoked"])
        # Fresh registry from the same store refuses by name.
        v = deployment.enrollment_store.registry().verify_act(
            self.signed_act(state["generation"]),
            current_generation=state["generation"], now_ns=NOW_NS)
        self.assertEqual((v.status, v.reason),
                         ("REFUSED", "certificate_revoked"))
        health = deployment.health()
        self.assertEqual(health["crl_refresh"]["verdict"],
                         "PASS_WITH_BOUNDARIES")

    def test_fetch_failure_unknown_old_pin_retained(self):
        deployment = self._deployment(
            [self.tmp.name + "-missing.crl.pem"])
        state = deployment.refresh_crls()
        self.assertEqual(state["verdict"], "UNKNOWN")
        self.assertEqual(self.verdict().status, "OK")
        self.assertEqual(deployment.health()["verdict"], "UNKNOWN")

    def test_no_distribution_points_states_latency_bound(self):
        deployment = self._deployment([])
        state = deployment.refresh_crls()
        self.assertEqual(state["state"], "not_configured")
        self.assertIn("nextUpdate", state["detail"])

    def test_bad_distribution_point_scheme_refuses_config(self):
        from pulpo.deployment import DeploymentError, parse_config
        with self.assertRaises(DeploymentError):
            parse_config({"identity": {
                "crl_distribution_points": ["ldap://ca.example/crl"]}})


class TestCliAndAdPin(CrlRefreshBase):
    def test_cli_refresh_crl(self):
        import contextlib
        import io
        import pathlib
        from pulpo.cli import build_parser
        crl_path = pathlib.Path(self.tmp.name + "-cli.crl.pem")
        crl_path.write_bytes(_pem(self.crl_v2_revoked))
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            args = build_parser().parse_args([
                "signers", "refresh-crl", "svc-1",
                "--store", self.tmp.name,
                "--crl", str(crl_path),
                "--refreshed-by", "operator"])
            code = args.func(args)
        self.assertEqual(code, 0)
        self.assertIn("chain_revoked=True", out.getvalue())
        self.assertIn("NOT", out.getvalue())  # authority boundary
        reloaded = SignerEnrollmentStore(
            self.tmp.name, clock=lambda: NOW_NS,
            conformance_gate=False).load()
        v = self.verdict(store=reloaded)
        self.assertEqual((v.status, v.reason),
                         ("REFUSED", "certificate_revoked"))

    def test_ad_refresh_crl_pin_monotonic(self):
        from pulpo import ad_identity as ad
        first = ad.refresh_crl_pin(
            lambda: _pem(self.crl_v2_revoked),
            pinned_ca_pem=_pem(self.ca), now=NOW)
        self.assertEqual(first["verdict"], "PASS")
        self.assertEqual(first["pin"]["crl_number"], 2)
        rollback = ad.refresh_crl_pin(
            lambda: _pem(self.crl_v1),
            pinned_ca_pem=_pem(self.ca),
            previous_pin=first["pin"], now=NOW)
        self.assertEqual(rollback["verdict"], "UNKNOWN")
        self.assertIs(rollback["pin"], first["pin"])


class TestRotateAfterCrlRevocation(CrlRefreshBase):
    def test_rotate_to_fresh_cert_after_refresh_revocation(self):
        self.store.refresh_crl(
            "svc-1", _pem(self.crl_v2_revoked),
            refreshed_by="operator")
        leaf2, _key2 = make_leaf(self.ca, self.ca_key, serial=2001)
        crl_v3 = make_crl(self.ca, self.ca_key, number=3,
                          revoked_serials=(2000,))
        config = {
            "key_id": "svc-2", "leaf_pem": _pem(leaf2).decode(),
            "trust_anchors_pem": [_pem(self.ca).decode()],
            "intermediates_pem": [],
            "expected_identities": [IDENTITY],
            "revocation_mode": "crl",
            "crls_pem": [_pem(crl_v3).decode()],
            "required_eku": ["clientAuth", "codeSigning"],
            "signature_scheme": None,
            "allow_cn_identity": False,
            "allow_self_signed_leaf": False,
        }
        record = self.store.rotate(
            "svc-1", signer_id="svc-2", kind="x509_certificate",
            config=config, bounds=BOUNDS, validity=VALIDITY,
            generation=0, rotated_by="operator")
        self.assertEqual(record["status"], "active")
        self.assertFalse(record["crl"]["chain_revoked"])
