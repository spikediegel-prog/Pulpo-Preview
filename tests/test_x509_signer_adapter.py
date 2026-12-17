"""Adversarial tests: X.509/RSA certificate signer adapter.

Ephemeral in-memory test CA only: keys are generated per test run,
never committed, never leave the process. No live CA/OCSP call.
Skipped wholesale when the optional cryptography extra is absent.
"""
import datetime
import unittest

try:
    import cryptography  # noqa: F401
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
    HAVE_CRYPTO = True
except ImportError:
    HAVE_CRYPTO = False

from pulpo.signer_adapters import (
    OK, REFUSED, UNKNOWN, Bounds, SignedAct, SignerRegistry,
    _signature_hash_allowed,
)
if HAVE_CRYPTO:
    from pulpo.signer_adapters import X509CertificateAdapter

NOW = datetime.datetime(2026, 12, 17, 12, 0,
                        tzinfo=datetime.timezone.utc)
DAY = datetime.timedelta(days=1)
BOUNDS = Bounds(verbs=("append",), target_prefixes=("audit/",),
                envelope_hash="env1")
ACT = {"verb": "append", "target": "audit/chain"}
IDENTITY = "spiffe://customer.example/svc-1"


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


@unittest.skipUnless(HAVE_CRYPTO, "cryptography extra absent")
class X509Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ca, cls.ca_key = make_ca()
        cls.leaf, cls.leaf_key = make_leaf(cls.ca, cls.ca_key)
        cls.good_crl = make_crl(cls.ca, cls.ca_key)

    def adapter(self, leaf=None, anchors=None, **kw):
        kw.setdefault("revocation_mode", "crl")
        kw.setdefault("crls", [self.good_crl.public_bytes(
            serialization.Encoding.PEM)])
        kw.setdefault("clock", lambda: NOW)
        return X509CertificateAdapter(
            key_id="cert-1",
            leaf_certificate=pem_cert(leaf or self.leaf),
            trust_anchors=anchors or [pem_cert(self.ca)],
            expected_identities=[IDENTITY], **kw)

    def payload_sig(self, key=None, payload=b"exact act payload"):
        return payload, sign_rsa(key or self.leaf_key, payload)


class TestValidPaths(X509Base):
    def test_rsa_leaf_ok_and_fingerprint_is_leaf_der_hash(self):
        import hashlib
        a = self.adapter()
        payload, sig = self.payload_sig()
        self.assertTrue(a.verify(payload, sig))
        self.assertEqual(a.key_fingerprint, hashlib.sha256(
            der_cert(self.leaf)).hexdigest())
        self.assertEqual(a.reading()["revocation_mode"], "crl")

    def test_der_inputs_ok(self):
        a = X509CertificateAdapter(
            key_id="cert-1", leaf_certificate=der_cert(self.leaf),
            trust_anchors=[der_cert(self.ca)],
            expected_identities=IDENTITY, revocation_mode="crl",
            crls=[self.good_crl.public_bytes(
                serialization.Encoding.DER)],
            clock=lambda: NOW)
        payload, sig = self.payload_sig()
        self.assertTrue(a.verify(payload, sig))

    def test_end_to_end_registry_four_checks(self):
        reg = SignerRegistry()
        reg.register("svc-1", self.adapter(), BOUNDS)
        now_ns = int(NOW.timestamp()) * 10 ** 9
        unsigned = SignedAct(
            act=dict(ACT), signer_id="svc-1",
            adapter_kind="x509_certificate", key_id="cert-1",
            bounds=BOUNDS, issued_at_ns=now_ns - 10,
            expires_at_ns=now_ns + 10 ** 12, generation=3,
            signature="")
        signed = SignedAct(
            act=dict(ACT), signer_id="svc-1",
            adapter_kind="x509_certificate", key_id="cert-1",
            bounds=BOUNDS, issued_at_ns=now_ns - 10,
            expires_at_ns=now_ns + 10 ** 12, generation=3,
            signature=sign_rsa(self.leaf_key, unsigned.payload()))
        v = reg.verify_act(signed, current_generation=3, now_ns=now_ns)
        self.assertEqual((v.status, v.reason), (OK, "valid"))
        reading = reg.reading()["signers"]["svc-1"]
        self.assertIn("adapter_reading", reading)

    def test_rsa_pss_ok_pkcs1_signature_refused_under_pss_pin(self):
        a = self.adapter(signature_scheme="rsa_pss_sha256")
        payload, sig = self.payload_sig()
        self.assertTrue(a.verify(
            payload, sign_rsa(self.leaf_key, payload, "pss")))
        self.assertFalse(a.verify(payload, sig))

    def test_ecdsa_p256_leaf_ok(self):
        key = ec.generate_private_key(ec.SECP256R1())
        leaf, _ = make_leaf(self.ca, self.ca_key, key=key, serial=2001)
        a = self.adapter(leaf=leaf)
        payload = b"exact act payload"
        sig = key.sign(payload, ec.ECDSA(hashes.SHA256())).hex()
        self.assertTrue(a.verify(payload, sig))
        self.assertFalse(a.verify(b"other payload", sig))

    def test_intermediate_path_ok(self):
        inter, inter_key = make_ca(
            cn="Intermediate CA", issuer=self.ca,
            issuer_key=self.ca_key, path_length=0, serial=1001)
        leaf, leaf_key = make_leaf(inter, inter_key, serial=2002)
        crl_leaf = make_crl(inter, inter_key)
        a = self.adapter(leaf=leaf, intermediates=[pem_cert(inter)],
                         crls=[self.good_crl.public_bytes(
                                   serialization.Encoding.PEM),
                               crl_leaf.public_bytes(
                                   serialization.Encoding.PEM)])
        payload, sig = self.payload_sig(key=leaf_key)
        self.assertTrue(a.verify(payload, sig))

    def test_dns_email_upn_identities(self):
        upn_value = b"svc-1@customer.example"
        upn = x509.OtherName(
            x509.ObjectIdentifier("1.3.6.1.4.1.311.20.2.3"),
            b"\x0c" + bytes([len(upn_value)]) + upn_value)
        leaf, leaf_key = make_leaf(
            self.ca, self.ca_key, serial=2003,
            san=[x509.DNSName("svc-1.customer.example"),
                 x509.RFC822Name("svc-1@customer.example"), upn])
        for identity in ("dns:svc-1.customer.example",
                         "email:svc-1@customer.example",
                         "upn:svc-1@customer.example"):
            a = X509CertificateAdapter(
                key_id="cert-1", leaf_certificate=pem_cert(leaf),
                trust_anchors=[pem_cert(self.ca)],
                expected_identities=[identity],
                revocation_mode="none_explicit", clock=lambda: NOW)
            payload, sig = self.payload_sig(key=leaf_key)
            self.assertTrue(a.verify(payload, sig), identity)
            self.assertIn("NO REVOCATION",
                          a.reading()["revocation_gap"])


class TestRefusals(X509Base):
    def test_tampered_and_wrong_payload_refused(self):
        a = self.adapter()
        payload, sig = self.payload_sig()
        bad = bytearray(bytes.fromhex(sig))
        bad[0] ^= 1
        self.assertFalse(a.verify(payload, bytes(bad).hex()))
        self.assertFalse(a.verify(b"different payload", sig))
        self.assertFalse(a.verify(payload, "not-hex"))

    def test_wrong_unpinned_ca_refused(self):
        other_ca, _ = make_ca(cn="Other CA", serial=1002)
        a = self.adapter(anchors=[pem_cert(other_ca)])
        payload, sig = self.payload_sig()
        self.assertFalse(a.verify(payload, sig))

    def test_expired_not_yet_valid_leaf_refused(self):
        for kw in ({"not_after": NOW - DAY},
                   {"not_before": NOW + DAY,
                    "not_after": NOW + 90 * DAY}):
            leaf, leaf_key = make_leaf(
                self.ca, self.ca_key, serial=2010, **kw)
            a = self.adapter(leaf=leaf)
            payload, sig = self.payload_sig(key=leaf_key)
            self.assertFalse(a.verify(payload, sig), kw)

    def test_expired_intermediate_refused(self):
        inter, inter_key = make_ca(
            cn="Expired Intermediate", issuer=self.ca,
            issuer_key=self.ca_key, serial=1003,
            not_before=NOW - 400 * DAY, not_after=NOW - DAY)
        leaf, leaf_key = make_leaf(inter, inter_key, serial=2011)
        a = self.adapter(leaf=leaf, intermediates=[pem_cert(inter)],
                         revocation_mode="none_explicit", crls=[])
        payload, sig = self.payload_sig(key=leaf_key)
        self.assertFalse(a.verify(payload, sig))

    def test_path_len_violation_refused(self):
        root, root_key = make_ca(cn="Root PL0", path_length=0,
                                 serial=1004)
        inter, inter_key = make_ca(
            cn="Intermediate under PL0", issuer=root,
            issuer_key=root_key, serial=1005)
        leaf, leaf_key = make_leaf(inter, inter_key, serial=2012)
        a = self.adapter(leaf=leaf, anchors=[pem_cert(root)],
                         intermediates=[pem_cert(inter)],
                         revocation_mode="none_explicit", crls=[])
        payload, sig = self.payload_sig(key=leaf_key)
        self.assertFalse(a.verify(payload, sig))

    def test_identity_mismatch_and_cn_only_refused(self):
        leaf, leaf_key = make_leaf(
            self.ca, self.ca_key, cn="svc-1", san=[], serial=2013)
        payload, sig = self.payload_sig(key=leaf_key)
        a = self.adapter(leaf=leaf)
        self.assertFalse(a.verify(payload, sig))
        cn_adapter = X509CertificateAdapter(
            key_id="cert-1", leaf_certificate=pem_cert(leaf),
            trust_anchors=[pem_cert(self.ca)],
            expected_identities=["svc-1"],
            revocation_mode="none_explicit", clock=lambda: NOW)
        self.assertFalse(cn_adapter.verify(payload, sig))
        allowed = X509CertificateAdapter(
            key_id="cert-1", leaf_certificate=pem_cert(leaf),
            trust_anchors=[pem_cert(self.ca)],
            expected_identities=["svc-1"],
            revocation_mode="none_explicit", clock=lambda: NOW,
            allow_cn_identity=True)
        self.assertTrue(allowed.verify(payload, sig))

    def test_wrong_eku_and_key_usage_refused(self):
        payload = b"exact act payload"
        leaf, leaf_key = make_leaf(
            self.ca, self.ca_key, serial=2014,
            eku=(ExtendedKeyUsageOID.SERVER_AUTH,))
        self.assertFalse(self.adapter(leaf=leaf).verify(
            payload, sign_rsa(leaf_key, payload)))
        leaf2, leaf2_key = make_leaf(
            self.ca, self.ca_key, serial=2015,
            digital_signature=False)
        self.assertFalse(self.adapter(leaf=leaf2).verify(
            payload, sign_rsa(leaf2_key, payload)))

    def test_weak_rsa_leaf_refused_at_construction(self):
        weak = rsa.generate_private_key(65537, 1024)
        leaf, _ = make_leaf(self.ca, self.ca_key, key=weak,
                            serial=2016)
        with self.assertRaises(ValueError):
            self.adapter(leaf=leaf)

    def test_enrollment_fails_closed(self):
        with self.assertRaises(ValueError):
            X509CertificateAdapter(
                key_id="k", leaf_certificate=pem_cert(self.leaf),
                trust_anchors=[pem_cert(self.ca)],
                expected_identities=[])
        with self.assertRaises(ValueError):
            X509CertificateAdapter(
                key_id="k", leaf_certificate=pem_cert(self.leaf),
                trust_anchors=[], expected_identities=[IDENTITY])
        with self.assertRaises(ValueError):
            self.adapter(revocation_mode="sometimes")
        with self.assertRaises(ValueError):
            self.adapter(signature_scheme="rsa_pkcs1_sha1")

    def test_self_signed_leaf_needs_explicit_flag(self):
        key = rsa.generate_private_key(65537, 2048)
        builder = (x509.CertificateBuilder()
                   .subject_name(name("svc-1"))
                   .issuer_name(name("svc-1"))
                   .public_key(key.public_key())
                   .serial_number(2017)
                   .not_valid_before(NOW - DAY)
                   .not_valid_after(NOW + 90 * DAY)
                   .add_extension(x509.SubjectAlternativeName(
                       [x509.UniformResourceIdentifier(IDENTITY)]),
                       critical=False)
                   .add_extension(x509.ExtendedKeyUsage(
                       [ExtendedKeyUsageOID.CLIENT_AUTH]),
                       critical=False))
        leaf = builder.sign(key, hashes.SHA256())
        payload, sig = self.payload_sig(key=key)
        plain = X509CertificateAdapter(
            key_id="cert-1", leaf_certificate=pem_cert(leaf),
            trust_anchors=[pem_cert(leaf)],
            expected_identities=[IDENTITY],
            revocation_mode="none_explicit", clock=lambda: NOW)
        self.assertFalse(plain.verify(payload, sig))
        explicit = X509CertificateAdapter(
            key_id="cert-1", leaf_certificate=pem_cert(leaf),
            trust_anchors=[pem_cert(leaf)],
            expected_identities=[IDENTITY],
            revocation_mode="none_explicit", clock=lambda: NOW,
            allow_self_signed_leaf=True)
        self.assertTrue(explicit.verify(payload, sig))

    def test_sha1_and_md5_hashes_refused_by_policy(self):
        # cryptography 50.0.2 refuses to mint SHA-1 signatures, so
        # the chain check is unit-tested at the policy seam.
        self.assertFalse(_signature_hash_allowed("sha1"))
        self.assertFalse(_signature_hash_allowed("md5"))
        self.assertFalse(_signature_hash_allowed(None))
        self.assertTrue(_signature_hash_allowed("sha256"))


class TestRevocation(X509Base):
    def test_revoked_serial_via_crl_refused(self):
        crl = make_crl(self.ca, self.ca_key,
                       revoked_serials=[self.leaf.serial_number])
        a = self.adapter(crls=[crl.public_bytes(
            serialization.Encoding.PEM)])
        payload, sig = self.payload_sig()
        self.assertFalse(a.verify(payload, sig))

    def test_stale_crl_unknown(self):
        crl = make_crl(self.ca, self.ca_key,
                       last_update=NOW - 40 * DAY,
                       next_update=NOW - DAY)
        a = self.adapter(crls=[crl.public_bytes(
            serialization.Encoding.PEM)])
        payload, sig = self.payload_sig()
        self.assertIsNone(a.verify(payload, sig))

    def test_required_revocation_no_data_unknown(self):
        payload, sig = self.payload_sig()
        self.assertIsNone(self.adapter(crls=[]).verify(payload, sig))
        ocsp = self.adapter(revocation_mode="ocsp", crls=[],
                            ocsp_checker=None)
        self.assertIsNone(ocsp.verify(payload, sig))

    def test_ocsp_callback_good_revoked_unknown(self):
        payload, sig = self.payload_sig()
        for result, expected in ((True, True), (False, False),
                                 (None, None)):
            a = self.adapter(
                revocation_mode="ocsp", crls=[],
                ocsp_checker=lambda cert, issuer, r=result: r)
            self.assertEqual(a.verify(payload, sig), expected)

    def test_ocsp_exception_unknown_and_registry_unknown(self):
        def boom(cert, issuer):
            raise ConnectionError("ocsp down")
        reg = SignerRegistry()
        reg.register("svc-1", self.adapter(
            revocation_mode="ocsp", crls=[], ocsp_checker=boom),
            BOUNDS)
        now_ns = int(NOW.timestamp()) * 10 ** 9
        unsigned = SignedAct(
            act=dict(ACT), signer_id="svc-1",
            adapter_kind="x509_certificate", key_id="cert-1",
            bounds=BOUNDS, issued_at_ns=now_ns - 10,
            expires_at_ns=now_ns + 10 ** 12, generation=3,
            signature="")
        signed = SignedAct(
            act=dict(ACT), signer_id="svc-1",
            adapter_kind="x509_certificate", key_id="cert-1",
            bounds=BOUNDS, issued_at_ns=now_ns - 10,
            expires_at_ns=now_ns + 10 ** 12, generation=3,
            signature=sign_rsa(self.leaf_key, unsigned.payload()))
        v = reg.verify_act(signed, current_generation=3, now_ns=now_ns)
        self.assertEqual(v.status, UNKNOWN)

    def test_crl_or_ocsp_stale_crl_good_ocsp_ok(self):
        stale = make_crl(self.ca, self.ca_key,
                         last_update=NOW - 40 * DAY,
                         next_update=NOW - DAY)
        a = self.adapter(
            revocation_mode="crl_or_ocsp",
            crls=[stale.public_bytes(serialization.Encoding.PEM)],
            ocsp_checker=lambda cert, issuer: True)
        payload, sig = self.payload_sig()
        self.assertTrue(a.verify(payload, sig))


class TestRegistryDuplicate(X509Base):
    def test_duplicate_registration_refused(self):
        reg = SignerRegistry()
        reg.register("svc-1", self.adapter(), BOUNDS)
        with self.assertRaises(ValueError):
            reg.register("svc-1", self.adapter(), BOUNDS)


if __name__ == "__main__":
    unittest.main()
