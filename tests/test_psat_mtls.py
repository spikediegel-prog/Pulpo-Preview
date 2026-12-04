"""mTLS transport for PSAT over P3 — the outer layer.

``cryptography`` is an optional dependency (``pulpo[authority]``),
so this module follows the repo's established pattern
(``tests/test_authority_crypto.py``): it imports cleanly without
it and the tests skip, and CI runs them in the ``psat`` job in
``.github/workflows/ci.yml``, which installs ``.[authority]``.

The test CA and node certificates are generated fresh per
class with ``cryptography`` and live only in a temp dir — no
committed key material, no shared fixture CA. The five
negatives from the PoC battery are all here, each refused by
the server before any P3 frame reaches the handoff:

* wrong CA — a client certificate from a second CA;
* wrong fingerprint — a CA-valid client certificate whose
  fingerprint is not on the server roster;
* expired cert — a CA-signed client certificate past
  ``not_valid_after``;
* no client cert — a client context with no certificate at all;
* tampered cert — a CA-signed client certificate whose
  signature bytes were flipped after issuance (it still
  parses, so it reaches the handshake, where verification
  fails).

Plus the client-side roster: a server certificate whose
fingerprint is not on the client's roster is refused by the
client before any frame is written, and a plain (non-TLS)
connection to the mTLS receiver delivers nothing and leaves
the receiver usable.
"""
import asyncio
import hashlib
import importlib.util
import ipaddress
import os
import ssl
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

CRYPTOGRAPHY_AVAILABLE = importlib.util.find_spec("cryptography") is not None

if CRYPTOGRAPHY_AVAILABLE:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    from pulpo.p3.tcp import TCPSettings
    from pulpo.psat.fixture import make_world, wrap_one
    from pulpo.psat.mtls import (
        MTLSError, MTLSTCPReceiver, build_client_context,
        build_server_context, fingerprint_of_pem,
        fingerprint_of_pem_file, mtls_send_frames, send_bundle_mtls,
        sha256_fingerprint, verify_peer_fingerprint,
    )
    from pulpo.psat.node import Refusal
    from pulpo.psat.p3_transport import (
        P3TransportError, deliver_over_p3, pack_bundle,
    )


def _write(path, data: bytes):
    with open(path, "wb") as f:
        f.write(data)


def _key_pem(key) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption())


def _cert_pem(cert) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


def _make_ca(cn: str):
    """A throwaway CA: self-signed, CA:TRUE, 1-day validity."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0),
                       critical=True)
        .add_extension(
            x509.KeyUsage(digital_signature=True, key_cert_sign=True,
                          crl_sign=True, content_commitment=False,
                          key_encipherment=False, data_encipherment=False,
                          key_agreement=False, encipher_only=False,
                          decipher_only=False),
            critical=True)
        .sign(key, hashes.SHA256())
    )
    return key, cert


def _make_node_cert(ca_key, ca_cert, cn: str, *, expired=False):
    """A node certificate signed by ``ca_key`` / ``ca_cert``.

    Server and client authentication both: one certificate per
    node is used in exactly one role here, but the EKU keeps
    the material usable in either. ``expired`` puts the whole
    validity window in the past.
    """
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(timezone.utc)
    if expired:
        not_before = now - timedelta(days=2)
        not_after = now - timedelta(days=1)
    else:
        not_before = now - timedelta(minutes=5)
        not_after = now + timedelta(days=1)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None),
                       critical=True)
        .add_extension(
            x509.KeyUsage(digital_signature=True, key_encipherment=True,
                          content_commitment=False, data_encipherment=False,
                          key_agreement=False, key_cert_sign=False,
                          crl_sign=False, encipher_only=False,
                          decipher_only=False),
            critical=True)
        .add_extension(
            x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH,
                                   x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH]),
            critical=False)
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
            critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    return key, cert


@unittest.skipUnless(CRYPTOGRAPHY_AVAILABLE, "install pulpo[authority]")
class MtlsUnitTests(unittest.TestCase):
    """No network: fingerprints, contexts, roster validation."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        ca_key, ca_cert = _make_ca("test-ca")
        node_key, node_cert = _make_node_cert(ca_key, ca_cert, "node-a")
        cls.ca_path = os.path.join(cls.tmp.name, "ca.crt")
        cls.cert_path = os.path.join(cls.tmp.name, "node.crt")
        cls.key_path = os.path.join(cls.tmp.name, "node.key")
        _write(cls.ca_path, _cert_pem(ca_cert))
        _write(cls.cert_path, _cert_pem(node_cert))
        _write(cls.key_path, _key_pem(node_key))
        cls.node_der = node_cert.public_bytes(
            serialization.Encoding.DER)
        cls.node_fingerprint = fingerprint_of_pem(_cert_pem(node_cert))

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_fingerprint_is_sha256_of_der(self):
        self.assertEqual(
            sha256_fingerprint(self.node_der),
            hashlib.sha256(self.node_der).hexdigest())
        self.assertEqual(
            fingerprint_of_pem_file(self.cert_path),
            self.node_fingerprint)

    def test_fingerprint_rejects_bad_input(self):
        for bad in (b"", "not-bytes", None):
            with self.assertRaises(MTLSError):
                sha256_fingerprint(bad)

    def test_contexts_are_tls13_only_with_client_cert_required(self):
        for ctx in (build_server_context(ca_cert=self.ca_path,
                                         cert=self.cert_path,
                                         key=self.key_path),
                    build_client_context(ca_cert=self.ca_path,
                                         cert=self.cert_path,
                                         key=self.key_path)):
            self.assertEqual(ctx.minimum_version, ssl.TLSVersion.TLSv1_3)
            self.assertEqual(ctx.maximum_version, ssl.TLSVersion.TLSv1_3)
            self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
            self.assertFalse(ctx.check_hostname)

    def test_client_context_cert_and_key_go_together(self):
        with self.assertRaises(MTLSError):
            build_client_context(ca_cert=self.ca_path,
                                 cert=self.cert_path)
        # No cert at all is allowed to build: the failure
        # belongs at the handshake, where the server requires it.
        ctx = build_client_context(ca_cert=self.ca_path)
        self.assertEqual(ctx.minimum_version, ssl.TLSVersion.TLSv1_3)

    def test_roster_validation(self):
        for bad in (set(), frozenset(), ["not-a-set"],
                    {"not-hex"}, {"0" * 63}, {"G" * 64}):
            with self.assertRaises(MTLSError):
                verify_peer_fingerprint(None, bad, role="test")
        with self.assertRaises(MTLSError):
            verify_peer_fingerprint(None, {self.node_fingerprint},
                                    role="test")

    def test_receiver_validates_its_arguments(self):
        settings = TCPSettings(host="127.0.0.1", port=0)
        ctx = build_server_context(ca_cert=self.ca_path,
                                   cert=self.cert_path,
                                   key=self.key_path)
        with self.assertRaises(MTLSError):
            MTLSTCPReceiver(settings, server_context="not-a-context",
                            allowed_client_fingerprints={
                                self.node_fingerprint})
        with self.assertRaises(MTLSError):
            MTLSTCPReceiver(settings, server_context=ctx,
                            allowed_client_fingerprints=set())


@unittest.skipUnless(CRYPTOGRAPHY_AVAILABLE, "install pulpo[authority]")
class MtlsLoopbackTests(unittest.IsolatedAsyncioTestCase):
    """mTLS over loopback: happy path plus every negative."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        d = cls.tmp.name
        ca_key, ca_cert = _make_ca("test-ca")
        wrong_ca_key, wrong_ca_cert = _make_ca("wrong-ca")
        server_key, server_cert = _make_node_cert(ca_key, ca_cert, "node-b")
        client_key, client_cert = _make_node_cert(ca_key, ca_cert, "node-a")
        wrong_ca_client_key, wrong_ca_client_cert = _make_node_cert(
            wrong_ca_key, wrong_ca_cert, "node-a")
        expired_key, expired_cert = _make_node_cert(
            ca_key, ca_cert, "node-a", expired=True)
        # Tampered cert: a valid node certificate whose
        # signature bytes were flipped after issuance. It
        # still parses, so it reaches the handshake — where
        # verification fails.
        tampered_der = bytearray(client_cert.public_bytes(
            serialization.Encoding.DER))
        tampered_der[-1] ^= 0xFF
        tampered_pem = ssl.DER_cert_to_PEM_cert(bytes(tampered_der)).encode(
            "ascii")

        cls.ca = os.path.join(d, "ca.crt")
        cls.wrong_ca = os.path.join(d, "wrong-ca.crt")
        cls.server_cert = os.path.join(d, "server.crt")
        cls.server_key = os.path.join(d, "server.key")
        cls.client_cert = os.path.join(d, "client.crt")
        cls.client_key = os.path.join(d, "client.key")
        cls.wrong_ca_client_cert = os.path.join(
            d, "wrong-ca-client.crt")
        cls.wrong_ca_client_key = os.path.join(
            d, "wrong-ca-client.key")
        cls.expired_cert = os.path.join(d, "expired.crt")
        cls.expired_key = os.path.join(d, "expired.key")
        cls.tampered_cert = os.path.join(d, "tampered.crt")
        cls.tampered_key = os.path.join(d, "tampered.key")
        _write(cls.ca, _cert_pem(ca_cert))
        _write(cls.wrong_ca, _cert_pem(wrong_ca_cert))
        _write(cls.server_cert, _cert_pem(server_cert))
        _write(cls.server_key, _key_pem(server_key))
        _write(cls.client_cert, _cert_pem(client_cert))
        _write(cls.client_key, _key_pem(client_key))
        _write(cls.wrong_ca_client_cert, _cert_pem(wrong_ca_client_cert))
        _write(cls.wrong_ca_client_key, _key_pem(wrong_ca_client_key))
        _write(cls.expired_cert, _cert_pem(expired_cert))
        _write(cls.expired_key, _key_pem(expired_key))
        _write(cls.tampered_cert, tampered_pem)
        _write(cls.tampered_key, _key_pem(client_key))
        cls.server_fp = fingerprint_of_pem(_cert_pem(server_cert))
        cls.client_fp = fingerprint_of_pem(_cert_pem(client_cert))

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def server_context(self):
        return build_server_context(ca_cert=self.ca, cert=self.server_cert,
                                    key=self.server_key)

    def client_context(self, cert=None, key=None, ca=None):
        return build_client_context(
            ca_cert=ca or self.ca,
            cert=cert if cert is not None else self.client_cert,
            key=key if key is not None else self.client_key)

    async def start_receiver(self, allowed=None):
        receiver = MTLSTCPReceiver(
            TCPSettings(host="127.0.0.1", port=0),
            server_context=self.server_context(),
            allowed_client_fingerprints=allowed or {self.client_fp})
        await receiver.start()
        return receiver

    async def _expect_no_delivery(self, receiver, world):
        """Assert the server refused the peer: no frame delivered.

        TLS 1.3 note: the client handshake completes before the
        server verifies the client certificate, so a send from a
        rejected peer may return without raising — the fatal
        alert arrives after the client has written. The refusal
        is enforced on the server side, and that is what this
        asserts: no frame reached the handoff, and no bundle
        can be delivered from this receiver.
        """
        await asyncio.sleep(0.2)
        self.assertEqual(receiver.snapshot()["received"], 0)
        with self.assertRaises(P3TransportError):
            await deliver_over_p3(receiver, world["dest"], timeout=0.5)

    async def test_mtls_loopback_deliver_and_execute_spends_once(self):
        world = make_world(tempfile.mkdtemp())
        receiver = await self.start_receiver()
        try:
            bundle = wrap_one(world)
            await send_bundle_mtls(
                "127.0.0.1", receiver.address[1], bundle, stream_id=1,
                client_context=self.client_context(),
                allowed_server_fingerprints={self.server_fp})
            out = await deliver_over_p3(receiver, world["dest"])
            executed = world["dest"].execute(out["envelope_id"])
            self.assertEqual(executed["result"]["artifact_bytes"], 211)
            self.assertEqual(receiver.last_peer_tls_version, "TLSv1.3")
            self.assertEqual(
                receiver.snapshot()["tls_fingerprint_rejected"], 0)
            self.assertEqual(receiver.snapshot()["received"], 1)
        finally:
            await receiver.close()

    async def test_mtls_replay_refuses(self):
        world = make_world(tempfile.mkdtemp())
        receiver = await self.start_receiver()
        try:
            bundle = wrap_one(world)
            host, port = "127.0.0.1", receiver.address[1]
            for _ in range(2):
                await send_bundle_mtls(
                    host, port, bundle, stream_id=1,
                    client_context=self.client_context(),
                    allowed_server_fingerprints={self.server_fp})
            out = await deliver_over_p3(receiver, world["dest"])
            world["dest"].execute(out["envelope_id"])
            with self.assertRaises(Refusal) as cm:
                await deliver_over_p3(receiver, world["dest"])
            self.assertEqual(cm.exception.check, "replay")
        finally:
            await receiver.close()

    async def test_wrong_ca_client_cert_refused(self):
        receiver = await self.start_receiver()
        try:
            world = make_world(tempfile.mkdtemp())
            bundle_frames = pack_bundle(wrap_one(world), stream_id=1)
            ctx = build_client_context(
                ca_cert=self.ca, cert=self.wrong_ca_client_cert,
                key=self.wrong_ca_client_key)
            try:
                await mtls_send_frames(
                    "127.0.0.1", receiver.address[1], bundle_frames,
                    client_context=ctx,
                    allowed_server_fingerprints={self.server_fp})
            except (ssl.SSLError, ConnectionError, MTLSError):
                pass  # see _expect_no_delivery: TLS 1.3 timing
            await self._expect_no_delivery(receiver, world)
        finally:
            await receiver.close()

    async def test_wrong_fingerprint_client_refused(self):
        receiver = await self.start_receiver(allowed={"0" * 64})
        try:
            bundle_frames = pack_bundle(
                wrap_one(make_world(tempfile.mkdtemp())), stream_id=1)
            # The send may or may not raise on the client: the
            # server closes after the handshake, and the frames
            # may already be in flight. What must hold is the
            # server side — the roster miss is counted, no frame
            # reaches the handoff, and no bundle can be delivered.
            try:
                await mtls_send_frames(
                    "127.0.0.1", receiver.address[1], bundle_frames,
                    client_context=self.client_context(),
                    allowed_server_fingerprints={self.server_fp})
            except (ssl.SSLError, ConnectionError, MTLSError):
                pass
            await asyncio.sleep(0.2)
            snapshot = receiver.snapshot()
            self.assertEqual(snapshot["tls_fingerprint_rejected"], 1)
            self.assertEqual(snapshot["received"], 0)
            with self.assertRaises(P3TransportError):
                await deliver_over_p3(receiver, None, timeout=0.5)
        finally:
            await receiver.close()

    async def test_wrong_fingerprint_server_refused_by_client(self):
        receiver = await self.start_receiver()
        try:
            bundle_frames = pack_bundle(
                wrap_one(make_world(tempfile.mkdtemp())), stream_id=1)
            # The server certificate verifies against the CA,
            # but its fingerprint is not on the client's roster:
            # the client refuses before writing any frame.
            with self.assertRaises(MTLSError):
                await mtls_send_frames(
                    "127.0.0.1", receiver.address[1], bundle_frames,
                    client_context=self.client_context(),
                    allowed_server_fingerprints={"0" * 64})
            await asyncio.sleep(0.2)
            snapshot = receiver.snapshot()
            self.assertEqual(snapshot["received"], 0)
            self.assertEqual(snapshot["tls_fingerprint_rejected"], 0)
        finally:
            await receiver.close()

    async def test_expired_client_cert_refused(self):
        receiver = await self.start_receiver()
        try:
            world = make_world(tempfile.mkdtemp())
            bundle_frames = pack_bundle(wrap_one(world), stream_id=1)
            ctx = build_client_context(
                ca_cert=self.ca, cert=self.expired_cert,
                key=self.expired_key)
            try:
                await mtls_send_frames(
                    "127.0.0.1", receiver.address[1], bundle_frames,
                    client_context=ctx,
                    allowed_server_fingerprints={self.server_fp})
            except (ssl.SSLError, ConnectionError, MTLSError):
                pass  # see _expect_no_delivery: TLS 1.3 timing
            await self._expect_no_delivery(receiver, world)
        finally:
            await receiver.close()

    async def test_no_client_cert_refused(self):
        receiver = await self.start_receiver()
        try:
            world = make_world(tempfile.mkdtemp())
            bundle_frames = pack_bundle(wrap_one(world), stream_id=1)
            ctx = build_client_context(ca_cert=self.ca)
            try:
                await mtls_send_frames(
                    "127.0.0.1", receiver.address[1], bundle_frames,
                    client_context=ctx,
                    allowed_server_fingerprints={self.server_fp})
            except (ssl.SSLError, ConnectionError, MTLSError):
                pass  # see _expect_no_delivery: TLS 1.3 timing
            await self._expect_no_delivery(receiver, world)
        finally:
            await receiver.close()

    async def test_tampered_client_cert_refused(self):
        receiver = await self.start_receiver()
        try:
            world = make_world(tempfile.mkdtemp())
            bundle_frames = pack_bundle(wrap_one(world), stream_id=1)
            # The tampered certificate must still load — it is
            # the handshake that has to refuse it, not the file.
            ctx = build_client_context(
                ca_cert=self.ca, cert=self.tampered_cert,
                key=self.tampered_key)
            try:
                await mtls_send_frames(
                    "127.0.0.1", receiver.address[1], bundle_frames,
                    client_context=ctx,
                    allowed_server_fingerprints={self.server_fp})
            except (ssl.SSLError, ConnectionError, MTLSError):
                pass  # see _expect_no_delivery: TLS 1.3 timing
            await self._expect_no_delivery(receiver, world)
        finally:
            await receiver.close()

    async def test_plain_tcp_to_mtls_receiver_delivers_nothing(self):
        world = make_world(tempfile.mkdtemp())
        receiver = await self.start_receiver()
        try:
            # Plain bytes at a TLS socket: the handshake fails,
            # nothing reaches the P3 handoff, and the receiver
            # still serves a real mTLS bundle afterwards.
            try:
                _reader, writer = await asyncio.open_connection(
                    "127.0.0.1", receiver.address[1])
                writer.write(b"not tls at all")
                await writer.drain()
                writer.close()
            except (ConnectionError, OSError):
                pass
            await asyncio.sleep(0.2)
            self.assertEqual(receiver.snapshot()["received"], 0)
            bundle = wrap_one(world)
            await send_bundle_mtls(
                "127.0.0.1", receiver.address[1], bundle, stream_id=1,
                client_context=self.client_context(),
                allowed_server_fingerprints={self.server_fp})
            out = await deliver_over_p3(receiver, world["dest"])
            executed = world["dest"].execute(out["envelope_id"])
            self.assertEqual(executed["result"]["artifact_bytes"], 211)
        finally:
            await receiver.close()
