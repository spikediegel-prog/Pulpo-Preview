"""Relay — courier, never a node (Iron Q6, settled 2026-11-29).

The relay verifies outer integrity, forwards unchanged, and
receipts receipt only. It holds no kernel, no permit policy,
no replay store, and no artifact store — it cannot spend a
permit and holds no kernel state. A courier receipt is not a
delivery receipt and not execution evidence.

``cryptography`` is an optional dependency (``pulpo[authority]``),
so this module follows the repo's established pattern
(``tests/test_authority_crypto.py``): it imports cleanly without
it and the tests skip, and CI runs them in the ``psat`` job in
``.github/workflows/ci.yml``, which installs ``.[authority]``.
"""
import asyncio
import base64
import importlib.util
import ipaddress
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

from pulpo.psat.canonical import canonical_bytes

CRYPTOGRAPHY_AVAILABLE = importlib.util.find_spec("cryptography") is not None

if CRYPTOGRAPHY_AVAILABLE:
    import ssl
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    from pulpo.p3.tcp import TCPSettings
    from pulpo.psat.fixture import deliver_and_execute, make_world, wrap_one
    from pulpo.psat.keys import NodeKey
    from pulpo.psat.mtls import (
        MTLSTCPReceiver, build_client_context, build_server_context,
        fingerprint_of_pem, mtls_send_frames, send_bundle_mtls,
    )
    from pulpo.psat.node import OriginNode, Refusal
    from pulpo.psat.p3_transport import (
        P3TransportError, deliver_over_p3, pack_bundle,
    )
    from pulpo.psat.relay import RelayNode, relay_once, verify_courier_receipt


def _make_relay(world, node_id="node-r"):
    """A courier for ``world``: fresh key, roster = world roster."""
    key = NodeKey.generate()
    return RelayNode(node_id, key, world["roster"])


def _relay_roster(relay):
    return {relay.node_id: (relay.key.public_hex, relay.key.fingerprint)}


@unittest.skipUnless(CRYPTOGRAPHY_AVAILABLE, "install pulpo[authority]")
class RelayUnitTests(unittest.TestCase):
    def setUp(self):
        self.world = make_world(tempfile.mkdtemp())
        self.relay = _make_relay(self.world)

    def assert_refusal(self, check, fn, *args, **kwargs):
        with self.assertRaises(Refusal) as ctx:
            fn(*args, **kwargs)
        self.assertEqual(check, ctx.exception.check, str(ctx.exception))

    # -- the courier contract ------------------------------------------
    def test_relay_forwards_unchanged_and_destination_executes_once(self):
        w = self.world
        bundle = wrap_one(w)
        body_before = bytes(bundle["body_bytes"])
        envelope_before = canonical_bytes(bundle["envelope"])
        out = self.relay.forward(bundle)
        receipt = out["courier_receipt"]
        # Forwarded unchanged: the same bundle object, same bytes.
        self.assertIs(out["bundle"], bundle)
        self.assertEqual(bytes(bundle["body_bytes"]), body_before)
        self.assertEqual(canonical_bytes(bundle["envelope"]), envelope_before)
        # Receipt only: no permit, no delivery claim, no execution.
        self.assertEqual("COURIER_RECEIPT", receipt["kind"])
        self.assertNotIn("permit_id", receipt)
        self.assertNotIn("delivered_to", receipt)
        self.assertNotIn("executed", receipt)
        self.assertEqual(receipt["from_node_id"], "node-a")
        self.assertEqual(receipt["to_node_id"], "node-b")
        self.assertEqual(receipt["hop_index"], 1)
        self.assertTrue(verify_courier_receipt(
            receipt, _relay_roster(self.relay)))
        # The relay spent nothing: no replay record, no kernel spend.
        self.assertFalse(w["replay"].is_spent(bundle["permit"]["permit_id"]))
        self.assertEqual(len(self.relay.buffer.records), 0)
        # The destination still delivers + executes exactly once.
        delivered = w["dest"].deliver(bundle["fragments"], bundle["envelope"],
                                      close=True)
        self.assertEqual("RECEIPT", delivered["receipt"]["kind"])
        executed = w["dest"].execute(bundle["envelope"]["routing"]["envelope_id"])
        self.assertTrue(executed["result"]["executed"])
        self.assertTrue(w["replay"].is_spent(bundle["permit"]["permit_id"]))

    def test_relay_holds_no_kernel_state(self):
        # By construction: no kernel, no policy, no replay store,
        # no artifact store — there is nothing here that could
        # spend a permit or hold governed state.
        for attr in ("kernel", "policy", "replay", "artifacts",
                     "store", "evidence", "execute", "deliver"):
            self.assertFalse(hasattr(self.relay, attr), attr)
        self.assertTrue(hasattr(self.relay, "forward"))
        self.assertTrue(hasattr(self.relay, "receipts"))

    def test_relay_releases_buffer_after_forward_and_refusal(self):
        # Contrast with the destination: the courier keeps no
        # per-envelope state, so five distinct envelopes forward
        # in sequence through one relay without hitting the
        # destination's 4-envelope lifetime cap.
        w = self.world
        for _ in range(5):
            bundle = wrap_one(w)
            self.relay.forward(bundle)
            self.assertEqual(len(self.relay.buffer.records), 0)
        tampered = wrap_one(w)
        tampered["envelope"]["transit"]["hash"] = "0" * 64
        self.assert_refusal("hash", self.relay.forward, tampered)
        self.assertEqual(len(self.relay.buffer.records), 0)
        self.assertEqual(len(self.relay.receipts), 5)

    # -- refusals --------------------------------------------------------
    def test_relay_refuses_tampered_seal(self):
        w = self.world
        tampered = wrap_one(w)
        tampered["envelope"]["transit"]["hash"] = "0" * 64
        self.assert_refusal("hash", self.relay.forward, tampered)
        self.assertEqual(self.relay.receipts, [])

    def test_relay_refuses_tampered_fragment(self):
        w = self.world
        bundle = wrap_one(w)
        frag = bundle["fragments"][0]
        raw = bytearray(base64.b64decode(frag["data_b64"]))
        raw[0] ^= 0xFF
        frag["data_b64"] = base64.b64encode(bytes(raw)).decode("ascii")
        # The buffer drops a CRC-failed fragment before buffering
        # (same as the destination), so the relay refuses
        # fragment_rejected; the drop itself is logged as
        # fragment_crc in the buffer.
        self.assert_refusal("fragment_rejected", self.relay.forward, bundle)
        self.assertEqual(
            self.relay.buffer.dropped_log[0]["check"], "fragment_crc")
        self.assertEqual(self.relay.receipts, [])

    def test_relay_refuses_unknown_signer(self):
        w = self.world
        other_key = NodeKey.generate()
        stranger = OriginNode("node-a", other_key)
        bundle = wrap_one(w)
        # Re-wrap with a key the relay roster never saw: same
        # node id, foreign fingerprint — the seal check refuses.
        foreign = stranger.wrap(
            artifact_bytes=w["artifact_bytes"], artifact_name="hello-agent-v1.json",
            intent=bundle["envelope"]["_intent"], state={"counter": 0, "mode": "idle"},
            scope=dict(bundle["permit"]["scope"]),
            destination_node_id="node-b",
            permit_id=bundle["permit"]["permit_id"],
            permit_issued_at_ns=bundle["permit"]["issued_at_ns"],
            permit_expires_at_ns=bundle["permit"]["expires_at_ns"])
        self.assert_refusal("fingerprint", self.relay.forward, foreign)
        self.assertEqual(self.relay.receipts, [])

    def test_relay_refuses_routing_source_mismatch(self):
        w = self.world
        bundle = wrap_one(w)
        # Seal still verifies (signer is node-a on the roster),
        # but routing names a source the seal never signed for.
        bundle["envelope"]["routing"]["source_node_id"] = "node-x"
        self.assert_refusal("relay_source_mismatch",
                            self.relay.forward, bundle)

    def test_relay_refuses_envelope_addressed_to_itself(self):
        w = self.world
        bundle = wrap_one(w, destination_node_id="node-r")
        self.assert_refusal("relay_destination", self.relay.forward, bundle)
        self.assertEqual(self.relay.receipts, [])

    def test_relay_refuses_exhausted_hop_limit(self):
        # A sealed hop_limit of 0: patch the module constant
        # during wrap so the seal covers the exhausted limit.
        import pulpo.psat.envelope as envelope_mod
        w = self.world
        old = envelope_mod.HOP_LIMIT
        try:
            envelope_mod.HOP_LIMIT = 0
            bundle = wrap_one(w)
        finally:
            envelope_mod.HOP_LIMIT = old
        self.assert_refusal("hop_limit", self.relay.forward, bundle)

    def test_relay_forward_cap_then_refuses(self):
        # A genuine retransmit after a dropped second hop still
        # forwards (up to 3); a courier ring stalls at the cap.
        w = self.world
        bundle = wrap_one(w)
        for hop in (1, 2, 3):
            out = self.relay.forward(bundle)
            self.assertEqual(out["courier_receipt"]["hop_index"], hop)
        self.assert_refusal("relay_forward_limit",
                            self.relay.forward, bundle)
        self.assertEqual(len(self.relay.receipts), 3)

    # -- courier receipts -------------------------------------------------
    def test_courier_receipt_verification(self):
        w = self.world
        bundle = wrap_one(w)
        receipt = self.relay.forward(bundle)["courier_receipt"]
        roster = _relay_roster(self.relay)
        self.assertTrue(verify_courier_receipt(receipt, roster))
        # Tampered signature proves nothing.
        bad = dict(receipt)
        bad["signature"] = "0" * 128
        self.assertFalse(verify_courier_receipt(bad, roster))
        # Wrong courier identity proves nothing.
        bad = dict(receipt)
        bad["courier_node_id"] = "node-z"
        self.assertFalse(verify_courier_receipt(bad, roster))
        # A delivery RECEIPT is not a courier receipt.
        delivered, _ = deliver_and_execute(w, wrap_one(w))
        self.assertFalse(verify_courier_receipt(
            delivered["receipt"], roster))
        # Malformed receipt is a caller error, not a failed proof;
        # a receipt missing a field simply proves nothing.
        with self.assertRaises(ValueError):
            verify_courier_receipt("not-a-dict", roster)
        self.assertFalse(verify_courier_receipt(
            {"kind": "COURIER_RECEIPT"}, roster))

    # -- multi-relay ------------------------------------------------------
    def test_multi_relay_chain_executes_once(self):
        w = self.world
        relay1 = _make_relay(w, "node-r1")
        relay2 = _make_relay(w, "node-r2")
        bundle = wrap_one(w)
        body_before = bytes(bundle["body_bytes"])
        out1 = relay1.forward(bundle)
        out2 = relay2.forward(out1["bundle"])
        self.assertIs(out2["bundle"], bundle)
        self.assertEqual(bytes(bundle["body_bytes"]), body_before)
        self.assertTrue(verify_courier_receipt(
            out1["courier_receipt"], _relay_roster(relay1)))
        self.assertTrue(verify_courier_receipt(
            out2["courier_receipt"], _relay_roster(relay2)))
        self.assertEqual(out1["courier_receipt"]["courier_node_id"], "node-r1")
        self.assertEqual(out2["courier_receipt"]["courier_node_id"], "node-r2")
        delivered = w["dest"].deliver(bundle["fragments"], bundle["envelope"],
                                      close=True)
        executed = w["dest"].execute(delivered["envelope_id"])
        self.assertTrue(executed["result"]["executed"])
        # Second delivery of the same envelope is a replay.
        self.assert_refusal(
            "replay", w["dest"].deliver, bundle["fragments"],
            bundle["envelope"], close=True)


# --------------------------------------------------------------------------
# mTLS loopback: cert helpers (same throwaway-CA pattern as
# tests/test_psat_mtls.py; certs live only in a temp dir).
# --------------------------------------------------------------------------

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


def _make_node_cert(ca_key, ca_cert, cn: str):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=1))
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
class RelayMtlsLoopbackTests(unittest.IsolatedAsyncioTestCase):
    """One / two couriers over loopback mTLS, then the destination."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        d = cls.tmp.name
        ca_key, ca_cert = _make_ca("relay-test-ca")
        nodes = {}
        for name in ("node-a", "node-r1", "node-r2", "node-b"):
            key, cert = _make_node_cert(ca_key, ca_cert, name)
            nodes[name] = (key, cert)
            _write(os.path.join(d, f"{name}.crt"), _cert_pem(cert))
            _write(os.path.join(d, f"{name}.key"), _key_pem(key))
        _write(os.path.join(d, "ca.crt"), _cert_pem(ca_cert))
        cls.d = d
        cls.fp = {name: fingerprint_of_pem(_cert_pem(cert))
                  for name, (_k, cert) in nodes.items()}

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def _server_ctx(self, name):
        return build_server_context(
            ca_cert=os.path.join(self.d, "ca.crt"),
            cert=os.path.join(self.d, f"{name}.crt"),
            key=os.path.join(self.d, f"{name}.key"))

    def _client_ctx(self, name):
        return build_client_context(
            ca_cert=os.path.join(self.d, "ca.crt"),
            cert=os.path.join(self.d, f"{name}.crt"),
            key=os.path.join(self.d, f"{name}.key"))

    async def _start_receiver(self, name, allowed_fp):
        receiver = MTLSTCPReceiver(
            TCPSettings(host="127.0.0.1", port=0),
            server_context=self._server_ctx(name),
            allowed_client_fingerprints={allowed_fp})
        await receiver.start()
        return receiver

    async def _relay_sender(self, host, port, peer_name, client_name):
        async def sender(frames):
            await mtls_send_frames(
                host, port, frames,
                client_context=self._client_ctx(client_name),
                allowed_server_fingerprints={self.fp[peer_name]})
        return sender

    async def test_mtls_single_relay_loopback(self):
        world = make_world(tempfile.mkdtemp())
        relay = _make_relay(world, "node-r1")
        dest_receiver = await self._start_receiver("node-b", self.fp["node-r1"])
        relay_receiver = await self._start_receiver("node-r1", self.fp["node-a"])
        try:
            bundle = wrap_one(world)
            await send_bundle_mtls(
                "127.0.0.1", relay_receiver.address[1], bundle, stream_id=1,
                client_context=self._client_ctx("node-a"),
                allowed_server_fingerprints={self.fp["node-r1"]})
            sender = await self._relay_sender(
                "127.0.0.1", dest_receiver.address[1], "node-b", "node-r1")
            receipt = await relay_once(
                relay_receiver, relay, sender=sender, stream_id=1)
            self.assertEqual("COURIER_RECEIPT", receipt["kind"])
            self.assertTrue(verify_courier_receipt(
                receipt, _relay_roster(relay)))
            self.assertEqual(relay_receiver.last_peer_tls_version, "TLSv1.3")
            self.assertEqual(dest_receiver.last_peer_tls_version, "TLSv1.3")
            out = await deliver_over_p3(dest_receiver, world["dest"])
            executed = world["dest"].execute(out["envelope_id"])
            self.assertTrue(executed["result"]["executed"])
            self.assertEqual(executed["result"]["artifact_bytes"], 211)
        finally:
            await relay_receiver.close()
            await dest_receiver.close()

    async def test_mtls_multi_relay_loopback(self):
        world = make_world(tempfile.mkdtemp())
        relay1 = _make_relay(world, "node-r1")
        relay2 = _make_relay(world, "node-r2")
        r1_receiver = await self._start_receiver("node-r1", self.fp["node-a"])
        r2_receiver = await self._start_receiver("node-r2", self.fp["node-r1"])
        dest_receiver = await self._start_receiver("node-b", self.fp["node-r2"])
        try:
            bundle = wrap_one(world)
            await send_bundle_mtls(
                "127.0.0.1", r1_receiver.address[1], bundle, stream_id=1,
                client_context=self._client_ctx("node-a"),
                allowed_server_fingerprints={self.fp["node-r1"]})
            sender1 = await self._relay_sender(
                "127.0.0.1", r2_receiver.address[1], "node-r2", "node-r1")
            receipt1 = await relay_once(
                r1_receiver, relay1, sender=sender1, stream_id=1)
            sender2 = await self._relay_sender(
                "127.0.0.1", dest_receiver.address[1], "node-b", "node-r2")
            receipt2 = await relay_once(
                r2_receiver, relay2, sender=sender2, stream_id=1)
            self.assertEqual(receipt1["courier_node_id"], "node-r1")
            self.assertEqual(receipt2["courier_node_id"], "node-r2")
            self.assertTrue(verify_courier_receipt(
                receipt1, _relay_roster(relay1)))
            self.assertTrue(verify_courier_receipt(
                receipt2, _relay_roster(relay2)))
            out = await deliver_over_p3(dest_receiver, world["dest"])
            executed = world["dest"].execute(out["envelope_id"])
            self.assertTrue(executed["result"]["executed"])
            # No courier ever spent anything: the destination
            # spent exactly once, at execute.
            self.assertEqual(len(world["dest"].receipts), 1)
        finally:
            await r1_receiver.close()
            await r2_receiver.close()
            await dest_receiver.close()

    async def test_mtls_relay_refuses_wrong_fingerprint_client(self):
        world = make_world(tempfile.mkdtemp())
        relay = _make_relay(world, "node-r1")
        relay_receiver = await self._start_receiver("node-r1", "0" * 64)
        try:
            bundle = wrap_one(world)
            frames = pack_bundle(bundle, stream_id=1)
            try:
                await mtls_send_frames(
                    "127.0.0.1", relay_receiver.address[1], frames,
                    client_context=self._client_ctx("node-a"),
                    allowed_server_fingerprints={self.fp["node-r1"]})
            except (ssl.SSLError, ConnectionError):
                pass  # TLS 1.3 timing: the server enforces the refusal
            await asyncio.sleep(0.2)
            snapshot = relay_receiver.snapshot()
            self.assertEqual(snapshot["tls_fingerprint_rejected"], 1)
            self.assertEqual(snapshot["received"], 0)
            self.assertEqual(relay.receipts, [])
            with self.assertRaises(P3TransportError):
                await relay_once(relay_receiver, relay, sender=None,
                                 timeout=0.5)
        finally:
            await relay_receiver.close()
