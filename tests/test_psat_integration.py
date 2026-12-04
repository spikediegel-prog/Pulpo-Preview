"""PSAT integration to Preview — the full governed path, wired.

``cryptography`` is an optional dependency (``pulpo[authority]``),
so this module follows the repo's established pattern
(``tests/test_authority_crypto.py``): it imports cleanly without
it and the tests skip, and CI runs them in the ``psat`` job in
``.github/workflows/ci.yml``, which installs ``.[authority]``.

The path, end to end, in one test world (loopback, no VMs):

* P3 internal flow: the bundle rides inside P3 frames on a
  TCP receiver (the internal data flow — plumbing only).
* Application layer builds the agent; ``take_over`` (the PSAT
  take-over function, boundary decision 2026-12-04) puts it
  into a PSAT frame — sealed envelope + handoff receipt, or a
  named refusal. An unframed agent never leaves that function.
* mTLS transport (TLSv1.3, fingerprint rosters both ways)
  carries the frames to the destination.
* Router gate (``RouterGate`` from the destination policy,
  ``gated_deliver_over_p3``) inspects the envelope first and
  drops anything unrostered, misaddressed, revoked, or without
  a live permit — read-only, spends nothing.
* Destination kernel permit check at ``execute``: the real
  ``GovernanceKernel`` consumes the kernel permit, exactly once.
* Evidence: handoff receipt, delivery receipt, kernel audit,
  destination evidence log — all verify.

The tests also prove the negative seams of the same path:
a gate drop spends nothing, a PSAT tamper after take-over is
refused by the destination (the gate passes — it does not
check the seal — and the destination refuses), and a relay
hop in the middle forwards the same bytes unchanged and the
destination still executes exactly once.
"""
import asyncio
import functools
import importlib.util
import os
import tempfile
import unittest

CRYPTOGRAPHY_AVAILABLE = importlib.util.find_spec("cryptography") is not None

if CRYPTOGRAPHY_AVAILABLE:
    from pulpo.p3.tcp import TCPSettings
    from pulpo.psat.envelope import intent_hash
    from pulpo.psat.fixture import (
        ARTIFACT_NAME, INTENT, KERNEL_INTENT, SCOPE, STATE,
        make_world,
    )
    from pulpo.psat.handoff import take_over
    from pulpo.psat.keys import NodeKey
    from pulpo.psat.mtls import (
        MTLSTCPReceiver, build_client_context, build_server_context,
        fingerprint_of_pem, mtls_send_frames, send_bundle_mtls,
    )
    from pulpo.psat.node import EvidenceLog, Refusal
    from pulpo.psat.policy import (
        HANDLER_ID, HANDLER_VERSION,
    )
    from pulpo.psat.relay import RelayNode, relay_once, verify_courier_receipt
    from pulpo.psat.router import RouterGate, RouterRefusal, gated_deliver_over_p3
    # Throwaway CA / node certificates: the same generators the
    # mTLS tests use, fresh per class, temp dir only — no
    # committed key material, no shared fixture CA.
    from tests.test_psat_mtls import (
        _cert_pem, _key_pem, _make_ca, _make_node_cert, _write,
    )


@unittest.skipUnless(CRYPTOGRAPHY_AVAILABLE, "install pulpo[authority]")
class PsatIntegrationTests(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        d = cls.tmp.name
        ca_key, ca_cert = _make_ca("integration-ca")
        server_key, server_cert = _make_node_cert(ca_key, ca_cert, "node-b")
        client_key, client_cert = _make_node_cert(ca_key, ca_cert, "node-a")
        relay_key, relay_cert = _make_node_cert(ca_key, ca_cert, "node-r")
        cls.ca = os.path.join(d, "ca.crt")
        cls.server_cert = os.path.join(d, "server.crt")
        cls.server_key = os.path.join(d, "server.key")
        cls.client_cert = os.path.join(d, "client.crt")
        cls.client_key = os.path.join(d, "client.key")
        cls.relay_cert = os.path.join(d, "relay.crt")
        cls.relay_key = os.path.join(d, "relay.key")
        _write(cls.ca, _cert_pem(ca_cert))
        _write(cls.server_cert, _cert_pem(server_cert))
        _write(cls.server_key, _key_pem(server_key))
        _write(cls.client_cert, _cert_pem(client_cert))
        _write(cls.client_key, _key_pem(client_key))
        _write(cls.relay_cert, _cert_pem(relay_cert))
        _write(cls.relay_key, _key_pem(relay_key))
        cls.server_fp = fingerprint_of_pem(_cert_pem(server_cert))
        cls.client_fp = fingerprint_of_pem(_cert_pem(client_cert))
        cls.relay_fp = fingerprint_of_pem(_cert_pem(relay_cert))

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def server_context(self):
        return build_server_context(ca_cert=self.ca, cert=self.server_cert,
                                    key=self.server_key)

    def client_context(self, cert=None, key=None):
        return build_client_context(
            ca_cert=self.ca,
            cert=cert if cert is not None else self.client_cert,
            key=key if key is not None else self.client_key)

    async def asyncSetUp(self):
        self.world = make_world(tempfile.mkdtemp())
        self.gate = RouterGate(self.world["policy"])
        self.receiver = MTLSTCPReceiver(
            TCPSettings(host="127.0.0.1", port=0),
            server_context=self.server_context(),
            allowed_client_fingerprints={self.client_fp})
        await self.receiver.start()

    async def asyncTearDown(self):
        await self.receiver.close()

    def _take_over(self, world, *, evidence=None, **overrides):
        """Build the agent at the application layer and take it over.

        Issues a fresh destination-local permit (the destination
        operator's action, standing in for the operator) and
        frames the built agent with ``take_over``.
        """
        permit = world["policy"].issue_permit(
            intent_hash=intent_hash(INTENT), scope=dict(SCOPE))
        kw = {
            "artifact_bytes": world["artifact_bytes"],
            "artifact_name": ARTIFACT_NAME,
            "intent": INTENT, "state": STATE, "scope": dict(SCOPE),
            "destination_node_id": "node-b",
            "permit_id": permit["permit_id"],
            "permit_issued_at_ns": permit["issued_at_ns"],
            "permit_expires_at_ns": permit["expires_at_ns"],
            "handler_id": HANDLER_ID, "handler_version": HANDLER_VERSION,
            "evidence": evidence,
        }
        kw.update(overrides)
        return take_over(world["origin"], **kw), permit

    async def _deliver_and_execute(self, world, bundle):
        received = await gated_deliver_over_p3(
            self.receiver, world["dest"], self.gate)
        executed = world["dest"].execute(
            bundle["envelope"]["routing"]["envelope_id"])
        return received, executed

    # -- the full path ---------------------------------------------------
    async def test_full_path_take_over_mtls_gate_kernel(self):
        w = self.world
        log = EvidenceLog()
        out, permit = self._take_over(w, evidence=log)
        bundle = out["bundle"]
        self.assertEqual("handoff_receipt", out["receipt"]["kind"])
        self.assertEqual(1, len(log.records))
        await send_bundle_mtls(
            "127.0.0.1", self.receiver.address[1], bundle, stream_id=1,
            client_context=self.client_context(),
            allowed_server_fingerprints={self.server_fp})
        received, executed = await self._deliver_and_execute(w, bundle)
        self.assertEqual("RECEIPT", received["receipt"]["kind"])
        self.assertTrue(executed["result"]["executed"])
        self.assertEqual(211, executed["result"]["artifact_bytes"])
        self.assertEqual("TLSv1.3", self.receiver.last_peer_tls_version)
        self.assertEqual(1, self.gate.counts["pass"])
        self.assertTrue(w["kernel"].verify_audit())
        self.assertTrue(w["dest"].evidence.verify())
        self.assertTrue(w["replay"].is_spent(permit["permit_id"]))
        token, _intent = w["policy"].kernel_permit(permit["permit_id"])
        self.assertFalse(w["kernel"].consume(token, KERNEL_INTENT))

    # -- gate drop: misaddressed envelope spends nothing ------------------
    async def test_gate_drop_misaddressed_spends_nothing(self):
        w = self.world
        out, permit = self._take_over(w, destination_node_id="node-c")
        bundle = out["bundle"]
        await send_bundle_mtls(
            "127.0.0.1", self.receiver.address[1], bundle, stream_id=1,
            client_context=self.client_context(),
            allowed_server_fingerprints={self.server_fp})
        with self.assertRaises(RouterRefusal) as ctx:
            await gated_deliver_over_p3(self.receiver, w["dest"], self.gate)
        self.assertEqual("router_destination", ctx.exception.check)
        self.assertEqual([], w["dest"].receipts)
        self.assertFalse(w["replay"].is_spent(permit["permit_id"]))
        self.assertTrue(self.gate.evidence.verify())
        token, _intent = w["policy"].kernel_permit(permit["permit_id"])
        self.assertTrue(w["kernel"].consume(token, KERNEL_INTENT))

    # -- PSAT tamper after take-over: gate passes, destination refuses ----
    async def test_tamper_after_take_over_refused_at_destination(self):
        w = self.world
        out, permit = self._take_over(w)
        bundle = out["bundle"]
        bundle["envelope"]["transit"]["hash"] = "0" * 64
        await send_bundle_mtls(
            "127.0.0.1", self.receiver.address[1], bundle, stream_id=1,
            client_context=self.client_context(),
            allowed_server_fingerprints={self.server_fp})
        with self.assertRaises(Refusal) as ctx:
            await gated_deliver_over_p3(self.receiver, w["dest"], self.gate)
        self.assertEqual("hash", ctx.exception.check)
        self.assertEqual([], w["dest"].receipts)
        self.assertFalse(w["replay"].is_spent(permit["permit_id"]))
        from pulpo.psat.fixture import KERNEL_INTENT
        token, _intent = w["policy"].kernel_permit(permit["permit_id"])
        self.assertTrue(w["kernel"].consume(token, KERNEL_INTENT))

    # -- relay in the middle: same bytes, one execution -------------------
    async def test_full_path_via_relay_executes_once(self):
        w = self.world
        # Relay hop: origin -> relay receiver (mTLS, origin cert),
        # relay -> destination receiver (mTLS, relay cert).
        relay_receiver = MTLSTCPReceiver(
            TCPSettings(host="127.0.0.1", port=0),
            server_context=self.server_context(),
            allowed_client_fingerprints={self.client_fp})
        await relay_receiver.start()
        dest_receiver = MTLSTCPReceiver(
            TCPSettings(host="127.0.0.1", port=0),
            server_context=self.server_context(),
            allowed_client_fingerprints={self.relay_fp})
        await dest_receiver.start()
        try:
            relay_key = NodeKey.generate()
            relay = RelayNode("node-r", relay_key, w["roster"])
            out, permit = self._take_over(w)
            bundle = out["bundle"]
            await send_bundle_mtls(
                "127.0.0.1", relay_receiver.address[1], bundle, stream_id=1,
                client_context=self.client_context(),
                allowed_server_fingerprints={self.server_fp})
            sender = functools.partial(
                mtls_send_frames, "127.0.0.1", dest_receiver.address[1],
                client_context=self.client_context(
                    cert=self.relay_cert, key=self.relay_key),
                allowed_server_fingerprints={self.server_fp})
            receipt = await relay_once(
                relay_receiver, relay, sender=sender, stream_id=1)
            self.assertEqual("COURIER_RECEIPT", receipt["kind"])
            self.assertTrue(verify_courier_receipt(receipt, {
                "node-r": (relay_key.public_hex, relay_key.fingerprint)}))
            received = await gated_deliver_over_p3(
                dest_receiver, w["dest"], self.gate)
            executed = w["dest"].execute(bundle["envelope"]["routing"]["envelope_id"])
            self.assertEqual("RECEIPT", received["receipt"]["kind"])
            self.assertTrue(executed["result"]["executed"])
            self.assertTrue(w["replay"].is_spent(permit["permit_id"]))
            self.assertTrue(w["kernel"].verify_audit())
        finally:
            await relay_receiver.close()
            await dest_receiver.close()


if __name__ == "__main__":
    unittest.main()
