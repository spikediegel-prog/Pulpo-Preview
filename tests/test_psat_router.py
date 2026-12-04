"""Pulpo router as the enforcement point for the governed path.

There is no router implementation in Preview to test against —
the Pulpo router is the appliance's one router, and this module
is the enforcement point AT it (``pulpo/psat/router.py``). These
tests prove the gate, over real TCP loopback through the P3
receiver, exactly as ``tests/test_psat_over_p3.py`` proves the
transport:

* a good envelope passes the gate and delivers + executes once;
* every drop names its check, delivers nothing, and spends
  nothing (the same permit then delivers under a good envelope);
* drop records are bundle-format (envelope + failed check,
  no destination-outcome claim) and hash-chained;
* the gate does not verify the transit seal — a forged seal
  passes the gate and is refused at the destination;
* non-PSAT frames never reach the gate.

``cryptography`` is an optional dependency (``pulpo[authority]``),
so this module follows the repo's established pattern
(``tests/test_authority_crypto.py``): it imports cleanly without
it and the tests skip, and CI runs them in the ``psat`` job in
``.github/workflows/ci.yml``, which installs ``.[authority]``.
"""
import importlib.util
import struct
import tempfile
import unittest

CRYPTOGRAPHY_AVAILABLE = importlib.util.find_spec("cryptography") is not None

if CRYPTOGRAPHY_AVAILABLE:
    from pulpo.p3.framing import Frame
    from pulpo.p3.tcp import TCPReceiver, TCPSettings
    from pulpo.psat.custody import revoke_key
    from pulpo.psat.drift import GovernedClock
    from pulpo.psat.envelope import intent_hash
    from pulpo.psat.fixture import (
        ARTIFACT_NAME, INTENT, SCOPE, STATE, make_world, wrap_one,
    )
    from pulpo.psat.keys import NodeKey
    from pulpo.psat.node import OriginNode, Refusal
    from pulpo.psat.p3_transport import (
        P3TransportError, deliver_over_p3, send_bundle, send_frames,
    )
    from pulpo.psat.policy import DEFAULT_PERMIT_TTL_NS
    from pulpo.psat.router import (
        RouterGate, RouterRefusal, gated_deliver_over_p3,
    )


def _wrap_with_origin(world, origin, *, permit_id=None, **overrides):
    """wrap_one, but with an explicit origin node."""
    from pulpo.psat.policy import HANDLER_ID, HANDLER_VERSION
    if permit_id is None:
        permit = world["policy"].issue_permit(
            intent_hash=intent_hash(INTENT), scope=dict(SCOPE))
        permit_id = permit["permit_id"]
        ref_issued = permit["issued_at_ns"]
        ref_expires = permit["expires_at_ns"]
    else:
        now = GovernedClock.wall_ns()
        ref_issued, ref_expires = now, now + DEFAULT_PERMIT_TTL_NS
    kw = {"artifact_bytes": world["artifact_bytes"], "artifact_name": ARTIFACT_NAME,
          "intent": INTENT, "state": STATE, "scope": dict(SCOPE),
          "destination_node_id": "node-b",
          "permit_id": permit_id,
          "permit_issued_at_ns": ref_issued,
          "permit_expires_at_ns": ref_expires,
          "handler_id": HANDLER_ID, "handler_version": HANDLER_VERSION}
    kw.update(overrides)
    return origin.wrap(**kw)


@unittest.skipUnless(CRYPTOGRAPHY_AVAILABLE, "install pulpo[authority]")
class PsatRouterTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.world = make_world(tempfile.mkdtemp())
        self.receiver = TCPReceiver(TCPSettings(host='127.0.0.1', port=0))
        await self.receiver.start()
        self.address = self.receiver.address
        # The gate reads the destination's clock discipline, so
        # the gate and the destination agree on "now".
        self.gate = RouterGate(self.world["policy"],
                               now_ns=self.world["clock"].now_ns)

    async def asyncTearDown(self):
        await self.receiver.close()

    async def _gated(self, bundle, gate=None):
        await send_bundle(*self.address, bundle, stream_id=1)
        return await gated_deliver_over_p3(
            self.receiver, self.world["dest"],
            self.gate if gate is None else gate, timeout=2.0)

    async def assert_router_refusal(self, check, coro):
        with self.assertRaises(RouterRefusal) as ctx:
            await coro
        self.assertEqual(check, ctx.exception.check, str(ctx.exception))

    # -- construction -----------------------------------------------------
    def test_gate_requires_a_policy(self):
        with self.assertRaises(TypeError):
            RouterGate(None)

    async def test_gated_deliver_requires_a_gate(self):
        with self.assertRaises(TypeError):
            await gated_deliver_over_p3(self.receiver, self.world["dest"], None)

    def test_pinned_destination_is_the_policy_destination(self):
        self.assertEqual("node-b", self.gate.pinned_destination)

    # -- happy path ---------------------------------------------------------
    async def test_good_envelope_passes_gate_and_executes_once(self):
        w = self.world
        bundle = wrap_one(w)
        out = await self._gated(bundle)
        executed = w["dest"].execute(
            bundle["envelope"]["routing"]["envelope_id"])
        self.assertEqual("RECEIPT", out["receipt"]["kind"])
        self.assertTrue(executed["result"]["executed"])
        self.assertEqual({"pass": 1}, self.gate.counts)
        self.assertEqual([], self.gate.evidence.records)
        self.assertTrue(w["kernel"].verify_audit())
        self.assertTrue(w["replay"].is_spent(bundle["permit"]["permit_id"]))

    # -- drops ---------------------------------------------------------------
    async def test_gate_drops_unknown_destination(self):
        # Segmentation: this gate serves node-b only.
        w = self.world
        bundle = wrap_one(w, permit_id="0" * 32,
                          destination_node_id="node-c")
        await self.assert_router_refusal(
            "router_destination", self._gated(bundle))
        self.assertEqual([], w["dest"].receipts)
        self.assertEqual(1, len(self.gate.evidence.records))
        record = self.gate.evidence.records[0]
        self.assertEqual("router_drop", record["kind"])
        self.assertEqual("router_destination", record["failed_check"])
        self.assertEqual(bundle["envelope"]["routing"]["envelope_id"],
                         record["envelope_id"])
        self.assertNotIn("permit", record)
        self.assertTrue(self.gate.evidence.verify())

    async def test_gate_drops_no_permit(self):
        w = self.world
        bundle = wrap_one(w, permit_id="f" * 32)
        await self.assert_router_refusal(
            "router_permit_not_found", self._gated(bundle))
        self.assertEqual([], w["dest"].receipts)
        self.assertFalse(w["replay"].is_spent("f" * 32))

    async def test_gate_drops_expired_permit(self):
        w = self.world
        past = GovernedClock.wall_ns() - 61_000_000_000
        bundle = wrap_one(w, issued_at_ns=past)
        await self.assert_router_refusal(
            "router_permit_expired", self._gated(bundle))
        self.assertEqual([], w["dest"].receipts)

    async def test_gate_drops_revoked_permit(self):
        w = self.world
        bundle = wrap_one(w)
        w["policy"].revoke(bundle["permit"]["permit_id"], "test revoke")
        await self.assert_router_refusal(
            "router_permit_revoked", self._gated(bundle))
        self.assertEqual([], w["dest"].receipts)

    async def test_gate_drops_revoked_key(self):
        w = self.world
        revoke_key(w["policy"], fingerprint=w["origin_key"].fingerprint,
                   reason="test revoke", node_id="node-a")
        bundle = wrap_one(w)
        await self.assert_router_refusal(
            "router_key_revoked", self._gated(bundle))
        self.assertEqual([], w["dest"].receipts)

    async def test_gate_drops_unrostered_source(self):
        w = self.world
        stranger = OriginNode("node-z", NodeKey.generate())
        bundle = _wrap_with_origin(w, stranger)
        await self.assert_router_refusal(
            "router_source", self._gated(bundle))
        self.assertEqual([], w["dest"].receipts)

    async def test_gate_drops_wrong_scope(self):
        w = self.world
        bundle = wrap_one(w, scope={"action": "record", "resource": "node:node-b",
                                    "cost_ceiling": 999})
        await self.assert_router_refusal(
            "router_permit_scope", self._gated(bundle))
        self.assertEqual([], w["dest"].receipts)

    async def test_gate_drop_spends_nothing_then_same_permit_delivers(self):
        w = self.world
        permit = w["policy"].issue_permit(
            intent_hash=intent_hash(INTENT), scope=dict(SCOPE))
        bad = wrap_one(w, permit_id=permit["permit_id"],
                       destination_node_id="node-c",
                       issued_at_ns=permit["issued_at_ns"])
        await self.assert_router_refusal(
            "router_destination", self._gated(bad))
        self.assertFalse(w["replay"].is_spent(permit["permit_id"]))
        good = wrap_one(w, permit_id=permit["permit_id"],
                        issued_at_ns=permit["issued_at_ns"])
        out = await self._gated(good)
        executed = w["dest"].execute(
            good["envelope"]["routing"]["envelope_id"])
        self.assertEqual("RECEIPT", out["receipt"]["kind"])
        self.assertTrue(executed["result"]["executed"])
        self.assertTrue(w["replay"].is_spent(permit["permit_id"]))

    # -- the gate is a pre-filter, not the destination -----------------------
    async def test_gate_does_not_verify_the_transit_seal(self):
        w = self.world
        bundle = wrap_one(w)
        sig = bundle["envelope"]["transit"]["signature"]
        bundle["envelope"]["transit"]["signature"] = (
            sig[:-1] + ("0" if sig[-1] != "0" else "1"))
        # The gate passes it: it never reads the signature.
        decision = self.gate.inspect(bundle["envelope"])
        self.assertEqual("pass", decision["decision"])
        # The destination refuses it.
        await send_bundle(*self.address, bundle, stream_id=1)
        with self.assertRaises(Refusal) as ctx:
            await gated_deliver_over_p3(
                self.receiver, w["dest"], self.gate, timeout=2.0)
        self.assertEqual("signature", ctx.exception.check)
        self.assertEqual([], w["dest"].receipts)

    def test_gate_inspect_malformed_envelope(self):
        with self.assertRaises(RouterRefusal) as ctx:
            self.gate.inspect({})
        self.assertEqual("router_envelope", ctx.exception.check)
        with self.assertRaises(RouterRefusal) as ctx:
            self.gate.inspect("not a dict")
        self.assertEqual("router_envelope", ctx.exception.check)
        with self.assertRaises(RouterRefusal) as ctx:
            self.gate.inspect({"core": {}, "authority": {}, "routing": {}})
        self.assertEqual("router_destination", ctx.exception.check)

    async def test_non_psat_frames_never_reach_the_gate(self):
        w = self.world
        wire = struct.pack("!Q", 8) + b"not json"
        await send_frames(*self.address, [Frame(1, 0, wire)])
        with self.assertRaises(P3TransportError):
            await gated_deliver_over_p3(
                self.receiver, w["dest"], self.gate, timeout=2.0)
        self.assertEqual({"pass": 0}, self.gate.counts)
        self.assertEqual([], self.gate.evidence.records)
        self.assertEqual([], w["dest"].receipts)

    # -- drop records ---------------------------------------------------------
    async def test_drop_records_are_hash_chained_and_name_the_check(self):
        w = self.world
        for permit_id, check in (("f" * 32, "router_permit_not_found"),
                                 ("e" * 32, "router_permit_not_found")):
            bundle = wrap_one(w, permit_id=permit_id)
            await self.assert_router_refusal(check, self._gated(bundle))
        self.assertTrue(self.gate.evidence.verify())
        self.assertEqual(2, len(self.gate.evidence.records))
        self.assertEqual({"pass": 0,
                          "drop_router_permit_not_found": 2},
                         self.gate.counts)
        for record in self.gate.evidence.records:
            # Bundle discipline: a drop record proves this
            # router rejected this envelope — nothing about
            # the destination outcome.
            self.assertEqual("router_drop", record["kind"])
            self.assertNotIn("permit", record)
            self.assertNotIn("destination_outcome", record)


if __name__ == "__main__":
    unittest.main()
