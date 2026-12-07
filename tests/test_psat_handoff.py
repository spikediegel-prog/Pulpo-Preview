"""PSAT take-over: the handoff at the P3 -> application layer -> PSAT boundary.

Mike's decision (2026-12-04): P3 is internal to Pulpo's data flow;
when the agent is built at the application layer, PSAT takes over
with a function that puts it into a PSAT frame. ``take_over`` is
that function: the built agent in, the sealed bundle + handoff
receipt out, or a named refusal with evidence — an unframed agent
never leaves it.

``cryptography`` is an optional dependency (``pulpo[authority]``),
so this module follows the repo's established pattern
(``tests/test_authority_crypto.py``): it imports cleanly without
it and the tests skip, and CI runs them in the ``psat`` job in
``.github/workflows/ci.yml``, which installs ``.[authority]``.
"""
import importlib.util
import tempfile
import unittest

CRYPTOGRAPHY_AVAILABLE = importlib.util.find_spec("cryptography") is not None

if CRYPTOGRAPHY_AVAILABLE:
    from pulpo.psat.canonical import hash_obj, sha256_hex
    from pulpo.psat.envelope import intent_hash
    from pulpo.psat.fixture import (
        ARTIFACT_NAME, INTENT, SCOPE, STATE,
        deliver_and_execute, make_world,
    )
    from pulpo.psat.handoff import take_over
    from pulpo.psat.node import EvidenceLog, Refusal
    from pulpo.psat.policy import HANDLER_ID, HANDLER_VERSION


@unittest.skipUnless(CRYPTOGRAPHY_AVAILABLE, "install pulpo[authority]")
class PsatTakeOverTests(unittest.TestCase):
    def setUp(self):
        self.world = make_world(tempfile.mkdtemp())

    def assert_refusal(self, check, fn, *args, **kwargs):
        with self.assertRaises(Refusal) as ctx:
            fn(*args, **kwargs)
        self.assertEqual(check, ctx.exception.check, str(ctx.exception))

    def _take_over(self, world, **overrides):
        """Take over the standard built agent with a fresh permit."""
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
        }
        kw.update(overrides)
        return take_over(world["origin"], **kw), permit

    # -- the take-over returns a sealed frame + receipt -----------------
    def test_take_over_returns_bundle_and_receipt(self):
        out, permit = self._take_over(self.world)
        self.assertEqual({"bundle", "receipt"}, set(out))
        bundle, receipt = out["bundle"], out["receipt"]
        self.assertEqual(
            bundle["envelope"]["routing"]["envelope_id"],
            receipt["envelope_id"])
        self.assertEqual("node-b", receipt["destination_node_id"])
        self.assertEqual(permit["permit_id"], receipt["permit_id"])
        self.assertEqual("handoff_receipt", receipt["kind"])
        self.assertEqual(
            sha256_hex(bundle["body_bytes"]), receipt["sealed_hash"])

    def test_receipt_built_hash_matches_recomputed(self):
        out, _ = self._take_over(self.world)
        expected = hash_obj({
            "artifact_sha256": sha256_hex(self.world["artifact_bytes"]),
            "artifact_name": ARTIFACT_NAME,
            "intent": INTENT, "state": STATE, "scope": dict(SCOPE),
            "destination_node_id": "node-b",
            "permit_id": out["receipt"]["permit_id"],
            "handler_id": HANDLER_ID, "handler_version": HANDLER_VERSION,
        })
        self.assertEqual(expected, out["receipt"]["built_hash"])

    def test_take_over_end_to_end_delivers_and_executes(self):
        out, _ = self._take_over(self.world)
        received, executed = deliver_and_execute(self.world, out["bundle"])
        self.assertEqual("RECEIPT", received["receipt"]["kind"])
        self.assertTrue(executed["result"]["executed"])
        self.assertEqual("record", executed["result"]["action"])

    # -- an unframed agent never leaves ----------------------------------
    def test_receipt_carries_hashes_only(self):
        out, _ = self._take_over(self.world)
        receipt_text = str(out["receipt"])
        self.assertNotIn("hello-agent", receipt_text)
        self.assertNotIn("record", receipt_text)
        self.assertNotIn(self.world["artifact_bytes"].decode("utf-8"),
                         receipt_text)
        self.assertNotEqual(out["bundle"]["body_bytes"],
                            self.world["artifact_bytes"])

    def test_take_over_is_stateless(self):
        first, _ = self._take_over(self.world)
        second, _ = self._take_over(self.world)
        self.assertNotEqual(first["receipt"]["handoff_id"],
                            second["receipt"]["handoff_id"])
        self.assertNotEqual(
            first["bundle"]["envelope"]["routing"]["envelope_id"],
            second["bundle"]["envelope"]["routing"]["envelope_id"])

    # -- named refusals, with evidence, nothing left behind --------------
    def test_invalid_shape_is_named_refusal(self):
        self.assert_refusal("handoff_invalid", self._take_over, self.world,
                            artifact_bytes="not bytes")
        self.assert_refusal("handoff_invalid", self._take_over, self.world,
                            intent="not a dict")
        self.assert_refusal("handoff_invalid", self._take_over, self.world,
                            destination_node_id="")
        self.assert_refusal("handoff_invalid", self._take_over, self.world,
                            permit_expires_at_ns=0)

    def test_uncanonicalizable_agent_is_named_refusal(self):
        bad_intent = dict(INTENT)
        bad_intent["unserializable"] = {1, 2}
        self.assert_refusal("handoff_invalid", self._take_over, self.world,
                            intent=bad_intent)

    def test_seal_failure_is_named_refusal(self):
        w = self.world
        real_wrap = w["origin"].wrap

        def boom(**kw):
            raise RuntimeError("sealer broke")

        w["origin"].wrap = boom
        try:
            self.assert_refusal("handoff_seal_failed", self._take_over, w)
        finally:
            w["origin"].wrap = real_wrap

    def test_success_appends_receipt_to_evidence_log(self):
        log = EvidenceLog()
        out, _ = self._take_over(self.world, evidence=log)
        self.assertEqual(1, len(log.records))
        self.assertEqual("handoff_receipt", log.records[0]["kind"])
        self.assertEqual(out["receipt"]["handoff_id"],
                         log.records[0]["handoff_id"])
        self.assertTrue(log.verify())

    def test_failure_appends_refusal_to_evidence_log(self):
        w = self.world
        log = EvidenceLog()
        real_wrap = w["origin"].wrap
        w["origin"].wrap = lambda **kw: (_ for _ in ()).throw(
            RuntimeError("sealer broke"))
        try:
            self.assert_refusal("handoff_seal_failed", self._take_over, w,
                                evidence=log)
        finally:
            w["origin"].wrap = real_wrap
        self.assertEqual(1, len(log.records))
        self.assertEqual("handoff_refused", log.records[0]["kind"])
        self.assertEqual("handoff_seal_failed", log.records[0]["check"])
        self.assertTrue(log.verify())

    def test_no_evidence_log_is_fine(self):
        out, _ = self._take_over(self.world, evidence=None)
        self.assertEqual("handoff_receipt", out["receipt"]["kind"])


if __name__ == "__main__":
    unittest.main()
