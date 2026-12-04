"""First real PSAT path — direct origin -> destination, real kernel.

PSAT wire v1.1 in Preview (``pulpo/psat``), one direct path, no
relay, LAN Scope A. The destination's second permit check is
Preview's real ``GovernanceKernel``: the PSAT permit is issued
only with a real kernel permit behind it, and execute spends that
token through ``GovernanceKernel.consume``.

The harmless target is the destination node itself (Dev / Beta VM
in a live run); execution here is simulated and data-only — the
hello-agent artifact is never exec()'d, nothing is written, no
money moves, no network effect. The only real effects are the
kernel permit being spent once and evidence being written.

``cryptography`` is an optional dependency (``pulpo[authority]``),
so this module follows the repo's established pattern
(``tests/test_authority_crypto.py``): it imports cleanly without
it and the tests skip, and CI runs them in the ``psat`` job in
``.github/workflows/ci.yml``, which installs ``.[authority]``.
"""
import importlib.util
import tempfile
import unittest

from pulpo.kernel import GovernanceKernel

CRYPTOGRAPHY_AVAILABLE = importlib.util.find_spec("cryptography") is not None

if CRYPTOGRAPHY_AVAILABLE:
    from pulpo.psat.drift import GovernedClock
    from pulpo.psat.fixture import (
        ARTIFACT_NAME, INTENT, KERNEL_INTENT, SCOPE, STATE,
        deliver_and_execute, make_world, wrap_one,
    )
    from pulpo.psat.node import DestinationNode, Refusal
    from pulpo.psat.policy import (
        HANDLER_ID, HANDLER_VERSION, KERNEL_COMMIT, DestinationPolicy,
    )


@unittest.skipUnless(CRYPTOGRAPHY_AVAILABLE, "install pulpo[authority]")
class PsatDirectPathTests(unittest.TestCase):
    def setUp(self):
        self.world = make_world(tempfile.mkdtemp())

    def assert_refusal(self, check, fn, *args, **kwargs):
        with self.assertRaises(Refusal) as ctx:
            fn(*args, **kwargs)
        self.assertEqual(check, ctx.exception.check, str(ctx.exception))

    # -- the pinned handler is real ------------------------------------
    def test_pinned_handler_is_the_real_kernel(self):
        self.assertEqual("pulpo.kernel.GovernanceKernel", HANDLER_ID)
        self.assertEqual("1", HANDLER_VERSION)
        self.assertEqual(
            "83fc1fbb3efdaf75818fe4f51e9f7d6ea84517cd", KERNEL_COMMIT)
        self.assertIsInstance(self.world["kernel"], GovernanceKernel)
        self.assertIs(self.world["policy"].kernel, self.world["kernel"])
        self.assertIs(self.world["dest"].kernel, self.world["kernel"])

    def test_destination_requires_kernel_and_policy(self):
        w = self.world
        with self.assertRaises(TypeError):
            DestinationNode("node-b", w["dest_key"], w["roster"],
                            w["replay"], w["store"], dict(STATE),
                            policy=w["policy"], kernel=None)
        with self.assertRaises(TypeError):
            DestinationNode("node-b", w["dest_key"], w["roster"],
                            w["replay"], w["store"], dict(STATE),
                            policy=None, kernel=w["kernel"])

    # -- review changes (2026-12-03) -------------------------------------
    def test_destination_kernel_must_be_policy_kernel(self):
        # Review F6: node and policy must hold the SAME kernel
        # object — a mismatch is refused at construction.
        import secrets
        from pulpo.kernel import Policy
        w = self.world
        other_kernel = GovernanceKernel(
            Policy(frozenset({"record"}), 10,
                   permit_ttl_ns=60_000_000_000),
            secret=secrets.token_bytes(32))
        with self.assertRaises(TypeError):
            DestinationNode("node-b", w["dest_key"], w["roster"],
                            w["replay"], w["store"], dict(STATE),
                            policy=w["policy"], kernel=other_kernel)

    def test_pin_cannot_be_overridden(self):
        # Review F5: the pin is enforced — no handler/commit
        # overrides exist on the policy or on issue_permit.
        w = self.world
        with self.assertRaises(TypeError):
            DestinationPolicy(destination_node_id="node-b",
                              kernel=w["kernel"],
                              handler_id="evil.Handler",
                              handler_version="99",
                              kernel_commit="deadbeef",
                              pinned_intents={})
        with self.assertRaises(TypeError):
            w["policy"].issue_permit(
                intent_hash="0" * 64, scope=dict(SCOPE),
                handler_id="evil.Handler")

    def test_replay_spend_failure_is_named_refusal(self):
        # Review F4: a replay-spend failure AFTER the kernel
        # token was consumed is a named refusal, not a raw
        # exception. The kernel permit is burned; nothing executes.
        w = self.world
        bundle = wrap_one(w)
        w["channel"].transfer(bundle, w["dest"])

        def _boom(*args, **kwargs):
            raise RuntimeError("simulated store failure")
        w["dest"].replay.spend = _boom
        self.assert_refusal(
            "replay_spend_failed", w["dest"].execute,
            bundle["envelope"]["routing"]["envelope_id"])
        # Kernel token was consumed (burned) by the attempt.
        token, _intent = w["policy"].kernel_permit(
            bundle["permit"]["permit_id"])
        self.assertFalse(w["kernel"].consume(token, KERNEL_INTENT))

    # -- happy path ------------------------------------------------------
    def test_direct_path_deliver_and_execute_spends_once(self):
        w = self.world
        bundle = wrap_one(w)
        out, executed = deliver_and_execute(w, bundle)
        self.assertEqual("RECEIPT", out["receipt"]["kind"])
        self.assertTrue(executed["result"]["executed"])
        self.assertEqual("record", executed["result"]["action"])
        self.assertEqual("node:node-b", executed["result"]["resource"])
        self.assertEqual(211, executed["result"]["artifact_bytes"])
        # The real kernel spent its permit exactly once, and its
        # audit chain verifies.
        self.assertTrue(w["kernel"].verify_audit())
        token, _intent = w["policy"].kernel_permit(
            bundle["permit"]["permit_id"])
        self.assertFalse(w["kernel"].consume(token, KERNEL_INTENT))
        # The PSAT replay store spent it too, and PSAT evidence verifies.
        self.assertTrue(w["replay"].is_spent(bundle["permit"]["permit_id"]))
        self.assertTrue(w["dest"].evidence.verify())

    def test_receipt_alone_spends_nothing(self):
        w = self.world
        bundle = wrap_one(w)
        out = w["channel"].transfer(bundle, w["dest"])
        self.assertEqual("RECEIPT", out["receipt"]["kind"])
        token, _intent = w["policy"].kernel_permit(
            bundle["permit"]["permit_id"])
        # Kernel permit still spendable: receipt is delivery only.
        self.assertTrue(w["kernel"].consume(token, KERNEL_INTENT))

    # -- replay ----------------------------------------------------------
    def test_replay_after_execute_refuses(self):
        w = self.world
        bundle = wrap_one(w)
        deliver_and_execute(w, bundle)
        # Same envelope again: the PSAT replay store refuses it.
        self.assert_refusal("replay", w["channel"].transfer, bundle, w["dest"])
        # A fresh wrap reusing the spent permit_id refuses too.
        again = wrap_one(w, permit_id=bundle["permit"]["permit_id"],
                         permit_issued_at_ns=bundle["permit"]["issued_at_ns"],
                         permit_expires_at_ns=bundle["permit"]["expires_at_ns"])
        self.assert_refusal("replay", w["channel"].transfer, again, w["dest"])

    # -- tamper ------------------------------------------------------------
    def test_body_tamper_refuses_crc(self):
        w = self.world
        bundle = wrap_one(w)
        bundle["envelope"]["transit"]["crc32c"] = "00000000"
        self.assert_refusal("crc", w["channel"].transfer, bundle, w["dest"])

    def test_transit_hash_tamper_refuses_hash(self):
        w = self.world
        bundle = wrap_one(w)
        bundle["envelope"]["transit"]["hash"] = "0" * 64
        self.assert_refusal("hash", w["channel"].transfer, bundle, w["dest"])

    def test_transit_signature_tamper_refuses_signature(self):
        w = self.world
        bundle = wrap_one(w)
        bundle["envelope"]["transit"]["signature"] = "00" * 64
        self.assert_refusal("signature", w["channel"].transfer, bundle, w["dest"])

    def test_fragment_tamper_refuses_before_buffering(self):
        w = self.world
        bundle = wrap_one(w)
        bundle["fragments"][0]["data_b64"] = "AAAA"
        self.assert_refusal("fragment_rejected", w["channel"].transfer,
                            bundle, w["dest"])

    def test_missing_fragment_never_executes(self):
        w = self.world
        bundle = wrap_one(w)
        self.assert_refusal("fragment_missing", w["channel"].transfer,
                            bundle, w["dest"],
                            drop_fragment_index=0)

    # -- permit / intent ---------------------------------------------------
    def test_no_registry_permit_refuses(self):
        w = self.world
        bundle = wrap_one(w, permit_id="0" * 32)
        self.assert_refusal("permit_not_found", w["channel"].transfer,
                            bundle, w["dest"])

    def test_expired_permit_refuses(self):
        w = self.world
        past = GovernedClock.wall_ns() - 61_000_000_000
        bundle = wrap_one(w, issued_at_ns=past, permit_ttl_ns=60_000_000_000)
        self.assert_refusal("permit_expired", w["channel"].transfer,
                            bundle, w["dest"])

    def test_wrong_destination_refuses(self):
        w = self.world
        bundle = wrap_one(w, destination_node_id="node-x")
        self.assert_refusal("routing_destination", w["channel"].transfer,
                            bundle, w["dest"])

    def test_missing_unsealed_intent_refuses_body_parse(self):
        w = self.world
        bundle = wrap_one(w)
        del bundle["envelope"]["_intent"]
        self.assert_refusal("body_parse", w["channel"].transfer,
                            bundle, w["dest"])

    def test_missing_unsealed_artifact_name_refuses_body_parse(self):
        w = self.world
        bundle = wrap_one(w)
        del bundle["envelope"]["_artifact_name"]
        self.assert_refusal("body_parse", w["channel"].transfer,
                            bundle, w["dest"])

    def test_tampered_transcription_refuses(self):
        w = self.world
        bundle = wrap_one(w)
        bundle["envelope"]["_intent"] = dict(INTENT, action="delete")
        self.assert_refusal("intent_transcription", w["channel"].transfer,
                            bundle, w["dest"])

    def test_state_changed_between_deliver_and_execute_refuses(self):
        w = self.world
        bundle = wrap_one(w)
        w["channel"].transfer(bundle, w["dest"])
        w["dest"].runtime_state["counter"] = 99
        self.assert_refusal(
            "core_state", w["dest"].execute,
            bundle["envelope"]["routing"]["envelope_id"])
        # And the kernel permit was NOT spent by the refusal.
        token, _intent = w["policy"].kernel_permit(
            bundle["permit"]["permit_id"])
        self.assertTrue(w["kernel"].consume(token, KERNEL_INTENT))

    # -- restore -------------------------------------------------------------
    def test_consistent_restore_refuses_unproven(self):
        w = self.world
        first = wrap_one(w)
        deliver_and_execute(w, first)
        w["replay"].simulate_consistent_restore()
        self.assertFalse(w["replay"].verify_integrity())
        second = wrap_one(w)
        self.assert_refusal("replay_store_unproven", w["channel"].transfer,
                            second, w["dest"])

    # -- drift never blocks ---------------------------------------------------
    def test_drift_unknown_never_blocks_execution(self):
        w = self.world
        w["dest"].drift.baseline_ns = 1_000
        for _ in range(3):
            w["dest"].drift.note_transit_ns(10_000)
        self.assertEqual("UNKNOWN", w["dest"].drift.health)
        _out, executed = deliver_and_execute(w, wrap_one(w))
        self.assertTrue(executed["result"]["executed"])


if __name__ == "__main__":
    unittest.main()
