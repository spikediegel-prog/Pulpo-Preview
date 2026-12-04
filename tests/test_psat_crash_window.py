"""Two-store crash window — kernel consume vs PSAT replay spend.

The kernel consume and the PSAT replay spend cannot be atomic:
they are two stores (the kernel's own state backend, and the
replay store's SQLite file + anchor). These tests prove the
crash case in both directions:

* a crash between the kernel consume and the replay DB commit
  is fail-closed: the permit is burned, nothing executes, and a
  retry is refused by the kernel itself — the kernel's own spent
  record is the backstop against double execution, even though
  the replay store still says unspent;
* the anchor-write sub-window (DB committed, anchor write
  failed) is closed: in-process recovery in execute(), and
  restart reconciliation at open, both re-prove the
  exactly-one-append-ahead condition before rewriting the
  checkpoint;
* the recovery cannot bless a wipe: a consistent restore that
  lost spend state stays UNPROVEN across a reopen.

``cryptography`` is an optional dependency (``pulpo[authority]``),
so this module follows the repo's established pattern
(``tests/test_authority_crypto.py``): it imports cleanly without
it and the tests skip, and CI runs them in the ``psat`` job in
``.github/workflows/ci.yml``, which installs ``.[authority]``.
"""
import importlib.util
import os
import tempfile
import unittest

CRYPTOGRAPHY_AVAILABLE = importlib.util.find_spec("cryptography") is not None

if CRYPTOGRAPHY_AVAILABLE:
    from pulpo.psat.fixture import (
        KERNEL_INTENT, deliver_and_execute, make_world, wrap_one,
    )
    from pulpo.psat.node import Refusal
    from pulpo.psat.store import ReplayStore


@unittest.skipUnless(CRYPTOGRAPHY_AVAILABLE, "install pulpo[authority]")
class TwoStoreCrashWindowTests(unittest.TestCase):
    def setUp(self):
        self.world = make_world(tempfile.mkdtemp())

    def assert_refusal(self, check, fn, *args, **kwargs):
        with self.assertRaises(Refusal) as ctx:
            fn(*args, **kwargs)
        self.assertEqual(check, ctx.exception.check, str(ctx.exception))

    # -- the crash case: consume landed, replay spend did not --------
    def test_crash_between_consume_and_spend_is_fail_closed(self):
        # Fault the replay spend AFTER the kernel token was
        # consumed: the crash window, simulated in-process.
        w = self.world
        bundle = wrap_one(w)
        env_id = bundle["envelope"]["routing"]["envelope_id"]
        permit_id = bundle["permit"]["permit_id"]
        w["channel"].transfer(bundle, w["dest"])

        def _boom(*args, **kwargs):
            raise RuntimeError("simulated crash between consume and spend")
        w["dest"].replay.spend = _boom
        self.assert_refusal("replay_spend_failed", w["dest"].execute, env_id)
        # Nothing executed: no execution evidence, no replay spend.
        self.assertFalse(any(r["kind"] == "execution"
                             for r in w["dest"].evidence.records))
        self.assertFalse(w["replay"].is_spent(permit_id))
        # The kernel permit is burned: a second consume refuses.
        token, _intent = w["policy"].kernel_permit(permit_id)
        self.assertFalse(w["kernel"].consume(token, KERNEL_INTENT))
        # And a re-delivery + re-execute of the same envelope is
        # refused by the kernel itself — the kernel's own spent
        # record is the backstop, even though the replay store
        # still says unspent. No double execution is possible.
        out = w["channel"].transfer(bundle, w["dest"])
        self.assertEqual("RECEIPT", out["receipt"]["kind"])
        self.assert_refusal("kernel_permit", w["dest"].execute, env_id)
        self.assertFalse(any(r["kind"] == "execution"
                             for r in w["dest"].evidence.records))
        # The replay store itself is still provable: the crash
        # left no partial state in it.
        self.assertTrue(w["replay"].verify_integrity())

    # -- the closed sub-window: DB committed, anchor write failed -----
    def test_anchor_write_failure_recovers_and_executes_once(self):
        # Fault the anchor write exactly once, during execute:
        # the DB commit lands, the anchor write raises, execute
        # recovers the checkpoint in-process and proceeds — with
        # the spend durable, exactly once.
        w = self.world
        bundle = wrap_one(w)
        env_id = bundle["envelope"]["routing"]["envelope_id"]
        permit_id = bundle["permit"]["permit_id"]
        w["channel"].transfer(bundle, w["dest"])
        replay = w["dest"].replay
        real_write_anchor = replay._write_anchor
        calls = {"n": 0}

        def _fail_once():
            calls["n"] += 1
            if calls["n"] == 1:
                raise OSError("simulated anchor write failure")
            return real_write_anchor()
        replay._write_anchor = _fail_once
        try:
            executed = w["dest"].execute(env_id)
        finally:
            replay._write_anchor = real_write_anchor
        self.assertTrue(executed["result"]["executed"])
        self.assertEqual(calls["n"], 2)  # failed once, recovered once
        self.assertTrue(replay.is_spent(permit_id))
        self.assertTrue(replay.verify_integrity())
        # Exactly once: a second execute is refused (not delivered).
        self.assert_refusal("not_delivered", w["dest"].execute, env_id)

    def test_crash_between_commit_and_anchor_write_heals_on_restart(self):
        # The same sub-window, but the process dies before the
        # in-process recovery runs: fault the anchor write during
        # a direct spend, close the store, reopen it. The reopen
        # must reconcile — the DB is exactly one append ahead of
        # the anchor, which proves the spend is genuine — and the
        # store verifies with the spend intact.
        w = self.world
        bundle = wrap_one(w)
        permit_id = bundle["permit"]["permit_id"]
        replay = w["replay"]
        real_write_anchor = replay._write_anchor

        def _fail_once():
            replay._write_anchor = real_write_anchor
            raise OSError("simulated crash between commit and anchor write")
        replay._write_anchor = _fail_once
        from pulpo.psat.store import StoreUnprovenError
        with self.assertRaises(StoreUnprovenError):
            replay.spend(permit_id, "env-test", "nonce-test", 1)
        self.assertTrue(replay.is_spent(permit_id))
        self.assertFalse(replay.verify_integrity())
        path = replay.path
        replay.close()
        reopened = ReplayStore(path)
        try:
            self.assertFalse(reopened.unproven, reopened.unproven_reason)
            self.assertTrue(reopened.verify_integrity())
            self.assertTrue(reopened.is_spent(permit_id))
        finally:
            reopened.close()

    # -- the recovery must not bless a wipe ----------------------------
    def test_recovery_cannot_bless_a_consistent_restore(self):
        # A restore that lost spend state stays UNPROVEN across a
        # reopen: the wiped DB is behind the anchor, not exactly
        # one append ahead, so recover_anchor refuses — and the
        # reopen does not heal it either.
        w = self.world
        out, _executed = deliver_and_execute(w, wrap_one(w))
        self.assertTrue(w["replay"].is_spent(out["permit_id"]))
        path = w["replay"].path
        w["replay"].simulate_consistent_restore()
        self.assertFalse(w["replay"].verify_integrity())
        self.assertFalse(w["replay"].recover_anchor())
        w["replay"].close()
        reopened = ReplayStore(path)
        try:
            self.assertTrue(reopened.unproven)
            self.assertFalse(reopened.verify_integrity())
            self.assertFalse(reopened.is_spent(out["permit_id"]))
        finally:
            reopened.close()

    def test_recovery_refuses_a_corrupt_ledger(self):
        # A ledger wiped while spent rows remain is internally
        # inconsistent: the DB checks fail, so the anchor cannot
        # be rewritten from it — even though the anchor is stale.
        w = self.world
        out, _executed = deliver_and_execute(w, wrap_one(w))
        self.assertTrue(w["replay"].is_spent(out["permit_id"]))
        w["replay"].simulate_corrupt_restore()
        self.assertFalse(w["replay"].verify_integrity())
        self.assertFalse(w["replay"].recover_anchor())
        self.assertFalse(w["replay"].verify_integrity())

    def test_recovery_refuses_when_anchor_is_missing(self):
        # No anchor, no proof: deleting the checkpoint leaves the
        # store UNPROVEN, and there is nothing to recover from.
        w = self.world
        out, _executed = deliver_and_execute(w, wrap_one(w))
        path = w["replay"].path
        w["replay"].close()
        os.unlink(path + ".anchor.json")
        reopened = ReplayStore(path)
        try:
            self.assertTrue(reopened.unproven)
            self.assertFalse(reopened.recover_anchor())
            self.assertFalse(reopened.verify_integrity())
        finally:
            reopened.close()
