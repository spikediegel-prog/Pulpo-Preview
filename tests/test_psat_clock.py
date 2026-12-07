"""NTS / clocks (G1) — monotonic freshness.

The wall-clock step-back could re-validate an expired permit.
The destination now reads effective now = max(wall, persisted
high-water mark) for every permit decision, and the kernel reads
the same disciplined clock — so a step-back after expiry cannot
re-validate, a step-back before expiry cannot kill a live
permit, and the mark survives a restart. Authenticated time
(NTS) is NOT done here: see docs/psat-clock-discipline-2026-12-04.md
for what was tried and what remains — including the documented
bound that a clock wrong from birth is not detected.

No live host-clock step is run here: stepping a real host clock
would break TLS validity windows and Tailscale on the test
machines. The mechanism is proven deterministically with an
injected wall clock instead.

``cryptography`` is an optional dependency (``pulpo[authority]``),
so this module follows the repo's established pattern
(``tests/test_authority_crypto.py``): it imports cleanly without
it and the tests skip, and CI runs them in the ``psat`` job in
``.github/workflows/ci.yml``, which installs ``.[authority]``.
"""
import importlib.util
import tempfile
import time
import unittest

CRYPTOGRAPHY_AVAILABLE = importlib.util.find_spec("cryptography") is not None

if CRYPTOGRAPHY_AVAILABLE:
    from pulpo.psat.clock import ClockDiscipline
    from pulpo.psat.fixture import (
        KERNEL_INTENT, deliver_and_execute, make_world, wrap_one,
    )
    from pulpo.psat.node import Refusal
    from pulpo.psat.store import ReplayStore

SECOND_NS = 1_000_000_000
TTL_NS = 60 * SECOND_NS


class FakeWall:
    """An injectable wall clock, in ns. Tests step it."""

    def __init__(self, start_ns):
        self.now = start_ns

    def __call__(self):
        return self.now


@unittest.skipUnless(CRYPTOGRAPHY_AVAILABLE, "install pulpo[authority]")
class ClockDisciplineTests(unittest.TestCase):
    def setUp(self):
        self.start = time.time_ns()
        self.fake = FakeWall(self.start)
        self.world = make_world(tempfile.mkdtemp(), wall_clock=self.fake)

    def assert_refusal(self, check, fn, *args, **kwargs):
        with self.assertRaises(Refusal) as ctx:
            fn(*args, **kwargs)
        self.assertEqual(check, ctx.exception.check, str(ctx.exception))

    def _re_wrap_same_permit(self, w, bundle):
        """A fresh envelope on the same (unspent) permit, with the
        reference matching the registry permit exactly."""
        reg = w["policy"].lookup(bundle["permit"]["permit_id"])
        return wrap_one(
            w, permit_id=reg["permit_id"],
            issued_at_ns=reg["issued_at_ns"],
            permit_ttl_ns=reg["expires_at_ns"] - reg["issued_at_ns"])

    # -- the step-back attack -------------------------------------------
    def test_step_back_after_expiry_cannot_revalidate(self):
        w = self.world
        bundle = wrap_one(w)
        permit_id = bundle["permit"]["permit_id"]
        # Expire it: advance the wall 61 s past the 60 s TTL.
        self.fake.now += 61 * SECOND_NS
        self.assert_refusal("permit_expired", w["channel"].transfer,
                            bundle, w["dest"])
        # Step the wall clock BACK to before expiry (start + 30 s).
        # The step-back is observed on the next clock read: the
        # effective now stays at the mark, 31 s below the wall.
        self.fake.now -= 31 * SECOND_NS
        self.assertEqual(w["clock"].now_ns(), self.start + 61 * SECOND_NS)
        self.assertEqual(w["clock"].step_backs, 1)
        self.assertEqual(w["clock"].last_step_back_ns, 31 * SECOND_NS)
        # Effective now is still the high-water mark (start + 61 s):
        # the expired permit stays expired, on a fresh envelope.
        bundle2 = self._re_wrap_same_permit(w, bundle)
        self.assert_refusal("permit_expired", w["channel"].transfer,
                            bundle2, w["dest"])
        self.assertEqual(w["clock"].high_water_ns, self.start + 61 * SECOND_NS)
        # And the kernel refuses the token directly too: its own
        # expiry check reads the same disciplined clock.
        token, _intent = w["policy"].kernel_permit(permit_id)
        self.assertFalse(w["kernel"].consume(token, KERNEL_INTENT))
        self.assertFalse(w["replay"].is_spent(permit_id))

    def test_step_back_before_expiry_keeps_permit_valid(self):
        # A step-back must not kill a live permit: effective now
        # stays at the mark (issuance time), so the permit is
        # still valid and executes exactly once.
        w = self.world
        bundle = wrap_one(w)
        self.fake.now -= 30 * SECOND_NS
        out, executed = deliver_and_execute(w, bundle)
        self.assertTrue(executed["result"]["executed"])
        # step_backs counts clock reads that observed the wall
        # below the mark (deliver + execute read it several
        # times); the signal is that a step-back was observed,
        # by 30 s, and the mark did not move.
        self.assertGreaterEqual(w["clock"].step_backs, 1)
        self.assertEqual(w["clock"].last_step_back_ns, 30 * SECOND_NS)
        self.assertEqual(w["clock"].high_water_ns, self.start)

    def test_step_forward_only_expires_early(self):
        # A step-forward is the fail-closed direction: the permit
        # dies early and nothing executes.
        w = self.world
        bundle = wrap_one(w)
        self.assertFalse(w["replay"].is_spent(bundle["permit"]["permit_id"]))
        self.fake.now += 61 * SECOND_NS
        self.assert_refusal("permit_expired", w["channel"].transfer,
                            bundle, w["dest"])
        self.assertEqual(w["clock"].step_backs, 0)

    # -- persistence ------------------------------------------------------
    def test_mark_persists_across_restart(self):
        # Advance past expiry (persisting the mark), close the
        # store, reopen it: the new discipline loads the mark,
        # and a wall step-back to the old time cannot re-validate.
        w = self.world
        bundle = wrap_one(w)
        self.assertFalse(w["replay"].is_spent(bundle["permit"]["permit_id"]))
        self.fake.now += 61 * SECOND_NS
        self.assertEqual(w["clock"].now_ns(), self.start + 61 * SECOND_NS)
        self.assertEqual(w["replay"].get_clock_mark(),
                         self.start + 61 * SECOND_NS)
        path = w["replay"].path
        w["replay"].close()
        reopened = ReplayStore(path)
        try:
            clock2 = ClockDiscipline(store=reopened, wall_clock=self.fake)
            self.fake.now -= 61 * SECOND_NS  # wall back to start
            self.assertEqual(clock2.now_ns(), self.start + 61 * SECOND_NS)
            self.assertEqual(clock2.step_backs, 1)
            self.assertEqual(clock2.summary()["persisted"], True)
        finally:
            reopened.close()
        # (The old world's store is closed here by the test; the
        # restart behavior is proven by clock2 above.)

    def test_mark_advances_do_not_disturb_the_anchor(self):
        # The clock mark is freshness state, not spend state: many
        # mark advances must leave the replay store provable and
        # a delivery working.
        w = self.world
        for _ in range(5):
            self.fake.now += SECOND_NS
            w["clock"].now_ns()
        self.assertTrue(w["replay"].verify_integrity())
        out, executed = deliver_and_execute(w, wrap_one(w))
        self.assertTrue(executed["result"]["executed"])
        self.assertTrue(w["replay"].verify_integrity())

    def test_clock_mark_is_monotonic_in_the_store(self):
        # The store itself refuses to move the persisted mark
        # backward, whatever a caller passes.
        w = self.world
        w["replay"].set_clock_mark(1_000_000)
        w["replay"].set_clock_mark(999_999)
        self.assertEqual(w["replay"].get_clock_mark(), 1_000_000)
        with self.assertRaises(ValueError):
            w["replay"].set_clock_mark(-1)

    # -- the discipline on its own ----------------------------------------
    def test_discipline_without_store_is_memory_only(self):
        fake = FakeWall(1_000_000)
        d = ClockDiscipline(wall_clock=fake)
        self.assertEqual(d.now_ns(), 1_000_000)
        fake.now = 2_000_000
        self.assertEqual(d.now_ns(), 2_000_000)
        fake.now = 500_000  # step back
        self.assertEqual(d.now_ns(), 2_000_000)
        self.assertEqual(d.step_backs, 1)
        self.assertEqual(d.last_step_back_ns, 1_500_000)
        self.assertEqual(d.summary()["persisted"], False)
        self.assertEqual(d.summary()["persist_failures"], 0)

    # -- the documented bound ----------------------------------------------
    def test_clock_wrong_from_birth_is_not_detected(self):
        # BOUND, not a bug: a fresh store whose wall clock was
        # already an hour slow before the destination ever
        # observed true time cannot be detected by a high-water
        # mark — the mark starts at the wrong time. The permit
        # is valid in the wrong frame, exactly as it would be
        # with a correct clock. Closing this needs authenticated
        # time (NTS); see the design doc. This test pins the
        # boundary so nobody mistakes the mark for a time proof.
        fake = FakeWall(self.start - 3600 * SECOND_NS)
        w = make_world(tempfile.mkdtemp(), wall_clock=fake)
        _out, executed = deliver_and_execute(w, wrap_one(w))
        self.assertTrue(executed["result"]["executed"])
        self.assertEqual(w["clock"].step_backs, 0)
