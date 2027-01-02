"""Pulpo intake queue v1: multiplexor + moon-clip batch queue."""
import hashlib
import time
import unittest

from pulpo.intake_queue import (
    POLICY_VERSION,
    QUEUE_VERSION,
    BackpressureError,
    IntakeResult,
    IntakeJob,
    MoonClip,
    Multiplexor,
    QueueError,
    processor_from_verdict_fn,
)


def job(i, payload=None):
    return IntakeJob(item_id=f"item-{i}",
                       payload=payload if payload is not None
                       else f"payload-{i}".encode())


def clip(n, capacity=None, clip_id="clip-1", epoch=1):
    c = MoonClip(clip_id=clip_id, capacity=capacity or max(n, 1),
                 policy_epoch=epoch)
    for i in range(n):
        c.load(job(i))
    c.seal()
    return c


def pass_processor(j):
    return IntakeResult(verdict="PASS", receipt_ref=f"rcpt-{j.item_id}")


class TestMoonClip(unittest.TestCase):
    def test_lifecycle_load_seal_manifest(self):
        c = clip(3, capacity=5)
        self.assertTrue(c.sealed)
        self.assertEqual(c.loaded, 3)
        m = c.manifest()
        self.assertEqual(m["version"], QUEUE_VERSION)
        self.assertEqual(m["policy_version"], POLICY_VERSION)
        self.assertEqual(m["capacity"], 5)
        self.assertEqual(len(m["slots"]), 5)
        self.assertIsNone(m["slots"][3])  # partial clip: empty slots named
        self.assertEqual(m["slots"][0]["item_hash"],
                         hashlib.sha256(b"payload-0").hexdigest())
        self.assertEqual(len(m["manifest_hash"]), 64)

    def test_manifest_hash_stable_and_content_bound(self):
        a, b = clip(3), clip(3)
        self.assertEqual(a.manifest_hash, b.manifest_hash)
        c = MoonClip(clip_id="clip-1", capacity=3)
        c.load(job(0)); c.load(job(1)); c.load(job(2, b"different"))
        c.seal()
        self.assertNotEqual(a.manifest_hash, c.manifest_hash)

    def test_sealed_clip_immutable(self):
        c = clip(2)
        with self.assertRaises(QueueError):
            c.load(job(9))
        with self.assertRaises(QueueError):
            c.seal()

    def test_unsealed_manifest_and_empty_seal_fail_closed(self):
        c = MoonClip(clip_id="x", capacity=2)
        with self.assertRaises(QueueError):
            c.manifest()
        with self.assertRaises(QueueError):
            c.seal()

    def test_capacity_and_duplicates(self):
        c = MoonClip(clip_id="x", capacity=1)
        c.load(job(0))
        with self.assertRaises(QueueError):
            c.load(job(1))
        c2 = MoonClip(clip_id="y", capacity=3)
        c2.load(job(0))
        with self.assertRaises(QueueError):  # duplicate item_id
            c2.load(job(0, b"other"))
        with self.assertRaises(QueueError):  # duplicate hash, new id
            c2.load(IntakeJob(item_id="item-z", payload=b"payload-0"))

    def test_bad_capacity_and_job(self):
        with self.assertRaises(QueueError):
            MoonClip(clip_id="x", capacity=0)
        with self.assertRaises(QueueError):
            IntakeJob(item_id="", payload=b"x")
        with self.assertRaises(QueueError):
            IntakeJob(item_id="d")  # no payload, no hash
        with self.assertRaises(QueueError):
            IntakeJob(item_id="d", item_hash="not-hex")

    def test_manifest_round_trip_and_tamper_fails_closed(self):
        m = clip(3, capacity=4).manifest()
        ok = MoonClip.validate_manifest(m)
        self.assertEqual(ok["manifest_hash"], m["manifest_hash"])
        bad = dict(m); bad["capacity"] = 9
        with self.assertRaises(QueueError):
            MoonClip.validate_manifest(bad)
        bad2 = dict(m); bad2["version"] = "enigma-queue-v99"
        with self.assertRaises(QueueError):
            MoonClip.validate_manifest(bad2)
        with self.assertRaises(QueueError):
            MoonClip.validate_manifest({"nonsense": True})
        with self.assertRaises(QueueError):
            MoonClip.validate_manifest("not-a-dict")


class TestMultiplexor(unittest.TestCase):
    def test_run_ejects_in_slot_order_with_receipts(self):
        mux = Multiplexor(processor=pass_processor, pool_size=4,
                          queue_capacity=16)
        mux.submit_clip(clip(6))
        ejected = mux.run()
        self.assertEqual(len(ejected), 1)
        e = ejected[0]
        self.assertEqual([s.slot for s in e.slots], list(range(6)))
        self.assertTrue(all(s.verdict == "PASS" for s in e.slots))
        self.assertEqual(e.slots[0].receipt_ref, "rcpt-item-0")
        self.assertEqual(len(e.eject_hash), 64)
        receipts = mux.assignment_receipts
        self.assertEqual(len(receipts), 6)
        self.assertTrue(all(0 <= r.instance_id < 4 for r in receipts))
        self.assertTrue(all(r.attempt == 1 for r in receipts))
        acct = mux.accounting()
        self.assertEqual((acct.submitted, acct.completed, acct.held,
                          acct.failed), (6, 6, 0, 0))
        acct.reconcile()

    def test_out_of_order_completion_eject_deterministic(self):
        def slow_first(j):
            if j.item_id == "item-0":
                time.sleep(0.15)
            return IntakeResult(verdict="PASS")
        mux = Multiplexor(processor=slow_first, pool_size=4,
                          queue_capacity=16)
        mux.submit_clip(clip(6))
        e = mux.run()[0]
        self.assertEqual([s.item_id for s in e.slots],
                         [f"item-{i}" for i in range(6)])

    def test_clips_eject_in_submission_order(self):
        def processor(j):
            time.sleep(0.05 if j.item_id.startswith("item-0") else 0)
            return IntakeResult(verdict="PASS")
        mux = Multiplexor(processor=processor, pool_size=4, queue_capacity=16)
        mux.submit_clip(clip(2, clip_id="first"))
        c2 = MoonClip(clip_id="second", capacity=2)
        c2.load(IntakeJob(item_id="item-8", payload=b"p8"))
        c2.load(IntakeJob(item_id="item-9", payload=b"p9"))
        c2.seal()
        mux.submit_clip(c2)
        self.assertEqual([e.clip_id for e in mux.run()],
                         ["first", "second"])

    def test_held_verdicts_counted(self):
        verdicts = {"item-0": "PASS", "item-1": "FAIL",
                    "item-2": "UNKNOWN", "item-3": "PASS_WITH_BOUNDARIES"}
        mux = Multiplexor(
            processor=lambda j: IntakeResult(verdict=verdicts[j.item_id]),
            pool_size=2, queue_capacity=8)
        mux.submit_clip(clip(4))
        e = mux.run()[0]
        self.assertEqual([s.held for s in e.slots],
                         [False, True, True, False])
        acct = mux.accounting()
        self.assertEqual((acct.completed, acct.held), (4, 2))
        acct.reconcile()

    def test_failure_requeue_then_success_isolated(self):
        attempts = {}
        def flaky(j):
            attempts[j.item_id] = attempts.get(j.item_id, 0) + 1
            if j.item_id == "item-1" and attempts[j.item_id] == 1:
                raise RuntimeError("instance died")
            return IntakeResult(verdict="PASS")
        mux = Multiplexor(processor=flaky, pool_size=2, queue_capacity=8,
                          max_attempts=3)
        mux.submit_clip(clip(3))
        e = mux.run()[0]
        self.assertTrue(all(s.verdict == "PASS" for s in e.slots))
        self.assertEqual(e.slots[1].attempts, 2)
        self.assertEqual(e.slots[0].attempts, 1)  # isolation
        acct = mux.accounting()
        self.assertEqual((acct.completed, acct.failed, acct.retries),
                         (3, 0, 1))
        acct.reconcile()

    def test_failure_exhausted_fails_closed_unknown_held(self):
        def always_fail(j):
            raise RuntimeError("boom")
        mux = Multiplexor(processor=always_fail, pool_size=2,
                          queue_capacity=8, max_attempts=2)
        mux.submit_clip(clip(2))
        e = mux.run()[0]
        self.assertTrue(all(s.verdict == "UNKNOWN" and s.held
                            and s.failed for s in e.slots))
        acct = mux.accounting()
        self.assertEqual((acct.submitted, acct.completed, acct.failed),
                         (2, 0, 2))
        acct.reconcile()

    def test_invalid_verdict_is_failure_not_pass(self):
        mux = Multiplexor(processor=lambda j: IntakeResult(verdict="MAYBE"),
                          pool_size=1, queue_capacity=4, max_attempts=1)
        mux.submit_clip(clip(1))
        e = mux.run()[0]
        self.assertEqual(e.slots[0].verdict, "UNKNOWN")
        self.assertTrue(e.slots[0].failed)

    def test_backpressure_explicit_never_silent_drop(self):
        mux = Multiplexor(processor=pass_processor, pool_size=2,
                          queue_capacity=4)
        mux.submit_clip(clip(4, clip_id="a"))
        with self.assertRaises(BackpressureError):
            mux.submit_clip(clip(1, clip_id="b"))
        acct = mux.accounting()
        self.assertEqual(acct.rejected_backpressure, 1)
        self.assertEqual(acct.submitted, 4)  # rejected clip not counted
        ejected = mux.run()
        self.assertEqual([e.clip_id for e in ejected], ["a"])
        # After drain, capacity frees: resubmission is a fresh clip.
        mux.submit_clip(clip(1, clip_id="b"))
        self.assertEqual([e.clip_id for e in mux.run()], ["b"])

    def test_unsealed_clip_and_bad_pool_rejected(self):
        mux = Multiplexor(processor=pass_processor, pool_size=2,
                          queue_capacity=4)
        c = MoonClip(clip_id="x", capacity=2)
        c.load(job(0))
        with self.assertRaises(QueueError):
            mux.submit_clip(c)
        with self.assertRaises(QueueError):
            Multiplexor(processor=pass_processor, pool_size=0,
                        queue_capacity=4)
        with self.assertRaises(QueueError):
            Multiplexor(processor=pass_processor, pool_size=2,
                        queue_capacity=0)

    def test_duplicate_clip_submission_rejected(self):
        mux = Multiplexor(processor=pass_processor, pool_size=2,
                          queue_capacity=16)
        mux.submit_clip(clip(2, clip_id="dup"))
        with self.assertRaises(QueueError):
            mux.submit_clip(clip(2, clip_id="dup"))

    def test_stale_policy_epoch_dropped_not_returned(self):
        mux = Multiplexor(processor=pass_processor, pool_size=2,
                          queue_capacity=8, policy_epoch=2)
        mux.submit_clip(clip(3, epoch=1))  # sealed under old epoch
        e = mux.run()[0]
        self.assertTrue(all(s.verdict == "UNKNOWN" and s.dropped_stale
                            for s in e.slots))
        acct = mux.accounting()
        self.assertEqual((acct.dropped_stale, acct.completed), (3, 0))
        acct.reconcile()

    def test_processor_from_verdict_fn_adapter(self):
        class FakeGateResult:
            verdict = "FAIL"
            receipt_ref = "gate-rcpt-1"
        processor = processor_from_verdict_fn(lambda payload: FakeGateResult())
        mux = Multiplexor(processor=processor, pool_size=1, queue_capacity=4)
        mux.submit_clip(clip(1))
        e = mux.run()[0]
        self.assertEqual(e.slots[0].verdict, "FAIL")
        self.assertEqual(e.slots[0].receipt_ref, "gate-rcpt-1")
        self.assertTrue(e.slots[0].held)


if __name__ == "__main__":
    unittest.main()


class TestAuthorityBoundary(unittest.TestCase):
    def test_queue_issues_no_permit_and_mutates_nothing(self):
        # Scheduler/accounts only: no permit surface on the module,
        # verdict passes through unchanged, held stays held.
        import pulpo.intake_queue as q
        for name in ("issue_permit", "grant", "authorize", "execute"):
            self.assertFalse(hasattr(q, name), name)
        m = Multiplexor(lambda j: IntakeResult("FAIL"), pool_size=1,
                        queue_capacity=4)
        m.submit_clip(clip(2))
        (ejected,) = m.run()
        self.assertTrue(all(s.held for s in ejected.slots))
        m.accounting().reconcile()

    def test_invalid_verdict_is_failure_not_pass(self):
        m = Multiplexor(lambda j: IntakeResult("APPROVED"), pool_size=1,
                        queue_capacity=4, max_attempts=1)
        m.submit_clip(clip(1))
        (ejected,) = m.run()
        self.assertEqual(ejected.slots[0].verdict, "UNKNOWN")
        self.assertTrue(ejected.slots[0].held)
