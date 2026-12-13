"""Idle-aware pipeline tests: depth follows observed worker idle.

The monitor's contract:

* Starved workers on a quiet box deepen the pipeline (idle capacity is
  fed more data), up to the cap; in-flight groups never exceed depth.
* A loaded box caps the pipeline at the barrier (depth 1).
* Saturated workers (collect blocks) shallow the pipeline back to 1.
* Verdicts are identical at any depth; coordinator failure returns
  False without waiting on in-flight digests; pool failure raises on
  collect, where the kernel's serial fallback can fire.
* The observation record is bounded and read-only.
"""
import time
import unittest
from concurrent.futures import Future
from unittest import mock

from pulpo._audit_calculation import digest_body
from pulpo.audit_parallel import AuditVerificationEngine
from pulpo.audit_worker_pool import DigestWorkerPool
from pulpo.state import _canonical


def build_rows(count, event="event"):
    rows = []
    previous = "0" * 64
    for index in range(count):
        payload_json = _canonical({"index": index}).decode()
        digest = digest_body((event, payload_json, previous, index + 1))
        rows.append((event, payload_json, previous, index + 1, digest))
        previous = digest
    return rows


class FakeFuture:
    def __init__(self, digests, delay=0.0, error=None):
        self._digests = digests
        self._delay = delay
        self._error = error
        self.resulted = False

    def result(self):
        self.resulted = True
        if self._delay:
            time.sleep(self._delay)
        if self._error is not None:
            raise self._error
        return self._digests


class FakePool:
    """submit_batches/busy_snapshot stand-in with controllable timing."""

    def __init__(self, delay=0.0, error=None):
        self.delay = delay
        self.error = error
        self.submits = []  # batch counts per dispatch
        self.futures = []
        self.max_in_flight = 0
        self.engine = None
        self._busy = 0.0
        self._obs_baseline = 0

    def submit_batches(self, batches):
        self.submits.append(len(batches))
        if self.engine is not None:
            collected = len(self.engine.dispatch_observations()) - self._obs_baseline
            in_flight = len(self.submits) - collected
            self.max_in_flight = max(self.max_in_flight, in_flight)
        futures = [
            FakeFuture([digest_body(key) for key in batch],
                       delay=self.delay, error=self.error)
            for batch in batches
        ]
        self.futures.extend(futures)
        return futures

    def busy_snapshot(self):
        # Report no busy time: utilization reads starved unless the
        # collect-wait signal says otherwise.
        return self._busy, time.monotonic(), 2

    def shutdown(self, **_kwargs):
        pass


def primed_engine(fake, **kwargs):
    kwargs.setdefault("workers", 2)
    kwargs.setdefault("cache_size", 0)
    kwargs.setdefault("parallel_threshold", 16)
    kwargs.setdefault("batch_size", 32)
    engine = AuditVerificationEngine(**kwargs)
    # First call is local (priming); no real pool is created.
    assert engine.verify_rows(build_rows(8))
    assert engine._executor is None
    engine._executor = fake
    fake.engine = engine
    fake._obs_baseline = len(engine.dispatch_observations())
    return engine


# group = workers x batch_size = 64 rows; 768 rows = 12 groups.
ROWS = build_rows(768)


class IdleAwareDepthTests(unittest.TestCase):
    def test_starved_workers_deepen_to_cap(self):
        fake = FakePool(delay=0.0)
        with mock.patch.object(
            AuditVerificationEngine, "_box_load", staticmethod(lambda: 0.0)
        ):
            engine = primed_engine(fake)
            self.assertTrue(engine.verify_rows(ROWS))
        depths = [obs["depth"] for obs in engine.dispatch_observations()
                  if obs["pool"]]
        self.assertEqual(depths[0], 2)
        self.assertEqual(max(depths), 3)
        self.assertLessEqual(fake.max_in_flight, 3)

    def test_loaded_box_caps_at_barrier(self):
        fake = FakePool(delay=0.0)
        with mock.patch.object(
            AuditVerificationEngine, "_box_load", staticmethod(lambda: 999.0)
        ):
            engine = primed_engine(fake)
            self.assertTrue(engine.verify_rows(ROWS))
        depths = [obs["depth"] for obs in engine.dispatch_observations()
                  if obs["pool"]]
        self.assertTrue(depths)
        self.assertEqual(set(depths), {1})
        self.assertLessEqual(fake.max_in_flight, 1)

    def test_saturated_workers_shallow_to_barrier(self):
        # Each batch future blocks 50 ms on collect; coordinator group
        # time is far smaller, so collect wait dominates -> shallow.
        fake = FakePool(delay=0.05)
        with mock.patch.object(
            AuditVerificationEngine, "_box_load", staticmethod(lambda: 0.0)
        ):
            engine = primed_engine(fake)
            self.assertTrue(engine.verify_rows(ROWS))
        depths = [obs["depth"] for obs in engine.dispatch_observations()
                  if obs["pool"]]
        self.assertEqual(depths[-1], 1)

    def test_depth_cap_is_respected(self):
        fake = FakePool(delay=0.0)
        with mock.patch.object(
            AuditVerificationEngine, "_box_load", staticmethod(lambda: 0.0)
        ):
            engine = primed_engine(fake, max_pipeline_depth=2)
            self.assertTrue(engine.verify_rows(ROWS))
        depths = [obs["depth"] for obs in engine.dispatch_observations()
                  if obs["pool"]]
        self.assertLessEqual(max(depths), 2)
        self.assertLessEqual(fake.max_in_flight, 2)

    def test_observation_carries_dispatch_sensor_fields(self):
        # Sensor fields per group: batches, ready_batches,
        # rows_remaining, workers. 768 rows at group=64 -> 12 pool
        # groups of 2 batches into 2 workers, nothing queued beyond
        # the pool width, rows_remaining counting down to 0.
        fake = FakePool(delay=0.0)
        with mock.patch.object(
            AuditVerificationEngine, "_box_load", staticmethod(lambda: 0.0)
        ):
            engine = primed_engine(fake)
            self.assertTrue(engine.verify_rows(ROWS))
        pool_obs = [obs for obs in engine.dispatch_observations()
                    if obs["pool"]]
        self.assertEqual(len(pool_obs), 12)
        for obs in pool_obs:
            self.assertEqual(obs["batches"], 2)
            self.assertEqual(obs["workers"], 2)
            self.assertEqual(obs["ready_batches"], 0)
        remaining = [obs["rows_remaining"] for obs in pool_obs]
        self.assertEqual(remaining[0], 768 - 64)
        self.assertEqual(remaining[-1], 0)
        self.assertEqual(remaining, sorted(remaining, reverse=True))

    def test_rows_remaining_unknown_for_unsized_stream(self):
        # An unsized iterable has no known total: rows_remaining reads
        # -1 (unknown), never a guessed number.
        fake = FakePool(delay=0.0)
        with mock.patch.object(
            AuditVerificationEngine, "_box_load", staticmethod(lambda: 0.0)
        ):
            engine = primed_engine(fake)
            self.assertTrue(engine.verify_rows(iter(ROWS)))
        pool_obs = [obs for obs in engine.dispatch_observations()
                    if obs["pool"]]
        self.assertTrue(pool_obs)
        self.assertTrue(all(obs["rows_remaining"] == -1
                            for obs in pool_obs))

    def test_observation_record_is_bounded(self):
        fake = FakePool(delay=0.0)
        with mock.patch.object(
            AuditVerificationEngine, "_box_load", staticmethod(lambda: 0.0)
        ):
            engine = primed_engine(fake)
            for _ in range(8):  # 8 x 12 groups = 96 observations
                self.assertTrue(engine.verify_rows(ROWS))
        self.assertLessEqual(len(engine.dispatch_observations()), 64)


class IdleAwareVerdictTests(unittest.TestCase):
    def test_verdicts_identical_at_any_depth(self):
        tampered = list(ROWS)
        event, payload_json, previous, ts, digest = tampered[700]
        tampered[700] = (event, payload_json, previous, ts, "f" * 64)
        for depth_cap in (1, 3):
            for rows, expected in ((ROWS, True), (tampered, False)):
                fake = FakePool(delay=0.0)
                with mock.patch.object(
                    AuditVerificationEngine, "_box_load",
                    staticmethod(lambda: 0.0),
                ):
                    engine = primed_engine(
                        fake, max_pipeline_depth=depth_cap)
                    self.assertEqual(engine.verify_rows(rows), expected)

    def test_coordinator_failure_abandons_in_flight(self):
        # Break a chain link near the end; groups are still in flight
        # when the coordinator hits it. The verdict is False and the
        # in-flight digests are abandoned, never collected.
        broken = list(ROWS)
        event, payload_json, _previous, ts, digest = broken[760]
        broken[760] = (event, payload_json, "e" * 64, ts, digest)
        fake = FakePool(delay=0.05)
        with mock.patch.object(
            AuditVerificationEngine, "_box_load", staticmethod(lambda: 0.0)
        ):
            engine = primed_engine(fake)
            self.assertFalse(engine.verify_rows(broken))
        uncollected = [f for f in fake.futures if not f.resulted]
        self.assertTrue(uncollected)

    def test_pool_failure_raises_on_collect(self):
        fake = FakePool(error=RuntimeError("worker died"))
        with mock.patch.object(
            AuditVerificationEngine, "_box_load", staticmethod(lambda: 0.0)
        ):
            engine = primed_engine(fake)
            with self.assertRaises(RuntimeError):
                engine.verify_rows(ROWS)


class PoolIdleAccountingTests(unittest.TestCase):
    def test_submit_batches_and_busy_snapshot(self):
        pool = DigestWorkerPool(2)
        try:
            busy_before, _, workers = pool.busy_snapshot()
            self.assertEqual(workers, 2)
            keys = [(row[0], row[1], row[2], row[3]) for row in ROWS[:64]]
            futures = pool.submit_batches([keys[:32], keys[32:]])
            self.assertTrue(all(isinstance(f, Future) for f in futures))
            digests = [d for f in futures for d in f.result()]
            self.assertEqual(digests, [row[4] for row in ROWS[:64]])
            busy_after, _, _ = pool.busy_snapshot()
            self.assertGreater(busy_after, busy_before)
        finally:
            pool.shutdown()


if __name__ == "__main__":
    unittest.main()
