"""Regression tests for the verify-path learning loop.

The adaptive engine learns worker/batch selection from its own observed
verify timings. Learning touches compute settings only: it never changes a
verify result, never touches policy, permits, or evidence.
"""
import json
import unittest
from hashlib import sha256

from pulpo.audit_parallel import AuditVerificationEngine
from pulpo.performance_tuning import (
    AdaptiveAuditVerificationEngine,
    AuditPerformanceTuner,
    PerformanceProfile,
    SystemFingerprint,
)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def audit_row(previous_hash, event, payload, timestamp_ns):
    payload_json = canonical(payload).decode()
    body = {
        "event": event,
        "payload": payload,
        "previous_hash": previous_hash,
        "timestamp_ns": timestamp_ns,
    }
    digest = sha256(canonical(body)).hexdigest()
    return event, payload_json, previous_hash, timestamp_ns, digest


def fresh_rows(count, start=0):
    rows = []
    previous = "0" * 64
    for index in range(count):
        row = audit_row(previous, "event", {"index": start + index}, start + index + 1)
        rows.append(row)
        previous = row[4]
    return rows


def single_bucket_tuner(workers=1, batch_size=256, max_records=10000):
    return AuditPerformanceTuner(
        (PerformanceProfile(max_records=max_records, workers=workers, batch_size=batch_size, source="test"),)
    )


class LearningLoopTests(unittest.TestCase):
    def test_no_observations_behaves_like_static_profile(self):
        tuner = single_bucket_tuner(workers=1)
        adaptive = AdaptiveAuditVerificationEngine(tuner, cache_size=0)
        self.addCleanup(adaptive.close)
        # Before any verify call there is nothing to learn from.
        self.assertEqual((), adaptive.observations)
        self.assertEqual((), adaptive.learned_profiles)
        rows = fresh_rows(300)
        self.assertTrue(adaptive.verify_rows(rows))
        # One observation exists now, but a single sample never re-selects.
        self.assertEqual(1, len(adaptive.observations))
        self.assertEqual((), adaptive.learned_profiles)
        broken = list(rows)
        row = broken[-1]
        broken[-1] = (row[0], row[1], row[2], row[3], "f" * 64)
        self.assertFalse(adaptive.verify_rows(broken))
        self.assertEqual(1, len(adaptive.observations))

    def test_observation_recorded_for_new_rows_not_for_cache_hits(self):
        tuner = single_bucket_tuner(workers=1)
        adaptive = AdaptiveAuditVerificationEngine(tuner, cache_size=4096)
        self.addCleanup(adaptive.close)
        rows = fresh_rows(300)
        self.assertTrue(adaptive.verify_rows(rows))
        self.assertEqual(1, len(adaptive.observations))
        # Same rows again: pure cache hit, no digest work, no new sample.
        self.assertTrue(adaptive.verify_rows(rows))
        self.assertEqual(1, len(adaptive.observations))
        # New rows: digest work happens, a second sample is recorded.
        self.assertTrue(adaptive.verify_rows(fresh_rows(300, start=1000)))
        self.assertEqual(2, len(adaptive.observations))

    def test_observation_ring_is_capped(self):
        tuner = single_bucket_tuner(workers=1)
        adaptive = AdaptiveAuditVerificationEngine(tuner, cache_size=0, max_observations=8)
        self.addCleanup(adaptive.close)
        for index in range(12):
            adaptive.record_observation(10000, 1, 256, 0.1)
        self.assertEqual(8, len(adaptive.observations))
        # Oldest evicted: every retained observation is one of the last 8.
        self.assertEqual(8, len({id(obs) for obs in adaptive.observations}))

    def test_reselection_switches_to_faster_observed_config(self):
        tuner = single_bucket_tuner(workers=1)
        adaptive = AdaptiveAuditVerificationEngine(tuner, cache_size=0)
        self.addCleanup(adaptive.close)
        for _ in range(3):
            adaptive.record_observation(10000, 1, 256, 0.10)  # 100k rec/s
        for _ in range(3):
            adaptive.record_observation(10000, 2, 256, 0.05)  # 200k rec/s
        learned = adaptive.learned_profiles
        self.assertEqual(1, len(learned))
        self.assertEqual(10000, learned[0].max_records)
        self.assertEqual(2, learned[0].workers)
        self.assertEqual(256, learned[0].batch_size)
        self.assertEqual(256, learned[0].parallel_threshold)
        self.assertEqual("learned-observed", learned[0].source)
        # The switch changes compute settings only: verification still works.
        rows = fresh_rows(300)
        self.assertTrue(adaptive.verify_rows(rows))
        broken = list(rows)
        row = broken[-1]
        broken[-1] = (row[0], row[1], row[2], row[3], "f" * 64)
        self.assertFalse(adaptive.verify_rows(broken))

    def test_reselection_keeps_profile_below_five_percent(self):
        # Challenger only ~4% faster: no switch.
        tuner = single_bucket_tuner(workers=1)
        adaptive = AdaptiveAuditVerificationEngine(tuner, cache_size=0)
        self.addCleanup(adaptive.close)
        for _ in range(3):
            adaptive.record_observation(10000, 1, 256, 0.1000)
        for _ in range(3):
            adaptive.record_observation(10000, 2, 256, 0.0962)  # ~+3.9%
        self.assertEqual((), adaptive.learned_profiles)

        # Challenger ~6% faster: switch.
        adaptive2 = AdaptiveAuditVerificationEngine(single_bucket_tuner(workers=1), cache_size=0)
        self.addCleanup(adaptive2.close)
        for _ in range(3):
            adaptive2.record_observation(10000, 1, 256, 0.1000)
        for _ in range(3):
            adaptive2.record_observation(10000, 2, 256, 0.0940)  # ~+6.4%
        self.assertEqual(1, len(adaptive2.learned_profiles))
        self.assertEqual(2, adaptive2.learned_profiles[0].workers)

    def test_median_ignores_single_slow_outlier(self):
        # Challenger has one very slow sample; its median is still ~10% faster.
        # A mean-based rule would be fooled by the outlier and keep the profile.
        tuner = single_bucket_tuner(workers=1)
        adaptive = AdaptiveAuditVerificationEngine(tuner, cache_size=0)
        self.addCleanup(adaptive.close)
        for _ in range(3):
            adaptive.record_observation(10000, 1, 256, 0.1000)
        adaptive.record_observation(10000, 2, 256, 0.5000)
        adaptive.record_observation(10000, 2, 256, 0.0900)
        adaptive.record_observation(10000, 2, 256, 0.0900)
        self.assertEqual(1, len(adaptive.learned_profiles))
        self.assertEqual(2, adaptive.learned_profiles[0].workers)

    def test_failed_verification_records_nothing(self):
        tuner = single_bucket_tuner(workers=1)
        adaptive = AdaptiveAuditVerificationEngine(tuner, cache_size=0)
        self.addCleanup(adaptive.close)
        rows = fresh_rows(300)
        broken = list(rows)
        row = broken[-1]
        broken[-1] = (row[0], row[1], row[2], row[3], "f" * 64)
        self.assertFalse(adaptive.verify_rows(broken))
        self.assertEqual((), adaptive.observations)

    def test_observation_inputs_are_bounded(self):
        cpu_count = SystemFingerprint.detect().cpu_count
        tuner = single_bucket_tuner(workers=1)
        adaptive = AdaptiveAuditVerificationEngine(tuner, cache_size=0)
        self.addCleanup(adaptive.close)
        with self.assertRaises(ValueError):
            adaptive.record_observation(10000, cpu_count + 1, 256, 0.1)
        with self.assertRaises(ValueError):
            adaptive.record_observation(10000, 1, 999, 0.1)
        with self.assertRaises(ValueError):
            adaptive.record_observation(10000, 1, 256, 0.0)
        with self.assertRaises(ValueError):
            adaptive.record_observation(0, 1, 256, 0.1)
        with self.assertRaises(ValueError):
            AdaptiveAuditVerificationEngine(tuner, cache_size=0, max_observations=0)
        with self.assertRaises(ValueError):
            AdaptiveAuditVerificationEngine(tuner, cache_size=0, min_samples=1)

    def test_export_round_trips_through_benchmark_document(self):
        tuner = single_bucket_tuner(workers=1)
        adaptive = AdaptiveAuditVerificationEngine(tuner, cache_size=0)
        self.addCleanup(adaptive.close)
        with self.assertRaises(ValueError):
            adaptive.export_benchmark_document()
        for _ in range(3):
            adaptive.record_observation(10000, 1, 256, 0.1000)
        for _ in range(3):
            adaptive.record_observation(10000, 2, 256, 0.0500)
        document = adaptive.export_benchmark_document()
        self.assertEqual("pulpo.memory-scaling-benchmark.v2", document["schema"])
        rebuilt = AuditPerformanceTuner.from_benchmark_document(document)
        self.assertEqual(2, rebuilt.profile_for(10000).workers)
        self.assertEqual(256, rebuilt.profile_for(10000).batch_size)

    def test_exploration_tries_adjacent_config(self):
        tuner = single_bucket_tuner(workers=1)
        adaptive = AdaptiveAuditVerificationEngine(
            tuner, cache_size=0, min_samples=2, explore_every=1
        )
        self.addCleanup(adaptive.close)
        start = 0
        for _ in range(12):
            rows = fresh_rows(300, start=start)
            start += 300
            self.assertTrue(adaptive.verify_rows(rows))
        observed_workers = {obs.workers for obs in adaptive.observations}
        # Exploration tried a config other than the profile's workers=1.
        self.assertIn(2, observed_workers)
        # Verification stayed correct throughout; no crash, no false accept.
        rows = fresh_rows(300, start=start)
        self.assertTrue(adaptive.verify_rows(rows))

    def test_tampered_rows_still_fail_after_learning(self):
        tuner = single_bucket_tuner(workers=1)
        adaptive = AdaptiveAuditVerificationEngine(tuner, cache_size=0)
        self.addCleanup(adaptive.close)
        for _ in range(3):
            adaptive.record_observation(10000, 1, 256, 0.1000)
        for _ in range(3):
            adaptive.record_observation(10000, 2, 256, 0.0500)
        self.assertEqual(1, len(adaptive.learned_profiles))
        rows = fresh_rows(300)
        self.assertTrue(adaptive.verify_rows(rows))
        broken = list(rows)
        row = broken[-1]
        broken[-1] = (row[0], row[1], row[2], row[3], "f" * 64)
        self.assertFalse(adaptive.verify_rows(broken))

    def test_learning_never_changes_threshold_or_exceeds_cpu_count(self):
        cpu_count = SystemFingerprint.detect().cpu_count
        tuner = single_bucket_tuner(workers=1)
        adaptive = AdaptiveAuditVerificationEngine(tuner, cache_size=0)
        self.addCleanup(adaptive.close)
        best_workers = min(4, cpu_count)
        for _ in range(3):
            adaptive.record_observation(10000, 1, 256, 0.1000)
        for _ in range(3):
            adaptive.record_observation(10000, best_workers, 256, 0.0500)
        learned = adaptive.learned_profiles
        self.assertEqual(1, len(learned))
        self.assertLessEqual(learned[0].workers, cpu_count)
        self.assertEqual(256, learned[0].parallel_threshold)

    def test_bench_2026_12_08c_two_vs_four_workers(self):
        """Pins the real Beta 2-vs-4 numbers (bench-2026-12-08c) as fixtures.

        100k synthetic verify, median of 7: serial 0.9518 s, 2 workers
        0.8359 s, 4 workers 0.6685 s. 10k cached: serial 0.0785 s, 2 workers
        0.0810 s, 4 workers 0.0819 s — a tie within noise, and slower than
        serial. The loop must pick 4 workers at 100k and stay put at 10k.
        """
        tuner = AuditPerformanceTuner(
            (
                PerformanceProfile(max_records=10000, workers=1, batch_size=256, source="test"),
                PerformanceProfile(max_records=100000, workers=1, batch_size=256, source="test"),
            )
        )
        adaptive = AdaptiveAuditVerificationEngine(tuner, cache_size=0)
        self.addCleanup(adaptive.close)
        # 100k bucket: 4 workers is ~25% faster than 2, ~42% faster than serial.
        for _ in range(3):
            adaptive.record_observation(100000, 1, 256, 0.9518)
        for _ in range(3):
            adaptive.record_observation(100000, 2, 256, 0.8359)
        for _ in range(3):
            adaptive.record_observation(100000, 4, 256, 0.6685)
        # 10k cached bucket: both parallel configs are slower than serial —
        # a tie within noise, so no switch.
        for _ in range(3):
            adaptive.record_observation(10000, 1, 256, 0.0785)
        for _ in range(3):
            adaptive.record_observation(10000, 2, 256, 0.0810)
        for _ in range(3):
            adaptive.record_observation(10000, 4, 256, 0.0819)
        learned = {profile.max_records: profile for profile in adaptive.learned_profiles}
        self.assertEqual(4, learned[100000].workers)
        self.assertNotIn(10000, learned)

    def test_six_workers_is_reachable_and_selectable(self):
        """Pins the Condition C finding (bench-2026-12-09-ab / 08e).

        100k LLM-shaped verify, median seconds, Beta 6 vCPUs, idle:
        serial 1.3374 s, 2 workers 1.1484 s, 4 workers 0.9154 s,
        6 workers 0.8467 s, 8 workers 0.8526 s. Six workers is the
        measured optimum — 7.5% faster than 4, so it clears the loop's
        5% rule — but the old (1, 2, 4, 8) grid could never explore
        it. The loop must be able to reach 6, try it as a neighbor of
        4, and select it from observations.
        """
        tuner = AuditPerformanceTuner(
            (PerformanceProfile(max_records=100000, workers=1, batch_size=256, source="test"),),
            fingerprint=SystemFingerprint(platform="test", python="3.12", cpu_count=6),
            max_workers=6,
        )
        adaptive = AdaptiveAuditVerificationEngine(tuner, cache_size=0)
        self.addCleanup(adaptive.close)
        self.assertIn(6, adaptive._candidate_workers())
        neighbors = [config[0] for config in adaptive._adjacent_candidates((4, 256, 256))]
        self.assertIn(6, neighbors)
        for _ in range(3):
            adaptive.record_observation(100000, 1, 256, 1.3374)
        for _ in range(3):
            adaptive.record_observation(100000, 2, 256, 1.1484)
        for _ in range(3):
            adaptive.record_observation(100000, 4, 256, 0.9154)
        for _ in range(3):
            adaptive.record_observation(100000, 6, 256, 0.8467)
        learned = {profile.max_records: profile for profile in adaptive.learned_profiles}
        self.assertEqual(6, learned[100000].workers)

    def test_six_workers_stays_out_of_reach_below_the_cap(self):
        # The grid is filtered by the tuner bound: on a box capped at
        # 4 workers, 6 is not a candidate and cannot be recorded.
        tuner = AuditPerformanceTuner(
            (PerformanceProfile(max_records=100000, workers=1, batch_size=256, source="test"),),
            fingerprint=SystemFingerprint(platform="test", python="3.12", cpu_count=6),
            max_workers=4,
        )
        adaptive = AdaptiveAuditVerificationEngine(tuner, cache_size=0)
        self.addCleanup(adaptive.close)
        self.assertEqual((1, 2, 4), adaptive._candidate_workers())
        with self.assertRaises(ValueError):
            adaptive.record_observation(100000, 6, 256, 0.1)


if __name__ == "__main__":
    unittest.main()
