"""Bounded self-tuning for Pulpo audit-computation performance.

This module may select worker, batching, and cache-related execution parameters.
It cannot alter policy, approval, permits, evidence acceptance, replay semantics,
reconciliation, or any other governance rule.
"""

from __future__ import annotations

from collections import deque
from dataclasses import asdict, dataclass
import json
import math
import os
import platform
from pathlib import Path
import statistics
import sys
import time
from threading import RLock
from typing import Iterable, Sequence

from .audit_parallel import AuditRow, AuditVerificationEngine
from .resources import ResourceScope


@dataclass(frozen=True)
class SystemFingerprint:
    platform: str
    python: str
    cpu_count: int

    @classmethod
    def detect(cls) -> "SystemFingerprint":
        return cls(
            platform=platform.platform(),
            python=platform.python_version(),
            cpu_count=max(1, os.cpu_count() or 1),
        )

    def matches(self, other: "SystemFingerprint") -> bool:
        return (
            self.platform == other.platform
            and self.python == other.python
            and self.cpu_count == other.cpu_count
        )


@dataclass(frozen=True)
class PerformanceProfile:
    max_records: int
    workers: int
    batch_size: int
    parallel_threshold: int = 256
    source: str = "calibrated"

    def __post_init__(self) -> None:
        if any(type(value) is not int for value in (self.max_records, self.workers, self.batch_size, self.parallel_threshold)):
            raise ValueError("performance profile counts must be integers")
        if self.max_records <= 0:
            raise ValueError("max_records must be positive")
        if self.workers <= 0:
            raise ValueError("workers must be positive")
        if self.batch_size <= 0:
            raise ValueError("batch_size must be positive")
        if self.parallel_threshold <= 0:
            raise ValueError("parallel_threshold must be positive")


@dataclass(frozen=True)
class VerificationObservation:
    """One observed verify call: compute timing only, never a verdict.

    ``records`` is the actual row count verified; ``bucket`` is the tuner
    size bucket (the profile ``max_records``) the call fell into.
    ``records_per_second`` is derived, never stored separately.
    """

    records: int
    bucket: int
    workers: int
    batch_size: int
    elapsed_seconds: float

    @property
    def records_per_second(self) -> float:
        return self.records / self.elapsed_seconds


class AuditPerformanceTuner:
    """Select only bounded computation settings for an observed workload size."""

    DEFAULT_BATCHES = (256, 1024, 4096, 16384)
    DEFAULT_MAX_WORKERS = 8

    def __init__(
        self,
        profiles: Sequence[PerformanceProfile],
        *,
        fingerprint: SystemFingerprint | None = None,
        max_workers: int | None = None,
        allowed_batch_sizes: Sequence[int] = DEFAULT_BATCHES,
    ) -> None:
        if not profiles:
            raise ValueError("at least one performance profile is required")
        self.fingerprint = fingerprint or SystemFingerprint.detect()
        self.max_workers = min(
            max_workers or self.DEFAULT_MAX_WORKERS,
            self.fingerprint.cpu_count,
            self.DEFAULT_MAX_WORKERS,
        )
        self.allowed_batch_sizes = tuple(sorted(set(allowed_batch_sizes)))
        if not self.allowed_batch_sizes or any(value <= 0 for value in self.allowed_batch_sizes):
            raise ValueError("allowed_batch_sizes must contain positive integers")
        if any(type(value) is not int or value not in self.DEFAULT_BATCHES for value in self.allowed_batch_sizes):
            raise ValueError("batch sizes exceed supported computation bounds")

        normalized = []
        for profile in profiles:
            if profile.workers > self.max_workers:
                raise ValueError("profile exceeds bounded worker limit")
            if profile.batch_size not in self.allowed_batch_sizes:
                raise ValueError("profile uses an unapproved batch size")
            normalized.append(profile)
        self.profiles = tuple(sorted(normalized, key=lambda item: item.max_records))

    @classmethod
    def conservative(cls) -> "AuditPerformanceTuner":
        fingerprint = SystemFingerprint.detect()
        return cls(
            (
                PerformanceProfile(
                    max_records=2**63 - 1,
                    workers=1,
                    batch_size=256,
                    source="conservative-fallback",
                ),
            ),
            fingerprint=fingerprint,
        )

    def profile_for(self, record_count: int) -> PerformanceProfile:
        if record_count < 0:
            raise ValueError("record_count must be non-negative")
        for profile in self.profiles:
            if record_count <= profile.max_records:
                return profile
        return self.profiles[-1]

    def engine_for(self, record_count: int, *, cache_size: int = 4096) -> AuditVerificationEngine:
        profile = self.profile_for(record_count)
        return AuditVerificationEngine(
            workers=profile.workers,
            cache_size=cache_size,
            parallel_threshold=profile.parallel_threshold,
            batch_size=profile.batch_size,
        )

    def to_document(self) -> dict[str, object]:
        return {
            "schema": "pulpo.audit-performance-profile.v1",
            "fingerprint": asdict(self.fingerprint),
            "max_workers": self.max_workers,
            "allowed_batch_sizes": list(self.allowed_batch_sizes),
            "profiles": [asdict(profile) for profile in self.profiles],
            "authority_effect": "none",
        }

    def save(self, path: str | Path) -> None:
        destination = Path(path)
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(
            json.dumps(self.to_document(), indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )

    @classmethod
    def load(cls, path: str | Path, *, require_machine_match: bool = True) -> "AuditPerformanceTuner":
        document = json.loads(Path(path).read_text(encoding="utf-8"))
        if not isinstance(document, dict):
            raise ValueError("performance profile document must be an object")
        if document.get("schema") != "pulpo.audit-performance-profile.v1":
            raise ValueError("unsupported performance profile schema")
        if document.get("authority_effect") != "none":
            raise ValueError("performance profile cannot carry authority")
        fp = document.get("fingerprint")
        if not isinstance(fp, dict):
            raise ValueError("performance profile fingerprint missing")
        recorded = SystemFingerprint(
            platform=str(fp.get("platform", "")),
            python=str(fp.get("python", "")),
            cpu_count=int(fp.get("cpu_count", 0)),
        )
        current = SystemFingerprint.detect()
        if require_machine_match and not current.matches(recorded):
            raise ValueError("performance profile hardware/software fingerprint mismatch")
        profiles_raw = document.get("profiles")
        if not isinstance(profiles_raw, list) or not profiles_raw:
            raise ValueError("performance profile list missing")
        try:
            profiles = tuple(PerformanceProfile(**item) for item in profiles_raw)
        except TypeError as exc:
            raise ValueError("invalid performance profile entry") from exc
        batches = document.get("allowed_batch_sizes", cls.DEFAULT_BATCHES)
        if not isinstance(batches, (list, tuple)) or any(type(value) is not int for value in batches):
            raise ValueError("profile batch sizes must be integers")
        worker_limit = document.get("max_workers", cls.DEFAULT_MAX_WORKERS)
        if type(worker_limit) is not int or worker_limit <= 0:
            raise ValueError("profile worker limit must be a positive integer")
        return cls(
            profiles,
            fingerprint=current if require_machine_match else recorded,
            max_workers=worker_limit,
            allowed_batch_sizes=tuple(batches),
        )

    @classmethod
    def from_benchmark_document(
        cls,
        document: dict[str, object],
        *,
        min_improvement: float = 0.05,
        require_machine_match: bool = True,
    ) -> "AuditPerformanceTuner":
        if not isinstance(document, dict):
            raise ValueError("benchmark document must be an object")
        if document.get("schema") != "pulpo.memory-scaling-benchmark.v2":
            raise ValueError("unsupported benchmark schema")
        if not 0 <= min_improvement < 1:
            raise ValueError("min_improvement must be between zero and one")
        machine = document.get("machine")
        if not isinstance(machine, dict):
            raise ValueError("benchmark machine metadata missing")
        recorded = SystemFingerprint(
            platform=str(machine.get("platform", "")),
            python=str(machine.get("python", "")),
            cpu_count=int(machine.get("cpu_count", 0)),
        )
        current = SystemFingerprint.detect()
        if require_machine_match and not current.matches(recorded):
            raise ValueError("benchmark hardware/software fingerprint mismatch")

        results = document.get("results")
        if not isinstance(results, list) or not results:
            raise ValueError("benchmark results missing")

        by_size: dict[int, list[dict[str, object]]] = {}
        batches: set[int] = set()
        for raw in results:
            if not isinstance(raw, dict):
                continue
            records = int(raw["records"])
            workers = int(raw["workers"])
            batch_size = int(raw["batch_size"])
            throughput = float(raw["records_per_second"])
            if not math.isfinite(throughput):
                raise ValueError("benchmark throughput must be finite")
            if batch_size not in cls.DEFAULT_BATCHES:
                raise ValueError("benchmark batch size exceeds computation bounds")
            if records <= 0 or workers <= 0 or batch_size <= 0 or throughput <= 0:
                continue
            by_size.setdefault(records, []).append(raw)
            batches.add(batch_size)

        profiles: list[PerformanceProfile] = []
        max_workers = min(cls.DEFAULT_MAX_WORKERS, current.cpu_count)
        for records in sorted(by_size):
            candidates = [
                item for item in by_size[records]
                if int(item["workers"]) <= max_workers
            ]
            baselines = [item for item in candidates if int(item["workers"]) == 1]
            if not baselines:
                raise ValueError(f"benchmark baseline missing for {records} records")
            baseline = max(float(item["records_per_second"]) for item in baselines)
            best = max(candidates, key=lambda item: float(item["records_per_second"]))
            best_throughput = float(best["records_per_second"])
            if best_throughput < baseline * (1.0 + min_improvement):
                workers = 1
                batch_size = min(batches)
                source = "baseline-no-material-gain"
            else:
                workers = int(best["workers"])
                batch_size = int(best["batch_size"])
                source = "benchmark-selected"
            profiles.append(
                PerformanceProfile(
                    max_records=records,
                    workers=workers,
                    batch_size=batch_size,
                    parallel_threshold=int(document.get("parallel_threshold", 256)),
                    source=source,
                )
            )

        return cls(
            profiles,
            fingerprint=current,
            max_workers=max_workers,
            allowed_batch_sizes=tuple(sorted(batches)),
        )

    @classmethod
    def calibrate(
        cls,
        rows: Iterable[AuditRow],
        *,
        sizes: Sequence[int] = (10000, 50000, 100000),
        workers: Sequence[int] | None = None,
        batch_sizes: Sequence[int] = (256, 1024, 4096),
        repeats: int = 2,
        parallel_threshold: int = 256,
        min_improvement: float = 0.05,
    ) -> "AuditPerformanceTuner":
        """Run an explicit bounded calibration over immutable audit rows.

        Calibration is opt-in and never runs automatically in a governance
        decision. It benchmarks only verification computation settings.
        """
        row_list = list(rows)
        if not row_list:
            raise ValueError("calibration rows are required")
        if repeats <= 0:
            raise ValueError("repeats must be positive")
        fingerprint = SystemFingerprint.detect()
        candidate_workers = tuple(
            sorted(
                set(
                    workers
                    or (
                        1,
                        min(2, fingerprint.cpu_count),
                        min(4, fingerprint.cpu_count),
                        min(8, fingerprint.cpu_count),
                    )
                )
            )
        )
        candidate_workers = tuple(value for value in candidate_workers if 0 < value <= fingerprint.cpu_count)
        if getattr(sys, "frozen", False):
            # Bundled verification stays in the coordinator. Do not label a
            # local timing sample as multi-process calibration evidence.
            candidate_workers = (1,)
        candidate_batches = tuple(sorted(set(batch_sizes)))
        if any(value <= 0 for value in candidate_batches):
            raise ValueError("batch_sizes must be positive")

        document: dict[str, object] = {
            "schema": "pulpo.memory-scaling-benchmark.v2",
            "machine": asdict(fingerprint),
            "parallel_threshold": parallel_threshold,
            "results": [],
        }
        results = document["results"]
        assert isinstance(results, list)

        usable_sizes = [size for size in sorted(set(sizes)) if 0 < size <= len(row_list)]
        if not usable_sizes:
            usable_sizes = [len(row_list)]

        for size in usable_sizes:
            sample = row_list[:size]
            for worker_count in candidate_workers:
                batches = (candidate_batches[0],) if worker_count == 1 else candidate_batches
                for batch_size in batches:
                    engine = AuditVerificationEngine(
                        workers=worker_count,
                        cache_size=0,
                        parallel_threshold=parallel_threshold,
                        batch_size=batch_size,
                    )
                    try:
                        if not engine.verify_rows(sample):
                            raise ValueError("calibration audit sample failed verification")
                        if worker_count > 1 and len(sample) >= parallel_threshold:
                            if not engine.verify_rows(sample):
                                raise ValueError("calibration worker warm-up failed verification")
                        samples = []
                        for _ in range(repeats):
                            started = time.perf_counter()
                            if not engine.verify_rows(sample):
                                raise ValueError("calibration verification failed")
                            samples.append(time.perf_counter() - started)
                    finally:
                        engine.close()
                    median = statistics.median(samples)
                    results.append(
                        {
                            "records": size,
                            "workers": worker_count,
                            "batch_size": batch_size,
                            "median_seconds": median,
                            "records_per_second": size / median,
                            "samples_seconds": samples,
                        }
                    )

        return cls.from_benchmark_document(
            document,
            min_improvement=min_improvement,
            require_machine_match=True,
        )


class AdaptiveAuditVerificationEngine:
    """Reuse warm verification engines selected by workload size, and learn.

    The engine starts from the tuner's calibrated profiles and then learns
    from its own observed verify timings:

    - Every verify call that actually does digest work is recorded as one
      observation (record count, size bucket, workers, batch size, elapsed
      time) in a bounded in-memory ring. Pure cache-hit calls are not
      compute samples and are not recorded; failed verifications are not
      recorded either. A call with the digest cache disabled records every
      passing call, because every call does full work.
    - Between calls, each size bucket re-selects its (workers, batch) from
      the medians of its observations. A challenger configuration must have
      at least ``min_samples`` observations and beat the current
      configuration's median throughput by more than ``min_improvement``
      before it is adopted. One slow (or fast) run cannot move a median.
    - So there is something to compare against, the engine explores: once a
      bucket has enough observations of its current configuration, every
      ``explore_every``-th call tries one adjacent candidate (one worker
      step or one batch step, inside the tuner bounds) and records the
      outcome. Exploration chooses the configuration for the *next* call
      only; it never changes a verdict in flight. At most one call in
      ``explore_every`` runs a possibly slower configuration, so the
      exploration overhead is bounded: on the measured 2-vs-4 gap
      (~25% at 100k records) that is roughly 3% average at the default
      cadence of 8.
    - Learned choices live only in this engine instance, as overrides on
      top of the tuner's calibrated profiles. The tuner is never mutated.
      With no observations, behavior is exactly the static profile
      selection. Closing the engine does not persist anything.

    Why the 5% rule is the noise floor (Beta bench 2026-12-08c, 2 vs 4
    workers, same build dac5522): the worker-count curve is shallow. At
    100k records 4 workers beats 2 by ~20-25% and serial by ~30%; at 10k
    the gap is only ~9-15% uncached, and cached 10k is a tie within noise
    (0.97-0.99x) — a tie the 5% rule correctly refuses to chase. Re-selection
    compares medians of observations collected by this one engine instance,
    in one window, so a whole-box shift (the same run measured 6-12% faster
    than the prior run on a quieter box) lifts every configuration's median
    together and cancels in the ratio. Medians, not means or tails: the
    p95 gap at 100k is only ~5-7% while the median gap is 25-30%, so tails
    are pool-scheduling noise.
    The per-row shape validation added by PR #192 runs in the coordinator
    pass before any dispatch, so it is serial work no worker count removes
    (Amdahl serial fraction ~0.6-0.8); workers only shrink the
    parallelizable hashing portion. The loop can pick the best worker count,
    but it cannot remove that cost — and it never tries to.
    Cache size is not learned: the bench shows the digest cache matters
    more than workers at 10k and hurts at 100k (cached slower than
    uncached), so cache size stays a construction-time setting and
    observations are blended production behavior, not a clean cached /
    uncached split.

    Bounds, unchanged from the tuner: workers never exceed the tuner's
    ``max_workers`` (itself capped at cpu_count), batch sizes only from the
    tuner's allowed set, parallel_threshold unchanged, profiles stay
    machine-fingerprinted, authority_effect is none. Learning adjusts
    compute settings only; verification correctness is untouched — the
    verdict is computed first, and only then is the timing recorded.
    """

    # Candidate worker counts for exploration. Six is listed explicitly:
    # calibrate() reaches it on a 6-core box through its cpu-capped 8,
    # but this grid is a fixed step list filtered by the tuner bound, so
    # an unlisted count can never be explored — and 6 workers is the
    # measured optimum on the 6-vCPU Beta box (Condition C, 2026-12-09:
    # 100k LLM-shaped 0.8467 s vs 0.9154 s at 4 workers).
    _WORKER_STEPS = (1, 2, 4, 6, 8)

    def __init__(
        self,
        tuner: AuditPerformanceTuner,
        *,
        cache_size: int = 4096,
        max_observations: int = 512,
        min_samples: int = 3,
        explore_every: int = 8,
        min_improvement: float = 0.05,
    ) -> None:
        if type(max_observations) is not int or max_observations <= 0:
            raise ValueError("max_observations must be a positive integer")
        if type(min_samples) is not int or min_samples < 2:
            raise ValueError("min_samples must be an integer of at least 2")
        if type(explore_every) is not int or explore_every <= 0:
            raise ValueError("explore_every must be a positive integer")
        if (
            isinstance(min_improvement, bool)
            or not isinstance(min_improvement, (int, float))
            or not math.isfinite(min_improvement)
            or not 0 <= min_improvement < 1
        ):
            raise ValueError("min_improvement must be between zero and one")
        self.tuner = tuner
        self.cache_size = cache_size
        self.max_observations = max_observations
        self.min_samples = min_samples
        self.explore_every = explore_every
        self.min_improvement = float(min_improvement)
        self._engines: dict[tuple[int, int, int], AuditVerificationEngine] = {}
        self._observations: deque[VerificationObservation] = deque(maxlen=max_observations)
        self._learned: dict[int, PerformanceProfile] = {}
        self._calls_since_explore: dict[int, int] = {}
        self._explore_index: dict[int, int] = {}
        self._lock = RLock()

    @property
    def observations(self) -> tuple[VerificationObservation, ...]:
        with self._lock:
            return tuple(self._observations)

    @property
    def learned_profiles(self) -> tuple[PerformanceProfile, ...]:
        with self._lock:
            return tuple(
                sorted(self._learned.values(), key=lambda profile: profile.max_records)
            )

    def record_observation(
        self, records: int, workers: int, batch_size: int, elapsed_seconds: float
    ) -> None:
        """Record one observed verify timing, then re-select for its bucket.

        Opt-in: bench harnesses and offline runs can feed timings directly.
        Inputs are bounded at this boundary — workers must fit the tuner,
        batch sizes must come from its allowed set — so a poisoned
        observation can at worst pick a slower compute configuration, never
        a different verdict or a setting outside the tuner bounds.
        """
        if type(records) is not int or records <= 0:
            raise ValueError("records must be a positive integer")
        if (
            type(workers) is not int
            or workers < 1
            or workers > self.tuner.max_workers
        ):
            raise ValueError("workers must fit the tuner worker bound")
        if type(batch_size) is not int or batch_size not in self.tuner.allowed_batch_sizes:
            raise ValueError("batch_size must come from the tuner allowed set")
        if (
            isinstance(elapsed_seconds, bool)
            or not isinstance(elapsed_seconds, (int, float))
            or not math.isfinite(elapsed_seconds)
            or elapsed_seconds <= 0
        ):
            raise ValueError("elapsed_seconds must be a positive finite number")
        bucket = self.tuner.profile_for(records).max_records
        with self._lock:
            self._record_locked(records, bucket, workers, batch_size, float(elapsed_seconds))
            self._reselect_locked(bucket)

    def export_benchmark_document(self) -> dict[str, object]:
        """Export observations as a benchmark document (opt-in, not automatic).

        The document uses schema ``pulpo.memory-scaling-benchmark.v2``, so a
        later run can rebuild profiles offline via
        ``AuditPerformanceTuner.from_benchmark_document``.
        """
        with self._lock:
            if not self._observations:
                raise ValueError("no observations to export")
            grouped: dict[tuple[int, int, int], list[float]] = {}
            for observation in self._observations:
                key = (observation.records, observation.workers, observation.batch_size)
                grouped.setdefault(key, []).append(observation.elapsed_seconds)
            results = []
            for (records, workers, batch_size), samples in sorted(grouped.items()):
                median_seconds = statistics.median(samples)
                results.append(
                    {
                        "records": records,
                        "workers": workers,
                        "batch_size": batch_size,
                        "median_seconds": median_seconds,
                        "records_per_second": records / median_seconds,
                        "samples_seconds": list(samples),
                    }
                )
            return {
                "schema": "pulpo.memory-scaling-benchmark.v2",
                "machine": asdict(self.tuner.fingerprint),
                "parallel_threshold": self.tuner.profiles[0].parallel_threshold,
                "results": results,
            }

    def verify_rows(self, rows: Iterable[AuditRow]) -> bool:
        row_list = list(rows)
        with self._lock:
            profile = self._effective_profile_locked(len(row_list))
            bucket = profile.max_records
            config = (profile.workers, profile.batch_size, profile.parallel_threshold)
            if len(row_list) >= profile.parallel_threshold:
                explored = self._maybe_explore_locked(bucket, config)
                if explored is not None:
                    config = explored
            engine = self._engine_for_locked(config)
            cache_before = len(engine.cache)
        # The verdict is computed exactly as before; timing and learning
        # happen only after it exists and never change it.
        started = time.perf_counter()
        result = engine.verify_rows(row_list)
        elapsed = time.perf_counter() - started
        if result and elapsed > 0 and len(row_list) >= config[2]:
            with self._lock:
                # Record only calls that did digest work. A pure cache-hit
                # call is not a compute sample: recording it would make a
                # configuration look fast because of the cache, not the
                # workers. With the cache disabled every passing call does
                # full work, so every passing call is a sample. Under
                # concurrent use a racing call may grow the cache between
                # the two reads; that only adds a fast sample, and medians
                # over at least min_samples bound its effect.
                if self.cache_size == 0 or len(engine.cache) > cache_before:
                    self._record_locked(
                        len(row_list), bucket, config[0], config[1], elapsed
                    )
                    self._reselect_locked(bucket)
        return result

    def close(self) -> None:
        engines = tuple(self._engines.values())
        self._engines.clear()
        with ResourceScope() as cleanup:
            for engine in engines:
                cleanup.own(engine)

    def __enter__(self) -> "AdaptiveAuditVerificationEngine":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def _effective_profile_locked(self, record_count: int) -> PerformanceProfile:
        base = self.tuner.profile_for(record_count)
        return self._learned.get(base.max_records, base)

    def _engine_for_locked(
        self, config: tuple[int, int, int]
    ) -> AuditVerificationEngine:
        engine = self._engines.get(config)
        if engine is None:
            engine = AuditVerificationEngine(
                workers=config[0],
                cache_size=self.cache_size,
                parallel_threshold=config[2],
                batch_size=config[1],
            )
            self._engines[config] = engine
        return engine

    def _candidate_workers(self) -> tuple[int, ...]:
        return tuple(
            worker for worker in self._WORKER_STEPS if worker <= self.tuner.max_workers
        )

    @staticmethod
    def _neighbors(value: int, options: Sequence[int]) -> list[int]:
        below = [option for option in options if option < value]
        above = [option for option in options if option > value]
        neighbors: list[int] = []
        if below:
            neighbors.append(max(below))
        if above:
            neighbors.append(min(above))
        return neighbors

    def _adjacent_candidates(
        self, config: tuple[int, int, int]
    ) -> list[tuple[int, int, int]]:
        workers, batch_size, threshold = config
        candidates: list[tuple[int, int, int]] = []
        for neighbor in self._neighbors(workers, self._candidate_workers()):
            candidates.append((neighbor, batch_size, threshold))
        for neighbor in self._neighbors(batch_size, self.tuner.allowed_batch_sizes):
            candidates.append((workers, neighbor, threshold))
        return candidates

    def _maybe_explore_locked(
        self, bucket: int, config: tuple[int, int, int]
    ) -> tuple[int, int, int] | None:
        current_samples = [
            observation
            for observation in self._observations
            if observation.bucket == bucket
            and observation.workers == config[0]
            and observation.batch_size == config[1]
        ]
        if len(current_samples) < self.min_samples:
            self._calls_since_explore[bucket] = 0
            return None
        calls = self._calls_since_explore.get(bucket, 0) + 1
        if calls < self.explore_every:
            self._calls_since_explore[bucket] = calls
            return None
        self._calls_since_explore[bucket] = 0
        candidates = self._adjacent_candidates(config)
        if not candidates:
            return None
        index = self._explore_index.get(bucket, 0)
        chosen = candidates[index % len(candidates)]
        self._explore_index[bucket] = index + 1
        return chosen

    def _record_locked(
        self,
        records: int,
        bucket: int,
        workers: int,
        batch_size: int,
        elapsed_seconds: float,
    ) -> None:
        self._observations.append(
            VerificationObservation(
                records=records,
                bucket=bucket,
                workers=workers,
                batch_size=batch_size,
                elapsed_seconds=elapsed_seconds,
            )
        )

    def _reselect_locked(self, bucket: int) -> None:
        by_config: dict[tuple[int, int], list[float]] = {}
        for observation in self._observations:
            if observation.bucket != bucket:
                continue
            key = (observation.workers, observation.batch_size)
            by_config.setdefault(key, []).append(observation.records_per_second)
        medians = {
            config: statistics.median(throughputs)
            for config, throughputs in by_config.items()
            if len(throughputs) >= self.min_samples
        }
        if not medians:
            return
        current = self._effective_profile_locked_for_bucket(bucket)
        current_key = (current.workers, current.batch_size)
        current_median = medians.get(current_key)
        if current_median is None:
            return
        best_key, best_median = max(medians.items(), key=lambda item: item[1])
        if best_key == current_key:
            return
        if best_median <= current_median * (1.0 + self.min_improvement):
            return
        base = self.tuner.profile_for(bucket)
        if best_key == (base.workers, base.batch_size):
            # The calibrated profile is best again: drop the override.
            self._learned.pop(bucket, None)
        else:
            self._learned[bucket] = PerformanceProfile(
                max_records=bucket,
                workers=best_key[0],
                batch_size=best_key[1],
                parallel_threshold=current.parallel_threshold,
                source="learned-observed",
            )

    def _effective_profile_locked_for_bucket(self, bucket: int) -> PerformanceProfile:
        base = self.tuner.profile_for(bucket)
        return self._learned.get(bucket, base)
