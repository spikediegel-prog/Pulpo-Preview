"""Resource-floor reading: governance verify latency under load.

Pure reading only. This module grants no permit, mutates no canonical
state, and starts no process; ``systemd_args`` only describes the scope
an operator could launch a governed service under.

Measured on Beta (Recorded): CPUWeight=1000 held an 80 ms verify
deadline with 0/100 misses on 2026-12-20 (median 37.0 ms, max 40.1 ms),
0 misses under bursty load on 2026-12-22 (max 42.9 ms), and 0/30
against a competing equal-weight cgroup the same day (median 57.2 ms,
max 79.1 ms -- deadline held, margin thin). CPUWeight is a relative
share under contention, not a hard real-time guarantee; hard RT is
not claimed. Absence of samples reads UNKNOWN, never PASS.
"""
from __future__ import annotations

import math
from dataclasses import dataclass


@dataclass(frozen=True)
class ResourceFloor:
    """A verify-latency floor: weight entitlement plus deadline."""

    cpu_weight: int = 1000
    deadline_ms: float = 80.0

    def __post_init__(self):
        if isinstance(self.cpu_weight, bool) or not isinstance(self.cpu_weight, int):
            raise ValueError("cpu_weight must be an integer")
        if not 1 <= self.cpu_weight <= 10000:
            raise ValueError("cpu_weight must be within systemd's 1..10000 range")
        if isinstance(self.deadline_ms, bool) or not isinstance(self.deadline_ms, (int, float)):
            raise ValueError("deadline_ms must be a number")
        if not math.isfinite(self.deadline_ms) or self.deadline_ms <= 0:
            raise ValueError("deadline_ms must be positive and finite")

    def systemd_args(self):
        """Scope arguments an operator could use; nothing is launched."""
        return ["systemd-run", "--user", "--scope", "-p", f"CPUWeight={self.cpu_weight}"]

    def verdict(self, latencies_ms):
        """UNKNOWN with no samples, FAIL on any miss, else bounded pass."""
        samples = list(latencies_ms)
        for sample in samples:
            if isinstance(sample, bool) or not isinstance(sample, (int, float)):
                raise ValueError("latencies must be numbers")
            if not math.isfinite(sample) or sample < 0:
                raise ValueError("latencies must be finite and non-negative")
        if not samples:
            return "UNKNOWN"
        if any(sample > self.deadline_ms for sample in samples):
            return "FAIL"
        return "PASS_WITH_BOUNDARIES"

    def reading(self, latencies_ms=()):
        """Control Center row reading: (state, summary, detail).

        No observer samples means Unknown; a bounded pass is Normal
        only for the measured window, and a miss is Attention.
        """
        samples = list(latencies_ms)
        verdict = self.verdict(samples)
        boundary = ("CPUWeight is a relative share under contention, not a "
                    "hard real-time guarantee.")
        if verdict == "UNKNOWN":
            return ("Unknown",
                    "Unknown · No resource-floor observer configured",
                    "Unknown. No verify-latency observer is configured, so "
                    "the resource floor is unmeasured on this box. Absence "
                    "of a reading is never a pass. " + boundary)
        misses = sum(1 for sample in samples if sample > self.deadline_ms)
        detail = (f"Recorded from {len(samples)} verify-latency sample(s): "
                  f"max {max(samples):.1f} ms against a {self.deadline_ms:g} ms "
                  f"deadline at CPUWeight={self.cpu_weight}. " + boundary)
        if verdict == "FAIL":
            return ("Attention",
                    f"! Resource floor missed · {misses}/{len(samples)} over "
                    f"{self.deadline_ms:g} ms",
                    detail)
        return ("Normal",
                f"Recorded · Resource floor held · 0/{len(samples)} over "
                f"{self.deadline_ms:g} ms",
                detail)
