"""Ported from PSAT wire v1.1 (private repo spikediegel-prog/PSAT, commit cff1e1ca; local beta-poc-v1/). No wire change: the wire format, check order, and refusal names are exactly as in v1.1.
Only the import paths changed, to live under pulpo.psat.
"""
"""Drift monitor — v2 p.7.

Four measured signals, none of them authority:
  * CRC / hash failure rate per 1,000 envelopes, per path
  * clock skew in ppm (wall vs monotonic; durations on monotonic time)
  * transit time vs baseline (hop receipts, received_at_ns / sent_at_ns)
  * reconciliation lag downstream, in records and seconds

A drift breach reads UNKNOWN and feeds the transit health gate. It
never by itself proves interception, blocks on its own, or authorises
anything. Modern LAN BER ~1e-12, so a CRC failure is an anomaly,
not a routine retry. A passive tap adds no delay, so timing has a
blind spot — it is a signal, not proof.
"""
import statistics
import time


class DriftMonitor:
    def __init__(self, baseline_transit_ns: int | None = None):
        self.total = 0
        self.crc_failures = 0
        self.hash_failures = 0
        self.transit_samples_ns: list[int] = []
        self.baseline_ns = baseline_transit_ns
        self.consecutive_breaches = 0
        self.breaches = 0
        self.health = "PASS"  # PASS | UNKNOWN
        self.last_breach_reason = ""

    def note_envelope(self):
        self.total += 1

    def note_crc_failure(self):
        self.crc_failures += 1

    def note_hash_failure(self):
        self.hash_failures += 1

    def crc_failure_rate_per_1000(self) -> float:
        if not self.total:
            return 0.0
        return 1000.0 * self.crc_failures / self.total

    def note_transit_ns(self, transit_ns: int):
        """One hop's transit time. Compare with baseline if we have one."""
        self.transit_samples_ns.append(transit_ns)
        if self.baseline_ns is None:
            return
        # Breach: transit more than 2x baseline (generous: LAN jitter is real).
        if transit_ns > 2 * self.baseline_ns:
            self.breaches += 1
            self.consecutive_breaches += 1
            self.last_breach_reason = (
                f"transit {transit_ns} ns > 2x baseline {self.baseline_ns} ns")
            if self.consecutive_breaches >= 3:
                self.health = "UNKNOWN"
        else:
            self.consecutive_breaches = 0

    def calibrate_baseline(self):
        """Set baseline from observed samples (mean). Call after a
        calibration run of clean transfers on the real path."""
        if self.transit_samples_ns:
            self.baseline_ns = int(statistics.mean(self.transit_samples_ns))

    def clock_skew_ppm(self, wall_ns_a: int, wall_ns_b: int, elapsed_ns: int) -> float:
        """Skew between two wall clocks over an elapsed monotonic interval."""
        if elapsed_ns <= 0:
            return 0.0
        return 1e6 * abs(wall_ns_b - wall_ns_a) / elapsed_ns

    def summary(self) -> dict:
        return {
            "envelopes_seen": self.total,
            "crc_failures": self.crc_failures,
            "hash_failures": self.hash_failures,
            "crc_failure_rate_per_1000": round(self.crc_failure_rate_per_1000(), 3),
            "baseline_transit_ns": self.baseline_ns,
            "transit_breaches": self.breaches,
            "health": self.health,
            "last_breach_reason": self.last_breach_reason,
        }


class GovernedClock:
    """UTC wall time for ordering + monotonic time for durations.

    Corrected (v1.1, G1 — independent check): permit expiry is
    checked against the DESTINATION's own wall clock (Iron Q5:
    no *remote* clock is load-bearing; freshness also rides on
    nonce/sequence). It is NOT enforced on monotonic time — the
    earlier docstring claiming durations are monotonic was wrong
    for expiry.

    The step-back hole that left open — stepping the destination
    wall clock back could re-validate an expired permit — is now
    closed by the clock discipline (``pulpo.psat.clock``): the
    destination reads effective now = max(wall, persisted
    high-water mark), never the raw wall clock, for permit
    decisions. ``GovernedClock`` remains the raw wall source
    the discipline wraps (and the origin's clock, which the
    destination never trusts for expiry). Monotonic time IS used
    for fragment reassembly timeout and transit durations; wall
    time is used for ordering / logging, and disciplined wall
    time for permit expiry.
    """

    @staticmethod
    def wall_ns() -> int:
        return time.time_ns()

    @staticmethod
    def monotonic_ns() -> int:
        return time.monotonic_ns()
