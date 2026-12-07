"""Monotonic freshness — destination clock discipline (G1).

The wall-clock step-back can re-validate an expired permit:
expiry is checked against the destination's wall clock, so
stepping that clock back makes an expired permit live again.
This module closes that hole without any external time source
and without adding a second authority plane: time stays a
freshness signal, and the destination kernel's permit check
still decides — the kernel just reads a disciplined clock.

Effective now = max(wall clock, persisted high-water mark).
The mark is the highest wall time the destination has ever
observed; it advances whenever the wall clock shows a later
time and is persisted in the replay store (a ``clock_state``
table, NOT covered by the spend-state anchor — see below).
It never moves backward. A step-back therefore cannot
re-validate an expired permit: the effective now stays at
the mark. A step-forward only expires permits early
(fail-closed). Every step-back is counted and reported
(``step_backs``, ``last_step_back_ns``) as a drift signal.

Bounds, stated plainly:
* Wrong from birth: if the destination's wall clock was
  already wrong before the destination ever observed true
  time (fresh store, no mark yet), the mark starts at the
  wrong time and cannot detect it. The mechanism closes
  step-backs AFTER the destination has once observed true
  (or later) time; it cannot detect a clock that was wrong
  from birth. That needs authenticated time (NTS) — see
  docs/psat-clock-discipline-2026-12-04.md.
* The mark lives in the same SQLite file as the replay
  store, so a snapshot restore rolls it back with the DB.
  That is safe: the anchor check catches any restore that
  changes spend state and refuses everything, and permits
  are in-memory only — a restart loses every live permit,
  so no live permit can be re-validated via a rolled-back
  mark. A permit issued after the restart is stamped in the
  (possibly stepped-back) wall time and expires early
  against the mark, never late.
* A persist failure degrades the restart guarantee to the
  last persisted mark (counted in ``persist_failures``); the
  in-process guarantee (the in-memory mark never decreases)
  is unaffected, and a failed persist never fails a permit
  check by itself.
"""
import time


class ClockDiscipline:
    """A wall clock that never goes backward, as far as PSAT
    permit decisions are concerned.

    ``store`` is an optional ``ReplayStore`` for persistence;
    without one the mark is memory-only for the life of the
    process. ``wall_clock`` is a callable returning ns (default
    ``time.time_ns``) — injectable in tests to step the clock.
    """

    def __init__(self, *, store=None, wall_clock=None):
        self._wall = wall_clock or time.time_ns
        self._store = store
        self.high_water_ns = 0
        self.step_backs = 0
        self.last_step_back_ns = 0
        self.persist_failures = 0
        if store is not None:
            try:
                self.high_water_ns = store.get_clock_mark()
            except Exception:
                # A store that cannot be read cannot prove a mark;
                # start at 0 (the first observation sets it) and
                # count the failure so the degradation is visible.
                self.persist_failures += 1
                self.high_water_ns = 0

    def now_ns(self) -> int:
        """Effective now: the highest wall time ever observed."""
        wall = self._wall()
        if wall > self.high_water_ns:
            self.high_water_ns = wall
            self._persist()
        elif wall < self.high_water_ns:
            self.step_backs += 1
            self.last_step_back_ns = self.high_water_ns - wall
        return self.high_water_ns

    def _persist(self):
        if self._store is None:
            return
        try:
            self._store.set_clock_mark(self.high_water_ns)
        except Exception:
            self.persist_failures += 1

    def summary(self) -> dict:
        return {
            "high_water_ns": self.high_water_ns,
            "step_backs": self.step_backs,
            "last_step_back_ns": self.last_step_back_ns,
            "persist_failures": self.persist_failures,
            "persisted": self._store is not None,
        }
