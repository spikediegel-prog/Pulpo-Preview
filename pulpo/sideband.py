"""Sideband bus: telemetry beside the main path, never on it.

Hardware buses carry sideband signals -- control and status on an
auxiliary channel that never touches the data path. Pulpo's internal
network gets the same separation. Observers (pool utilization, sequencer
active set, node health, link quality) publish observations; schedulers
subscribe. The bus informs scheduling decisions. It decides nothing.

The hard rule, structural rather than promised:

* Nothing on this bus can issue, widen, or spend a permit. The bus holds
  no reference to the kernel, permits, policy, or state, and messages are
  observations -- scalar telemetry fields only, so an authority object
  cannot ride it even by accident.
* The sideband can die and the main path does not care. Publish is
  non-blocking and never raises; a full queue drops observations and
  counts the drops; a failing subscriber is isolated and counted.
  Losing telemetry degrades scheduling to its defaults. It never
  degrades governance.
* Sideband data is ephemeral. It is not evidence and is never written
  to the audit chain. Anything that must be proven belongs in the
  chain, not here.

In-process only for now: this is the local segment of the internal
network. A cross-node sideband is a separate, later decision.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from threading import Event, Lock, Thread
import time
from types import MappingProxyType
from typing import Callable, Mapping

_SCALAR_TYPES = (str, int, float, bool, type(None))


@dataclass(frozen=True)
class Observation:
    """One telemetry observation. Immutable; fields are scalar-only."""

    topic: str
    source: str
    timestamp_ns: int
    fields: Mapping[str, object]


class SidebandBus:
    """Bounded, lossy, non-blocking observation bus.

    Lossy is the design: when producers outrun the dispatcher, the
    oldest queued observations drop and the drop counter says so.
    Schedulers must treat sideband data as advisory and possibly stale
    -- exactly like a hardware status line.
    """

    def __init__(self, capacity: int = 1024) -> None:
        if not isinstance(capacity, int) or isinstance(capacity, bool) or capacity <= 0:
            raise ValueError("capacity must be a positive integer")
        self.capacity = capacity
        self._ring: deque[Observation] = deque(maxlen=capacity)
        self._queue: deque[Observation] = deque()
        self._subscribers: list[tuple[str, Callable[[Observation], None]]] = []
        self._lock = Lock()
        self._wake = Event()
        self._closed = False
        self._published = 0
        self._dropped = 0
        self._rejected = 0
        self._subscriber_errors = 0
        self._dispatcher = Thread(
            target=self._dispatch_loop, name="pulpo-sideband", daemon=True
        )
        self._dispatcher.start()

    # -- publishing -----------------------------------------------------

    def publish(self, topic: str, source: str, fields: Mapping[str, object]) -> bool:
        """Offer one observation. Never blocks, never raises.

        Returns True if accepted, False if rejected (malformed telemetry
        or bus closed). Rejection is counted, not signalled by exception:
        a producer on the main path must never be stalled or crashed by
        its own telemetry.
        """
        try:
            observation = self._validate(topic, source, fields)
        except (TypeError, ValueError):
            with self._lock:
                self._rejected += 1
            return False
        with self._lock:
            if self._closed:
                self._rejected += 1
                return False
            if len(self._queue) >= self.capacity:
                self._queue.popleft()
                self._dropped += 1
            self._queue.append(observation)
            self._published += 1
        self._wake.set()
        return True

    @staticmethod
    def _validate(topic: object, source: object, fields: object) -> Observation:
        if not isinstance(topic, str) or not topic:
            raise ValueError("topic must be a non-empty string")
        if not isinstance(source, str) or not source:
            raise ValueError("source must be a non-empty string")
        if not isinstance(fields, Mapping):
            raise TypeError("fields must be a mapping of scalar telemetry")
        clean: dict[str, object] = {}
        for key, value in fields.items():
            if not isinstance(key, str) or not key:
                raise ValueError("field names must be non-empty strings")
            if type(value) not in _SCALAR_TYPES:
                raise TypeError("sideband fields are scalar telemetry only")
            clean[key] = value
        return Observation(
            topic=topic,
            source=source,
            timestamp_ns=time.time_ns(),
            fields=MappingProxyType(clean),
        )

    # -- subscribing ----------------------------------------------------

    def subscribe(
        self, topic: str, callback: Callable[[Observation], None]
    ) -> None:
        """Receive observations for one topic, or "*" for all.

        Callbacks run on the dispatcher thread, never on a producer's
        thread. A callback that raises is isolated and counted; it
        cannot stall producers or other subscribers beyond its own
        delivery.
        """
        if not isinstance(topic, str) or not topic:
            raise ValueError("topic must be a non-empty string")
        if not callable(callback):
            raise TypeError("callback must be callable")
        with self._lock:
            self._subscribers.append((topic, callback))

    def recent(self, topic: str | None = None, limit: int | None = None) -> tuple[Observation, ...]:
        """Snapshot of retained observations, oldest first."""
        with self._lock:
            items = [
                obs for obs in self._ring if topic is None or obs.topic == topic
            ]
        if limit is not None:
            items = items[-limit:] if limit > 0 else []
        return tuple(items)

    def stats(self) -> dict[str, int]:
        with self._lock:
            return {
                "published": self._published,
                "dropped": self._dropped,
                "rejected": self._rejected,
                "subscriber_errors": self._subscriber_errors,
                "queued": len(self._queue),
                "retained": len(self._ring),
            }

    def close(self) -> None:
        with self._lock:
            self._closed = True
        self._wake.set()
        self._dispatcher.join(timeout=5)

    # -- dispatch -------------------------------------------------------

    def _dispatch_loop(self) -> None:
        while True:
            self._wake.wait(timeout=1.0)
            self._wake.clear()
            while True:
                with self._lock:
                    if not self._queue:
                        if self._closed:
                            return
                        break
                    observation = self._queue.popleft()
                    self._ring.append(observation)
                    subscribers = list(self._subscribers)
                for topic, callback in subscribers:
                    if topic != "*" and topic != observation.topic:
                        continue
                    try:
                        callback(observation)
                    except Exception:
                        with self._lock:
                            self._subscriber_errors += 1
