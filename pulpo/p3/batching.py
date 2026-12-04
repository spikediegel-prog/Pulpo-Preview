"""Experimental grouping over P3's ONE existing volatile FIFO handoff.

No network listener, routing destination, callback, credential, policy, permit,
canonical state or provider capability. Host timestamps are scheduling inputs,
never authority. Opt-in host grouping; TCPReceiver does not enable it.
"""
from collections import deque
from dataclasses import dataclass
from threading import RLock
from .flow import BoundedIngress


@dataclass(frozen=True, slots=True)
class Settings:
    mode: str = 'idle'
    batch_size: int = 16
    max_frames: int = 128
    max_bytes: int = 65536
    max_wait_ns: int = 20_000_000
    idle_gap_ns: int = 2_000_000

    def __post_init__(self):
        if type(self.mode) is not str or self.mode not in ('immediate', 'fixed', 'idle'):
            raise ValueError('unknown batching mode')
        for name in ('batch_size', 'max_frames', 'max_bytes', 'max_wait_ns', 'idle_gap_ns'):
            if type(getattr(self, name)) is not int or getattr(self, name) <= 0:
                raise ValueError('positive integer required: ' + name)
        if self.batch_size > self.max_frames or self.idle_gap_ns > self.max_wait_ns:
            raise ValueError('batch/idle threshold exceeds its bound')


@dataclass(frozen=True, slots=True)
class Batch:
    frames: tuple
    reason: str


class BatchHandoff:
    __slots__ = ('_settings', '_ingress', '_arrival_times', '_last_arrival',
                 '_observed_time', '_closed', '_lock')

    def __init__(self, settings=Settings()):
        if type(settings) is not Settings:
            raise ValueError('host Settings required')
        self._settings = settings
        self._ingress = BoundedIngress(settings.max_frames, max_bytes=settings.max_bytes)
        # Bounded timestamps only; payloads exist solely in the original FIFO.
        self._arrival_times = deque()
        self._last_arrival = None
        self._observed_time = -1
        self._closed = False
        self._lock = RLock()

    @property
    def settings(self):
        return self._settings

    def _check_time(self, now_ns):
        if type(now_ns) is not int or now_ns < 0 or now_ns < self._observed_time:
            raise ValueError('invalid/regressing host clock')
        self._observed_time = now_ns

    def offer(self, frame, *, now_ns):
        with self._lock:
            self._check_time(now_ns)
            if self._closed:
                raise RuntimeError('handoff closed')
            receipt = self._ingress.offer(frame)
            self._arrival_times.append(now_ns)
            self._last_arrival = now_ns
            return receipt  # Original receipt is NOT a governance permit.

    def drain_if_due(self, *, now_ns, downstream_ready):
        with self._lock:
            if type(downstream_ready) is not bool:
                raise ValueError('explicit host readiness required')
            self._check_time(now_ns)
            if self._closed or not self._arrival_times or not downstream_ready:
                return None
            s = self.settings
            if s.mode == 'immediate':
                reason, limit = 'immediate', 1
            elif len(self._arrival_times) >= s.batch_size:
                reason, limit = 'size', s.batch_size
            elif now_ns - self._arrival_times[0] >= s.max_wait_ns:
                reason, limit = 'max_wait', s.batch_size
            elif s.mode == 'idle' and now_ns - self._last_arrival >= s.idle_gap_ns:
                reason, limit = 'idle', s.batch_size
            else:
                return None
            frames = []
            for _ in range(min(limit, len(self._arrival_times))):
                frames.append(self._ingress.take_for_existing_router())
                self._arrival_times.popleft()
            if not self._arrival_times:
                self._last_arrival = None
            return Batch(tuple(frames), reason)

    def snapshot(self):
        with self._lock:
            return {'pending_frames': len(self._ingress),
                    'retained_payload_bytes': self._ingress.retained_bytes,
                    'timestamp_entries': len(self._arrival_times), 'closed': self._closed}

    def next_deadline_ns(self, *, now_ns, downstream_ready):
        """Host wake-up hint only; no thread, clock or automatic dispatch."""
        with self._lock:
            if type(downstream_ready) is not bool:
                raise ValueError('explicit host readiness required')
            self._check_time(now_ns)
            if self._closed or not self._arrival_times or not downstream_ready:
                return None
            s = self.settings
            if s.mode == 'immediate' or len(self._arrival_times) >= s.batch_size:
                return now_ns
            deadline = self._arrival_times[0] + s.max_wait_ns
            if s.mode == 'idle':
                deadline = min(deadline, self._last_arrival + s.idle_gap_ns)
            return max(now_ns, deadline)

    def close(self):
        with self._lock:
            discarded = len(self._ingress)
            while self._ingress.take_for_existing_router() is not None:
                pass
            self._arrival_times.clear()
            self._last_arrival = None
            self._closed = True
            return discarded
