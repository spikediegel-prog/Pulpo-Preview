"""Transport-only bounded handoff to an existing router, never a second router."""
from collections import deque
from dataclasses import dataclass
from .framing import Frame


class BackpressureError(RuntimeError):
    """Intake capacity is exhausted; no implicit retry is authorized."""


@dataclass(frozen=True, slots=True)
class DeliveryReceipt:
    stream_id: int
    sequence: int
    accepted_for_handoff: bool

    # This is NOT a governance permit, execution ACK, or evidence of success.


class BoundedIngress:
    __slots__ = ("_capacity", "_max_bytes", "_retained_bytes", "_queue")

    def __init__(self, capacity: int, *, max_bytes: int | None = None):
        if type(capacity) is not int or capacity <= 0:
            raise ValueError("capacity must be positive")
        if max_bytes is not None and (type(max_bytes) is not int or max_bytes <= 0):
            raise ValueError("max_bytes must be positive")
        self._max_bytes = max_bytes
        self._retained_bytes = 0
        self._capacity = capacity
        self._queue: deque[Frame] = deque()

    def offer(self, frame: Frame) -> DeliveryReceipt:
        if type(frame) is not Frame:
            raise TypeError("expected Frame")
        if len(self._queue) >= self._capacity or (self._max_bytes is not None and
                self._retained_bytes + len(frame.payload) > self._max_bytes):
            raise BackpressureError("ingress full")
        self._queue.append(frame)
        self._retained_bytes += len(frame.payload)
        return DeliveryReceipt(frame.stream_id, frame.sequence, True)

    def take_for_existing_router(self) -> Frame | None:
        if not self._queue:
            return None
        frame = self._queue.popleft()
        self._retained_bytes -= len(frame.payload)
        return frame

    @property
    def retained_bytes(self) -> int:
        return self._retained_bytes

    def __len__(self) -> int:
        return len(self._queue)
