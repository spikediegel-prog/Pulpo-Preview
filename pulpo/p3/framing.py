"""Reconstructed P3 candidate wire format; not the lost October 8 implementation.

Network-order header: magic(4), version(1), flags(1), stream(8), sequence(8),
length(4), SHA-256 payload digest(32). No authority, retry, or ACK semantics.
"""
from dataclasses import dataclass
import hashlib
import struct

MAGIC = b"P3F1"
VERSION = 1
MAX_PAYLOAD = 1024 * 1024
HEADER = struct.Struct("!4sBBQQI32s")


class FrameError(ValueError):
    """Invalid frame. completed contains validated frames before a feed error.

    A failed feed clears its pending frame. Callers must explicitly accept or
    reject completed; no implicit retry or delayed delivery occurs.
    """

    def __init__(self, message: str, *, completed=()):
        super().__init__(message)
        self.completed = tuple(completed)


@dataclass(frozen=True, slots=True)
class Frame:
    stream_id: int
    sequence: int
    payload: bytes

    def __post_init__(self):
        if type(self.stream_id) is not int or not 0 <= self.stream_id < 2**64:
            raise FrameError("invalid stream id")
        if type(self.sequence) is not int or not 0 <= self.sequence < 2**64:
            raise FrameError("invalid sequence")
        if type(self.payload) is not bytes or len(self.payload) > MAX_PAYLOAD:
            raise FrameError("invalid payload")


def encode_frame(frame: Frame) -> bytes:
    if type(frame) is not Frame:
        raise FrameError("exact transport Frame required")
    digest = hashlib.sha256(frame.payload).digest()
    return HEADER.pack(MAGIC, VERSION, 0, frame.stream_id, frame.sequence, len(frame.payload), digest) + frame.payload


def decode_frame(raw: bytes) -> Frame:
    if len(raw) < HEADER.size:
        raise FrameError("truncated header")
    magic, version, flags, stream, seq, length, digest = HEADER.unpack_from(raw)
    if magic != MAGIC or version != VERSION or flags != 0:
        raise FrameError("invalid frame header")
    if length > MAX_PAYLOAD:
        raise FrameError("oversized payload")
    if len(raw) != HEADER.size + length:
        raise FrameError("incorrect frame length")
    payload = raw[HEADER.size:]
    if hashlib.sha256(payload).digest() != digest:
        raise FrameError("payload integrity mismatch")
    return Frame(stream, seq, payload)


class FrameDecoder:
    """Incremental bounded parser; caller owns all ordering and transport semantics."""

    def __init__(self, max_buffer: int = HEADER.size + MAX_PAYLOAD):
        if not HEADER.size <= max_buffer <= HEADER.size + MAX_PAYLOAD:
            raise ValueError("invalid buffer limit")
        self._buffer = bytearray()
        self.max_buffer = max_buffer

    @property
    def pending_bytes(self) -> int:
        return len(self._buffer)

    def finish(self) -> None:
        """Reject an incomplete trailing frame at transport EOF."""
        if self._buffer:
            self._buffer.clear()
            raise FrameError("truncated frame at EOF")

    def feed(self, data: bytes) -> list[Frame]:
        if not isinstance(data, bytes):
            raise TypeError("feed expects bytes")
        frames = []
        offset = 0
        try:
            while offset < len(data):
                # Retain at most one header/payload, regardless of read coalescing.
                if len(self._buffer) < HEADER.size:
                    take = min(HEADER.size - len(self._buffer), len(data) - offset)
                    self._buffer.extend(data[offset:offset + take])
                    offset += take
                    if len(self._buffer) < HEADER.size:
                        break
                magic, version, flags, _, _, length, _ = HEADER.unpack_from(self._buffer)
                if magic != MAGIC or version != VERSION or flags != 0 or length > MAX_PAYLOAD:
                    raise FrameError("invalid header")
                total = HEADER.size + length
                if total > self.max_buffer:
                    raise FrameError("frame exceeds decoder limit")
                take = min(total - len(self._buffer), len(data) - offset)
                self._buffer.extend(data[offset:offset + take])
                offset += take
                if len(self._buffer) < total:
                    break
                frames.append(decode_frame(bytes(self._buffer)))
                self._buffer.clear()
        except FrameError as exc:
            self._buffer.clear()
            raise FrameError(str(exc), completed=frames) from exc
        return frames
