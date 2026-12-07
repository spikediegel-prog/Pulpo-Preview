"""PSAT over P3: carry a PSAT envelope inside P3 frames.

The PSAT envelope is the payload inside P3 frames, never the other
way round. The P3 frame digest (SHA-256 over the frame payload) is
an accident check only — it never substitutes for the PSAT
hash + signature, which still run in full at the destination
(CRC, then hash, then signature, in that order).

What travels in one P3 stream:

* one PSAT bundle: the sealed canonical body bytes (``body_bytes``,
  from which the destination rebuilds the exact PSAT fragments with
  ``fragment_envelope``) plus the envelope dict that arrived
  alongside them (transit seal, ``_intent``, ``_artifact_name``).
  Both are packed into one container; the container is length
  prefixed and chunked across P3 frames at ``max_payload``.
* nothing else: no PSAT wire change (wire v1.1 unchanged), no
  change to the kernel integration, no new authority. A P3
  ``DeliveryReceipt`` is not a permit, not an execution ACK, and
  not evidence of anything governed.

The two buffers stay separate: P3 frames wait in the receiver's
``BoundedIngress`` handoff; PSAT fragments wait in the
destination's ``ValidationBuffer``. The two digests stay
separate: a frame whose P3 digest fails never reaches the PSAT
buffer, and a frame whose P3 digest passes is still fully
re-validated by PSAT (a tampered body inside a correctly
re-encoded P3 frame is refused by PSAT, not by P3).

One stream carries one bundle at a time, in frame order. A
bundle that never completes (dropped frame, closed connection,
timeout) is never delivered: ``deliver_over_p3`` raises
``P3TransportError`` and the destination's ``deliver`` is never
called, so no permit is spent. Retransmission is the host's
explicit decision — P3 sends no retry — and retransmitting the
same frames for the same envelope/permit is safe: the first
successful delivery + execute spends once, a second delivery
of the same envelope is refused as a replay.

Frame size: the bridge default (``DEFAULT_MAX_PAYLOAD``,
65_536 bytes) matches a default ``TCPReceiver``
(``TCPSettings`` defaults ``max_payload`` to 65_536), so a
sender using defaults fits a receiver using defaults. An
explicit ``max_payload`` must still be no larger than the
receiving end's own ``max_payload``, or the receiver rejects
the oversized frame. A failed ``deliver_over_p3`` drains
whatever frames of the failed bundle are still queued in the
receiver handoff, so a stale bundle cannot poison the next
delivery; the host must not send a fresh bundle until the
failed call has returned, and a sender still transmitting the
failed bundle when the drain runs can re-poison the handoff.
"""
import base64
import binascii
import json
import struct

from pulpo.p3.flow import BoundedIngress  # noqa: F401  (re-exported: the P3 buffer)
from pulpo.p3.framing import (
    Frame, FrameDecoder, FrameError, MAX_PAYLOAD, encode_frame,
)
from pulpo.p3.tcp import TCPReceiver, TCPSettings, send_frames
from pulpo.psat.canonical import canonical_bytes
from pulpo.psat.envelope import fragment_bytes, fragment_envelope

__all__ = [
    "P3TransportError",
    "DEFAULT_MAX_PAYLOAD",
    "pack_bundle",
    "pack_bundle_bytes",
    "encode_frames",
    "unpack_frames",
    "send_bundle",
    "read_bundle",
    "deliver_over_p3",
    "BoundedIngress",
    "Frame",
    "FrameDecoder",
    "FrameError",
    "TCPReceiver",
    "TCPSettings",
    "send_frames",
    "MAX_PAYLOAD",
    "encode_frame",
]

# Default frame size for the bridge. Must stay <= a default
# TCPReceiver's max_payload (TCPSettings defaults to 65_536):
# a sender using defaults must fit a receiver using defaults.
# MAX_PAYLOAD (1 MiB) remains the absolute protocol ceiling,
# for an explicitly configured larger receiver only.
DEFAULT_MAX_PAYLOAD = 65_536

_CONTAINER_VERSION = 1
_LENGTH_PREFIX = struct.Struct("!Q")  # total container bytes


class P3TransportError(ValueError):
    """The P3 carriage failed: incomplete, out-of-order, or malformed.

    Raised before the destination's ``deliver`` is ever called, so
    a transport failure can never spend a permit.
    """


def pack_bundle(bundle: dict, *, stream_id: int, sequence_start: int = 0,
                max_payload: int = DEFAULT_MAX_PAYLOAD) -> list[Frame]:
    """Pack one PSAT bundle into P3 frames.

    ``bundle`` is a ``wrap_one`` bundle (``envelope`` /
    ``body_bytes`` / ``fragments`` / ``permit``). Only
    ``envelope`` and ``body_bytes`` travel: the fragments are
    rebuilt exactly at the destination from ``body_bytes``.

    The default ``max_payload`` (65_536) matches a default
    ``TCPReceiver``; an explicit value must be no larger than
    the receiving end's own ``max_payload``.
    """
    if type(max_payload) is not int or not 1 <= max_payload <= MAX_PAYLOAD:
        raise P3TransportError("max_payload must be within (0, MAX_PAYLOAD]")
    if type(sequence_start) is not int or sequence_start < 0:
        raise P3TransportError("sequence_start must be a non-negative int")
    envelope = bundle["envelope"]
    body_bytes = bundle["body_bytes"]
    container = canonical_bytes({
        "version": _CONTAINER_VERSION,
        "body_b64": base64.b64encode(body_bytes).decode("ascii"),
        "envelope": envelope,
    })
    wire = _LENGTH_PREFIX.pack(len(container)) + container
    frames = []
    sequence = sequence_start
    for offset in range(0, len(wire), max_payload):
        frames.append(Frame(stream_id, sequence, wire[offset:offset + max_payload]))
        sequence += 1
    return frames


def encode_frames(frames: list[Frame]) -> list[bytes]:
    """Encode P3 frames to wire bytes, one chunk per frame.

    The bridge owns all frame encoding: no other PSAT module calls
    ``encode_frame`` directly (boundary decision 2026-12-04 — the
    mTLS sender used to). The wire layout lives here and in
    ``pulpo.p3`` only; callers write the returned bytes, they do
    not frame. One chunk per frame so a sender can drain between
    writes, exactly as ``send_frames`` does.
    """
    if any(type(f) is not Frame for f in frames):
        raise P3TransportError("exact transport Frame required")
    return [encode_frame(f) for f in frames]


def pack_bundle_bytes(bundle: dict, *, stream_id: int, sequence_start: int = 0,
                      max_payload: int = DEFAULT_MAX_PAYLOAD) -> bytes:
    """Pack one PSAT bundle into P3 frames and encode them to bytes.

    ``pack_bundle`` plus ``encode_frames``: the whole framed
    bundle as one byte string, for a sender that writes bytes
    (the mTLS sender) rather than frames.
    """
    return b"".join(encode_frames(pack_bundle(
        bundle, stream_id=stream_id, sequence_start=sequence_start,
        max_payload=max_payload)))


def unpack_frames(frames: list[Frame]) -> tuple[list[dict], dict]:
    """Unpack P3 frames into (PSAT fragments, envelope dict).

    Validates one stream, contiguous sequences starting at the
    first frame's sequence, the length prefix, and the container
    shape. Returns the fragments rebuilt from the sealed body
    bytes and the envelope dict exactly as packed. Raises
    ``P3TransportError`` on any mismatch — before any PSAT
    validation runs.
    """
    if not frames:
        raise P3TransportError("no frames for this bundle")
    if any(type(f) is not Frame for f in frames):
        raise P3TransportError("exact transport Frame required")
    stream_id = frames[0].stream_id
    if any(f.stream_id != stream_id for f in frames):
        raise P3TransportError("frames span more than one stream")
    expected = frames[0].sequence
    for f in frames:
        if f.sequence != expected:
            raise P3TransportError("frame sequences are not contiguous")
        expected += 1
    wire = b"".join(f.payload for f in frames)
    if len(wire) < _LENGTH_PREFIX.size:
        raise P3TransportError("bundle truncated before its length prefix")
    (total,) = _LENGTH_PREFIX.unpack_from(wire)
    container = wire[_LENGTH_PREFIX.size:]
    if len(container) != total:
        raise P3TransportError(
            f"bundle length mismatch: prefix says {total}, got {len(container)}")
    try:
        packed = json.loads(container.decode("utf-8"))
    except Exception as e:
        raise P3TransportError(f"bundle container is not valid JSON: {e}") from e
    if not isinstance(packed, dict) or packed.get("version") != _CONTAINER_VERSION:
        raise P3TransportError("unsupported bundle container version")
    try:
        body_bytes = base64.b64decode(packed["body_b64"], validate=True)
    except (KeyError, TypeError, ValueError, binascii.Error) as e:
        raise P3TransportError(f"bundle body is not valid base64: {e}") from e
    envelope = packed.get("envelope")
    if not isinstance(envelope, dict):
        raise P3TransportError("bundle container has no envelope dict")
    routing = envelope.get("routing")
    if not isinstance(routing, dict) or not isinstance(
            routing.get("envelope_id"), str):
        raise P3TransportError("bundle envelope has no routing envelope_id")
    fragments = fragment_envelope(body_bytes, routing["envelope_id"])
    return fragments, envelope


async def send_bundle(host: str, port: int, bundle: dict, *,
                      stream_id: int, sequence_start: int = 0,
                      max_payload: int = DEFAULT_MAX_PAYLOAD,
                      timeout: float = 5.0) -> None:
    """One explicit send of one bundle, no retry.

    ``drain()`` is local I/O, not remote acceptance; no receipt,
    permit, or execution result is implied. The default
    ``max_payload`` (65_536) matches a default ``TCPReceiver``;
    an explicit value must be no larger than the receiving
    end's own ``max_payload``.
    """
    frames = pack_bundle(bundle, stream_id=stream_id,
                         sequence_start=sequence_start,
                         max_payload=max_payload)
    await send_frames(host, port, frames, timeout=timeout)


async def read_bundle(receiver: TCPReceiver, *,
                    timeout: float = 5.0) -> tuple[list[dict], dict, bytes]:
    """Read one bundle from a ``TCPReceiver`` without delivering it.

    Returns ``(fragments, envelope, body_bytes)``: the PSAT
    fragments rebuilt from the sealed body bytes, the envelope
    dict exactly as packed, and the sealed body bytes
    themselves (reassembled from the fragments, in order).
    Nothing is validated here beyond the P3 carriage —
    fragment, seal and permit checks belong to the caller
    (the destination's ``deliver`` or the relay's ``forward``).

    A transport failure raises ``P3TransportError`` and the
    receiver handoff is drained, exactly as ``deliver_over_p3``
    does, so a stale partial bundle cannot poison the next
    read. This is the relay's read half: a courier reads,
    verifies, and forwards; it never delivers.
    """
    try:
        fragments, envelope = await _read_bundle(receiver, timeout)
    except P3TransportError:
        _drain_handoff(receiver)
        raise
    body_bytes = b"".join(fragment_bytes(f) for f in fragments)
    return fragments, envelope, body_bytes


async def deliver_over_p3(receiver: TCPReceiver, destination, *,
                          timeout: float = 5.0, gate=None) -> dict:
    """Receive one bundle from a ``TCPReceiver`` and deliver it.

    Reads frames until the length-prefixed bundle is complete,
    then unpacks it and calls ``destination.deliver(fragments,
    envelope, close=True)`` exactly once. Any transport failure
    — timeout, closed receiver, out-of-order or truncated frames —
    raises ``P3TransportError`` and ``deliver`` is never called,
    so no permit is spent and no receipt is issued. The
    ``timeout`` bounds the whole bundle, not each frame, so a
    slow-drip peer cannot hold the loop open one frame at a time.

    ``gate`` is the router enforcement point
    (``pulpo.psat.router.RouterGate``). When given, the unpacked
    envelope is inspected first and ``deliver`` runs only on a
    pass; a gate drop raises ``RouterRefusal`` and delivers
    nothing. The governed deployment always passes a gate —
    use ``gated_deliver_over_p3`` for that path, which requires
    one. An ungated call is for destination-isolation tests
    only. A gate drop drains nothing: the bundle was fully
    read, so the handoff holds only later bundles' frames.

    On a transport failure the receiver handoff is drained of
    whatever frames of the failed bundle are still queued, so a
    stale bundle cannot poison the next delivery. The drain
    removes only frames already queued when the failure is
    raised; a refusal from ``destination.deliver`` itself is not
    a transport failure and drains nothing (its frames were
    already consumed, and anything still queued belongs to a
    later bundle). The host must not send a fresh bundle until
    the failed call has returned.
    """
    import time

    try:
        fragments, envelope = await _read_bundle(receiver, timeout)
    except P3TransportError:
        _drain_handoff(receiver)
        raise
    if gate is not None:
        gate.inspect(envelope)
    return destination.deliver(fragments, envelope, close=True)


def _drain_handoff(receiver: TCPReceiver) -> int:
    """Drop frames still queued in the receiver handoff.

    Non-blocking: only frames already queued are removed. Used
    on the ``deliver_over_p3`` transport-failure path so the
    next delivery starts from an empty handoff.
    """
    drained = 0
    while receiver.take_for_existing_router() is not None:
        drained += 1
    return drained


async def _read_bundle(receiver: TCPReceiver, timeout: float):
    """Read one length-prefixed bundle's frames and unpack them."""
    import time

    deadline = time.monotonic() + timeout
    frames: list[Frame] = []
    total: int | None = None
    collected = 0
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise P3TransportError("bundle incomplete before timeout")
        try:
            frame = await receiver.wait_for_frame(remaining)
        except (TimeoutError, RuntimeError) as e:
            raise P3TransportError(
                f"bundle incomplete: {type(e).__name__}: {e}") from e
        if total is None:
            if len(frame.payload) < _LENGTH_PREFIX.size:
                raise P3TransportError(
                    "first frame truncated before its length prefix")
            (total,) = _LENGTH_PREFIX.unpack_from(frame.payload)
            if total <= 0:
                raise P3TransportError("bundle length prefix is not positive")
        elif frame.stream_id != frames[0].stream_id or \
                frame.sequence != frames[-1].sequence + 1:
            raise P3TransportError(
                "bundle frames are not contiguous on one stream")
        frames.append(frame)
        collected += len(frame.payload)
        if collected >= _LENGTH_PREFIX.size + total:
            break
    return unpack_frames(frames)
