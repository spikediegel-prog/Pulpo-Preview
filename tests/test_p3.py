"""P3 transport tests — ported from Pulpo-P3, adapted to Preview.

Source: private repo spikediegel-prog/Pulpo-P3, main head
06f07e90 (``src/pulpo_p3/``), ported verbatim into ``pulpo/p3/``.
The parser / flow / TCP tests below are adapted from the
guardian probe ``docs/evidence/guardian-security-2026-10-12/
p3_probe.py`` (same cases, ``pulpo.p3`` imports); the decode,
batching, and ``send_frames`` tests are new Preview coverage.

P3 is transport only: stdlib only, no cryptography, no kernel.
These tests run in every CI job, not just the psat job.
"""
import asyncio
import hashlib
import json
import time
import tracemalloc
import unittest

from pulpo.p3.batching import BatchHandoff, Settings as BatchSettings
from pulpo.p3.flow import BoundedIngress, BackpressureError
from pulpo.p3.framing import (
    Frame, FrameDecoder, FrameError, HEADER, MAGIC, VERSION,
    MAX_PAYLOAD, decode_frame, encode_frame,
)
from pulpo.p3.tcp import TCPReceiver, TCPSettings, send_frames


class ParserSecurityTests(unittest.TestCase):
    def test_oversized_header_rejected_without_payload_allocation(self):
        decoder = FrameDecoder()
        for length in (MAX_PAYLOAD + 1, 2**32 - 1):
            with self.assertRaises(FrameError):
                decoder.feed(HEADER.pack(MAGIC, VERSION, 0, 1, 1, length, b'0' * 32))
            self.assertEqual(0, decoder.pending_bytes)

    def test_fragmented_maximum_frame_and_truncated_eof(self):
        raw = encode_frame(Frame(1, 1, b'x' * MAX_PAYLOAD))
        decoder = FrameDecoder()
        for p in range(0, len(raw) - 1, 4096):
            end = min(p + 4096, len(raw) - 1)
            decoder.feed(raw[p:end])
            self.assertLessEqual(decoder.pending_bytes, decoder.max_buffer)
        self.assertEqual(1, len(decoder.feed(raw[-1:])))
        decoder.feed(raw[:HEADER.size + 128])
        with self.assertRaises(FrameError):
            decoder.finish()
        self.assertEqual(0, decoder.pending_bytes)

    def test_bad_digest_releases_buffer(self):
        raw = encode_frame(Frame(1, 1, b'hello'))
        decoder = FrameDecoder()
        with self.assertRaises(FrameError):
            decoder.feed(raw[:-1] + b'x')
        self.assertEqual(0, decoder.pending_bytes)

    def test_amplified_small_frames_bounded_input_records_output_cost(self):
        # feed returns all completed frames in one list; measure this explicitly.
        raw = encode_frame(Frame(1, 1, b'')) * 10000
        tracemalloc.start()
        started = time.perf_counter()
        decoder = FrameDecoder()
        frames = decoder.feed(raw)
        current, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        print('P3_COALESCED ' + json.dumps({
            'input_bytes': len(raw), 'output_frames': len(frames),
            'traced_peak_bytes': peak,
            'wall_seconds': time.perf_counter() - started}))
        self.assertEqual(10000, len(frames))
        self.assertEqual(0, decoder.pending_bytes)

    def test_handoff_rejects_frame_count_and_byte_exhaustion(self):
        ingress = BoundedIngress(4, max_bytes=1024)
        for i in range(4):
            ingress.offer(Frame(1, i, b'x' * 256))
        for i in range(1000):
            with self.assertRaises(BackpressureError):
                ingress.offer(Frame(1, i, b'x'))
        self.assertEqual(1024, ingress.retained_bytes)
        self.assertEqual(4, len(ingress))
        while ingress.take_for_existing_router() is not None:
            pass
        self.assertEqual(0, ingress.retained_bytes)

    def test_decode_frame_round_trip_and_rejects_non_frame(self):
        frame = Frame(7, 42, b'payload')
        self.assertEqual(frame, decode_frame(encode_frame(frame)))
        with self.assertRaises(FrameError):
            encode_frame("not a frame")
        with self.assertRaises(FrameError):
            decode_frame(encode_frame(frame)[:-1] + b'x')
        with self.assertRaises(FrameError):
            Frame(1, 1, b'x' * (MAX_PAYLOAD + 1))

    def test_batching_fixed_holds_small_burst_until_max_wait(self):
        # Decision record docs/psat-batching-decision-2026-12-04.md:
        # a PSAT bundle is a burst of 1-6 frames, far below the default
        # batch_size of 16, so 'fixed' mode holds every bundle for the
        # full max_wait (20 ms) before releasing it. Pinned on the fake
        # clock: no wall-time flakiness.
        for n_frames in (1, 6):
            handoff = BatchHandoff(BatchSettings(mode='fixed'))
            for i in range(n_frames):
                handoff.offer(Frame(1, i, b'y' * 64), now_ns=0)
            self.assertIsNone(handoff.drain_if_due(
                now_ns=19_999_999, downstream_ready=True))
            batch = handoff.drain_if_due(
                now_ns=20_000_000, downstream_ready=True)
            self.assertEqual('max_wait', batch.reason)
            self.assertEqual(n_frames, len(batch.frames))
            self.assertEqual(0, handoff.close())

    def test_batching_idle_releases_burst_after_idle_gap(self):
        # Same decision record: 'idle' mode releases a burst only
        # idle_gap (2 ms) after its last frame arrives.
        handoff = BatchHandoff(BatchSettings(mode='idle'))
        for i in range(6):
            handoff.offer(Frame(1, i, b'y' * 64), now_ns=0)
        self.assertIsNone(handoff.drain_if_due(
            now_ns=1_999_999, downstream_ready=True))
        batch = handoff.drain_if_due(
            now_ns=2_000_000, downstream_ready=True)
        self.assertEqual('idle', batch.reason)
        self.assertEqual(6, len(batch.frames))
        self.assertEqual(0, handoff.close())

    def test_batching_default_budget_rejects_second_large_frame(self):
        # Decision record: BatchHandoff's default max_bytes (65536)
        # cannot hold one PSAT bundle whose container exceeds 64 KiB
        # (a 65536-byte body packs to an ~87523-byte container in two
        # frames); the second offer raises BackpressureError.
        handoff = BatchHandoff(BatchSettings())
        handoff.offer(Frame(1, 0, b'y' * 65536), now_ns=0)
        with self.assertRaises(BackpressureError):
            handoff.offer(Frame(1, 1, b'y' * 21987), now_ns=0)
        self.assertEqual(65536, handoff.snapshot()['retained_payload_bytes'])
        self.assertEqual(1, handoff.close())

    def test_batching_idle_and_size_drain(self):
        handoff = BatchHandoff(BatchSettings(
            mode='idle', batch_size=2, max_frames=4, max_bytes=1024,
            max_wait_ns=10_000_000, idle_gap_ns=1_000_000))
        handoff.offer(Frame(1, 0, b'a'), now_ns=0)
        self.assertIsNone(handoff.drain_if_due(now_ns=500_000, downstream_ready=True))
        batch = handoff.drain_if_due(now_ns=1_000_000, downstream_ready=True)
        self.assertEqual('idle', batch.reason)
        self.assertEqual(1, len(batch.frames))
        handoff.offer(Frame(1, 1, b'b'), now_ns=2_000_000)
        handoff.offer(Frame(1, 2, b'c'), now_ns=2_000_001)
        batch = handoff.drain_if_due(now_ns=2_000_002, downstream_ready=True)
        self.assertEqual('size', batch.reason)
        self.assertEqual(2, len(batch.frames))
        self.assertEqual(0, handoff.snapshot()['pending_frames'])
        self.assertEqual(0, handoff.close())


class LiveLoopbackSecurityTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.receiver = TCPReceiver(TCPSettings(
            host='127.0.0.1', port=0, max_connections=2, max_frames=4,
            max_bytes=1024, max_payload=256, frame_timeout=.2))
        await self.receiver.start()
        self.address = self.receiver.address
        self.writers = []

    async def connect(self):
        r, w = await asyncio.open_connection(*self.address)
        self.writers.append(w)
        return r, w

    async def asyncTearDown(self):
        for w in self.writers:
            w.close()
            try:
                await w.wait_closed()
            except (ConnectionError, OSError):
                pass
        await self.receiver.close()
        s = self.receiver.snapshot()
        print('P3_CLEANUP ' + json.dumps(s))
        self.assertEqual(0, s['active_connections'])
        self.assertEqual(0, s['pending_frames'])
        self.assertEqual(0, s['retained_payload_bytes'])
        self.assertFalse(self.receiver._server.is_serving())
        self.assertTrue(all(t.done() for t in self.receiver._tasks))

    async def test_oversized_tcp_header_closes_before_body(self):
        r, w = await self.connect()
        w.write(HEADER.pack(MAGIC, VERSION, 0, 1, 1, 2**32 - 1, b'0' * 32))
        await w.drain()
        self.assertEqual(b'', await asyncio.wait_for(r.read(), 1))
        self.assertEqual(1, self.receiver.snapshot()['invalid'])

    async def test_slow_partial_header_and_connection_limit(self):
        r1, w1 = await self.connect()
        r2, w2 = await self.connect()
        await asyncio.sleep(.02)
        r3, w3 = await self.connect()
        self.assertEqual(b'', await asyncio.wait_for(r3.read(), 1))
        w1.write(b'P')
        w2.write(b'P3')
        await w1.drain()
        await w2.drain()
        await asyncio.sleep(.3)
        s = self.receiver.snapshot()
        print('P3_SLOW ' + json.dumps(s))
        self.assertGreaterEqual(s['connections_rejected'], 1)
        self.assertEqual(2, s['timed_out'])
        self.assertEqual(0, s['active_connections'])

    async def test_flood_queue_exhaustion_closes_and_preserves_bounds(self):
        r, w = await self.connect()
        w.write(b''.join(encode_frame(Frame(1, i, b'x' * 256)) for i in range(20)))
        await w.drain()
        self.assertEqual(b'', await asyncio.wait_for(r.read(), 1))
        s = self.receiver.snapshot()
        print('P3_FLOOD ' + json.dumps(s))
        self.assertEqual(4, s['pending_frames'])
        self.assertEqual(1024, s['retained_payload_bytes'])
        self.assertEqual(1, s['capacity_rejected'])

    async def test_send_frames_round_trip(self):
        await send_frames(*self.address, [Frame(9, 0, b'hello-p3')], timeout=5.0)
        frame = await self.receiver.wait_for_frame(5.0)
        self.assertEqual(9, frame.stream_id)
        self.assertEqual(b'hello-p3', frame.payload)
        self.assertEqual(1, self.receiver.snapshot()['received'])


if __name__ == "__main__":
    unittest.main()
