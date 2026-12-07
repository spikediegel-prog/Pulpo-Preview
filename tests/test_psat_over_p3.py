"""PSAT over P3 — the envelope rides inside P3 frames.

``cryptography`` is an optional dependency (``pulpo[authority]``),
so this module follows the repo's established pattern
(``tests/test_authority_crypto.py``): it imports cleanly without
it and the tests skip, and CI runs them in the ``psat`` job in
``.github/workflows/ci.yml``, which installs ``.[authority]``.

What these tests prove, in order:

* the happy path works end to end over real TCP loopback and
  spends the kernel permit exactly once;
* a replay over P3 is refused and spends nothing twice;
* the two digests are separate: a bad P3 digest never reaches
  PSAT, and a bad PSAT seal inside a good P3 frame is refused
  by PSAT, not by P3;
* a dropped P3 bundle spends no permit, and retransmitting the
  same frames for the same envelope/permit then succeeds once;
* a failed bundle's leftover frames are drained, so the next
  fresh bundle still delivers (a stale bundle cannot poison
  the receiver);
* the default frame size fits a default receiver: a 100 KiB
  bundle packed with defaults chunks into frames a default
  receiver accepts;
* P3 backpressure never delivers anything to PSAT.
"""
import asyncio
import base64
import importlib.util
import tempfile
import unittest

CRYPTOGRAPHY_AVAILABLE = importlib.util.find_spec("cryptography") is not None

if CRYPTOGRAPHY_AVAILABLE:
    from pulpo.p3.framing import Frame, encode_frame
    from pulpo.p3.tcp import TCPReceiver, TCPSettings
    from pulpo.psat.drift import GovernedClock
    from pulpo.psat.fixture import (
        ARTIFACT_NAME, INTENT, KERNEL_INTENT, SCOPE, STATE,
        make_world, wrap_one,
    )
    from pulpo.psat.node import Refusal
    from pulpo.psat.p3_transport import (
        DEFAULT_MAX_PAYLOAD, P3TransportError, deliver_over_p3,
        pack_bundle, send_bundle, send_frames, unpack_frames,
    )


@unittest.skipUnless(CRYPTOGRAPHY_AVAILABLE, "install pulpo[authority]")
class PsatOverP3Tests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.world = make_world(tempfile.mkdtemp())
        self.receiver = TCPReceiver(TCPSettings(host='127.0.0.1', port=0))
        await self.receiver.start()
        self.address = self.receiver.address

    async def asyncTearDown(self):
        await self.receiver.close()

    def assert_refusal(self, check, fn, *args, **kwargs):
        with self.assertRaises(Refusal) as ctx:
            fn(*args, **kwargs)
        self.assertEqual(check, ctx.exception.check, str(ctx.exception))

    async def assert_refusal_async(self, check, coro):
        with self.assertRaises(Refusal) as ctx:
            await coro
        self.assertEqual(check, ctx.exception.check, str(ctx.exception))

    # -- packing ---------------------------------------------------------
    def test_pack_unpack_round_trip_delivers_and_executes_once(self):
        w = self.world
        bundle = wrap_one(w)
        frames = pack_bundle(bundle, stream_id=3, sequence_start=10)
        self.assertTrue(all(f.stream_id == 3 for f in frames))
        self.assertEqual(10, frames[0].sequence)
        fragments, envelope = unpack_frames(frames)
        self.assertEqual(bundle["fragments"], fragments)
        self.assertEqual(bundle["envelope"], envelope)
        out = w["dest"].deliver(fragments, envelope, close=True)
        executed = w["dest"].execute(
            bundle["envelope"]["routing"]["envelope_id"])
        self.assertEqual("RECEIPT", out["receipt"]["kind"])
        self.assertTrue(executed["result"]["executed"])
        self.assertTrue(w["kernel"].verify_audit())
        self.assertTrue(w["replay"].is_spent(bundle["permit"]["permit_id"]))
        self.assertTrue(w["dest"].evidence.verify())

    def test_unpack_rejects_noncontiguous_sequences(self):
        w = self.world
        bundle = wrap_one(w)
        frames = pack_bundle(bundle, stream_id=1, max_payload=256)
        self.assertGreater(len(frames), 2)
        del frames[1]
        with self.assertRaises(P3TransportError):
            unpack_frames(frames)

    def test_pack_rejects_bad_max_payload(self):
        w = self.world
        bundle = wrap_one(w)
        with self.assertRaises(P3TransportError):
            pack_bundle(bundle, stream_id=1, max_payload=0)
        with self.assertRaises(P3TransportError):
            pack_bundle(bundle, stream_id=1, max_payload=2**20 + 1)

    async def test_default_max_payload_fits_default_receiver(self):
        # Review §4b: the bridge used to default to 1 MiB frames
        # while a default receiver rejects anything over 64 KiB,
        # so a >64 KiB bundle failed at a default receiver even
        # though both sides used defaults. The default is now
        # 65_536, the same as TCPSettings' default.
        self.assertEqual(65_536, DEFAULT_MAX_PAYLOAD)
        self.assertEqual(TCPSettings().max_payload, DEFAULT_MAX_PAYLOAD)
        body = b"x" * 100_000
        bundle = {"envelope": {"routing": {"envelope_id": "env-large-1"}},
                  "body_bytes": body}
        frames = pack_bundle(bundle, stream_id=9)
        self.assertGreater(len(frames), 1)
        self.assertTrue(all(len(f.payload) <= 65_536 for f in frames))
        fragments, envelope = unpack_frames(frames)
        self.assertEqual(bundle["envelope"], envelope)
        self.assertEqual(body, b"".join(
            base64.b64decode(f["data_b64"]) for f in fragments))
        # And a default receiver accepts every one of them.
        await send_frames(*self.address, frames)
        await asyncio.sleep(0.2)
        snap = self.receiver.snapshot()
        self.assertEqual(len(frames), snap["received"])
        self.assertEqual(0, snap["invalid"])
        self.assertEqual(len(frames), snap["pending_frames"])

    # -- happy path over real TCP -----------------------------------------
    async def test_tcp_loopback_deliver_and_execute_spends_once(self):
        w = self.world
        bundle = wrap_one(w)
        await send_bundle(*self.address, bundle, stream_id=1)
        out = await deliver_over_p3(self.receiver, w["dest"])
        executed = w["dest"].execute(
            bundle["envelope"]["routing"]["envelope_id"])
        self.assertEqual("RECEIPT", out["receipt"]["kind"])
        self.assertTrue(executed["result"]["executed"])
        self.assertEqual(211, executed["result"]["artifact_bytes"])
        self.assertTrue(w["kernel"].verify_audit())
        token, _intent = w["policy"].kernel_permit(
            bundle["permit"]["permit_id"])
        self.assertFalse(w["kernel"].consume(token, KERNEL_INTENT))
        self.assertTrue(w["replay"].is_spent(bundle["permit"]["permit_id"]))

    # -- replay ------------------------------------------------------------
    async def test_replay_over_p3_refuses(self):
        w = self.world
        bundle = wrap_one(w)
        await send_bundle(*self.address, bundle, stream_id=1)
        await deliver_over_p3(self.receiver, w["dest"])
        w["dest"].execute(bundle["envelope"]["routing"]["envelope_id"])
        # Same envelope, same permit, retransmitted over P3.
        await send_bundle(*self.address, bundle, stream_id=1)
        await self.assert_refusal_async(
            "replay", deliver_over_p3(self.receiver, w["dest"]))
        token, _intent = w["policy"].kernel_permit(
            bundle["permit"]["permit_id"])
        self.assertFalse(w["kernel"].consume(token, KERNEL_INTENT))

    # -- the two digests are separate ---------------------------------------
    async def test_p3_digest_tamper_never_reaches_psat(self):
        w = self.world
        bundle = wrap_one(w)
        raw = encode_frame(pack_bundle(bundle, stream_id=1)[0])
        tampered = raw[:-1] + bytes([raw[-1] ^ 0xFF])
        _reader, writer = await asyncio.open_connection(*self.address)
        writer.write(tampered)
        await writer.drain()
        writer.close()
        await asyncio.sleep(0.2)
        snap = self.receiver.snapshot()
        self.assertEqual(1, snap['invalid'])
        self.assertEqual(0, snap['pending_frames'])
        # Nothing delivered, nothing spent.
        self.assertEqual([], w["dest"].receipts)
        self.assertFalse(
            w["replay"].is_spent(bundle["permit"]["permit_id"]))
        token, _intent = w["policy"].kernel_permit(
            bundle["permit"]["permit_id"])
        self.assertTrue(w["kernel"].consume(token, KERNEL_INTENT))

    async def test_psat_tamper_inside_valid_p3_frame_refuses_psat(self):
        w = self.world
        bundle = wrap_one(w)
        # Tamper the PSAT seal, then re-pack: the P3 digest is
        # recomputed correctly, so P3 accepts and PSAT must refuse.
        bundle["envelope"]["transit"]["hash"] = "0" * 64
        await send_bundle(*self.address, bundle, stream_id=1)
        await self.assert_refusal_async(
            "hash", deliver_over_p3(self.receiver, w["dest"]))
        self.assertEqual([], w["dest"].receipts)
        self.assertFalse(
            w["replay"].is_spent(bundle["permit"]["permit_id"]))

    # -- permit / expiry over P3 ----------------------------------------------
    async def test_expired_permit_over_p3_refuses_and_spends_nothing(self):
        w = self.world
        past = GovernedClock.wall_ns() - 61_000_000_000
        bundle = wrap_one(w, issued_at_ns=past, permit_ttl_ns=60_000_000_000)
        await send_bundle(*self.address, bundle, stream_id=1)
        await self.assert_refusal_async(
            "permit_expired", deliver_over_p3(self.receiver, w["dest"]))
        self.assertEqual([], w["dest"].receipts)
        self.assertFalse(
            w["replay"].is_spent(bundle["permit"]["permit_id"]))

    # -- drop, then retransmit --------------------------------------------------
    async def test_p3_drop_spends_nothing_then_retransmit_succeeds_once(self):
        w = self.world
        bundle = wrap_one(w)
        frames = pack_bundle(bundle, stream_id=5, max_payload=256)
        self.assertGreater(len(frames), 2)
        half = len(frames) // 2
        # Drop the second half: write only the first half, then close.
        _reader, writer = await asyncio.open_connection(*self.address)
        writer.write(b''.join(encode_frame(f) for f in frames[:half]))
        await writer.drain()
        writer.close()
        with self.assertRaises(P3TransportError):
            await deliver_over_p3(self.receiver, w["dest"], timeout=0.5)
        # Nothing was delivered and nothing was spent.
        self.assertEqual([], w["dest"].receipts)
        self.assertFalse(
            w["replay"].is_spent(bundle["permit"]["permit_id"]))
        self.assertEqual(0, self.receiver.snapshot()['pending_frames'])
        # Retransmit the same frames, same envelope, same permit.
        await send_bundle(*self.address, bundle, stream_id=5,
                          max_payload=256)
        out = await deliver_over_p3(self.receiver, w["dest"])
        executed = w["dest"].execute(
            bundle["envelope"]["routing"]["envelope_id"])
        self.assertEqual("RECEIPT", out["receipt"]["kind"])
        self.assertTrue(executed["result"]["executed"])
        token, _intent = w["policy"].kernel_permit(
            bundle["permit"]["permit_id"])
        self.assertFalse(w["kernel"].consume(token, KERNEL_INTENT))

    # -- stale frames must not poison the next delivery -------------------------
    async def test_failed_bundle_does_not_poison_next_delivery(self):
        # Review §4c: leftover frames of a failed bundle stayed
        # queued, and the next fresh valid bundle then failed as
        # "not contiguous on one stream". A failed deliver now
        # drains the handoff, so the next delivery succeeds.
        w = self.world
        bundle = wrap_one(w)
        frames = pack_bundle(bundle, stream_id=5, max_payload=256)
        self.assertGreater(len(frames), 2)
        poisoned = [frames[0]] + [
            Frame(6, f.sequence, f.payload) for f in frames[1:]]
        _reader, writer = await asyncio.open_connection(*self.address)
        writer.write(b"".join(encode_frame(f) for f in poisoned))
        await writer.drain()
        writer.close()
        await asyncio.sleep(0.3)
        self.assertEqual(len(frames),
                         self.receiver.snapshot()["pending_frames"])
        with self.assertRaises(P3TransportError):
            await deliver_over_p3(self.receiver, w["dest"], timeout=2.0)
        # Nothing delivered, nothing spent, handoff drained.
        self.assertEqual([], w["dest"].receipts)
        self.assertFalse(
            w["replay"].is_spent(bundle["permit"]["permit_id"]))
        self.assertEqual(0, self.receiver.snapshot()["pending_frames"])
        token, _intent = w["policy"].kernel_permit(
            bundle["permit"]["permit_id"])
        self.assertTrue(w["kernel"].consume(token, KERNEL_INTENT))
        # A fresh valid bundle now delivers and executes once.
        fresh = wrap_one(w)
        await send_bundle(*self.address, fresh, stream_id=5, max_payload=256)
        out = await deliver_over_p3(self.receiver, w["dest"])
        executed = w["dest"].execute(
            fresh["envelope"]["routing"]["envelope_id"])
        self.assertEqual("RECEIPT", out["receipt"]["kind"])
        self.assertTrue(executed["result"]["executed"])
        token, _intent = w["policy"].kernel_permit(
            fresh["permit"]["permit_id"])
        self.assertFalse(w["kernel"].consume(token, KERNEL_INTENT))

    # -- P3 backpressure never delivers -------------------------------------------
    async def test_p3_backpressure_never_delivers(self):
        w = self.world
        await self.receiver.close()
        self.receiver = TCPReceiver(TCPSettings(
            host='127.0.0.1', port=0, max_connections=2, max_frames=4,
            max_bytes=1024, max_payload=256, frame_timeout=5.0))
        await self.receiver.start()
        self.address = self.receiver.address
        bundle = wrap_one(w)
        _reader, writer = await asyncio.open_connection(*self.address)
        writer.write(b''.join(
            encode_frame(Frame(1, i, b'x' * 256)) for i in range(20)))
        await writer.drain()
        await asyncio.sleep(0.2)
        snap = self.receiver.snapshot()
        self.assertEqual(4, snap['pending_frames'])
        self.assertEqual(1024, snap['retained_payload_bytes'])
        self.assertEqual(1, snap['capacity_rejected'])
        # The flood never reached PSAT: no delivery, no spend.
        self.assertEqual([], w["dest"].receipts)
        self.assertFalse(
            w["replay"].is_spent(bundle["permit"]["permit_id"]))
        token, _intent = w["policy"].kernel_permit(
            bundle["permit"]["permit_id"])
        self.assertTrue(w["kernel"].consume(token, KERNEL_INTENT))
        # Close the flood connection: every other test in this file
        # closes its writer, and an unclosed StreamWriter is
        # collected at GC time as an unraisable exception, which
        # `-W error` turns into a failure (flaky by GC timing).
        writer.close()
        await writer.wait_closed()


if __name__ == "__main__":
    unittest.main()
