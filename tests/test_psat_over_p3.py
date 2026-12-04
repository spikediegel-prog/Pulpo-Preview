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
* P3 backpressure never delivers anything to PSAT.
"""
import asyncio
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
        P3TransportError, deliver_over_p3, pack_bundle, send_bundle,
        unpack_frames,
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


if __name__ == "__main__":
    unittest.main()
