"""ValidationBuffer lifetime cap — the 4-envelope finding.

The latency run (docs/psat-latency-throughput-2026-12-04.md, section
4) found a destination accepted at most 4 distinct envelopes in its
lifetime: ``ValidationBuffer`` counted every record ever buffered
toward ``max_envelopes=4``, and ``DestinationNode.deliver`` never
released a completed record. The fix: the cap bounds *concurrent
unprocessed* envelopes only — ``accept`` counts live (incomplete,
untombstoned) records, and ``deliver`` releases a completed record
once the envelope is reassembled. Replay defence lives in the
replay store and the kernel spend, not in the buffer, so releasing
a completed record cannot let a replay execute.

``cryptography`` is an optional dependency (``pulpo[authority]``),
so this module follows the repo's established pattern
(``tests/test_authority_crypto.py``): it imports cleanly without
it and the tests skip, and CI runs them in the ``psat`` job.
"""
import importlib.util
import tempfile
import unittest

from pulpo.psat.buffer import BufferFullError, ValidationBuffer

CRYPTOGRAPHY_AVAILABLE = importlib.util.find_spec("cryptography") is not None

if CRYPTOGRAPHY_AVAILABLE:
    from pulpo.psat.envelope import fragment_envelope
    from pulpo.psat.fixture import deliver_and_execute, make_world, wrap_one
    from pulpo.psat.node import Refusal


@unittest.skipUnless(CRYPTOGRAPHY_AVAILABLE, "install pulpo[authority]")
class PsatBufferLifetimeTests(unittest.TestCase):
    def setUp(self):
        self.world = make_world(tempfile.mkdtemp())

    def assert_refusal(self, check, fn, *args, **kwargs):
        with self.assertRaises(Refusal) as ctx:
            fn(*args, **kwargs)
        self.assertEqual(check, ctx.exception.check, str(ctx.exception))

    def _synthetic_live_records(self, buffer, count=4):
        """Put ``count`` incomplete envelopes in flight: verified
        first fragments of distinct synthetic envelopes. Each
        synthetic body is 20 000 bytes, so 3 fragments of 8 KiB
        each; only the first is fed, leaving a live record."""
        ids = []
        for i in range(count):
            env_id = f"synthetic-in-flight-{i}"
            frags = fragment_envelope(b"y" * 20000, env_id)
            self.assertEqual(3, len(frags))
            buffer.accept(frags[0])
            ids.append((env_id, frags))
        self.assertEqual(count, buffer.live_envelopes)
        return ids

    # -- (a) more than 4 envelopes over one destination lifetime -----
    def test_more_than_four_envelopes_delivered_sequentially(self):
        dest = self.world["dest"]
        for n in range(6):
            bundle = wrap_one(self.world)
            out, executed = deliver_and_execute(self.world, bundle)
            self.assertEqual("RECEIPT", out["receipt"]["kind"])
            self.assertTrue(executed["result"]["executed"])
            # No completed record lingers after a delivery.
            self.assertEqual(0, len(dest.buffer.records), f"after delivery {n + 1}")
            self.assertEqual(0, dest.buffer.bytes_held)
        self.assertEqual(6, len(dest.receipts))

    # -- (b) the concurrent cap still holds, with a named refusal ----
    def test_concurrent_cap_still_refuses_fifth_unprocessed(self):
        dest = self.world["dest"]
        bundle = wrap_one(self.world)
        live = self._synthetic_live_records(dest.buffer, count=4)
        # The 5th distinct envelope is refused by name while 4
        # are still unprocessed — and the refusal evicts nothing.
        self.assert_refusal(
            "buffer_full", self.world["channel"].transfer, bundle, dest)
        self.assertEqual(4, dest.buffer.live_envelopes)
        # Recovery: finish + release one in-flight envelope, and
        # the refused delivery now succeeds.
        env_id, frags = live[0]
        for frag in frags[1:]:
            dest.buffer.accept(frag)
        self.assertTrue(dest.buffer.records[env_id].complete)
        self.assertTrue(dest.buffer.release(env_id))
        self.assertEqual(3, dest.buffer.live_envelopes)
        out, executed = deliver_and_execute(self.world, bundle)
        self.assertEqual("RECEIPT", out["receipt"]["kind"])
        self.assertTrue(executed["result"]["executed"])

    def test_buffer_cap_counts_live_not_lifetime(self):
        # Buffer level, no node: six envelopes reassembled in full
        # without a single release must never trip the cap, because
        # none of them is live (unprocessed) work anymore.
        buffer = ValidationBuffer()
        for i in range(6):
            frags = fragment_envelope(b"x" * 20000, f"env-{i}")
            for frag in frags:
                buffer.accept(frag)
        self.assertEqual(0, buffer.live_envelopes)
        self.assertEqual(6, len(buffer.records))
        # A 7th envelope is accepted too — completed records do
        # not count — and releasing all of them empties the store.
        buffer.accept(fragment_envelope(b"x" * 20000, "env-6")[0])
        self.assertEqual(1, buffer.live_envelopes)
        for i in range(6):
            self.assertTrue(buffer.release(f"env-{i}"))
        self.assertEqual(1, len(buffer.records))

    def test_buffer_full_error_at_buffer_level(self):
        buffer = ValidationBuffer()
        self._synthetic_live_records(buffer, count=4)
        with self.assertRaises(BufferFullError):
            buffer.accept(fragment_envelope(b"z" * 20000, "env-5")[0])
        # A fragment of an envelope already in flight is not new
        # work: it is accepted even while the buffer is full.
        buffer.accept(fragment_envelope(b"y" * 20000,
                                        "synthetic-in-flight-0")[1])

    # -- (c) replay of a spent envelope is still refused -------------
    def test_replay_of_spent_envelope_still_refused(self):
        dest = self.world["dest"]
        bundle = wrap_one(self.world)
        deliver_and_execute(self.world, bundle)
        self.assertTrue(dest.replay.is_spent(bundle["permit"]["permit_id"]))
        # Re-delivery re-buffers (the completed record was
        # released) and is refused by the replay store, not by
        # the buffer — and the refusal leaves no buffer state.
        self.assert_refusal(
            "replay", self.world["channel"].transfer, bundle, dest)
        self.assertEqual(0, len(dest.buffer.records))
        self.assertEqual(0, dest.buffer.bytes_held)
        # And it cannot execute twice either: the delivered
        # bundle is gone after the first execute.
        self.assert_refusal(
            "not_delivered", dest.execute,
            bundle["envelope"]["routing"]["envelope_id"])

    # -- (d) memory stays bounded over many deliveries ---------------
    def test_buffer_store_stays_bounded_over_many_deliveries(self):
        dest = self.world["dest"]
        buffer = dest.buffer
        for _ in range(12):
            bundle = wrap_one(self.world)
            deliver_and_execute(self.world, bundle)
            self.assertLessEqual(len(buffer.records), buffer.max_envelopes)
            self.assertEqual(0, buffer.live_envelopes)
            self.assertEqual(0, buffer.bytes_held)
            self.assertLessEqual(buffer.bytes_held, buffer.max_total_bytes)
        self.assertEqual(0, len(buffer.records))
        self.assertEqual(0, buffer.bytes_held)


if __name__ == "__main__":
    unittest.main()
