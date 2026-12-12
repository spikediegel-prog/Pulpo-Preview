"""Streaming verify regression tests (streaming-verify layer 1: engine path).

The streaming path must give exactly the materialized path's verdicts
while never holding the whole chain in memory:

* ``iter_audit_verification_rows`` yields the same rows, in the same
  order, as ``audit_verification_rows`` -- from one snapshot.
* ``AuditVerificationEngine.verify_rows`` consumes rows in chunks and
  verifies each chunk before reading the next; verdicts match the
  list path across synthetic, adversarial, tampered, truncated and
  non-canonical chains, including across chunk boundaries.
* The snapshot is real: a concurrent append committed by a second
  connection mid-iteration is invisible to the open stream, and the
  head assertion still passes against the snapshot's tip.
* A truncated or corrupted chain fails closed -- never True -- and an
  abandoned stream verifies nothing.
* The #222 LRU bypass still keys on whole-chain length, now via the
  stream's ``row_count``; the fingerprint mark is still recorded with
  the streamed count, so repeat verifies stay short-circuited.
"""
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from pulpo import GovernanceKernel, Policy, SQLiteKernelState
from pulpo.kernel import StateIntegrityError
from pulpo._audit_calculation import digest_body
from pulpo.audit_parallel import AuditVerificationEngine
from pulpo.state import _canonical

KERNEL_SECRET = b"test-only-streaming-verify-secret"
POLICY = Policy(frozenset(), 0)

ADVERSARIAL_PAYLOADS = [
    {},
    {"a": 1},
    {"z": 1, "a": 2, "m": {"y": 1, "b": 2}},
    {"s": "h\xc3\xa9llo w\xc3\xb6rld"},
    {"s": "emoji \U0001f389\U0001f525"},
    {"s": "lone surrogate \ud800 here"},
    {"s": "escapes \n\t\"\\ / \u0001"},
    {"n": 2 ** 63},
    {"n": 1.5},
    {"b": True},
    {"x": None},
    {"list": [1, "two", {"three": 3}, [4, 5], None, True]},
    {"deep": {"a": {"b": {"c": {"d": [1, 2, {"e": "f"}]}}}}},
    {"s": "a" * 5000},
]


def synthetic_payloads(count):
    return [
        {"index": i, "nested": {"b": i % 7, "a": "x" * (i % 13)}, "flag": i % 2 == 0}
        for i in range(count)
    ]


def build_rows(payloads, event="event", start_ts=1):
    """In-memory chain rows (event, payload_json, previous, ts, digest)."""
    rows = []
    previous = "0" * 64
    for index, payload in enumerate(payloads):
        payload_json = _canonical(payload).decode()
        digest = digest_body((event, payload_json, previous, start_ts + index))
        rows.append((event, payload_json, previous, start_ts + index, digest))
        previous = digest
    return rows


def make_state(directory, payloads, event="sample"):
    state = SQLiteKernelState(Path(directory) / "stream.sqlite3")
    for index, payload in enumerate(payloads):
        state.append(event, payload, 1000 + index)
    return state


class StreamingEquivalenceTests(unittest.TestCase):
    def assert_stream_matches_list(self, rows, **engine_kwargs):
        """One engine verdict via list, one via a one-shot generator."""
        with AuditVerificationEngine(workers=0, **engine_kwargs) as engine:
            self.assertEqual(
                engine.verify_rows(list(rows)),
                engine.verify_rows(iter(rows)),
            )

    def test_valid_chains_match_across_corpora(self):
        for payloads in (synthetic_payloads(5000), ADVERSARIAL_PAYLOADS):
            rows = build_rows(payloads)
            self.assert_stream_matches_list(rows, cache_size=0)
            self.assert_stream_matches_list(rows, cache_size=16)

    def test_tampered_chains_match(self):
        rows = build_rows(synthetic_payloads(100))
        tampered_payload = (rows[50][0], _canonical({"index": 999}).decode(), *rows[50][2:])
        tampered_link = (*rows[50][:2], "f" * 64, *rows[50][3:])
        tampered_hash = (*rows[50][:4], "0" * 64)
        for bad in (
            [rows[0], tampered_payload],
            [rows[0], tampered_link],
            [rows[0], tampered_hash],
            rows[:50] + [tampered_payload] + rows[51:],
        ):
            with AuditVerificationEngine(workers=0, cache_size=0) as engine:
                self.assertTrue(engine.verify_rows(rows))
                self.assertFalse(engine.verify_rows(list(bad)))
                self.assertFalse(engine.verify_rows(iter(bad)))

    def test_chunk_boundaries_carry_linkage(self):
        rows = build_rows(synthetic_payloads(7))
        for batch_size in (1, 2, 3):
            engine = AuditVerificationEngine(
                workers=0, cache_size=0, parallel_threshold=1, batch_size=batch_size
            )
            try:
                self.assertTrue(engine.verify_rows(rows), batch_size)
                # Tamper at a chunk boundary and in the last chunk.
                for index in (batch_size, len(rows) - 1):
                    bad = list(rows)
                    bad[index] = (bad[index][0], _canonical({"index": 999}).decode(), *bad[index][2:])
                    self.assertFalse(engine.verify_rows(bad), (batch_size, index))
            finally:
                engine.close()

    def test_non_canonical_row_fails_closed_via_generator(self):
        # Same contract as #222, through an unsized iterable: a row
        # whose stored JSON is valid and hash-consistent over its
        # canonical form, but not itself canonical, must fail.
        payload = {"b": 2, "a": 1}
        canonical_digest = digest_body(("event", _canonical(payload).decode(), "0" * 64, 1))
        for payload_json in ('{"b": 2, "a": 1}', '{"b":2,"a":1}', '{"a": 1, "b": 2}'):
            row = ("event", payload_json, "0" * 64, 1, canonical_digest)
            engine = AuditVerificationEngine(workers=0, cache_size=0)
            try:
                self.assertFalse(engine.verify_rows(iter([row])), payload_json)
            finally:
                engine.close()

    def test_unknown_length_iterable_disables_cache_verdict_neutral(self):
        # A generator carries no row_count and no len(): the cache
        # stays off, so nothing is cached -- and the verdict is still
        # the materialized path's verdict.
        rows = build_rows(synthetic_payloads(10))
        engine = AuditVerificationEngine(workers=0, cache_size=16)
        try:
            self.assertTrue(engine.verify_rows(iter(rows)))
            self.assertEqual(0, len(engine.cache))
            self.assertTrue(engine.verify_rows(rows))
            self.assertEqual(10, len(engine.cache))
        finally:
            engine.close()

    def test_pool_path_streams_in_chunks(self):
        rows = build_rows(synthetic_payloads(300))
        engine = AuditVerificationEngine(
            workers=2, cache_size=0, parallel_threshold=1, batch_size=32
        )
        try:
            engine.verify_rows(iter(rows))  # prime: first uncached pass is local
            self.assertTrue(engine.verify_rows(iter(rows)))
            self.assertTrue(engine.verify_rows(rows))
        finally:
            engine.close()

    def test_pool_dispatches_are_buffered_into_groups(self):
        # Regression (staging23 re-bench): dispatching per chunk handed
        # the pool a single batch at a time, so executor.map ran one
        # worker while the rest sat idle -- parallel verify measured
        # 3.9x slower than one grouped dispatch, and the Dec 10 record
        # broke the wrong way. Miss batches must be buffered across
        # chunks until there is a batch per worker, then sent in ONE
        # dispatch (submit_batches since the idle-aware pipeline; the
        # grouping invariant is unchanged).
        rows = build_rows(synthetic_payloads(300))
        engine = AuditVerificationEngine(
            workers=2, cache_size=0, parallel_threshold=1, batch_size=32
        )
        try:
            engine.verify_rows(iter(rows))  # prime: first uncached pass is local
            self.assertIsNone(engine._executor)
            pool = engine._executor_for_work()
            calls = []
            real_submit_batches = pool.submit_batches

            def recording(batches):
                calls.append(len(batches))
                return real_submit_batches(batches)

            pool.submit_batches = recording
            self.assertTrue(engine.verify_rows(iter(rows)))
            # 300 rows / 32 per batch = 10 miss batches, buffered two at
            # a time (a batch per worker): five dispatches, never one
            # batch alone.
            self.assertEqual([2, 2, 2, 2, 2], calls)
        finally:
            engine.close()

    def test_empty_chain(self):
        with AuditVerificationEngine(workers=0, cache_size=0) as engine:
            self.assertTrue(engine.verify_rows([]))
            self.assertTrue(engine.verify_rows(iter([])))


class CheckedRowStreamTests(unittest.TestCase):
    def test_stream_matches_materialized_rows(self):
        with tempfile.TemporaryDirectory() as directory:
            state = make_state(directory, synthetic_payloads(300))
            try:
                stream = state.iter_audit_verification_rows()
                self.assertFalse(isinstance(stream, list))
                self.assertEqual(300, stream.row_count)
                self.assertEqual(state.audit_verification_rows(), list(stream))
                self.assertEqual(300, stream.rows_yielded)
                # One-shot: exhausted, it yields nothing more.
                self.assertEqual([], list(stream))
            finally:
                state.close()

    def test_stream_is_empty_on_empty_chain(self):
        with tempfile.TemporaryDirectory() as directory:
            state = SQLiteKernelState(Path(directory) / "empty.sqlite3")
            try:
                stream = state.iter_audit_verification_rows()
                self.assertEqual(0, stream.row_count)
                self.assertEqual([], list(stream))
                engine = AuditVerificationEngine(workers=0, cache_size=0)
                try:
                    self.assertTrue(engine.verify_rows(state.iter_audit_verification_rows()))
                finally:
                    engine.close()
            finally:
                state.close()

    def test_partial_consumption_then_close_ends_transaction(self):
        with tempfile.TemporaryDirectory() as directory:
            state = make_state(directory, synthetic_payloads(50))
            try:
                stream = state.iter_audit_verification_rows()
                self.assertEqual(state.audit_verification_rows()[0], next(stream))
                self.assertTrue(state._connection.in_transaction)
                stream.close()
                self.assertFalse(state._connection.in_transaction)
                # Closed early, the stream yields nothing more: the
                # partial rows are not a verification of anything.
                self.assertEqual([], list(stream))
                # A fresh full verify still passes afterwards.
                engine = AuditVerificationEngine(workers=0, cache_size=0)
                try:
                    self.assertTrue(engine.verify_rows(state.iter_audit_verification_rows()))
                finally:
                    engine.close()
            finally:
                state.close()

    def test_concurrent_append_is_invisible_to_open_stream(self):
        """Snapshot proof: a second connection appends mid-iteration;
        the open stream yields exactly the original rows, and the
        head assertion still passes against the snapshot's tip."""
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "snap.sqlite3"
            state = SQLiteKernelState(path)
            for index, payload in enumerate(synthetic_payloads(50)):
                state.append("sample", payload, 1000 + index)
            original = state.audit_verification_rows()
            try:
                stream = state.iter_audit_verification_rows()
                self.assertEqual(50, stream.row_count)
                first_ten = [next(stream) for _ in range(10)]
                self.assertEqual(original[:10], first_ten)
                # Concurrent append through a second connection.
                writer = SQLiteKernelState(path)
                try:
                    for index in range(5):
                        writer.append("sample", {"index": 1000 + index}, 2000 + index)
                finally:
                    writer.close()
                rest = list(stream)
                self.assertEqual(original[10:], rest)
                self.assertEqual(50, stream.rows_yielded)
                # The append landed -- but only outside the snapshot.
                self.assertEqual(55, len(state.audit_verification_rows()))
                self.assertEqual(55, state.audit_count())
            finally:
                state.close()

    def test_head_mismatch_fails_at_stream_open(self):
        # Delete the tip row without touching audit_head: the head
        # assertion must fire before any row is trusted.
        with tempfile.TemporaryDirectory() as directory:
            state = make_state(directory, synthetic_payloads(10))
            try:
                with state._connection:
                    state._connection.execute("DELETE FROM audit WHERE sequence = 10")
                with self.assertRaises(ValueError):
                    state.iter_audit_verification_rows()
            finally:
                state.close()

    def test_mid_chain_deletion_fails_closed_via_stream(self):
        # Delete a middle row (head still matches the tip): the link
        # walk must fail, identically on the list and stream paths.
        with tempfile.TemporaryDirectory() as directory:
            state = make_state(directory, synthetic_payloads(10))
            try:
                with state._connection:
                    state._connection.execute("DELETE FROM audit WHERE sequence = 6")
                engine = AuditVerificationEngine(workers=0, cache_size=0)
                try:
                    self.assertFalse(engine.verify_rows(state.audit_verification_rows()))
                    self.assertFalse(engine.verify_rows(state.iter_audit_verification_rows()))
                finally:
                    engine.close()
            finally:
                state.close()

    def test_row_type_violation_raises_mid_stream(self):
        with tempfile.TemporaryDirectory() as directory:
            state = make_state(directory, synthetic_payloads(10))
            try:
                with state._connection:
                    state._connection.execute(
                        "UPDATE audit SET timestamp_ns = 1.5 WHERE sequence = 5"
                    )
                stream = state.iter_audit_verification_rows()
                with self.assertRaises(ValueError):
                    list(stream)
                self.assertFalse(state._connection.in_transaction)
            finally:
                state.close()

    def test_non_canonical_and_tampered_rows_fail_via_state_stream(self):
        with tempfile.TemporaryDirectory() as directory:
            state = make_state(
                directory,
                [{"b": 2, "a": 1}, {"index": 1}, {"index": 2}],
            )
            try:
                engine = AuditVerificationEngine(workers=0, cache_size=0)
                try:
                    self.assertTrue(engine.verify_rows(state.iter_audit_verification_rows()))
                finally:
                    engine.close()
                # Non-canonical spelling of row 0's payload: same
                # canonical digest, different stored bytes.
                with state._connection:
                    state._connection.execute(
                        "UPDATE audit SET payload_json = ? WHERE sequence = 1",
                        ('{"b":2,"a":1}',),
                    )
                engine = AuditVerificationEngine(workers=0, cache_size=0)
                try:
                    self.assertFalse(engine.verify_rows(state.iter_audit_verification_rows()))
                    self.assertFalse(engine.verify_rows(state.audit_verification_rows()))
                finally:
                    engine.close()
            finally:
                state.close()

    def test_cache_bypass_pins_hold_through_stream(self):
        # #222's pins, driven by the stream's row_count: a 100-row
        # chain over a 16-entry cache leaves it empty; a 10-row
        # chain fills it.
        with tempfile.TemporaryDirectory() as directory:
            state = make_state(directory, synthetic_payloads(100))
            try:
                engine = AuditVerificationEngine(workers=0, cache_size=16)
                try:
                    self.assertTrue(engine.verify_rows(state.iter_audit_verification_rows()))
                    self.assertEqual(0, len(engine.cache))
                finally:
                    engine.close()
            finally:
                state.close()
        with tempfile.TemporaryDirectory() as directory:
            state = make_state(directory, synthetic_payloads(10))
            try:
                engine = AuditVerificationEngine(workers=0, cache_size=16)
                try:
                    self.assertTrue(engine.verify_rows(state.iter_audit_verification_rows()))
                    self.assertEqual(10, len(engine.cache))
                finally:
                    engine.close()
            finally:
                state.close()


class KernelStreamingVerifyTests(unittest.TestCase):
    def test_kernel_engine_branch_streams_and_marks_fingerprint(self):
        with tempfile.TemporaryDirectory() as directory:
            state = make_state(directory, synthetic_payloads(100))
            try:
                engine = AuditVerificationEngine(workers=0, cache_size=0)
                kernel = GovernanceKernel(
                    POLICY, state=state, secret=KERNEL_SECRET, audit_verification_engine=engine
                )
                try:
                    self.assertTrue(kernel.verify_audit())
                    marked = state.verified_audit_snapshot()
                    self.assertIsNotNone(marked)
                    self.assertEqual(state.audit_verification_snapshot(), marked)
                    # Repeat verify still answers True from the mark.
                    self.assertTrue(kernel.verify_audit())
                    # An append invalidates the mark; the next verify
                    # re-proves the longer chain and marks it again.
                    state.append("sample", {"index": 1000}, 2000)
                    self.assertNotEqual(state.audit_verification_snapshot(), marked)
                    self.assertTrue(kernel.verify_audit())
                    self.assertEqual(
                        state.audit_verification_snapshot(),
                        state.verified_audit_snapshot(),
                    )
                finally:
                    engine.close()
            finally:
                state.close()

    def test_kernel_engine_branch_fails_closed_on_tamper(self):
        with tempfile.TemporaryDirectory() as directory:
            state = make_state(directory, synthetic_payloads(20))
            try:
                engine = AuditVerificationEngine(workers=0, cache_size=0)
                kernel = GovernanceKernel(
                    POLICY, state=state, secret=KERNEL_SECRET, audit_verification_engine=engine
                )
                try:
                    self.assertTrue(kernel.verify_audit())
                    with state._connection:
                        state._connection.execute(
                            "UPDATE audit SET payload_json = ? WHERE sequence = 4",
                            (_canonical({"index": 999}).decode(),),
                        )
                    self.assertFalse(kernel.verify_audit())
                    # A failed verify clears the mark: no stale True.
                    self.assertIsNone(state.verified_audit_snapshot())
                finally:
                    engine.close()
            finally:
                state.close()

    def test_kernel_engine_branch_head_mismatch_raises_as_before(self):
        # Pre-streaming, audit_verification_rows() raised ValueError
        # on a head mismatch before the engine was ever consulted;
        # the streaming reader raises the same way, at open.
        with tempfile.TemporaryDirectory() as directory:
            state = make_state(directory, synthetic_payloads(10))
            try:
                engine = AuditVerificationEngine(workers=0, cache_size=0)
                kernel = GovernanceKernel(
                    POLICY, state=state, secret=KERNEL_SECRET, audit_verification_engine=engine
                )
                try:
                    self.assertTrue(kernel.verify_audit())
                    with state._connection:
                        state._connection.execute("DELETE FROM audit WHERE sequence = 10")
                    with self.assertRaises(ValueError):
                        kernel.verify_audit()
                finally:
                    engine.close()
                # A no-engine kernel cannot even boot on the same
                # corruption: boot verification refuses the chain
                # (StateIntegrityError), never True.
                with self.assertRaises(StateIntegrityError):
                    GovernanceKernel(POLICY, state=state, secret=KERNEL_SECRET)
            finally:
                state.close()


if __name__ == "__main__":
    unittest.main()
