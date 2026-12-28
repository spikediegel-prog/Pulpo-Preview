import json
import tempfile
import threading
import unittest
from pathlib import Path

from pulpo.state import (
    InMemoryKernelState,
    SQLiteKernelState,
    _identity_index_expr,
    _identity_index_name,
)

NOW = 1_900_000_000_000_000_000
EVENT = "domain_outcome_memory"
FIELD = "reconciliation_transition_hash"
POLICY_EVENT = "policy_head_accepted"
POLICY_FIELD = "policy_version"


class AppendUniqueIndexTests(unittest.TestCase):
    """The payload-content expression index answers exactly like the
    pushdown scan it replaces, on both backends.

    The index is a seek, not a new meaning: the Python predicate
    still decides what a match means, the malformed probe still
    refuses a tampered chain before any match is returned, and any
    field or value the index cannot express falls back to the scan.
    Every scenario below runs on InMemory and SQLite and must agree.
    """

    def _backends(self, folder, stem):
        return [
            ("inmemory", InMemoryKernelState()),
            ("sqlite", SQLiteKernelState(Path(folder) / f"{stem}.sqlite3")),
        ]

    @staticmethod
    def _close(state):
        if isinstance(state, SQLiteKernelState):
            state.close()

    def test_replay_returns_existing_and_never_writes(self):
        results = []
        with tempfile.TemporaryDirectory() as folder:
            for _, state in self._backends(folder, "replay"):
                try:
                    for i in range(20):
                        state.append(EVENT, {FIELD: f"h{i}", "n": i}, NOW)
                    before = state.audit
                    got = state.append_unique(
                        EVENT, FIELD, "h0",
                        {FIELD: "h0", "n": "replacement"}, NOW,
                    )
                    results.append((got, state.audit == before))
                finally:
                    self._close(state)
        self.assertEqual(
            [({"reconciliation_transition_hash": "h0", "n": 0}, True),
             ({"reconciliation_transition_hash": "h0", "n": 0}, True)],
            results,
        )

    def test_policy_version_int_identity_uses_index(self):
        results = []
        with tempfile.TemporaryDirectory() as folder:
            for _, state in self._backends(folder, "policy"):
                try:
                    for i in range(20):
                        state.append(POLICY_EVENT, {POLICY_FIELD: i}, NOW)
                    got = state.append_unique(
                        POLICY_EVENT, POLICY_FIELD, 3,
                        {POLICY_FIELD: 3}, NOW,
                    )
                    results.append(got)
                finally:
                    self._close(state)
        self.assertEqual(
            [{POLICY_FIELD: 3}, {POLICY_FIELD: 3}], results
        )

    def test_duplicate_at_end_is_ambiguous(self):
        outcomes = []
        with tempfile.TemporaryDirectory() as folder:
            for _, state in self._backends(folder, "ambiguous"):
                try:
                    state.append(EVENT, {FIELD: "h0"}, NOW)
                    for i in range(1, 20):
                        state.append(EVENT, {FIELD: f"h{i}"}, NOW)
                    state.append(EVENT, {FIELD: "h0", "conflict": True}, NOW)
                    with self.assertRaisesRegex(ValueError, "ambiguous"):
                        state.append_unique(EVENT, FIELD, "h0", {FIELD: "h0"}, NOW)
                    outcomes.append("ambiguous")
                finally:
                    self._close(state)
        self.assertEqual(["ambiguous", "ambiguous"], outcomes)

    def test_new_identity_appends_once(self):
        results = []
        with tempfile.TemporaryDirectory() as folder:
            for _, state in self._backends(folder, "new"):
                try:
                    for i in range(20):
                        state.append(EVENT, {FIELD: f"h{i}"}, NOW)
                    got = state.append_unique(
                        EVENT, FIELD, "h20", {FIELD: "h20"}, NOW
                    )
                    results.append((got, len(state.audit)))
                finally:
                    self._close(state)
        self.assertEqual([(None, 21), (None, 21)], results)

    def test_none_identity_falls_back_and_matches_missing_field(self):
        results = []
        with tempfile.TemporaryDirectory() as folder:
            for _, state in self._backends(folder, "none"):
                try:
                    state.append(EVENT, {"n": 1}, NOW)
                    state.append(EVENT, {FIELD: "x", "n": 2}, NOW)
                    got = state.append_unique(EVENT, FIELD, None, {FIELD: None}, NOW)
                    results.append(None if got is None else got["n"])
                finally:
                    self._close(state)
        self.assertEqual([1, 1], results)

    def test_dict_identity_falls_back_and_matches_by_equality(self):
        results = []
        with tempfile.TemporaryDirectory() as folder:
            for _, state in self._backends(folder, "dict"):
                try:
                    state.append(EVENT, {FIELD: {"x": 1}}, NOW)
                    got = state.append_unique(
                        EVENT, FIELD, {"x": 1}, {FIELD: {"x": 1}}, NOW
                    )
                    results.append(got)
                finally:
                    self._close(state)
        self.assertEqual(
            [{FIELD: {"x": 1}}, {FIELD: {"x": 1}}], results
        )

    def test_big_int_identity_falls_back(self):
        results = []
        with tempfile.TemporaryDirectory() as folder:
            for _, state in self._backends(folder, "bigint"):
                try:
                    state.append(EVENT, {FIELD: 2**70}, NOW)
                    got = state.append_unique(
                        EVENT, FIELD, 2**70, {FIELD: 2**70}, NOW
                    )
                    results.append(got)
                finally:
                    self._close(state)
        self.assertEqual(
            [{FIELD: 2**70}, {FIELD: 2**70}], results
        )

    def test_field_missing_rows_do_not_match(self):
        results = []
        with tempfile.TemporaryDirectory() as folder:
            for _, state in self._backends(folder, "missing"):
                try:
                    for i in range(10):
                        state.append(EVENT, {"n": i}, NOW)
                    got = state.append_unique(
                        EVENT, FIELD, "h0", {FIELD: "h0"}, NOW
                    )
                    results.append((got, len(state.audit)))
                finally:
                    self._close(state)
        self.assertEqual([(None, 11), (None, 11)], results)

    def test_inf_identity_matches_via_the_probe(self):
        # A payload holding JSON Infinity is malformed to SQLite
        # (json_valid rejects it) but parses in Python. The match
        # query cannot see it -- its indexed value is NULL -- so the
        # probe must collect the match, or a duplicate would be
        # appended. Both backends must replay, not append.
        results = []
        with tempfile.TemporaryDirectory() as folder:
            for _, state in self._backends(folder, "inf"):
                try:
                    state.append(EVENT, {FIELD: float("inf")}, NOW)
                    got = state.append_unique(
                        EVENT, FIELD, float("inf"), {FIELD: float("inf")}, NOW
                    )
                    results.append((got, len(state.audit)))
                finally:
                    self._close(state)
        self.assertEqual(
            [({FIELD: float("inf")}, 1), ({FIELD: float("inf")}, 1)], results
        )

    def test_concurrent_same_identity_appends_succeed_exactly_once(self):
        # Each thread opens its own state on the same path: a SQLite
        # connection belongs to the thread that created it. The
        # indexed guard runs inside the same BEGIN IMMEDIATE
        # transaction as the scan did, so the loser still sees the
        # winner's row and replays instead of appending.
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "concurrent.sqlite3"
            barrier = threading.Barrier(4)
            results, errors = [], []

            def worker():
                # Construction inside the try: a cold-open failure
                # must be recorded as itself, not masked as the
                # other threads' BrokenBarrierError.
                state = None
                try:
                    state = SQLiteKernelState(path)
                    # Generous: state construction above can stall for
                    # seconds on a loaded CI runner; the race being
                    # tested starts at the barrier, not before it.
                    barrier.wait(timeout=30)
                    results.append(
                        state.append_unique(
                            EVENT, FIELD, "race", {FIELD: "race"}, NOW
                        )
                    )
                except Exception as exc:  # noqa: BLE001
                    errors.append(exc)
                finally:
                    if state is not None:
                        state.close()

            threads = [threading.Thread(target=worker) for _ in range(4)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(60)
                self.assertFalse(thread.is_alive())
            self.assertEqual([], errors)
            self.assertEqual(1, results.count(None))
            self.assertEqual(3, results.count({FIELD: "race"}))
            check = SQLiteKernelState(path)
            self.addCleanup(check.close)
            self.assertEqual(1, len(check.audit))


class AppendUniqueIndexSQLiteTests(unittest.TestCase):
    """SQLite-only: the indexes exist, are used, and the malformed
    probe refuses a tampered chain exactly as the scan did."""

    def _state(self, folder, **kwargs):
        path = Path(folder) / "state.sqlite3"
        state = SQLiteKernelState(path, **kwargs)
        self.addCleanup(state.close)
        return state

    def test_indexes_created_by_default(self):
        with tempfile.TemporaryDirectory() as folder:
            state = self._state(folder)
            indexes = {
                row[0]
                for row in state._connection.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'index'"
                )
            }
            self.assertIn("audit_event_sequence", indexes)
            self.assertIn(_identity_index_name(FIELD), indexes)
            self.assertIn(_identity_index_name(POLICY_FIELD), indexes)
            self.assertEqual({FIELD, POLICY_FIELD}, state._identity_indexes)

    def test_existing_unindexed_database_gains_indexes_on_reopen(self):
        with tempfile.TemporaryDirectory() as folder:
            state = self._state(folder, index_audit_events=False)
            state.append(EVENT, {FIELD: "h0"}, NOW)
            state.close()
            reopened = self._state(folder)
            indexes = {
                row[0]
                for row in reopened._connection.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'index'"
                )
            }
            self.assertIn(_identity_index_name(FIELD), indexes)
            self.assertIn(_identity_index_name(POLICY_FIELD), indexes)
            self.assertEqual(
                {FIELD: "h0"},
                reopened.append_unique(EVENT, FIELD, "h0", {FIELD: "h0"}, NOW),
            )

    def test_read_only_open_does_not_create_the_indexes(self):
        with tempfile.TemporaryDirectory() as folder:
            state = self._state(folder, index_audit_events=False)
            state.append(EVENT, {FIELD: "h0"}, NOW)
            state.close()
            readonly = SQLiteKernelState(
                Path(folder) / "state.sqlite3", migrate_schema=False
            )
            self.addCleanup(readonly.close)
            indexes = {
                row[0]
                for row in readonly._connection.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'index'"
                )
            }
            self.assertNotIn(_identity_index_name(FIELD), indexes)
            self.assertNotIn(_identity_index_name(POLICY_FIELD), indexes)

    def test_index_is_used_for_match_and_probe(self):
        with tempfile.TemporaryDirectory() as folder:
            state = self._state(folder)
            for i in range(20):
                state.append(EVENT, {FIELD: f"h{i}"}, NOW)
            expr = _identity_index_expr(FIELD)
            match_plan = state._connection.execute(
                "EXPLAIN QUERY PLAN SELECT payload_json FROM audit "
                f"WHERE event = ? AND ({expr}) = ? ORDER BY sequence",
                (EVENT, "h3"),
            ).fetchall()
            self.assertTrue(
                any(_identity_index_name(FIELD) in row[3] for row in match_plan),
                match_plan,
            )
            probe_plan = state._connection.execute(
                "EXPLAIN QUERY PLAN SELECT payload_json FROM audit "
                f"WHERE event = ? AND ({expr}) IS NULL ORDER BY sequence",
                (EVENT,),
            ).fetchall()
            self.assertTrue(
                any(_identity_index_name(FIELD) in row[3] for row in probe_plan),
                probe_plan,
            )

    def test_replay_issues_index_seeks_and_no_write(self):
        with tempfile.TemporaryDirectory() as folder:
            state = self._state(folder)
            for i in range(20):
                state.append(EVENT, {FIELD: f"h{i}"}, NOW)
            seen = []
            state._connection.set_trace_callback(seen.append)
            got = state.append_unique(EVENT, FIELD, "h3", {FIELD: "h3"}, NOW)
            state._connection.set_trace_callback(None)
            self.assertEqual({FIELD: "h3"}, got)
            selects = [sql for sql in seen if sql.strip().upper().startswith("SELECT")]
            self.assertEqual(2, len(selects))
            for sql in selects:
                self.assertIn("CASE WHEN json_valid(payload_json)", sql)
                self.assertIn(f"$.{FIELD}", sql)
            self.assertFalse(
                any("INSERT" in sql or "UPDATE" in sql or "DELETE" in sql for sql in seen)
            )

    def test_malformed_row_still_raises(self):
        with tempfile.TemporaryDirectory() as folder:
            state = self._state(folder)
            for i in range(5):
                state.append(EVENT, {FIELD: f"h{i}"}, NOW)
            state._connection.execute(
                "UPDATE audit SET payload_json = '{bad' WHERE sequence = 3"
            )
            state._connection.commit()
            with self.assertRaises(json.JSONDecodeError):
                state.append_unique(EVENT, FIELD, "h1", {FIELD: "h1"}, NOW)
            with self.assertRaises(json.JSONDecodeError):
                state.append_unique(EVENT, FIELD, "new", {FIELD: "new"}, NOW)

    def test_malformed_row_older_than_match_still_raises(self):
        # The probe runs before the match query, so a malformed row
        # raises even when a match exists -- the scan's no-early-exit
        # rule, preserved.
        with tempfile.TemporaryDirectory() as folder:
            state = self._state(folder)
            for i in range(5):
                state.append(EVENT, {FIELD: f"h{i}"}, NOW)
            state._connection.execute(
                "UPDATE audit SET payload_json = '{bad' WHERE sequence = 1"
            )
            state._connection.commit()
            with self.assertRaises(json.JSONDecodeError):
                state.append_unique(EVENT, FIELD, "h4", {FIELD: "h4"}, NOW)

    def test_unindexed_database_falls_back_to_pushdown_scan(self):
        with tempfile.TemporaryDirectory() as folder:
            state = self._state(folder, index_audit_events=False)
            self.assertEqual(set(), state._identity_indexes)
            for i in range(5):
                state.append(EVENT, {FIELD: f"h{i}"}, NOW)
            self.assertEqual(
                {FIELD: "h1"},
                state.append_unique(EVENT, FIELD, "h1", {FIELD: "h1"}, NOW),
            )
            state._connection.execute(
                "UPDATE audit SET payload_json = '{bad' WHERE sequence = 3"
            )
            state._connection.commit()
            with self.assertRaises(json.JSONDecodeError):
                state.append_unique(EVENT, FIELD, "h1", {FIELD: "h1"}, NOW)


if __name__ == "__main__":
    unittest.main()
