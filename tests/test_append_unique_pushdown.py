import json
import tempfile
import unittest
from pathlib import Path

from pulpo.state import InMemoryKernelState, SQLiteKernelState

NOW = 1_900_000_000_000_000_000


class AppendUniquePushdownTests(unittest.TestCase):
    """The SQLite json_extract pushdown answers exactly like the
    Python scan it replaces, on both backends.

    The pushdown is a filter only: SQL decides which rows reach
    Python, the Python predicate still decides what a match means.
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
            for label, state in self._backends(folder, "replay"):
                try:
                    for i in range(20):
                        state.append("reconciled", {"id": i, "result": i}, NOW)
                    before = state.audit
                    got = state.append_unique(
                        "reconciled", "id", 0, {"id": 0, "result": "replacement"}, NOW
                    )
                    results.append((got, state.audit == before))
                finally:
                    self._close(state)
        self.assertEqual(
            [({"id": 0, "result": 0}, True), ({"id": 0, "result": 0}, True)],
            results,
        )

    def test_duplicate_at_end_is_ambiguous(self):
        outcomes = []
        with tempfile.TemporaryDirectory() as folder:
            for label, state in self._backends(folder, "ambiguous"):
                try:
                    state.append("reconciled", {"id": 0}, NOW)
                    for i in range(1, 20):
                        state.append("reconciled", {"id": i}, NOW)
                    state.append("reconciled", {"id": 0, "conflict": True}, NOW)
                    with self.assertRaisesRegex(ValueError, "ambiguous"):
                        state.append_unique("reconciled", "id", 0, {"id": 0}, NOW)
                    outcomes.append(len(state.audit))
                finally:
                    self._close(state)
        self.assertEqual([21, 21], outcomes)

    def test_new_identity_appends_once(self):
        results = []
        with tempfile.TemporaryDirectory() as folder:
            for label, state in self._backends(folder, "new"):
                try:
                    state.append("other", {"id": 0}, NOW)
                    first = state.append_unique("reconciled", "id", 0, {"id": 0}, NOW)
                    second = state.append_unique("reconciled", "id", 0, {"id": 0}, NOW)
                    results.append((first, second, len(state.audit)))
                finally:
                    self._close(state)
        self.assertEqual(
            [(None, {"id": 0}, 2), (None, {"id": 0}, 2)],
            results,
        )

    def test_none_identity_matches_missing_field_on_both_backends(self):
        # SQL `= NULL` never matches, so a None identity must take
        # the Python scan, where a missing field reads as None.
        results = []
        with tempfile.TemporaryDirectory() as folder:
            for label, state in self._backends(folder, "none"):
                try:
                    state.append("reconciled", {"other": 1}, NOW)
                    got = state.append_unique("reconciled", "id", None, {"x": 1}, NOW)
                    results.append((got, len(state.audit)))
                finally:
                    self._close(state)
        self.assertEqual([({"other": 1}, 1), ({"other": 1}, 1)], results)

    def test_dict_identity_matches_by_equality_on_both_backends(self):
        # A dict identity cannot bind as a SQL parameter, so it must
        # take the Python scan, where dict == dict.
        results = []
        with tempfile.TemporaryDirectory() as folder:
            for label, state in self._backends(folder, "dict"):
                try:
                    state.append("reconciled", {"id": {"a": 1}}, NOW)
                    got = state.append_unique(
                        "reconciled", "id", {"a": 1}, {"id": {"a": 1}}, NOW
                    )
                    results.append((got, len(state.audit)))
                finally:
                    self._close(state)
        self.assertEqual(
            [({"id": {"a": 1}}, 1), ({"id": {"a": 1}}, 1)],
            results,
        )

    def test_dotted_field_is_a_literal_key_not_a_path(self):
        # "a.b" as a JSON path would mean a nested key; as a Python
        # lookup it is the literal key. The pushdown must not take
        # the path reading, so it falls back to the Python scan.
        results = []
        with tempfile.TemporaryDirectory() as folder:
            for label, state in self._backends(folder, "dotted"):
                try:
                    state.append("reconciled", {"a.b": 1, "a": {"b": 2}}, NOW)
                    got = state.append_unique(
                        "reconciled", "a.b", 1, {"a.b": 1}, NOW
                    )
                    results.append((got, len(state.audit)))
                finally:
                    self._close(state)
        self.assertEqual(
            [({"a.b": 1, "a": {"b": 2}}, 1), ({"a.b": 1, "a": {"b": 2}}, 1)],
            results,
        )

    def test_big_int_and_surrogate_identities_fall_back(self):
        # A >64-bit int raises OverflowError on bind (and
        # json_extract would answer with an imprecise REAL), and a
        # str with a lone surrogate raises UnicodeEncodeError on
        # bind. Both must fall back to the Python scan and answer
        # exactly, on both backends.
        big = 2**70
        weird = "a\ud800b"
        results = []
        with tempfile.TemporaryDirectory() as folder:
            for label, state in self._backends(folder, "edge"):
                try:
                    state.append("reconciled", {"id": big}, NOW)
                    state.append("reconciled", {"id": weird}, NOW + 1)
                    big_got = state.append_unique(
                        "reconciled", "id", big, {"id": big}, NOW
                    )
                    weird_got = state.append_unique(
                        "reconciled", "id", weird, {"id": weird}, NOW
                    )
                    results.append((big_got, weird_got, len(state.audit)))
                finally:
                    self._close(state)
        self.assertEqual(
            [
                ({"id": big}, {"id": weird}, 2),
                ({"id": big}, {"id": weird}, 2),
            ],
            results,
        )

    def test_bool_and_int_float_identities(self):
        # True == 1 in Python and in SQL, so a bool identity must
        # not share an event with an int 1 row: both backends would
        # (correctly) call that ambiguous. Keep them apart and check
        # each scalar kind answers on its own event.
        results = []
        with tempfile.TemporaryDirectory() as folder:
            for label, state in self._backends(folder, "scalar"):
                try:
                    state.append("bools", {"id": True}, NOW)
                    state.append("bools", {"id": False}, NOW + 1)
                    state.append("nums", {"id": 1}, NOW + 2)
                    state.append("nums", {"id": 1.5}, NOW + 3)
                    true_got = state.append_unique(
                        "bools", "id", True, {"id": True}, NOW
                    )
                    false_got = state.append_unique(
                        "bools", "id", False, {"id": False}, NOW
                    )
                    # int 1 stored, float 1.0 asked: Python 1 == 1.0
                    # and SQL 1 = 1.0 agree.
                    cross_got = state.append_unique(
                        "nums", "id", 1.0, {"id": 1.0}, NOW
                    )
                    float_got = state.append_unique(
                        "nums", "id", 1.5, {"id": 1.5}, NOW
                    )
                    results.append(
                        (true_got, false_got, cross_got, float_got, len(state.audit))
                    )
                finally:
                    self._close(state)
        self.assertEqual(
            [
                ({"id": True}, {"id": False}, {"id": 1}, {"id": 1.5}, 4),
                ({"id": True}, {"id": False}, {"id": 1}, {"id": 1.5}, 4),
            ],
            results,
        )


class SQLitePushdownTests(unittest.TestCase):
    """SQLite-only: the pushdown actually runs, and its fallbacks
    keep the old behavior when the fast path cannot express a call.
    """

    def setUp(self):
        self._directory = tempfile.TemporaryDirectory()
        self.addCleanup(self._directory.cleanup)
        self.path = Path(self._directory.name) / "state.sqlite3"
        self.state = SQLiteKernelState(self.path)
        self.addCleanup(self.state.close)

    def _traced(self):
        statements = []
        self.state._connection.set_trace_callback(statements.append)
        self.addCleanup(self.state._connection.set_trace_callback, None)
        return statements

    def test_pushdown_runs_for_scalar_identity(self):
        for i in range(20):
            self.state.append("reconciled", {"id": i, "result": i}, NOW)
        statements = self._traced()
        got = self.state.append_unique(
            "reconciled", "id", 0, {"id": 0, "result": "replacement"}, NOW
        )
        self.assertEqual({"id": 0, "result": 0}, got)
        select = [sql for sql in statements if sql.startswith("SELECT")]
        self.assertTrue(any("json_extract" in sql for sql in select), select)
        self.assertTrue(any("json_valid" in sql for sql in select), select)
        self.assertFalse(
            any(sql.startswith(("INSERT", "UPDATE", "DELETE")) for sql in statements)
        )

    def test_pushdown_skips_non_matching_payloads(self):
        # The replay issues one json_extract SELECT and answers from
        # it: non-matching rows never reach Python's json.loads.
        for i in range(20):
            self.state.append("reconciled", {"id": i}, NOW)
        statements = self._traced()
        got = self.state.append_unique("reconciled", "id", 0, {"id": 0}, NOW)
        self.assertEqual({"id": 0}, got)
        self.assertEqual(1, len([sql for sql in statements if "json_extract" in sql]))

    def test_malformed_later_row_still_raises_json_decode_error(self):
        self.state.append("reconciled", {"id": 0}, NOW)
        self.state.append("reconciled", {"id": 1}, NOW)
        with self.state._connection:
            self.state._connection.execute(
                "UPDATE audit SET payload_json = '{bad' WHERE sequence = 2"
            )
        with self.assertRaises(json.JSONDecodeError):
            self.state.append_unique("reconciled", "id", 0, {"id": 0}, NOW)
        self.assertFalse(self.state._connection.in_transaction)

    def test_malformed_non_matching_row_still_raises(self):
        # The malformed row does not match the identity, so a filter
        # that only returned matches would hide it. The CASE returns
        # it for Python to refuse, exactly as the old full scan did.
        self.state.append("reconciled", {"id": 0}, NOW)
        self.state.append("reconciled", {"id": 1}, NOW)
        self.state.append("reconciled", {"id": 2}, NOW)
        with self.state._connection:
            self.state._connection.execute(
                "UPDATE audit SET payload_json = '{bad' WHERE sequence = 3"
            )
        with self.assertRaises(json.JSONDecodeError):
            self.state.append_unique("reconciled", "id", 0, {"id": 0}, NOW)
        # The chain is deliberately corrupt now, so `audit` itself
        # cannot be read; count rows directly to prove nothing was
        # appended by the refused call.
        (count,) = self.state._connection.execute(
            "SELECT COUNT(*) FROM audit"
        ).fetchone()
        self.assertEqual(3, count)

    def test_no_json_valid_falls_back_to_python_scan(self):
        for i in range(5):
            self.state.append("reconciled", {"id": i}, NOW)
        self.state._json_valid_available = False
        statements = self._traced()
        got = self.state.append_unique("reconciled", "id", 0, {"id": 0}, NOW)
        self.assertEqual({"id": 0}, got)
        self.assertFalse(any("json_extract" in sql for sql in statements))

    def test_none_identity_falls_back_to_python_scan(self):
        self.state.append("reconciled", {"other": 1}, NOW)
        statements = self._traced()
        got = self.state.append_unique("reconciled", "id", None, {"x": 1}, NOW)
        self.assertEqual({"other": 1}, got)
        self.assertFalse(any("json_extract" in sql for sql in statements))


if __name__ == "__main__":
    unittest.main()
