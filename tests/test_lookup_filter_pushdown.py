import json
import tempfile
import unittest
from pathlib import Path

from pulpo.state import InMemoryKernelState, SQLiteKernelState

NOW = 1_900_000_000_000_000_000


class LookupFilterPushdownTests(unittest.TestCase):
    """The SQLite json_extract pushdown answers exactly like the
    Python scan it replaces, on both backends.

    The pushdown is a filter only: SQL decides which rows reach
    Python, `_payload_matches_filters` still decides what a match
    means. Every scenario below runs on InMemory and SQLite and must
    agree. Ineligible filter entries -- None, dict/list, >64-bit int,
    lone-surrogate str, dotted field -- stay out of the SQL entirely
    and are checked in Python.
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

    @staticmethod
    def _seed(state, count=20):
        for i in range(count):
            state.append("target_locked", {"target_id": f"t{i % 5}", "version": i}, NOW)
            state.append("other", {"n": i}, NOW)

    def test_find_latest_returns_newest_match(self):
        results = []
        with tempfile.TemporaryDirectory() as folder:
            for _, state in self._backends(folder, "latest"):
                try:
                    self._seed(state)
                    got = state.find_latest_audit_payload(
                        ("target_locked",), {"target_id": "t2"}
                    )
                    results.append(None if got is None else got[1])
                finally:
                    self._close(state)
        self.assertEqual(
            [{"target_id": "t2", "version": 17}, {"target_id": "t2", "version": 17}],
            results,
        )

    def test_find_audit_payloads_returns_all_matches_in_order(self):
        results = []
        with tempfile.TemporaryDirectory() as folder:
            for _, state in self._backends(folder, "all"):
                try:
                    self._seed(state)
                    got = state.find_audit_payloads(
                        ("target_locked",), {"target_id": "t3"}
                    )
                    results.append([payload for _, payload in got])
                finally:
                    self._close(state)
        expected = [
            {"target_id": "t3", "version": i} for i in (3, 8, 13, 18)
        ]
        self.assertEqual([expected, expected], results)

    def test_two_filters_narrow_together(self):
        results = []
        with tempfile.TemporaryDirectory() as folder:
            for _, state in self._backends(folder, "two"):
                try:
                    self._seed(state)
                    got = state.find_latest_audit_payload(
                        ("target_locked",), {"target_id": "t1", "version": 11}
                    )
                    results.append(None if got is None else got[1])
                finally:
                    self._close(state)
        self.assertEqual(
            [{"target_id": "t1", "version": 11}, {"target_id": "t1", "version": 11}],
            results,
        )

    def test_no_match_returns_none_and_empty(self):
        results = []
        with tempfile.TemporaryDirectory() as folder:
            for _, state in self._backends(folder, "nomatch"):
                try:
                    self._seed(state)
                    results.append(
                        state.find_latest_audit_payload(
                            ("target_locked",), {"target_id": "missing"}
                        )
                    )
                    results.append(
                        state.find_audit_payloads(
                            ("target_locked",), {"target_id": "missing"}
                        )
                    )
                finally:
                    self._close(state)
        self.assertEqual([None, [], None, []], results)

    def test_none_filter_matches_missing_field(self):
        results = []
        with tempfile.TemporaryDirectory() as folder:
            for _, state in self._backends(folder, "none"):
                try:
                    state.append("target_locked", {"target_id": "a"}, NOW)
                    state.append("target_locked", {"target_id": "b", "note": None}, NOW)
                    state.append("target_locked", {"target_id": "c", "note": "x"}, NOW)
                    got = state.find_audit_payloads(
                        ("target_locked",), {"note": None}
                    )
                    results.append([payload["target_id"] for _, payload in got])
                finally:
                    self._close(state)
        self.assertEqual([["a", "b"], ["a", "b"]], results)

    def test_dict_and_list_filter_values_match_by_equality(self):
        results = []
        with tempfile.TemporaryDirectory() as folder:
            for _, state in self._backends(folder, "compound"):
                try:
                    state.append("target_locked", {"target_id": "a", "meta": {"x": 1}}, NOW)
                    state.append("target_locked", {"target_id": "b", "meta": [1, 2]}, NOW)
                    state.append("target_locked", {"target_id": "c", "meta": {"x": 2}}, NOW)
                    results.append(
                        [p["target_id"] for _, p in state.find_audit_payloads(
                            ("target_locked",), {"meta": {"x": 1}})]
                    )
                    results.append(
                        [p["target_id"] for _, p in state.find_audit_payloads(
                            ("target_locked",), {"meta": [1, 2]})]
                    )
                finally:
                    self._close(state)
        self.assertEqual([["a"], ["b"], ["a"], ["b"]], results)

    def test_partial_pushdown_mixes_eligible_and_ineligible_filters(self):
        # "target_id" pushes; the dict "meta" is checked in Python.
        results = []
        with tempfile.TemporaryDirectory() as folder:
            for _, state in self._backends(folder, "partial"):
                try:
                    state.append("target_locked", {"target_id": "a", "meta": {"x": 1}}, NOW)
                    state.append("target_locked", {"target_id": "a", "meta": {"x": 2}}, NOW)
                    state.append("target_locked", {"target_id": "b", "meta": {"x": 1}}, NOW)
                    got = state.find_latest_audit_payload(
                        ("target_locked",), {"target_id": "a", "meta": {"x": 1}}
                    )
                    results.append(None if got is None else got[1])
                finally:
                    self._close(state)
        expected = {"target_id": "a", "meta": {"x": 1}}
        self.assertEqual([expected, expected], results)

    def test_dotted_field_is_a_literal_key_not_a_json_path(self):
        results = []
        with tempfile.TemporaryDirectory() as folder:
            for _, state in self._backends(folder, "dotted"):
                try:
                    state.append("target_locked", {"a.b": 1, "a": {"b": 2}}, NOW)
                    state.append("target_locked", {"a.b": 2, "a": {"b": 1}}, NOW)
                    got = state.find_latest_audit_payload(
                        ("target_locked",), {"a.b": 1}
                    )
                    results.append(None if got is None else got[1])
                finally:
                    self._close(state)
        expected = {"a.b": 1, "a": {"b": 2}}
        self.assertEqual([expected, expected], results)

    def test_big_int_and_lone_surrogate_filters_fall_back(self):
        results = []
        with tempfile.TemporaryDirectory() as folder:
            for _, state in self._backends(folder, "edge"):
                try:
                    state.append("target_locked", {"n": 2**70}, NOW)
                    state.append("target_locked", {"s": "\ud800"}, NOW)
                    results.append(
                        state.find_latest_audit_payload(
                            ("target_locked",), {"n": 2**70}
                        )[1]
                    )
                    results.append(
                        state.find_latest_audit_payload(
                            ("target_locked",), {"s": "\ud800"}
                        )[1]
                    )
                finally:
                    self._close(state)
        self.assertEqual(
            [{"n": 2**70}, {"s": "\ud800"}, {"n": 2**70}, {"s": "\ud800"}],
            results,
        )

    def test_bool_int_and_float_cross_equality(self):
        results = []
        with tempfile.TemporaryDirectory() as folder:
            for _, state in self._backends(folder, "numeric"):
                try:
                    state.append("target_locked", {"flag": True, "n": 1}, NOW)
                    state.append("target_locked", {"flag": False, "n": 1.0}, NOW)
                    state.append("target_locked", {"flag": True, "n": 2}, NOW)
                    results.append(
                        [p for _, p in state.find_audit_payloads(
                            ("target_locked",), {"flag": 1})]
                    )
                    results.append(
                        [p for _, p in state.find_audit_payloads(
                            ("target_locked",), {"n": 1})]
                    )
                finally:
                    self._close(state)
        expected_flag = [{"flag": True, "n": 1}, {"flag": True, "n": 2}]
        expected_n = [{"flag": True, "n": 1}, {"flag": False, "n": 1.0}]
        self.assertEqual([expected_flag, expected_n, expected_flag, expected_n], results)

    def test_nan_filter_matches_nothing(self):
        results = []
        with tempfile.TemporaryDirectory() as folder:
            for _, state in self._backends(folder, "nan"):
                try:
                    state.append("target_locked", {"n": 1.5}, NOW)
                    results.append(
                        state.find_latest_audit_payload(
                            ("target_locked",), {"n": float("nan")}
                        )
                    )
                    results.append(
                        state.find_audit_payloads(
                            ("target_locked",), {"n": float("nan")}
                        )
                    )
                finally:
                    self._close(state)
        self.assertEqual([None, [], None, []], results)

    def test_multi_event_lookup(self):
        results = []
        with tempfile.TemporaryDirectory() as folder:
            for _, state in self._backends(folder, "multi"):
                try:
                    state.append("first", {"k": "a"}, NOW)
                    state.append("second", {"k": "a"}, NOW)
                    state.append("first", {"k": "b"}, NOW)
                    got = state.find_audit_payloads(("first", "second"), {"k": "a"})
                    results.append([(event, payload) for event, payload in got])
                finally:
                    self._close(state)
        expected = [("first", {"k": "a"}), ("second", {"k": "a"})]
        self.assertEqual([expected, expected], results)

    def test_find_audit_payload_single_key_uses_pushdown(self):
        results = []
        with tempfile.TemporaryDirectory() as folder:
            for _, state in self._backends(folder, "single"):
                try:
                    self._seed(state)
                    got = state.find_audit_payload(("target_locked",), "target_id", "t4")
                    results.append(None if got is None else got[1])
                finally:
                    self._close(state)
        self.assertEqual(
            [{"target_id": "t4", "version": 4}, {"target_id": "t4", "version": 4}],
            results,
        )


class LookupFilterPushdownSQLiteTests(unittest.TestCase):
    """SQLite-only: the pushdown actually runs, and malformed rows
    still refuse loudly exactly as the Python scan did."""

    def _state(self, folder):
        path = Path(folder) / "state.sqlite3"
        state = SQLiteKernelState(path)
        self.addCleanup(state.close)
        return state

    @staticmethod
    def _trace(state):
        seen = []
        state._connection.set_trace_callback(seen.append)
        return seen

    def test_pushdown_runs_for_all_three_lookups(self):
        with tempfile.TemporaryDirectory() as folder:
            state = self._state(folder)
            for i in range(20):
                state.append("target_locked", {"target_id": f"t{i}", "version": i}, NOW)
            seen = self._trace(state)
            state.find_latest_audit_payload(("target_locked",), {"target_id": "t3"})
            state.find_audit_payloads(("target_locked",), {"target_id": "t3"})
            state.find_audit_payload(("target_locked",), "target_id", "t3")
            state._connection.set_trace_callback(None)
            selects = [sql for sql in seen if sql.strip().upper().startswith("SELECT")]
            self.assertEqual(3, len(selects))
            for sql in selects:
                self.assertIn("json_extract", sql)
                self.assertIn("json_valid", sql)
            self.assertFalse(
                any("INSERT" in sql or "UPDATE" in sql or "DELETE" in sql for sql in seen)
            )

    def test_malformed_row_still_raises(self):
        with tempfile.TemporaryDirectory() as folder:
            state = self._state(folder)
            for i in range(5):
                state.append("target_locked", {"target_id": f"t{i}"}, NOW)
            state._connection.execute(
                "UPDATE audit SET payload_json = '{bad' WHERE sequence = 3"
            )
            state._connection.commit()
            with self.assertRaises(json.JSONDecodeError):
                state.find_latest_audit_payload(("target_locked",), {"target_id": "t1"})
            with self.assertRaises(json.JSONDecodeError):
                state.find_audit_payloads(("target_locked",), {"target_id": "t1"})
            # find_audit_payload returns at the first match, so a lookup
            # that matches before the malformed row never reaches it --
            # exactly as before. A lookup with no match parses every row
            # and still refuses it.
            self.assertEqual(
                {"target_id": "t1"},
                state.find_audit_payload(("target_locked",), "target_id", "t1")[1],
            )
            with self.assertRaises(json.JSONDecodeError):
                state.find_audit_payload(("target_locked",), "target_id", "missing")

    def test_malformed_non_matching_row_still_raises(self):
        # The malformed row's target_id does not match the filter, but
        # the CASE returns it and Python still refuses it: a tampered
        # chain fails closed rather than answering from it.
        with tempfile.TemporaryDirectory() as folder:
            state = self._state(folder)
            for i in range(5):
                state.append("target_locked", {"target_id": f"t{i}"}, NOW)
            state._connection.execute(
                "UPDATE audit SET payload_json = '{bad' WHERE sequence = 5"
            )
            state._connection.commit()
            with self.assertRaises(json.JSONDecodeError):
                state.find_latest_audit_payload(("target_locked",), {"target_id": "t0"})

    def test_malformed_row_older_than_match_does_not_block_latest(self):
        # find_latest streams newest-first and returns at the first
        # match: a malformed row older than the match is never parsed.
        with tempfile.TemporaryDirectory() as folder:
            state = self._state(folder)
            for i in range(5):
                state.append("target_locked", {"target_id": f"t{i}"}, NOW)
            state._connection.execute(
                "UPDATE audit SET payload_json = '{bad' WHERE sequence = 1"
            )
            state._connection.commit()
            got = state.find_latest_audit_payload(
                ("target_locked",), {"target_id": "t4"}
            )
            self.assertEqual({"target_id": "t4"}, got[1])
            # The ASC first-match lookup is blocked by the same row:
            # it parses oldest-first and reaches the malformed row
            # before the match, exactly as the old fetchall loop did.
            with self.assertRaises(json.JSONDecodeError):
                state.find_audit_payload(("target_locked",), "target_id", "t4")

    def test_no_json_valid_fallback_uses_python_scan(self):
        with tempfile.TemporaryDirectory() as folder:
            state = self._state(folder)
            for i in range(5):
                state.append("target_locked", {"target_id": f"t{i}"}, NOW)
            state._json_valid_available = False
            seen = self._trace(state)
            got = state.find_latest_audit_payload(("target_locked",), {"target_id": "t2"})
            state._connection.set_trace_callback(None)
            self.assertEqual({"target_id": "t2"}, got[1])
            selects = [sql for sql in seen if sql.strip().upper().startswith("SELECT")]
            self.assertEqual(1, len(selects))
            self.assertNotIn("json_extract", selects[0])


if __name__ == "__main__":
    unittest.main()
