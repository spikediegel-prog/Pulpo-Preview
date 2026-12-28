import sqlite3
import tempfile
import threading
import unittest
from contextlib import closing
from pathlib import Path

from pulpo.state import SQLiteKernelState

NOW = 1_900_000_000_000_000_000


class KernelSQLiteWalTests(unittest.TestCase):
    """The kernel SQLite store runs WAL with synchronous=FULL.

    The point of WAL is concurrency: a reader must no longer block
    a writer. Durability does not change -- synchronous=FULL is set
    on every open, so WAL + FULL keeps the same commit durability
    DELETE + FULL had.
    """

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "state.sqlite3"
        self.state = SQLiteKernelState(self.path)
        self.addCleanup(self.state.close)

    def _journal_mode(self, state=None):
        connection = (state or self.state)._connection
        return connection.execute("PRAGMA journal_mode").fetchone()[0]

    def test_file_backed_state_runs_wal_with_synchronous_full(self):
        self.assertEqual("wal", self._journal_mode())
        self.assertEqual(
            2, self.state._connection.execute("PRAGMA synchronous").fetchone()[0]
        )

    def test_reopened_state_stays_wal(self):
        for i in range(5):
            self.state.append("reconciled", {"id": i}, NOW)
        self.state.close()
        reopened = SQLiteKernelState(self.path)
        self.addCleanup(reopened.close)
        self.assertEqual("wal", self._journal_mode(reopened))
        self.assertEqual(5, len(reopened.audit))

    def test_concurrent_cold_opens_of_one_fresh_file_all_succeed(self):
        # Regression: journal_mode=WAL returns SQLITE_BUSY
        # immediately (busy_timeout does not apply) while a peer
        # holds its migration transaction, so simultaneous
        # cold-opens of one brand-new file intermittently failed
        # the whole open with "database is locked" (~5/150 rounds
        # at 8 threads before the bounded retry). Every opener
        # must succeed and land in WAL.
        for round_no in range(25):
            with tempfile.TemporaryDirectory() as folder:
                path = Path(folder) / "cold.sqlite3"
                start = threading.Barrier(8)
                errors = []

                def worker():
                    try:
                        start.wait(timeout=30)
                        state = SQLiteKernelState(path)
                        try:
                            mode = state._connection.execute(
                                "PRAGMA journal_mode"
                            ).fetchone()[0]
                            if mode != "wal":
                                errors.append(f"journal_mode={mode!r}")
                        finally:
                            state.close()
                    except Exception as exc:  # noqa: BLE001
                        errors.append(exc)

                threads = [threading.Thread(target=worker) for _ in range(8)]
                for thread in threads:
                    thread.start()
                for thread in threads:
                    thread.join(60)
                    self.assertFalse(thread.is_alive())
                self.assertEqual([], errors, f"round {round_no}")

    def test_memory_state_constructs_without_wal(self):
        # `:memory:` has no file to journal; the pragma answers
        # "memory" and construction must not fail on it.
        memory = SQLiteKernelState(":memory:")
        self.addCleanup(memory.close)
        self.assertEqual("memory", self._journal_mode(memory))
        memory.append("reconciled", {"id": 0}, NOW)
        self.assertEqual(1, len(memory.audit))

    def test_writer_proceeds_under_held_read_transaction(self):
        # The behavior WAL exists for: under DELETE this append
        # blocked the full busy timeout and then raised "locked".
        for i in range(5):
            self.state.append("reconciled", {"id": i}, NOW)
        with closing(sqlite3.connect(self.path, timeout=5.0)) as reader:
            reader.execute("BEGIN")
            reader.execute("SELECT COUNT(*) FROM audit").fetchone()
            self.state.append("reconciled", {"id": 5}, NOW)
            reader.rollback()
        self.assertEqual(6, len(self.state.audit))
        self.assertEqual({"id": 5}, self.state.audit[-1]["payload"])

    def test_second_writer_still_blocks(self):
        # WAL removes read/write blocking, not write/write
        # blocking: two writers still serialize on BEGIN IMMEDIATE.
        self.state._connection.execute("PRAGMA busy_timeout = 10")
        with closing(sqlite3.connect(self.path, timeout=5.0)) as writer:
            writer.execute("BEGIN IMMEDIATE")
            writer.execute("INSERT INTO approvals VALUES ('held', 'held')")
            with self.assertRaisesRegex(sqlite3.OperationalError, "locked"):
                self.state.append("reconciled", {"id": 0}, NOW)
            self.assertFalse(self.state._connection.in_transaction)
            writer.rollback()
        self.assertEqual([], self.state.audit)
        self.state.append("reconciled", {"id": 0}, NOW)
        self.assertEqual(1, len(self.state.audit))

    def test_concurrent_reader_and_writer_both_finish(self):
        for i in range(20):
            self.state.append("reconciled", {"id": i}, NOW)
        stop = threading.Event()
        errors = []

        def read_loop():
            try:
                with closing(sqlite3.connect(self.path, timeout=5.0)) as connection:
                    while not stop.is_set():
                        connection.execute("SELECT COUNT(*) FROM audit").fetchone()
            except Exception as exc:  # noqa: BLE001 - collected, asserted below
                errors.append(exc)

        reader_thread = threading.Thread(target=read_loop)
        reader_thread.start()
        try:
            for i in range(20, 40):
                self.state.append("reconciled", {"id": i}, NOW)
        finally:
            stop.set()
            reader_thread.join(10)
        self.assertFalse(reader_thread.is_alive())
        self.assertEqual([], errors)
        self.assertEqual(40, len(self.state.audit))

    def test_read_only_open_does_not_change_the_file(self):
        for i in range(5):
            self.state.append("reconciled", {"id": i}, NOW)
        self.state.close()
        before = self.path.read_bytes()
        readonly = SQLiteKernelState(self.path, migrate_schema=False)
        try:
            self.assertEqual("wal", self._journal_mode(readonly))
            self.assertEqual(5, len(readonly.audit))
        finally:
            readonly.close()
        self.assertEqual(before, self.path.read_bytes())


if __name__ == "__main__":
    unittest.main()
