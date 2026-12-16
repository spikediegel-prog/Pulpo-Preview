"""Opportunistic group commit: semantics pinned per docs/GROUP_COMMIT.md."""

import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest

from pulpo.group_commit import (GroupCommitter, GroupCommitRefusal,
                                GroupCommitUnknown)
from pulpo.state import SQLiteKernelState


class GroupCommitTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "state.db")
        SQLiteKernelState(self.path).close()  # migrate/create
        self.committers = []

    def tearDown(self):
        for c in self.committers:
            c.close()
        self.tmp.cleanup()

    def make(self, **kw):
        c = GroupCommitter(self.path, **kw)
        self.committers.append(c)
        return c

    def audit(self):
        state = SQLiteKernelState(self.path)
        try:
            return state.audit
        finally:
            state.close()

    def test_idle_single_append_batch_of_one(self):
        c = self.make()
        ack = c.submit("evidence.note", {"n": 1}, "k1")
        self.assertEqual(ack.status, "appended")
        self.assertEqual(ack.batch_size, 1)
        self.assertEqual(ack.sequence, 1)
        self.assertEqual(len(self.audit()), 1)
        self.assertEqual(c.reading()["commits"], 1)

    def test_concurrent_appends_coalesce_one_commit(self):
        gate = threading.Event()
        calls = []

        def hook(phase):
            if phase == "before_commit":
                calls.append(1)
                gate.wait(5)  # hold first commit; queue forms behind it

        c = self.make(commit_hook=hook)
        results, errors = {}, {}

        def submit(i):
            try:
                results[i] = c.submit("evidence.note", {"n": i}, f"k{i}")
            except BaseException as exc:  # noqa: BLE001
                errors[i] = exc

        first = threading.Thread(target=submit, args=(0,))
        first.start()
        deadline = time.time() + 5
        while not calls and time.time() < deadline:
            time.sleep(0.005)
        rest = [threading.Thread(target=submit, args=(i,))
                for i in range(1, 17)]
        for t in rest:
            t.start()
        time.sleep(0.2)  # let all 16 queue behind the held commit
        gate.set()
        first.join(10)
        for t in rest:
            t.join(10)
        self.assertEqual(errors, {})
        self.assertEqual(len(results), 17)
        reading = c.reading()
        # 17 requests, at most 2 commits (held first + coalesced rest).
        self.assertLessEqual(reading["commits"], 2)
        self.assertGreater(reading["coalescing_requests_per_fsync"], 4)
        seqs = sorted(a.sequence for a in results.values())
        self.assertEqual(seqs, list(range(1, 18)))
        self.assertEqual(len(self.audit()), 17)

    def test_dedupe_retry_returns_original_no_double_append(self):
        c = self.make()
        first = c.submit("evidence.note", {"n": 1}, "k1")
        again = c.submit("evidence.note", {"n": 1}, "k1")
        self.assertEqual(again.status, "duplicate")
        self.assertEqual(again.sequence, first.sequence)
        self.assertEqual(again.hash, first.hash)
        self.assertEqual(len(self.audit()), 1)
        outcome = c.reconcile("k1")
        self.assertEqual(outcome["sequence"], first.sequence)
        self.assertIsNone(c.reconcile("never-seen"))

    def test_dedupe_key_payload_mismatch_refuses(self):
        c = self.make()
        c.submit("evidence.note", {"n": 1}, "k1")
        ack = c.submit("evidence.note", {"n": 2}, "k1")
        self.assertEqual(ack.status, "refused")
        self.assertEqual(ack.reason, "dedupe_key_payload_mismatch")
        self.assertEqual(len(self.audit()), 1)

    def test_timeout_unknown_then_reconcile(self):
        gate = threading.Event()
        c = self.make(commit_hook=lambda phase: gate.wait(5)
                      if phase == "before_commit" else None)
        with self.assertRaises(GroupCommitUnknown):
            c.submit("evidence.note", {"n": 1}, "k1", timeout=0.1)
        gate.set()
        c.flush(timeout=5)
        outcome = c.reconcile("k1")
        self.assertIsNotNone(outcome)  # it did commit; retry is duplicate
        again = c.submit("evidence.note", {"n": 1}, "k1")
        self.assertEqual(again.status, "duplicate")
        self.assertEqual(len(self.audit()), 1)

    def test_authority_and_ineligible_events_refused_pre_enqueue(self):
        c = self.make()
        for event in ("decision", "permit_consumed", "directive_revoked",
                      "policy_advanced", "random.event"):
            with self.assertRaises(GroupCommitRefusal):
                c.submit(event, {}, "kx")
        with self.assertRaises(GroupCommitRefusal):
            c.submit("evidence.note", {"bad": object()}, "ky")
        with self.assertRaises(GroupCommitRefusal):
            c.submit("evidence.note", {}, "bad key!")
        self.assertEqual(len(self.audit()), 0)
        self.assertEqual(c.reading()["commits"], 0)

    def test_queue_full_stated_refusal_never_silent_drop(self):
        gate = threading.Event()
        entered = threading.Event()
        def hook(phase):
            if phase == "before_commit":
                entered.set()
                gate.wait(5)
        c = self.make(max_queue=2, commit_hook=hook)
        threads = [threading.Thread(
            target=lambda i=i: c.submit("evidence.note", {"n": i}, f"k{i}"),
            daemon=True) for i in range(3)]
        threads[0].start()
        self.assertTrue(entered.wait(5))  # first taken, commit held
        for t in threads[1:]:
            t.start()
        time.sleep(0.3)  # both queued: queue at cap
        with self.assertRaises(GroupCommitRefusal) as ctx:
            c.submit("evidence.note", {"n": 99}, "k99", timeout=1)
        self.assertIn("queue_full", str(ctx.exception))
        gate.set()
        for t in threads:
            t.join(10)
        self.assertEqual(len(self.audit()), 3)

    def test_barrier_never_overtaken(self):
        gate = threading.Event()
        c = self.make(commit_hook=lambda phase: gate.wait(5)
                      if phase == "before_commit" else None)
        order = []
        t = threading.Thread(
            target=lambda: order.append(
                c.submit("evidence.note", {"n": 1}, "k1").sequence),
            daemon=True)
        t.start()
        time.sleep(0.2)

        def barrier_fn(state):
            # Runs after queued append committed: chain already has it.
            order.append(("barrier_sees", state.audit_count()))
            return "done"

        bt = threading.Thread(
            target=lambda: order.append(c.barrier(barrier_fn)), daemon=True)
        bt.start()
        time.sleep(0.2)
        gate.set()
        t.join(10)
        bt.join(10)
        self.assertIn(("barrier_sees", 1), order)
        self.assertEqual(order[-1], "done")

    def test_chain_verifies_after_batches_and_nonbulk_unchanged(self):
        c = self.make()
        for i in range(10):
            c.submit("bulk.ingest", {"n": i}, f"b{i}")
        c.close()
        self.committers.remove(c)
        state = SQLiteKernelState(self.path)
        try:
            state.append("evidence.direct", {"n": 99}, time.time_ns())
            records = state.audit
            previous = "0" * 64
            for record in records:
                self.assertEqual(record["previous_hash"], previous)
                previous = record["hash"]
            self.assertEqual(len(records), 11)
        finally:
            state.close()

    def test_crash_mid_batch_no_partial_and_reconcile(self):
        # Child submits a batch whose commit hook kills the process
        # before commit; parent verifies wholly-absent + reconcile.
        child = (
            "import os, threading\n"
            "from pulpo.group_commit import GroupCommitter\n"
            f"c = GroupCommitter({self.path!r}, "
            "commit_hook=lambda phase: os._exit(137) "
            "if phase == 'before_commit' else None)\n"
            "threads = [threading.Thread(target=lambda i=i: "
            "c.submit('evidence.note', {'n': i}, f'ck{i}'), daemon=True) "
            "for i in range(8)]\n"
            "[t.start() for t in threads]\n"
            "[t.join() for t in threads]\n"
        )
        proc = subprocess.run([sys.executable, "-c", child],
                              capture_output=True, timeout=60)
        self.assertEqual(proc.returncode, 137)
        self.assertEqual(len(self.audit()), 0)
        c = self.make()
        self.assertIsNone(c.reconcile("ck0"))  # provably never committed
        ack = c.submit("evidence.note", {"n": 0}, "ck0")  # same-key retry
        self.assertEqual(ack.status, "appended")
        self.assertEqual(len(self.audit()), 1)

    def test_batch_cap_and_fairness_fifo(self):
        gate = threading.Event()
        c = self.make(max_batch=4,
                      commit_hook=lambda phase: gate.wait(5)
                      if phase == "before_commit" else None)
        results = {}
        threads = [threading.Thread(
            target=lambda i=i: results.__setitem__(
                i, c.submit("evidence.note", {"n": i}, f"f{i}")),
            daemon=True) for i in range(9)]
        threads[0].start()
        time.sleep(0.2)
        for t in threads[1:]:
            t.start()
        time.sleep(0.3)
        gate.set()
        for t in threads:
            t.join(10)
        self.assertLessEqual(c.reading()["max_batch_size"], 4)
        self.assertEqual(len(self.audit()), 9)


if __name__ == "__main__":
    unittest.main()
