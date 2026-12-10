"""Regression tests for the poisoned worker pool (2026-12-09).

DigestWorkerPool._digest used to return a dead worker to _available in
a finally, so a worker killed on timeout or crash was re-dispatched
forever and every parallel verify raised. The pool now closes and
replaces a failed worker instead, and GovernanceKernel.verify_audit
falls back to the authoritative serial report when the engine raises,
so a worker failure is never an unhandled exception up the governance
path and never a false verdict.
"""
import json
import unittest
from threading import Thread
from unittest.mock import patch

from pulpo import GovernanceKernel, Policy, SQLiteKernelState
from pulpo._audit_calculation import digest_body
from pulpo.audit_worker_pool import DigestWorkerPool


def audit_key(index):
    payload_json = json.dumps({"index": index}, sort_keys=True, separators=(",", ":"))
    return ("event", payload_json, "0" * 64, index + 1)


class FailingEngine:
    """Stand-in for an engine whose workers are dead: raises, never verdicts."""

    def __init__(self):
        self.calls = 0

    def verify_rows(self, rows):
        self.calls += 1
        raise RuntimeError("audit calculation worker failed")


class PoolRecoveryTests(unittest.TestCase):
    def test_workers_return_to_pool_after_success(self):
        # Regression test for the success-path leak: a worker must be
        # re-queued after a successful digest, or the pool drains after
        # `workers` calls and the next digest blocks forever in get().
        # Driven in a thread with a timeout so a regression fails
        # instead of hanging the suite.
        pool = DigestWorkerPool(2)
        self.addCleanup(pool.shutdown)
        keys = [audit_key(index) for index in range(4)]
        expected = [digest_body(key) for key in keys]
        results = []
        errors = []

        def run():
            try:
                for _ in range(6):
                    results.append(pool._digest(keys))
            except Exception as exc:  # pragma: no cover - failure path
                errors.append(exc)

        thread = Thread(target=run, daemon=True)
        thread.start()
        thread.join(timeout=10)
        self.assertFalse(thread.is_alive(), "pool drained: workers were not re-queued after success")
        self.assertEqual([], errors)
        self.assertEqual([expected] * 6, results)
        self.assertEqual(2, pool._available.qsize())

    def test_killed_worker_is_replaced_not_requeued(self):
        pool = DigestWorkerPool(2)
        self.addCleanup(pool.shutdown)
        keys = [audit_key(index) for index in range(4)]
        expected = [digest_body(key) for key in keys]
        dead = pool._workers[0]
        dead.process.kill()
        dead.process.wait()
        # The batch that draws the dead worker still raises — the
        # failure stays visible — but the pool heals underneath it.
        with self.assertRaises(RuntimeError):
            list(pool.digest_batches([keys]))
        self.assertNotIn(dead, pool._workers)
        self.assertEqual(2, len(pool._workers))
        self.assertTrue(all(worker.process.poll() is None for worker in pool._workers))
        # The next parallel verify completes with correct digests.
        self.assertEqual([expected], list(pool.digest_batches([keys])))

    def test_timeout_shaped_failure_heals_pool(self):
        # Simulates the timeout path (worker killed after a 30 s join)
        # without waiting 30 s: digest() raising is the exact shape a
        # real timeout takes through _digest.
        pool = DigestWorkerPool(2)
        self.addCleanup(pool.shutdown)
        keys = [audit_key(index) for index in range(4)]
        expected = [digest_body(key) for key in keys]
        worker = pool._workers[0]
        with patch.object(
            worker, "digest", side_effect=RuntimeError("audit calculation worker timed out")
        ):
            with self.assertRaises(RuntimeError):
                pool._digest(keys)
        self.assertNotIn(worker, pool._workers)
        self.assertEqual(2, len(pool._workers))
        self.assertTrue(all(w.process.poll() is None for w in pool._workers))
        self.assertEqual([expected], list(pool.digest_batches([keys])))


class KernelEngineFallbackTests(unittest.TestCase):
    def test_engine_failure_falls_back_to_serial_report(self):
        state = SQLiteKernelState(":memory:")
        self.addCleanup(state._connection.close)
        state.append("probe", {"v": 1}, 1)
        state.append("probe", {"v": 2}, 2)
        engine = FailingEngine()
        kernel = GovernanceKernel(
            Policy(frozenset({"read"}), 0), state=state, audit_verification_engine=engine
        )
        calls_after_boot = engine.calls
        # The engine is consulted and fails, but the verdict still
        # comes from the authoritative serial report: True, no raise.
        self.assertTrue(kernel.verify_audit())
        self.assertTrue(kernel.verify_audit())
        self.assertEqual(calls_after_boot + 2, engine.calls)

    def test_engine_failure_on_tampered_chain_still_fails_closed(self):
        state = SQLiteKernelState(":memory:")
        self.addCleanup(state._connection.close)
        state.append("probe", {"v": 1}, 1)
        state.append("probe", {"v": 2}, 2)
        engine = FailingEngine()
        kernel = GovernanceKernel(
            Policy(frozenset({"read"}), 0), state=state, audit_verification_engine=engine
        )
        self.assertTrue(kernel.verify_audit())
        # Tamper a non-tip record's stored hash: the audit-head check
        # still passes (tip untouched) but the serial report recomputes
        # the chain and refuses it.
        state._connection.execute(
            "UPDATE audit SET hash = ? WHERE sequence = (SELECT MIN(sequence) FROM audit)",
            ("f" * 64,),
        )
        state._connection.commit()
        self.assertFalse(kernel.verify_audit())


if __name__ == "__main__":
    unittest.main()
