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
import time
import unittest
from threading import Thread
from unittest.mock import patch

import pulpo.audit_worker_pool as pool_mod
from pulpo import GovernanceKernel, Policy, SQLiteKernelState
from pulpo._audit_calculation import digest_body
from pulpo.audit_parallel import AuditVerificationEngine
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


class ZeroWorkerExhaustionTests(unittest.TestCase):
    def _shrink_pool_to_zero(self, pool, keys):
        """Kill every worker while replacement spawning is forced to fail.

        Mirrors the failure-recovery exercise probe (2026-12-09): each
        killed worker is drawn by a batch, _replace_dead runs, the
        spawn fails, and the pool shrinks by one. The loop is bounded
        and re-checks the roster, so it reaches zero regardless of
        draw order. Asserts the shrink, so a change in draw order
        fails loudly instead of silently testing a live pool.
        """
        for _ in range(4):
            if not pool._workers:
                break
            dead = pool._workers[0]
            dead.process.kill()
            dead.process.wait()
            try:
                list(pool.digest_batches([keys]))
            except RuntimeError:
                pass
        self.assertEqual(0, len(pool._workers))
        self.assertEqual(0, pool._available.qsize())

    def test_empty_pool_digest_raises_instead_of_hanging(self):
        # Pool level. Driven in a thread with a timeout so a
        # regression (the old unbounded get()) fails instead of
        # hanging the suite.
        pool = DigestWorkerPool(2)
        self.addCleanup(pool.shutdown)
        keys = [audit_key(index) for index in range(4)]
        with patch.object(
            pool_mod, "_DigestWorker", side_effect=RuntimeError("spawn failed (injected)")
        ):
            self._shrink_pool_to_zero(pool, keys)
        errors = []
        results = []

        def run():
            try:
                results.append(pool._digest(keys))
            except Exception as exc:  # failure path is the assertion
                errors.append(exc)

        thread = Thread(target=run, daemon=True)
        thread.start()
        thread.join(timeout=10)
        self.assertFalse(thread.is_alive(), "empty pool: _digest hung waiting for a worker")
        self.assertEqual([], results)
        self.assertEqual(1, len(errors))
        self.assertIsInstance(errors[0], RuntimeError)
        self.assertIn("no workers remain", str(errors[0]))

    def test_zero_worker_pool_verify_falls_back_to_serial(self):
        # Kernel level: the regression the exercise demonstrated
        # live (2026-12-09) — verify_audit never returned on a
        # zero-worker pool because the fallback only fires on an
        # exception and the unbounded get() never raised. The pool
        # now raises when no worker exists, so the engine raises,
        # the kernel falls back to the authoritative serial report,
        # and the verdict comes back. Everything runs in the worker
        # thread because the SQLite connection belongs to the thread
        # that created the state; driven with a timeout so a
        # regression fails instead of hanging the suite. The engine
        # close at the end also asserts shutdown returns — it hung
        # on the same root cause (a blocked digest future) before
        # this fix, and needs no separate fix.
        results = {}
        errors = []

        def run():
            state = None
            engine = None
            try:
                state = SQLiteKernelState(":memory:")
                for i in range(10):
                    state.append("probe", {"v": i}, i)
                engine = AuditVerificationEngine(
                    workers=2, parallel_threshold=4, batch_size=4
                )
                kernel = GovernanceKernel(
                    Policy(frozenset({"read"}), 0),
                    state=state,
                    audit_verification_engine=engine,
                )
                self.assertTrue(kernel.verify_audit())  # prime: serial path
                pool = engine._executor_for_work()
                keys = [audit_key(index) for index in range(4)]
                with patch.object(
                    pool_mod,
                    "_DigestWorker",
                    side_effect=RuntimeError("spawn failed (injected)"),
                ):
                    self._shrink_pool_to_zero(pool, keys)
                for i in range(10, 20):
                    state.append("probe", {"v": i}, i)
                started = time.monotonic()
                results["verdict"] = kernel.verify_audit()
                results["verify_s"] = time.monotonic() - started
                started = time.monotonic()
                engine.close()
                engine = None
                results["shutdown_s"] = time.monotonic() - started
            except Exception as exc:  # failure path is the assertion
                errors.append(exc)
            finally:
                if state is not None:
                    state._connection.close()

        thread = Thread(target=run, daemon=True)
        thread.start()
        thread.join(timeout=10)
        self.assertFalse(thread.is_alive(), "zero-worker pool: verify_audit hung")
        self.assertEqual([], errors)
        self.assertTrue(results["verdict"])
        self.assertLess(results["verify_s"], 5)
        self.assertLess(results["shutdown_s"], 5)

    def test_busy_pool_waits_for_a_worker_instead_of_raising(self):
        # The design trap this fix must not fall into: the raise
        # condition is "no workers exist", not "no worker free right
        # now". Hold both workers busy with slow digests and assert
        # a third digest waits for one to come back — returning the
        # correct digests — instead of raising.
        pool = DigestWorkerPool(2)
        self.addCleanup(pool.shutdown)
        keys = [audit_key(index) for index in range(4)]
        expected = [digest_body(key) for key in keys]

        def slow(real):
            def wrapper(k):
                time.sleep(2)
                return real(k)

            return wrapper

        for worker in pool._workers:
            worker.digest = slow(worker.digest)
        results = {}
        errors = []

        def run_batches():
            try:
                results["batches"] = list(pool.digest_batches([keys, keys]))
            except Exception as exc:  # failure path is the assertion
                errors.append(exc)

        batch_thread = Thread(target=run_batches, daemon=True)
        batch_thread.start()
        time.sleep(0.5)  # let both workers be drawn by the batches
        started = time.monotonic()
        result = pool._digest(keys)  # must wait, not raise
        elapsed = time.monotonic() - started
        batch_thread.join(timeout=10)
        self.assertFalse(batch_thread.is_alive())
        self.assertEqual([], errors)
        self.assertEqual(expected, result)
        self.assertGreaterEqual(elapsed, 1.0)  # it waited for a worker
        self.assertEqual([expected, expected], results["batches"])

    def test_failed_replacement_spawn_logs_pool_shrink(self):
        # The shrink used to be silent: no log line anywhere in the
        # module, so the pool could bleed to zero with no signal.
        pool = DigestWorkerPool(2)
        self.addCleanup(pool.shutdown)
        keys = [audit_key(index) for index in range(4)]
        with self.assertLogs("pulpo.audit_worker_pool", level="WARNING") as logs:
            with patch.object(
                pool_mod, "_DigestWorker", side_effect=RuntimeError("spawn failed (injected)")
            ):
                dead = pool._workers[0]
                dead.process.kill()
                dead.process.wait()
                with self.assertRaises(RuntimeError):
                    list(pool.digest_batches([keys]))
        self.assertEqual(1, len(pool._workers))
        self.assertTrue(
            any("pool shrank to 1 worker" in message for message in logs.output),
            logs.output,
        )


if __name__ == "__main__":
    unittest.main()
