"""Runtime verify_audit cache (SQLite) and its deliberate absence (InMemory).

A full verification records the chain fingerprint it covered in the
SQLite backend; a later verify_audit() whose fingerprint still matches
returns True without re-reading the chain. Appends through the backend
advance the fingerprint, so the cache stays warm across transitions.
Any other change -- a same-connection SQL write, another connection's
write, a deleted record, a rehashed record -- invalidates it and the
next call verifies the whole chain again.

InMemory has NO cache, by design: its audit property returns the live
list, so a direct in-process payload edit is a first-class tamper
vector the suite pins (test_kernel.py edits a payload in place and
expects refusal). No fingerprint can see such an edit without
re-reading the records, which is the full check -- so an in-memory
kernel verifies fully on every call, and the tests below pin that.

verify_audit_report() is never cached on either backend: it always
re-reads the chain.
"""

import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from pulpo import GovernanceKernel, Intent, Policy
from pulpo.kernel import StateIntegrityError
from pulpo.state import (
    AuditSigner,
    InMemoryKernelState,
    SQLiteKernelState,
    _audit_record,
)

KERNEL_SECRET = b"verify-audit-cache-test-only"
NOW = 3_000_000
POLICY = Policy(allowed_actions=frozenset({"wire.transfer"}), max_cost=1000)


def kernel_for(state):
    return GovernanceKernel(
        POLICY, secret=KERNEL_SECRET, clock=lambda: NOW, state=state
    )


def evaluate(kernel, index):
    decision = kernel.evaluate(
        Intent("agent-1", "wire.transfer", f"acct:{index}", 10 * index, "s1")
    )
    assert decision.outcome == "allow", decision
    return decision


def rehash_suffix_keep_signatures(records, start):
    """Recompute hashes from `start` onward, keeping stored signatures."""
    previous = records[start - 1]["hash"] if start else "0" * 64
    for record in records[start:]:
        record["previous_hash"] = previous
        record["hash"] = _audit_record(
            previous, record["event"], record["payload"], record["timestamp_ns"]
        )["hash"]
        previous = record["hash"]


def assert_full_path_not_taken(test, kernel):
    """verify_audit() must answer from the cache, not the full check."""
    with patch.object(
        GovernanceKernel, "verify_audit_report",
        side_effect=AssertionError("full verification path taken"),
    ):
        test.assertTrue(kernel.verify_audit())


def assert_full_path_taken(test, kernel):
    """verify_audit() must re-read the chain, not answer from a cache."""
    with patch.object(
        GovernanceKernel, "verify_audit_report",
        side_effect=AssertionError("full verification path not taken"),
    ):
        with test.assertRaises(AssertionError):
            kernel.verify_audit()


class InMemoryVerifyAuditTests(unittest.TestCase):
    """InMemory deliberately has no runtime cache: every verify_audit()
    re-reads the chain, because the live list is directly mutable."""

    def setUp(self):
        self.state = InMemoryKernelState()
        self.kernel = kernel_for(self.state)
        for index in (1, 2, 3):
            evaluate(self.kernel, index)

    def test_direct_payload_edit_is_detected(self):
        # The core tamper vector: a payload edited in place through
        # the live audit list, with no rehash. This is the case
        # test_kernel.py pins; no fingerprint could see it, so the
        # in-memory backend verifies fully on every call.
        self.assertTrue(self.kernel.verify_audit())
        self.kernel._state._audit[0]["payload"]["reason"] = "changed"
        self.assertFalse(self.kernel.verify_audit())

    def test_repeat_verify_always_rereads(self):
        self.assertTrue(self.kernel.verify_audit())
        assert_full_path_taken(self, self.kernel)

    def test_midchain_removal_invalidates(self):
        self.assertTrue(self.kernel.verify_audit())
        del self.state._audit[1]
        self.assertFalse(self.kernel.verify_audit())

    def test_tampered_and_rehashed_record_invalidates(self):
        # Unsigned chains cannot detect a recomputation: the hashes
        # recompute consistently. The detectable case is a signed
        # chain, where the kept signatures no longer match the new
        # hashes. (Test-only HMAC key; it keys nothing real.)
        state = InMemoryKernelState(
            audit_signer=AuditSigner(b"verify-audit-cache-test-hmac-only")
        )
        kernel = kernel_for(state)
        for index in (1, 2, 3):
            evaluate(kernel, index)
        self.assertTrue(kernel.verify_audit())
        state._audit[0]["payload"]["intent_hash"] = "f" * 64
        rehash_suffix_keep_signatures(state._audit, 0)
        self.assertFalse(kernel.verify_audit())

    def test_tail_truncation_still_verifies(self):
        # Honest boundary, pinned as in the signing tests: record
        # signing does not bind the chain's length -- for the
        # in-memory backend. SQLite differs: its trigger-maintained
        # audit_head binds the tip, so a truncated SQLite chain fails
        # closed (see the SQLite test below).
        self.assertTrue(self.kernel.verify_audit())
        del self.state._audit[-1]
        self.assertTrue(self.kernel.verify_audit())

    def test_report_always_reads_full_chain(self):
        # A direct in-process edit of a record payload, with no
        # rehash, is caught by the report because it re-reads and
        # re-hashes every record.
        self.assertTrue(self.kernel.verify_audit())
        self.state._audit[0]["payload"]["intent_hash"] = "f" * 64
        report = self.kernel.verify_audit_report()
        self.assertFalse(report["ok"])
        self.assertEqual("audit_hash_mismatch", report["reason"])

    def test_malformed_append_is_refused(self):
        self.assertTrue(self.kernel.verify_audit())
        self.state.append("decision", ["not", "a", "dict"], NOW)
        self.assertFalse(self.kernel.verify_audit())

    def test_failed_report_then_verify_still_refuses(self):
        # With no cache there is no mark to clear; the point pinned
        # here is the behavior a stale mark would break: after the
        # report proves the chain bad, verify_audit() still refuses.
        self.assertTrue(self.kernel.verify_audit())
        self.state._audit[0]["payload"]["intent_hash"] = "f" * 64
        report = self.kernel.verify_audit_report()
        self.assertFalse(report["ok"])
        self.assertFalse(self.kernel.verify_audit())

    def test_boot_reproves_tampered_signed_chain(self):
        # A signature-only edit is invisible to any fingerprint, so
        # a new kernel over the same state must re-prove the chain at
        # construction instead of trusting the earlier kernel.
        state = InMemoryKernelState(
            audit_signer=AuditSigner(b"verify-audit-cache-test-hmac-only")
        )
        kernel = kernel_for(state)
        evaluate(kernel, 1)
        self.assertTrue(kernel.verify_audit())
        state._audit[0]["signature"] = "0" * 64
        with self.assertRaises(StateIntegrityError):
            kernel_for(state)

    def test_gpu_verifier_is_consulted_on_every_call(self):
        # The GPU wiring contract is consultation on every call, so
        # no cache -- here or in SQLite -- ever applies to a
        # GPU-configured kernel.
        state = InMemoryKernelState()
        for index in range(3):
            state.append("probe", {"v": index}, 1_000_000 + index)
        verifier = _CountingGpuVerifier()
        kernel = GovernanceKernel(
            Policy(frozenset({"read"}), 0),
            state=state,
            secret=KERNEL_SECRET,
            gpu_audit_verifier=verifier,
        )
        verifier.calls = 0
        self.assertTrue(kernel.verify_audit())
        self.assertTrue(kernel.verify_audit())
        self.assertEqual(2, verifier.calls)


class _CountingGpuVerifier:
    """Test double: counts verify_records calls, always approves."""

    def __init__(self):
        self.calls = 0

    def available(self):
        return True

    def verify_records(self, records):
        self.calls += 1
        return True


class _CountingEngine:
    """Test double: counts verify_rows calls, always approves."""

    def __init__(self):
        self.calls = 0

    def verify_rows(self, rows):
        self.calls += 1
        return True


class SQLiteVerifyAuditCacheTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "state.sqlite3"
        self.state = SQLiteKernelState(self.path)
        self.addCleanup(self.state.close)
        for i in range(3):
            self.state.append("sample", {"i": i}, i)
        self.kernel = GovernanceKernel(
            Policy(frozenset(), 0), state=self.state, secret=KERNEL_SECRET
        )

    def test_repeat_verify_uses_cache(self):
        self.assertTrue(self.kernel.verify_audit())
        self.assertIsNotNone(self.state.verified_audit_snapshot())
        assert_full_path_not_taken(self, self.kernel)

    def test_append_advances_cache(self):
        self.assertTrue(self.kernel.verify_audit())
        self.state.append("sample", {"i": 3}, 3)
        assert_full_path_not_taken(self, self.kernel)

    def test_same_connection_sql_tamper_invalidates(self):
        self.assertTrue(self.kernel.verify_audit())
        original = self.state._connection.execute(
            "SELECT payload_json FROM audit WHERE sequence = 1"
        ).fetchone()[0]
        with self.state._connection:
            self.state._connection.execute(
                "UPDATE audit SET payload_json = '{}' WHERE sequence = 1"
            )
        self.assertFalse(self.kernel.verify_audit())
        with self.state._connection:
            self.state._connection.execute(
                "UPDATE audit SET payload_json = ? WHERE sequence = 1",
                (original,),
            )
        self.assertTrue(self.kernel.verify_audit())
        assert_full_path_not_taken(self, self.kernel)

    def test_external_connection_tamper_invalidates(self):
        self.assertTrue(self.kernel.verify_audit())
        other = sqlite3.connect(self.path)
        try:
            with other:
                other.execute(
                    "UPDATE audit SET payload_json = '{}' WHERE sequence = 1"
                )
        finally:
            other.close()
        self.assertFalse(self.kernel.verify_audit())

    def test_midchain_delete_invalidates(self):
        self.assertTrue(self.kernel.verify_audit())
        with self.state._connection:
            self.state._connection.execute("DELETE FROM audit WHERE sequence = 2")
        self.assertFalse(self.kernel.verify_audit())

    def test_tail_truncation_is_detected(self):
        # Unlike the in-memory backend, SQLite binds the tip: the
        # trigger-maintained audit_head still names the deleted
        # record, so the head check fails and the truncated chain
        # fails closed instead of verifying as a shorter valid chain.
        self.assertTrue(self.kernel.verify_audit())
        with self.state._connection:
            self.state._connection.execute(
                "DELETE FROM audit WHERE sequence = (SELECT MAX(sequence) FROM audit)"
            )
        self.assertFalse(self.kernel.verify_audit())

    def test_second_kernel_reverifies_at_construction_then_caches(self):
        # Construction re-proves the chain instead of inheriting the
        # first kernel's mark; once that boot check passes, the new
        # kernel's own repeated checks use the cache.
        self.assertTrue(self.kernel.verify_audit())
        other_kernel = GovernanceKernel(
            Policy(frozenset(), 0), state=self.state, secret=KERNEL_SECRET
        )
        self.assertTrue(other_kernel.verify_audit())
        assert_full_path_not_taken(self, other_kernel)

    def test_malformed_append_does_not_extend_cache(self):
        self.assertTrue(self.kernel.verify_audit())
        self.state.append("decision", ["not", "a", "dict"], 3)
        self.assertFalse(self.kernel.verify_audit())

    def test_reopen_starts_unmarked_then_caches(self):
        self.assertTrue(self.kernel.verify_audit())
        self.state.close()
        self.state = SQLiteKernelState(self.path)
        self.addCleanup(self.state.close)
        reopened = GovernanceKernel(
            Policy(frozenset(), 0), state=self.state, secret=KERNEL_SECRET
        )
        self.assertTrue(reopened.verify_audit())
        assert_full_path_not_taken(self, reopened)

    def test_engine_is_consulted_on_every_call(self):
        # Same wiring contract as the GPU verifier: an injected
        # audit verification engine is consulted on every call, so
        # the cache never applies to an engine-configured kernel.
        engine = _CountingEngine()
        kernel = GovernanceKernel(
            Policy(frozenset(), 0),
            state=self.state,
            secret=KERNEL_SECRET,
            audit_verification_engine=engine,
        )
        engine.calls = 0
        self.assertTrue(kernel.verify_audit())
        self.assertTrue(kernel.verify_audit())
        self.assertEqual(2, engine.calls)


if __name__ == "__main__":
    unittest.main()
