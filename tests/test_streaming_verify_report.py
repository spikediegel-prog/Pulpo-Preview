"""Streaming verify regression tests (streaming-verify layer 2: report path).

The authoritative signing-aware report (`verify_audit_report`, the
boot path) used to materialize the whole chain as dicts via
`self.audit` -- one json.loads per payload plus a second SELECT for
signatures -- before walking it. It now streams records from
`SQLiteKernelState.iter_audit_records()`, the same checked snapshot
as layer 1's row stream, with the signature read in the same SELECT.

These tests pin the report's verdicts and reason codes through the
streamed path: unsigned, HMAC-signed, legacy-prefix, and mixed-era
chains; missing / invalid signatures; tampered payload, broken link,
malformed JSON, and head mismatch (all fail closed with the same
reason the materialized path gave); the dict stream matching
`state.audit` exactly; the snapshot holding against a concurrent
append; and the `self.audit` fallback for backends without the new
reader (InMemory).
"""
import tempfile
import unittest
from pathlib import Path

from pulpo import GovernanceKernel, Policy, SQLiteKernelState
from pulpo.kernel import StateIntegrityError
from pulpo.state import (
    AuditSigner,
    CompositeAuditSigner,
    Ed25519AuditSigner,
    InMemoryKernelState,
    _canonical,
)

KERNEL_SECRET = b"test-only-streaming-verify-secret"
POLICY = Policy(frozenset(), 0)
HMAC_SECRET = b"test-only-hmac-signer-secret"
ED_SEED = bytes.fromhex("11" * 32)


def make_state(directory, payloads, *, signer=None, legacy_records=0, name="report.sqlite3"):
    state = SQLiteKernelState(
        Path(directory) / name, audit_signer=signer, legacy_audit_records=legacy_records
    )
    for index, payload in enumerate(payloads):
        state.append("sample", payload, 1000 + index)
    return state


def payloads(count):
    return [{"index": i} for i in range(count)]


class IterAuditRecordsTests(unittest.TestCase):
    def test_stream_matches_audit_property_unsigned(self):
        with tempfile.TemporaryDirectory() as directory:
            state = make_state(directory, payloads(50))
            try:
                stream = state.iter_audit_records()
                streamed = list(stream)
                self.assertEqual(state.audit, streamed)
                # One-shot: the exhausted stream yields nothing more
                # (a fresh iter_audit_records() call opens a new stream).
                self.assertEqual([], list(stream))
            finally:
                state.close()

    def test_stream_matches_audit_property_signed(self):
        with tempfile.TemporaryDirectory() as directory:
            state = make_state(directory, payloads(10), signer=AuditSigner(HMAC_SECRET))
            try:
                streamed = list(state.iter_audit_records())
                materialized = state.audit
                self.assertEqual(materialized, streamed)
                self.assertTrue(all("signature" in r for r in streamed))
            finally:
                state.close()

    def test_concurrent_append_is_invisible_to_open_record_stream(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "snap.sqlite3"
            state = SQLiteKernelState(path)
            for index, payload in enumerate(payloads(20)):
                state.append("sample", payload, 1000 + index)
            original = state.audit
            try:
                stream = state.iter_audit_records()
                first_two = [next(stream) for _ in range(2)]
                self.assertEqual(original[:2], first_two)
                writer = SQLiteKernelState(path)
                try:
                    writer.append("sample", {"index": 1000}, 2000)
                finally:
                    writer.close()
                self.assertEqual(original[2:], list(stream))
                self.assertEqual(21, len(state.audit))
            finally:
                state.close()


class StreamingReportTests(unittest.TestCase):
    def test_unsigned_chain_report(self):
        with tempfile.TemporaryDirectory() as directory:
            state = make_state(directory, payloads(10))
            try:
                kernel = GovernanceKernel(POLICY, state=state, secret=KERNEL_SECRET)
                report = kernel.verify_audit_report()
                self.assertEqual(
                    {"ok": True, "reason": None, "total_records": 10,
                     "signed_records": 0, "unsigned_records": 10,
                     "legacy_records": 0, "signing_enabled": False,
                     "failed_record": None},
                    report,
                )
                self.assertTrue(kernel.verify_audit())
            finally:
                state.close()

    def test_hmac_signed_chain_report(self):
        with tempfile.TemporaryDirectory() as directory:
            state = make_state(directory, payloads(5), signer=AuditSigner(HMAC_SECRET))
            try:
                kernel = GovernanceKernel(POLICY, state=state, secret=KERNEL_SECRET)
                report = kernel.verify_audit_report()
                self.assertTrue(report["ok"])
                self.assertEqual(5, report["total_records"])
                self.assertEqual(5, report["signed_records"])
                self.assertEqual(0, report["unsigned_records"])
                self.assertTrue(report["signing_enabled"])
                self.assertTrue(kernel.verify_audit())
            finally:
                state.close()

    def test_legacy_prefix_report(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "legacy.sqlite3"
            state = SQLiteKernelState(path)
            for index, payload in enumerate(payloads(2)):
                state.append("sample", payload, 1000 + index)
            state.close()
            state = SQLiteKernelState(
                path, audit_signer=AuditSigner(HMAC_SECRET), legacy_audit_records=2
            )
            state.append("sample", {"index": 2}, 1002)
            try:
                kernel = GovernanceKernel(POLICY, state=state, secret=KERNEL_SECRET)
                report = kernel.verify_audit_report()
                self.assertTrue(report["ok"], report)
                self.assertEqual(3, report["total_records"])
                self.assertEqual(1, report["signed_records"])
                self.assertEqual(2, report["unsigned_records"])
                self.assertEqual(2, report["legacy_records"])
            finally:
                state.close()

    def test_mixed_era_downgrade_report(self):
        # Ed25519 (era 1) records followed by an HMAC (era 0) record:
        # eras never regress, so the later record fails as a downgrade.
        with tempfile.TemporaryDirectory() as directory:
            state = make_state(directory, payloads(2), signer=Ed25519AuditSigner(ED_SEED))
            kernel = GovernanceKernel(POLICY, state=state, secret=KERNEL_SECRET)
            try:
                self.assertTrue(kernel.verify_audit())
                hmac_signing = CompositeAuditSigner(
                    signer=AuditSigner(HMAC_SECRET),
                    verifiers=[Ed25519AuditSigner(ED_SEED).verifier(), AuditSigner(HMAC_SECRET)],
                )
                state.audit_signer = hmac_signing
                state.append("sample", {"index": 2}, 1002)
                report = kernel.verify_audit_report()
                self.assertFalse(report["ok"])
                self.assertEqual("audit_signature_downgrade", report["reason"])
                self.assertEqual(2, report["failed_record"])
                self.assertFalse(kernel.verify_audit())
            finally:
                state.close()

    def test_missing_signature_report(self):
        with tempfile.TemporaryDirectory() as directory:
            state = make_state(directory, payloads(5), signer=AuditSigner(HMAC_SECRET))
            kernel = GovernanceKernel(POLICY, state=state, secret=KERNEL_SECRET)
            try:
                self.assertTrue(kernel.verify_audit())
                with state._connection:
                    state._connection.execute(
                        "UPDATE audit SET signature = NULL WHERE sequence = 3"
                    )
                report = kernel.verify_audit_report()
                self.assertFalse(report["ok"])
                self.assertEqual("audit_signature_missing", report["reason"])
                self.assertEqual(2, report["failed_record"])
                self.assertFalse(kernel.verify_audit())
            finally:
                state.close()

    def test_invalid_signature_report(self):
        with tempfile.TemporaryDirectory() as directory:
            state = make_state(directory, payloads(5), signer=AuditSigner(HMAC_SECRET))
            kernel = GovernanceKernel(POLICY, state=state, secret=KERNEL_SECRET)
            try:
                self.assertTrue(kernel.verify_audit())
                signature = state.audit[1]["signature"]
                flipped = signature[:-1] + ("0" if signature[-1] != "0" else "1")
                with state._connection:
                    state._connection.execute(
                        "UPDATE audit SET signature = ? WHERE sequence = 2", (flipped,)
                    )
                report = kernel.verify_audit_report()
                self.assertFalse(report["ok"])
                self.assertEqual("audit_signature_invalid", report["reason"])
                self.assertEqual(1, report["failed_record"])
            finally:
                state.close()

    def test_tampered_payload_report(self):
        with tempfile.TemporaryDirectory() as directory:
            state = make_state(directory, payloads(10))
            kernel = GovernanceKernel(POLICY, state=state, secret=KERNEL_SECRET)
            try:
                self.assertTrue(kernel.verify_audit())
                with state._connection:
                    state._connection.execute(
                        "UPDATE audit SET payload_json = ? WHERE sequence = 4",
                        (_canonical({"index": 999}).decode(),),
                    )
                report = kernel.verify_audit_report()
                self.assertFalse(report["ok"])
                self.assertEqual("audit_hash_mismatch", report["reason"])
                self.assertEqual(3, report["failed_record"])
            finally:
                state.close()

    def test_broken_link_report(self):
        with tempfile.TemporaryDirectory() as directory:
            state = make_state(directory, payloads(10))
            kernel = GovernanceKernel(POLICY, state=state, secret=KERNEL_SECRET)
            try:
                self.assertTrue(kernel.verify_audit())
                with state._connection:
                    state._connection.execute("DELETE FROM audit WHERE sequence = 6")
                report = kernel.verify_audit_report()
                self.assertFalse(report["ok"])
                self.assertEqual("audit_previous_hash_mismatch", report["reason"])
                self.assertEqual(5, report["failed_record"])
            finally:
                state.close()

    def test_head_mismatch_is_malformed_not_raise(self):
        # Deleting the tip breaks the head assertion at stream open;
        # the report answers malformed instead of raising.
        with tempfile.TemporaryDirectory() as directory:
            state = make_state(directory, payloads(10))
            kernel = GovernanceKernel(POLICY, state=state, secret=KERNEL_SECRET)
            try:
                self.assertTrue(kernel.verify_audit())
                with state._connection:
                    state._connection.execute("DELETE FROM audit WHERE sequence = 10")
                report = kernel.verify_audit_report()
                self.assertFalse(report["ok"])
                self.assertEqual("audit_record_malformed", report["reason"])
                self.assertFalse(kernel.verify_audit())
            finally:
                state.close()

    def test_malformed_json_payload_is_malformed(self):
        with tempfile.TemporaryDirectory() as directory:
            state = make_state(directory, payloads(10))
            kernel = GovernanceKernel(POLICY, state=state, secret=KERNEL_SECRET)
            try:
                self.assertTrue(kernel.verify_audit())
                with state._connection:
                    state._connection.execute(
                        "UPDATE audit SET payload_json = '{bad' WHERE sequence = 4"
                    )
                report = kernel.verify_audit_report()
                self.assertFalse(report["ok"])
                self.assertEqual("audit_record_malformed", report["reason"])
            finally:
                state.close()

    def test_boot_refuses_tampered_signed_chain(self):
        # Boot verification is the streamed report: a chain tampered
        # after the kernel was built must refuse a fresh boot.
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "boot.sqlite3"
            state = make_state(directory, payloads(3), signer=AuditSigner(HMAC_SECRET), name="boot.sqlite3")
            state.close()
            reopened = SQLiteKernelState(path, audit_signer=AuditSigner(HMAC_SECRET))
            try:
                with reopened._connection:
                    reopened._connection.execute(
                        "UPDATE audit SET payload_json = ? WHERE sequence = 2",
                        (_canonical({"index": 999}).decode(),),
                    )
                with self.assertRaises(StateIntegrityError):
                    GovernanceKernel(POLICY, state=reopened, secret=KERNEL_SECRET)
            finally:
                reopened.close()


class ReportFallbackTests(unittest.TestCase):
    def test_inmemory_backend_uses_audit_list(self):
        # InMemory has no iter_audit_records: the report falls back
        # to self.audit and verifies exactly as before.
        state = InMemoryKernelState(audit_signer=AuditSigner(HMAC_SECRET))
        for index, payload in enumerate(payloads(5)):
            state.append("sample", payload, 1000 + index)
        kernel = GovernanceKernel(POLICY, state=state, secret=KERNEL_SECRET)
        report = kernel.verify_audit_report()
        self.assertTrue(report["ok"], report)
        self.assertEqual(5, report["signed_records"])
        self.assertTrue(kernel.verify_audit())


if __name__ == "__main__":
    unittest.main()
