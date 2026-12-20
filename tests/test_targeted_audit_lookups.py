"""Targeted audit lookups: newest match, plural match, tip, and count.

The lookups in `pulpo/state.py` replace full-chain scans in
`get_locked_target`, `target_reconcile.status`, the custody outcome
memory projection, and the tip-only `audit[-1]` reads. Each test
pins the behaviour the scan used to provide, plus the proof that the
new path never materializes the chain.

Test-only HMAC secrets below are test-only.
"""

import json
import tempfile
import unittest
from dataclasses import asdict
from hashlib import sha256
from pathlib import Path
from unittest import mock

from pulpo import GovernanceKernel, Intent, Policy
from pulpo.custody import SQLiteGovernanceCustody
from pulpo.custody_reconcile import (
    CustodyViolation,
    GovernedDomainOutcomeMemoryProjection,
)
from pulpo.kernel import StateIntegrityError
from pulpo.orchestrator import PulpoOrchestrator
from pulpo.state import InMemoryKernelState, SQLiteKernelState
from pulpo.target_reconcile import (
    ArtifactCompletionEvidence,
    GovernedTargetReconciliation,
)

NOW = 1_900_000_000_000_000_000
SECRET = b"targeted-lookups-test-secret"


def _canonical(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def _raise_if_materialized(state):
    """Patch a state's `audit` property so any materialization raises."""
    return mock.patch.object(
        type(state),
        "audit",
        new_callable=mock.PropertyMock,
        side_effect=AssertionError("audit chain materialized"),
    )


class _TargetedLookupTests:
    """Shared cases, run once per backend by the subclasses below."""

    def _make_kernel(self, state):
        return GovernanceKernel(
            Policy(frozenset({"read", "write"}), 100),
            secret=SECRET,
            clock=lambda: NOW,
            state=state,
        )

    def test_find_latest_returns_newest_match(self):
        state, kernel = self._kernel_with_state()
        first = Intent("agent:builder", "write", "repo:a", 1, "session-a")
        second = Intent("agent:builder", "write", "repo:b", 2, "session-b")
        kernel.lock_target("T-1", first, version=1)
        kernel.lock_target("T-1", second, version=2)
        kernel._state.append("noise", {"note": "filler"}, NOW)
        kernel.lock_target("T-2", first, version=1)

        found = state.find_latest_audit_payload(
            ("target_locked",), {"target_id": "T-1", "version": 2}
        )
        self.assertIsNotNone(found)
        self.assertEqual("target_locked", found[0])
        self.assertEqual(second, Intent(**found[1]["intent"]))
        older = state.find_latest_audit_payload(
            ("target_locked",), {"target_id": "T-1", "version": 1}
        )
        self.assertIsNotNone(older)
        self.assertEqual(first, Intent(**older[1]["intent"]))
        self.assertIsNone(
            state.find_latest_audit_payload(
                ("target_locked",), {"target_id": "T-1", "version": 3}
            )
        )
        self.assertIsNone(
            state.find_latest_audit_payload(
                ("target_locked",), {"target_id": "missing", "version": 1}
            )
        )

    def test_find_latest_rejects_empty_inputs(self):
        state, _kernel = self._kernel_with_state()
        with self.assertRaisesRegex(ValueError, "at least one event"):
            state.find_latest_audit_payload((), {"target_id": "T-1"})
        with self.assertRaisesRegex(ValueError, "at least one filter"):
            state.find_latest_audit_payload(("target_locked",), {})
        with self.assertRaisesRegex(ValueError, "at least one event"):
            state.find_audit_payloads((), {"target_id": "T-1"})
        with self.assertRaisesRegex(ValueError, "at least one filter"):
            state.find_audit_payloads(("target_locked",), {})

    def test_find_plural_returns_matches_in_chain_order(self):
        state, kernel = self._kernel_with_state()
        kernel._state.append("probe", {"key": "x", "n": 1}, NOW)
        kernel._state.append("noise", {"note": "filler"}, NOW)
        kernel._state.append("probe", {"key": "y", "n": 2}, NOW)
        kernel._state.append("probe", {"key": "x", "n": 3}, NOW)

        found = state.find_audit_payloads(("probe",), {"key": "x"})
        self.assertEqual([1, 3], [payload["n"] for _event, payload in found])
        self.assertEqual([], state.find_audit_payloads(("probe",), {"key": "z"}))
        self.assertEqual([], state.find_audit_payloads(("absent",), {"key": "x"}))

    def test_audit_tip_and_count(self):
        state, kernel = self._kernel_with_state()
        self.assertIsNone(state.audit_tip())
        self.assertEqual(0, state.audit_count())
        kernel._state.append("first", {"n": 1}, NOW)
        kernel._state.append("second", {"n": 2}, NOW)

        tip = state.audit_tip()
        self.assertIsNotNone(tip)
        assert tip is not None
        self.assertEqual("second", tip["event"])
        self.assertEqual(2, tip["payload"]["n"])
        self.assertEqual(tip["hash"], kernel.audit[-1]["hash"])
        self.assertEqual(2, state.audit_count())
        self.assertEqual(2, len(kernel.audit))

    def test_targeted_paths_do_not_materialize_chain(self):
        state, kernel = self._kernel_with_state()
        intent = Intent("agent:builder", "write", "repo:README.md", 5, "session")
        target = kernel.lock_target("T-9", intent)
        kernel._state.append("noise", {"note": "filler"}, NOW)
        expected_tip_hash = kernel.audit[-1]["hash"]

        # On InMemory, verification itself re-reads the chain by design
        # (no cache: a live list a caller can edit in place), so the
        # proof isolates the lookup after verification: the chain was
        # verified before the patch, and verification is stubbed inside
        # it. On SQLite the same paths also pass with verification
        # live -- see the SQLite-only test below.
        with _raise_if_materialized(state), mock.patch.object(
            kernel, "verify_audit", return_value=True
        ):
            self.assertEqual(target, kernel.get_locked_target("T-9"))
            self.assertIsNone(kernel.get_locked_target("missing"))
            tip = kernel.audit_tip()
            self.assertIsNotNone(tip)
            assert tip is not None
            self.assertEqual("noise", tip["event"])
            self.assertEqual(expected_tip_hash, tip["hash"])
            self.assertEqual(2, kernel.audit_count())
            reconcile = GovernedTargetReconciliation(kernel)
            status = reconcile.status("T-9", target.target_hash)
            self.assertEqual("unresolved", status.state)


class InMemoryTargetedLookupTests(_TargetedLookupTests, unittest.TestCase):
    def _kernel_with_state(self):
        state = InMemoryKernelState()
        return state, self._make_kernel(state)


class SQLiteTargetedLookupTests(_TargetedLookupTests, unittest.TestCase):
    def _kernel_with_state(self):
        handle = tempfile.NamedTemporaryFile(suffix=".sqlite3")
        path = Path(handle.name)
        handle.close()
        self.addCleanup(lambda: path.unlink(missing_ok=True))
        self.addCleanup(lambda: Path(str(path) + "-wal").unlink(missing_ok=True))
        self.addCleanup(lambda: Path(str(path) + "-shm").unlink(missing_ok=True))
        state = SQLiteKernelState(path)
        self.addCleanup(state.close)
        return state, self._make_kernel(state)

    def test_targeted_paths_do_not_materialize_chain_including_verification(self):
        # SQLite-only, stronger than the shared proof: verification
        # itself never reads the `audit` property -- the full path
        # reads raw rows, and the runtime cache answers from a
        # fingerprint once warmed -- so the whole get_locked_target
        # call, verification included, runs with materialization
        # forbidden.
        state, kernel = self._kernel_with_state()
        intent = Intent("agent:builder", "write", "repo:README.md", 5, "session")
        target = kernel.lock_target("T-9", intent)
        kernel._state.append("noise", {"note": "filler"}, NOW)
        self.assertTrue(kernel.verify_audit())
        with _raise_if_materialized(state):
            self.assertEqual(target, kernel.get_locked_target("T-9"))
            tip = kernel.audit_tip()
            assert tip is not None
            self.assertEqual("noise", tip["event"])
            self.assertEqual(2, kernel.audit_count())


class TargetReconcileLookupTests(unittest.TestCase):
    def setUp(self):
        self.now = NOW
        self.kernel = GovernanceKernel(
            Policy(frozenset({"write"}), 100),
            secret=SECRET,
            clock=lambda: self.now,
        )
        self.intent = Intent("agent:builder", "write", "artifact:pitch-deck", 0, "deck-session")
        self.target = self.kernel.lock_target("deck-v1", self.intent)
        self.reconcile = GovernedTargetReconciliation(self.kernel)

    def _completion_payload(self, artifact_name, artifact_bytes, *, target_id=None, version=None, target_hash=None):
        target_id = self.target.target_id if target_id is None else target_id
        version = self.target.version if version is None else version
        target_hash = self.target.target_hash if target_hash is None else target_hash
        completion = ArtifactCompletionEvidence(
            target_id=target_id,
            version=version,
            target_hash=target_hash,
            intent_hash=self.kernel.intent_hash(self.intent),
            artifact_path=f"/tmp/{artifact_name}",
            artifact_sha256=sha256(artifact_bytes).hexdigest(),
            size_bytes=len(artifact_bytes),
            observed_at_ns=self.now,
        )
        return {
            "target_id": target_id,
            "version": version,
            "target_hash": target_hash,
            "intent_hash": self.kernel.intent_hash(self.intent),
            "completion": asdict(completion),
            "completion_hash": sha256(_canonical(asdict(completion))).hexdigest(),
            "authority_effect": "none",
        }

    def test_status_uses_newest_completion(self):
        first = self._completion_payload("deck-a.pptx", b"deck artifact v1")
        second = self._completion_payload("deck-b.pptx", b"deck artifact v2")
        self.kernel._state.append("target_completed", first, self.now)
        self.kernel._state.append("target_completed", second, self.now)

        status = self.reconcile.status("deck-v1", self.target.target_hash)
        self.assertEqual("completed", status.state)
        assert status.completion is not None
        self.assertEqual(sha256(b"deck artifact v2").hexdigest(), status.completion.artifact_sha256)

    def test_status_hash_mismatch_still_raises(self):
        bad = self._completion_payload("deck-bad.pptx", b"deck artifact", target_hash="0" * 64)
        self.kernel._state.append("target_completed", bad, self.now)
        with self.assertRaisesRegex(StateIntegrityError, "target completion target hash is invalid"):
            self.reconcile.status("deck-v1", self.target.target_hash)

    def test_status_inconsistent_completion_fails_closed(self):
        # Top-level fields name this target, but the nested completion
        # names another one: corrupt evidence, not an older record to
        # silently scan past.
        bad = self._completion_payload("deck-other.pptx", b"other deck", target_id="other-deck")
        bad["target_id"] = "deck-v1"
        bad["version"] = 1
        self.kernel._state.append("target_completed", bad, self.now)
        with self.assertRaisesRegex(StateIntegrityError, "target completion record is inconsistent"):
            self.reconcile.status("deck-v1", self.target.target_hash)

    def test_status_without_materializing_chain(self):
        with tempfile.TemporaryDirectory() as directory:
            artifact = Path(directory) / "deck.pptx"
            artifact.write_bytes(b"verified deck artifact")
            self.reconcile.complete_file("deck-v1", self.target.target_hash, artifact)
        # InMemory verification re-reads the chain by design, so it is
        # stubbed inside the patch: the proof is that the status scan
        # itself does not materialize it.
        with _raise_if_materialized(self.kernel._state), mock.patch.object(
            self.kernel, "verify_audit", return_value=True
        ):
            status = self.reconcile.status("deck-v1", self.target.target_hash)
        self.assertEqual("completed", status.state)


class OrchestratorSnapshotLookupTests(unittest.TestCase):
    def test_evidence_snapshot_without_materializing_chain(self):
        kernel = GovernanceKernel(
            Policy(frozenset({"write"}), 100),
            secret=SECRET,
            clock=lambda: NOW,
        )
        intent = Intent("agent:builder", "write", "repo:README.md", 5, "session")
        kernel.lock_target("snap-1", intent)
        kernel._state.append("noise", {"note": "filler"}, NOW)
        orchestrator = PulpoOrchestrator(kernel)
        expected_tip = kernel.audit[-1]["hash"]
        # InMemory verification re-reads the chain by design, so it is
        # stubbed inside the patch: the proof is that the snapshot's
        # tip and count do not materialize it.
        with _raise_if_materialized(kernel._state), mock.patch.object(
            kernel, "verify_audit", return_value=True
        ):
            snapshot = orchestrator.evidence_snapshot()
        self.assertEqual(2, snapshot.audit_records)
        self.assertEqual(expected_tip, snapshot.audit_tip)


class OutcomeMemoryLookupTests(unittest.TestCase):
    """Plural lookups behind the custody outcome-memory projection."""

    def setUp(self):
        handle = tempfile.NamedTemporaryFile(suffix=".sqlite3")
        self.path = Path(handle.name)
        handle.close()
        self.addCleanup(lambda: self.path.unlink(missing_ok=True))
        self.addCleanup(lambda: Path(str(self.path) + "-wal").unlink(missing_ok=True))
        self.addCleanup(lambda: Path(str(self.path) + "-shm").unlink(missing_ok=True))
        self.now = 15_000_000
        custody = SQLiteGovernanceCustody(
            self.path,
            signing_secret=b"targeted-lookups-custody-secret",
            clock=lambda: self.now,
        )
        state = SQLiteKernelState(self.path)
        self.addCleanup(state.close)
        self.kernel = GovernanceKernel(
            Policy(frozenset({"purchase_domain"}), 3_000),
            secret=b"targeted-lookups-kernel-secret",
            clock=lambda: self.now,
            state=state,
        )
        self.custody = custody
        self.projection = GovernedDomainOutcomeMemoryProjection(self.kernel, custody)

    def _memory_payload(self, transition_hash, *, attempt_id="attempt-v0"):
        return {
            "memory_id": "b" * 64,
            "attempt_id": attempt_id,
            "order_hash": "c" * 64,
            "target_hash": "d" * 64,
            "intent_hash": "e" * 64,
            "policy_hash": "f" * 64,
            "observation_hash": "a" * 64,
            "reconciliation_transition_hash": transition_hash,
            "reconciliation_epoch": 2,
            "reconciliation_outcome": "success",
            "classification": "SUCCESS_VERIFIED",
            "reason": "external_consequence_verified",
            "reusable": True,
            "recorded_at_ns": self.now,
        }

    def test_memory_records_in_order_and_latest(self):
        first = self._memory_payload("1" * 64)
        second = self._memory_payload("2" * 64)
        self.kernel._state.append("domain_outcome_memory", first, self.now)
        self.kernel._state.append("domain_outcome_memory", second, self.now)

        records = self.projection._memory_records("attempt-v0")
        self.assertEqual(["1" * 64, "2" * 64], [r.reconciliation_transition_hash for r in records])
        latest = self.projection.latest("attempt-v0")
        assert latest is not None
        self.assertEqual("2" * 64, latest.reconciliation_transition_hash)
        self.assertIsNone(self.projection.latest("missing-attempt"))

    def test_memory_records_duplicate_transition_fails_closed(self):
        payload = self._memory_payload("1" * 64)
        self.kernel._state.append("domain_outcome_memory", payload, self.now)
        self.kernel._state.append("domain_outcome_memory", payload, self.now)
        with self.assertRaisesRegex(CustodyViolation, "outcome_memory_transition_duplicate"):
            self.projection._memory_records("attempt-v0")

    def test_custody_evidence_ambiguity_fails_closed(self):
        receipt_hash = "3" * 64
        payload = {
            "schema": "pulpo.custody-evidence-projection.v0",
            "transition_hash": receipt_hash,
            "receipt": {"transition_hash": receipt_hash},
        }
        self.kernel._state.append("custody_transition", payload, self.now)
        self.kernel._state.append("custody_transition", payload, self.now)

        class _Receipt:
            transition_hash = receipt_hash

        with self.assertRaisesRegex(CustodyViolation, "outcome_memory_custody_evidence_ambiguous"):
            self.projection._require_canonical_custody_evidence(_Receipt())


class EventIndexRegressionTests(unittest.TestCase):
    """evaluate() was quadratic: audit_event_payloads scanned the whole
    chain on every transition (2026-12-18 A/B finding). The index must
    return identical payloads, in order, including after direct
    mutation of the live audit list (rebuild path)."""

    def test_index_matches_scan_and_rebuilds(self):
        from pulpo.state import InMemoryKernelState
        state = InMemoryKernelState()
        for i in range(50):
            state.append("decision", {"i": i}, 1000 + i)
            if i % 10 == 0:
                state.append("policy_head_accepted",
                             {"policy_version": i, "policy_hash": "a" * 64},
                             2000 + i)
        heads = state.audit_event_payloads("policy_head_accepted")
        self.assertEqual([h["policy_version"] for h in heads],
                         [0, 10, 20, 30, 40])
        self.assertEqual(len(state.audit_event_payloads("decision")), 50)
        self.assertEqual(state.audit_event_payloads("absent"), [])
        # Direct mutation of the stored list (privileged writer):
        # the length guard rebuilds the index.
        state._audit.append({"event": "policy_head_accepted",
                            "payload": {"policy_version": 99,
                                        "policy_hash": "b" * 64},
                            "hash": "c" * 64, "previous_hash": "d" * 64,
                            "timestamp_ns": 3000})
        heads = state.audit_event_payloads("policy_head_accepted")
        self.assertEqual(heads[-1]["policy_version"], 99)
