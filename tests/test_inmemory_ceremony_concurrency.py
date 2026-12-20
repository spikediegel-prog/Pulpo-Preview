"""Concurrency regression: ceremony evidence single-use on the in-memory backend.

Port of canonical PR #342 (f0848630), adapted to Preview. Two concurrent
permit issuances carrying *different* approval ids but the *same*
ceremony evidence id must produce exactly one successful issuance and
ceremony replay denials for the rest. The SQLite backend establishes
this by checking and recording inside a single BEGIN IMMEDIATE
transaction; the in-memory backend must serialize the same
check-and-record transition under its audit lock.

Preview difference found by this port: canonical records ceremony use
in a dedicated state set inside the locked transition, while Preview
records it only in the caller-supplied ``approval_verified`` audit
payload and scans that payload for replay. The kernel embeds the
evidence id in the payload, but the state surface is itself a governed
capability reachable without the kernel funnel: an ``ApprovalUse``
whose payload omits (or misstates) the id was checked against the id
yet recorded nothing the replay scan could find, so the same evidence
issued repeatedly. The backend must record the checked id itself.

The scheduler-forced test below uses a state subclass whose replay
check pauses briefly after answering "not consumed". The pause changes
no logic -- it makes explicit the preemption the operating system may
choose at exactly that boundary.
"""

from __future__ import annotations

import tempfile
import threading
import time
import unittest
from pathlib import Path

from pulpo.state import ApprovalUse, InMemoryKernelState, SQLiteKernelState

THREADS = 8
CHECK_PAUSE_S = 0.05


class _PreemptibleState(InMemoryKernelState):
    """In-memory state whose ceremony replay check pauses after a miss."""

    def ceremony_replay_reason(self, evidence_id: str) -> str | None:
        reason = super().ceremony_replay_reason(evidence_id)
        if reason is None:
            time.sleep(CHECK_PAUSE_S)
        return reason


def _use(i: int, payload: dict | None = None) -> ApprovalUse:
    # The payload deliberately omits ceremony_evidence_id: recording the
    # checked id is the backend's duty, not the caller's.
    return ApprovalUse(
        approval_id=f"approval-{i}",
        nonce=f"nonce-{i}",
        audit_payload={"approval_id": f"approval-{i}"} if payload is None else payload,
        ceremony_evidence_id="evidence-shared",
    )


def _race(state: InMemoryKernelState) -> list[str | None]:
    barrier = threading.Barrier(THREADS)
    results: list[str | None] = [None] * THREADS
    errors: list[BaseException] = []

    def worker(i: int) -> None:
        try:
            barrier.wait(timeout=10)
            results[i] = state.issue_permit(
                permit=f"permit-{i}",
                intent_hash=f"intent-{i}",
                decision_reason="allow",
                timestamp_ns=1_000_000 + i,
                approval=_use(i),
            )
        except BaseException as exc:  # surfaced by the assertions below
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(THREADS)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=30)
    if errors:
        raise AssertionError(f"worker raised: {errors[0]!r}")
    return results


def _assert_single_use(
    test: unittest.TestCase, state: InMemoryKernelState, results: list[str | None]
) -> None:
    successes = sum(1 for r in results if r is None)
    denials = sum(1 for r in results if r == "ceremony_evidence_replayed")
    verified = [e for e in state.audit if e.get("event") == "approval_verified"]
    test.assertEqual(successes, 1, f"{successes} issuances consumed the same ceremony evidence")
    test.assertEqual(denials, THREADS - 1, f"expected {THREADS - 1} ceremony replay denials, got {denials}")
    test.assertEqual(len(verified), 1, f"audit holds {len(verified)} approval_verified entries")
    test.assertEqual(
        "evidence-shared",
        verified[0]["payload"].get("ceremony_evidence_id"),
        "the recorded approval must carry the checked ceremony evidence id",
    )


class InMemoryCeremonyConcurrencyTests(unittest.TestCase):
    def test_scheduler_forced_race_issues_exactly_once(self) -> None:
        state = _PreemptibleState()
        _assert_single_use(self, state, _race(state))

    def test_barrier_race_issues_exactly_once(self) -> None:
        for _ in range(25):
            state = InMemoryKernelState()
            _assert_single_use(self, state, _race(state))

    def test_payload_misstating_evidence_id_records_checked_id(self) -> None:
        state = InMemoryKernelState()
        first = state.issue_permit(
            "permit-0", "intent-0", "allow", 1_000_000,
            approval=_use(0, {"approval_id": "approval-0", "ceremony_evidence_id": "evidence-other"}),
        )
        second = state.issue_permit(
            "permit-1", "intent-1", "allow", 1_000_001, approval=_use(1)
        )
        self.assertIsNone(first)
        self.assertEqual("ceremony_evidence_replayed", second)


class SQLiteCeremonyRecordTests(unittest.TestCase):
    """Same recording duty on the SQLite backend (shared replay scan)."""

    def test_payload_omitting_evidence_id_still_single_use(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            state = SQLiteKernelState(Path(directory) / "kernel.sqlite3")
            try:
                first = state.issue_permit(
                    "permit-0", "intent-0", "allow", 1_000_000, approval=_use(0)
                )
                second = state.issue_permit(
                    "permit-1", "intent-1", "allow", 1_000_001, approval=_use(1)
                )
            finally:
                state.close()
        self.assertIsNone(first)
        self.assertEqual("ceremony_evidence_replayed", second)


if __name__ == "__main__":
    unittest.main()
