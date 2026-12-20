"""Concurrency regressions: permit consumption on the in-memory backend.

Port of canonical PR #345 (3efe465e), adapted to Preview. Canonical
found two defects in the unserialized backend: (a) a revoke_directive
completing mid-consume still admitted against the pre-revocation
status, and (b) two concurrent consumptions of one permit could both
succeed, including through the kernel ceremony path.

Preview already serializes issue_permit, bind_permit_to_directive,
consume_permit, activate_directive, and revoke_directive under the
audit RLock (with post-lock timestamp sampling and budget/lease
transitions inside the same lock), so these scheduler-forced tests
pin that serialization against regression rather than porting new
production locking. The one production gap the #342/#345 harvest
found -- ceremony use recorded only via the caller-supplied audit
payload -- is covered in tests/test_inmemory_ceremony_concurrency.py.

The scheduler-forced tests use a state subclass whose directive
status check pauses briefly after answering "active". The pause
changes no logic -- it makes explicit the preemption the operating
system may choose at exactly that boundary. Completion ordering is
measured from audit record order, not an out-of-lock thread event
(canonical's flake fix): the audit append is the locked boundary of
each transition.
"""

from __future__ import annotations

import threading
import time
import unittest
from dataclasses import replace

from pulpo import CeremonyEvidence, CeremonyTrust, GovernanceKernel, Intent, Policy
from pulpo.directives import Directive
from pulpo.state import InMemoryKernelState
from tests.authority_support import (
    HmacTestVerifier,
    signed_envelope,
    signed_policy_envelope,
    trust_for,
)
from tests.test_ceremony_evidence import HmacCeremonyTestVerifier

NOW = 1_000_000
PERMIT = "permit-1"
INTENT_HASH = "intent-1"
THREADS = 4
BARRIER_THREADS = 8
BARRIER_ROUNDS = 25


def _directive() -> Directive:
    return Directive(
        directive_id="dir-consume",
        version=1,
        issuer_authority_id="authority:test-owner",
        principal="agent:worker",
        allowed_actions=frozenset({"push"}),
        resource_prefixes=("repo:",),
        max_cost=100,
        issued_at_ns=1,
        expires_at_ns=10_000_000,
    )


def _bound_state(state: InMemoryKernelState) -> InMemoryKernelState:
    """One issued permit bound to one active directive."""
    directive = _directive()
    state.issue_permit(PERMIT, INTENT_HASH, "allow", NOW)
    state.activate_directive(directive, {"test": True}, NOW)
    state.bind_permit_to_directive(PERMIT, INTENT_HASH, directive.permit_binding, NOW)
    return state


class _StatusGateState(InMemoryKernelState):
    """In-memory state whose directive status check pauses after 'active'.

    The gate fires only while armed, so setup calls are unaffected.
    """

    def __init__(self, pause_s: float = 0.05) -> None:
        super().__init__()
        self.pause_s = pause_s
        self.armed = False
        self.gate_entered = threading.Event()

    def directive_status(self, directive_id: str, version: int, directive_hash: str) -> str:
        status = super().directive_status(directive_id, version, directive_hash)
        if self.armed and status == "active":
            self.gate_entered.set()
            time.sleep(self.pause_s)
        return status


def _events(state: InMemoryKernelState) -> list[str]:
    return [record["event"] for record in state.audit]


class RevokeMidConsumeTests(unittest.TestCase):
    def test_revoke_cannot_land_inside_consume(self) -> None:
        state = _bound_state(_StatusGateState(pause_s=0.4))
        directive = _directive()
        state.armed = True

        outcome: dict[str, bool] = {}

        def consumer() -> None:
            outcome["result"] = state.consume_permit(PERMIT, INTENT_HASH, NOW)

        thread = threading.Thread(target=consumer)
        thread.start()
        # The consumer is now inside its status read, paused at the gate.
        self.assertTrue(state.gate_entered.wait(timeout=10))
        state.revoke_directive(directive.directive_id, directive.version, {"test": True}, NOW)
        thread.join(timeout=30)

        events = _events(state)
        consumed = [r for r in state.audit if r["event"] == "permit_consumed"]
        rejected = [r for r in state.audit if r["event"] == "permit_rejected"]
        self.assertEqual(1, len(consumed) + len(rejected), "exactly one consumption outcome")
        if "permit_consumed" in events and "directive_revoked" in events:
            self.assertFalse(
                events.index("directive_revoked") < events.index("permit_consumed")
                and outcome["result"],
                "revocation audited before an admitted consumption",
            )
        if outcome["result"]:
            self.assertEqual(1, len(consumed))
            self.assertEqual("active", consumed[0]["payload"]["directive_status"])
            self.assertLess(
                events.index("permit_consumed"),
                events.index("directive_revoked"),
                "a consumption admitted before the revocation must be audited before it",
            )
        else:
            self.assertEqual(1, len(rejected))
            self.assertEqual("directive_revoked", rejected[0]["payload"]["directive_status"])
            self.assertLess(events.index("directive_revoked"), events.index("permit_rejected"))
        self.assertEqual(
            "directive_revoked",
            state.directive_status(directive.directive_id, directive.version, directive.directive_hash),
        )


class ConcurrentConsumeTests(unittest.TestCase):
    def test_scheduler_forced_consumes_admit_exactly_once(self) -> None:
        state = _bound_state(_StatusGateState())
        state.armed = True
        barrier = threading.Barrier(THREADS)
        results: list[bool] = []
        errors: list[BaseException] = []

        def worker() -> None:
            try:
                barrier.wait(timeout=10)
                results.append(state.consume_permit(PERMIT, INTENT_HASH, NOW))
            except BaseException as exc:  # surfaced by the assertions below
                errors.append(exc)

        threads = [threading.Thread(target=worker) for _ in range(THREADS)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=30)
        if errors:
            raise AssertionError(f"worker raised: {errors[0]!r}")
        self.assertEqual(1, results.count(True), f"{results.count(True)} consumptions of one permit admitted")
        self.assertEqual(1, _events(state).count("permit_consumed"))
        self.assertEqual(THREADS - 1, _events(state).count("permit_rejected"))

    def test_barrier_race_consumes_exactly_once(self) -> None:
        for _ in range(BARRIER_ROUNDS):
            state = InMemoryKernelState()
            state.issue_permit(PERMIT, INTENT_HASH, "allow", NOW)
            barrier = threading.Barrier(BARRIER_THREADS)
            results: list[bool] = []

            def worker() -> None:
                barrier.wait(timeout=10)
                results.append(state.consume_permit(PERMIT, INTENT_HASH, NOW))

            threads = [threading.Thread(target=worker) for _ in range(BARRIER_THREADS)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=30)
            self.assertEqual(1, results.count(True))
            self.assertEqual(1, _events(state).count("permit_consumed"))


class CeremonyPathConsumeConcurrencyTests(unittest.TestCase):
    """Defect (b) through the kernel ceremony path itself.

    The permit is minted by evaluate_with_approval with verified
    ceremony evidence, bound to an active directive through the state
    API, and consumed via GovernanceKernel.consume. Nothing above the
    state layer may be relied on to serialize it.
    """

    def test_ceremony_permit_concurrent_consumes_admit_exactly_once(self) -> None:
        verifier = HmacTestVerifier()
        ceremony = HmacCeremonyTestVerifier()
        ceremony_trust = CeremonyTrust(
            authority_id=ceremony.authority_id,
            verifier_id=ceremony.verifier_id,
            key_id=ceremony.key_id,
            algorithm=ceremony.algorithm,
            key_fingerprint=ceremony.key_fingerprint,
            method="synthetic-test-ceremony",
            max_evidence_ttl_ns=500,
        )
        policy = Policy(
            frozenset({"read", "push"}),
            100,
            frozenset({"push"}),
            authority_trust=trust_for(verifier),
            ceremony_actions=frozenset({"push"}),
            ceremony_trust=ceremony_trust,
        )
        state = _StatusGateState()
        kernel = GovernanceKernel(
            policy,
            secret=b"test-only-kernel-secret-32-bytes!!",
            approval_verifier=verifier,
            policy_envelope=signed_policy_envelope(policy, verifier),
            clock=lambda: NOW,
            ceremony_verifier=ceremony,
            state=state,
        )
        intent = Intent("agent:publisher", "push", "repo:origin/main", 0, "ceremony-proof-1")
        envelope = signed_envelope(kernel, intent, verifier, now_ns=NOW)
        unsigned = CeremonyEvidence(
            evidence_id="ceremony-evidence-1",
            authority_id=ceremony_trust.authority_id,
            verifier_id=ceremony_trust.verifier_id,
            key_id=ceremony_trust.key_id,
            method=ceremony_trust.method,
            trust_hash=ceremony_trust.trust_hash,
            approval_id=envelope.approval_id,
            envelope_hash=envelope.envelope_hash,
            intent_hash=kernel.intent_hash(intent),
            policy_hash=kernel.policy_hash,
            principal=intent.principal,
            session_id=intent.session_id,
            approval_nonce=envelope.nonce,
            issued_at_ns=NOW,
            expires_at_ns=NOW + 200,
            signature="",
        )
        evidence = replace(unsigned, signature=ceremony.sign(unsigned.signing_bytes()))
        decision = kernel.evaluate_with_approval(intent, envelope, ceremony_evidence=evidence)
        self.assertEqual("allow", decision.outcome)
        assert decision.permit is not None

        directive = _directive()
        state.activate_directive(directive, {"test": True}, NOW)
        state.bind_permit_to_directive(
            decision.permit, kernel.intent_hash(intent), directive.permit_binding, NOW
        )
        state.armed = True

        barrier = threading.Barrier(2)
        results: list[bool] = []

        def worker() -> None:
            barrier.wait(timeout=10)
            results.append(kernel.consume(decision.permit, intent))

        threads = [threading.Thread(target=worker) for _ in range(2)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=30)
        self.assertEqual(1, results.count(True), "one ceremony permit consumed twice concurrently")
        self.assertEqual(1, _events(state).count("permit_consumed"))
        self.assertEqual(1, _events(state).count("approval_verified"))


if __name__ == "__main__":
    unittest.main()
