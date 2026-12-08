"""Signed, versioned policy envelope verified at kernel construction.

v9.1 verification report section 6b(a) / 3c: before this change a kernel
constructed with an older Policy kept governing indefinitely, because no
authenticated current policy head existed anywhere in either tree. The
envelope's version/previous-hash chain is that head: it is signed by the
holder of the already-pinned issuer key and verified at construction, and
the accepted head is recorded in the canonical audit chain, so a stale
kernel reopening the same state is refused instead of governing under an
older policy.
"""

from __future__ import annotations

from dataclasses import replace
import hashlib
import hmac
import unittest

from pulpo import (
    ApprovalEnvelope,
    AuthorityTrust,
    CeremonyEvidence,
    CeremonyTrust,
    GovernanceKernel,
    Intent,
    Policy,
    PolicyEnvelopeError,
    StateIntegrityError,
)
from pulpo.kernel import policy_hash_for
from pulpo.state import InMemoryKernelState
from tests.authority_support import (
    HmacTestVerifier,
    signed_envelope,
    signed_policy_envelope,
    trust_for,
)

NOW = 1_000_000
SESSION = "policy-envelope-proof-1"


class HmacCeremonyTestVerifier:
    """Same-process synthetic test double; not a human ceremony signer."""

    authority_id = "ceremony:test-owner"
    verifier_id = "ceremony-verifier:test-only"
    key_id = "ceremony-key:test-only:v1"
    algorithm = "hmac-sha256-test-only"
    key_fingerprint = hashlib.sha256(b"synthetic-ceremony-test-key").hexdigest()

    def __init__(self):
        self._secret = b"synthetic-ceremony-test-key"

    def sign(self, payload):
        return hmac.new(self._secret, payload, hashlib.sha256).hexdigest()

    def verify(self, payload, signature):
        return hmac.compare_digest(self.sign(payload), signature)


class PolicyEnvelopeTests(unittest.TestCase):
    def setUp(self):
        self.verifier = HmacTestVerifier()
        self.policy = Policy(
            frozenset({"read", "push"}),
            100,
            frozenset({"push"}),
            authority_trust=trust_for(self.verifier),
        )
        self.envelope = signed_policy_envelope(self.policy, self.verifier)
        self.intent = Intent("agent:publisher", "push", "repo:origin/main", 0, SESSION)

    def make_kernel(self, *, policy=None, envelope=None, verifier=None, state=None):
        return GovernanceKernel(
            policy or self.policy,
            approval_verifier=verifier or self.verifier,
            clock=lambda: NOW,
            state=state,
            policy_envelope=self.envelope if envelope is None else envelope,
        )

    # (a) Tampered envelopes are rejected at construction.
    def test_missing_envelope_is_refused_at_construction(self):
        with self.assertRaisesRegex(
            PolicyEnvelopeError, "signed policy envelope is required"
        ):
            GovernanceKernel(
                self.policy, approval_verifier=self.verifier, clock=lambda: NOW
            )

    def test_bad_signature_is_refused_at_construction(self):
        tampered = replace(self.envelope, signature="00" * 64)
        with self.assertRaisesRegex(PolicyEnvelopeError, "signature invalid"):
            self.make_kernel(envelope=tampered)

    def test_missing_signature_is_refused_at_construction(self):
        tampered = replace(self.envelope, signature="")
        with self.assertRaisesRegex(PolicyEnvelopeError, "signature missing"):
            self.make_kernel(envelope=tampered)

    def test_wrong_version_is_refused_at_construction(self):
        tampered = replace(
            self.envelope, version=2, previous_policy_hash="b" * 64
        )
        with self.assertRaisesRegex(PolicyEnvelopeError, "version mismatch"):
            self.make_kernel(envelope=tampered)

    def test_wrong_previous_hash_is_refused_at_construction(self):
        policy_v2 = replace(
            self.policy, version=2, previous_policy_hash=policy_hash_for(self.policy)
        )
        envelope_v2 = signed_policy_envelope(policy_v2, self.verifier)
        tampered = replace(envelope_v2, previous_policy_hash="c" * 64)
        with self.assertRaisesRegex(PolicyEnvelopeError, "previous-hash mismatch"):
            self.make_kernel(policy=policy_v2, envelope=tampered)

    def test_wrong_policy_hash_is_refused_at_construction(self):
        tampered = replace(self.envelope, policy_hash="d" * 64)
        with self.assertRaisesRegex(PolicyEnvelopeError, "policy-hash mismatch"):
            self.make_kernel(envelope=tampered)

    def test_envelope_for_another_trust_is_refused_at_construction(self):
        other_trust = replace(
            self.policy.authority_trust, key_id="key:test-only:v2"
        )
        other_policy = replace(self.policy, authority_trust=other_trust)
        other_envelope = signed_policy_envelope(other_policy, self.verifier)
        with self.assertRaisesRegex(PolicyEnvelopeError, "key mismatch"):
            self.make_kernel(envelope=other_envelope)

    def test_envelope_without_pinned_trust_is_refused(self):
        plain = Policy(frozenset({"read"}), 1)
        with self.assertRaisesRegex(
            PolicyEnvelopeError, "requires a pinned authority trust"
        ):
            GovernanceKernel(plain, policy_envelope=self.envelope)

    def test_policy_version_chain_shape_is_validated(self):
        with self.assertRaisesRegex(ValueError, "genesis policy version"):
            replace(self.policy, previous_policy_hash="a" * 64)
        with self.assertRaisesRegex(ValueError, "previous policy hash"):
            replace(self.policy, version=2)
        with self.assertRaisesRegex(ValueError, "positive integer"):
            replace(self.policy, version=0)

    # (b) A stale policy is detected and refused rather than governing.
    def test_stale_policy_is_refused_after_the_head_advances(self):
        state = InMemoryKernelState()
        first = self.make_kernel(state=state)
        self.assertEqual("require_approval", first.evaluate(self.intent).outcome)
        policy_v2 = replace(
            self.policy, version=2, previous_policy_hash=policy_hash_for(self.policy)
        )
        envelope_v2 = signed_policy_envelope(policy_v2, self.verifier)
        second = self.make_kernel(policy=policy_v2, envelope=envelope_v2, state=state)
        self.assertEqual(2, second.policy_head["policy_version"])
        with self.assertRaisesRegex(PolicyEnvelopeError, "stale policy envelope"):
            self.make_kernel(state=state)
        # The stale kernel never governs: no decision was recorded for it.
        self.assertEqual(
            ["policy_head_accepted", "decision", "policy_head_accepted"],
            [record["event"] for record in state.audit],
        )

    def test_broken_chain_is_refused_after_the_head_advances(self):
        state = InMemoryKernelState()
        self.make_kernel(state=state)
        policy_v3 = replace(self.policy, version=3, previous_policy_hash="a" * 64)
        envelope_v3 = signed_policy_envelope(policy_v3, self.verifier)
        with self.assertRaisesRegex(PolicyEnvelopeError, "chain is broken"):
            self.make_kernel(policy=policy_v3, envelope=envelope_v3, state=state)

    def test_same_version_with_different_policy_is_refused(self):
        state = InMemoryKernelState()
        self.make_kernel(state=state)
        forked = replace(self.policy, max_cost=50)
        forked_envelope = signed_policy_envelope(forked, self.verifier)
        with self.assertRaisesRegex(PolicyEnvelopeError, "conflicts with the recorded"):
            self.make_kernel(policy=forked, envelope=forked_envelope, state=state)

    def test_forked_chain_is_refused_at_construction(self):
        # Two heads for one version with different hashes: a fork left
        # behind before atomic head admission. The kernel must refuse
        # to boot rather than silently govern under the latest head.
        state = InMemoryKernelState()
        state.append(
            "policy_head_accepted",
            {"policy_version": 1, "policy_hash": "a" * 64},
            1,
        )
        state.append(
            "policy_head_accepted",
            {"policy_version": 1, "policy_hash": "b" * 64},
            2,
        )
        with self.assertRaisesRegex(PolicyEnvelopeError, "forked"):
            self.make_kernel(state=state)

    def test_forked_sqlite_chain_is_refused_at_construction(self):
        import pathlib
        import tempfile

        from pulpo.state import SQLiteKernelState

        with tempfile.TemporaryDirectory() as folder:
            state = SQLiteKernelState(pathlib.Path(folder) / "forked.sqlite")
            state.append(
                "policy_head_accepted",
                {"policy_version": 1, "policy_hash": "a" * 64},
                1,
            )
            state.append(
                "policy_head_accepted",
                {"policy_version": 1, "policy_hash": "b" * 64},
                2,
            )
            with self.assertRaisesRegex(PolicyEnvelopeError, "forked"):
                self.make_kernel(state=state)

    def test_fork_at_an_older_version_is_refused_even_after_an_advance(self):
        state = InMemoryKernelState()
        state.append(
            "policy_head_accepted",
            {"policy_version": 1, "policy_hash": "a" * 64},
            1,
        )
        state.append(
            "policy_head_accepted",
            {"policy_version": 1, "policy_hash": "b" * 64},
            2,
        )
        state.append(
            "policy_head_accepted",
            {"policy_version": 2, "policy_hash": "c" * 64},
            3,
        )
        with self.assertRaisesRegex(PolicyEnvelopeError, "forked"):
            self.make_kernel(state=state)

    def test_identical_duplicate_head_is_not_a_fork(self):
        # Same version, same hash twice: a replayed head, not a fork.
        # The kernel governs under it as a restart.
        state = InMemoryKernelState()
        first = self.make_kernel(state=state)
        head = [r for r in state.audit if r["event"] == "policy_head_accepted"][0]
        state.append("policy_head_accepted", dict(head["payload"]), NOW + 1)
        second = self.make_kernel(state=state)
        self.assertEqual(first.policy_hash, second.policy_hash)
        self.assertEqual(first.policy_head, second.policy_head)

    def test_recorded_head_is_read_without_materializing_the_full_audit(self):
        # _recorded_policy_head used to iterate kernel.audit, so every
        # transition re-read the whole chain (~567 ms at 50,000 records
        # on SQLite). It now asks the state for head events only. A
        # kernel exposing only _state — no audit attribute at all —
        # must still read its head.
        from types import SimpleNamespace

        for state in self._states_with_filler_head():
            kernel = SimpleNamespace(_state=state)
            head = GovernanceKernel._recorded_policy_head(kernel)
            self.assertEqual(1, head["policy_version"])
            self.assertEqual("a" * 64, head["policy_hash"])

    def test_forked_chain_is_refused_without_materializing_the_full_audit(self):
        # The fork refusal from #200 must survive the targeted read:
        # the head lookup returns every head event, so a fork at any
        # version is still detected — not just a fork at the tip.
        from types import SimpleNamespace

        for state in self._states_with_filler_head(forked=True):
            kernel = SimpleNamespace(_state=state)
            with self.assertRaisesRegex(PolicyEnvelopeError, "forked"):
                GovernanceKernel._recorded_policy_head(kernel)

    def test_identical_duplicate_head_is_not_a_fork_on_the_targeted_read(self):
        from types import SimpleNamespace

        for state in self._states_with_filler_head(duplicate=True):
            kernel = SimpleNamespace(_state=state)
            head = GovernanceKernel._recorded_policy_head(kernel)
            self.assertEqual(1, head["policy_version"])
            self.assertEqual("a" * 64, head["policy_hash"])

    def test_audit_event_payloads_returns_only_the_requested_event(self):
        from pulpo.state import SQLiteKernelState

        import pathlib
        import tempfile

        with tempfile.TemporaryDirectory() as folder:
            states = [
                InMemoryKernelState(),
                SQLiteKernelState(pathlib.Path(folder) / "events.sqlite"),
            ]
            for state in states:
                state.append("decision", {"n": 1}, 1)
                state.append(
                    "policy_head_accepted",
                    {"policy_version": 1, "policy_hash": "a" * 64},
                    2,
                )
                state.append("decision", {"n": 2}, 3)
                state.append(
                    "policy_head_accepted",
                    {"policy_version": 2, "policy_hash": "b" * 64},
                    4,
                )
                state.append("decision", {"n": 3}, 5)
                payloads = state.audit_event_payloads("policy_head_accepted")
                self.assertEqual(
                    [
                        {"policy_version": 1, "policy_hash": "a" * 64},
                        {"policy_version": 2, "policy_hash": "b" * 64},
                    ],
                    payloads,
                )
                self.assertEqual([], state.audit_event_payloads("no_such_event"))

    def _states_with_filler_head(self, *, forked=False, duplicate=False):
        """Both backends holding filler records plus head event(s).

        The filler records are decisions, so the only head events are
        the ones this helper appends. The returned states have no
        kernel attached: the caller reads the head through a fake
        kernel exposing only _state.
        """
        from pulpo.state import SQLiteKernelState

        import pathlib
        import tempfile

        self._filler_tmp = tempfile.TemporaryDirectory()
        states = [
            InMemoryKernelState(),
            SQLiteKernelState(
                pathlib.Path(self._filler_tmp.name) / "filler.sqlite"
            ),
        ]
        for state in states:
            for i in range(50):
                state.append("decision", {"n": i}, 100 + i)
            state.append(
                "policy_head_accepted",
                {"policy_version": 1, "policy_hash": "a" * 64},
                200,
            )
            if forked:
                state.append(
                    "policy_head_accepted",
                    {"policy_version": 1, "policy_hash": "b" * 64},
                    201,
                )
            if duplicate:
                state.append(
                    "policy_head_accepted",
                    {"policy_version": 1, "policy_hash": "a" * 64},
                    201,
                )
            for i in range(50):
                state.append("decision", {"n": 100 + i}, 300 + i)
        self.addCleanup(self._filler_tmp.cleanup)
        return states

    def test_reopening_with_the_identical_head_is_a_restart_not_a_fork(self):
        state = InMemoryKernelState()
        first = self.make_kernel(state=state)
        second = self.make_kernel(state=state)
        self.assertEqual(first.policy_hash, second.policy_hash)
        self.assertEqual(first.policy_head, second.policy_head)
        heads = [r for r in state.audit if r["event"] == "policy_head_accepted"]
        self.assertEqual(1, len(heads))

    # (c) A valid signed envelope is accepted and the kernel governs under it.
    def test_valid_envelope_governs_and_permits_bind_to_the_versioned_hash(self):
        kernel = self.make_kernel()
        self.assertEqual(1, kernel.policy_head["policy_version"])
        self.assertEqual(kernel.policy_hash, kernel.policy_head["policy_hash"])
        self.assertEqual("require_approval", kernel.evaluate(self.intent).outcome)
        envelope = signed_envelope(kernel, self.intent, self.verifier, now_ns=NOW)
        decision = kernel.evaluate_with_approval(self.intent, envelope)
        self.assertEqual(("allow", "verified_approval"), (decision.outcome, decision.reason))
        self.assertTrue(kernel.consume(decision.permit, self.intent))
        self.assertFalse(kernel.consume(decision.permit, self.intent))

    def test_versioned_policy_hash_differs_from_the_legacy_hash(self):
        policy_v2 = replace(
            self.policy, version=2, previous_policy_hash=policy_hash_for(self.policy)
        )
        self.assertNotEqual(policy_hash_for(self.policy), policy_hash_for(policy_v2))
        self.assertEqual(
            policy_hash_for(self.policy),
            signed_policy_envelope(self.policy, self.verifier).policy_hash,
        )

    def test_head_is_recorded_in_the_canonical_audit_chain(self):
        kernel = self.make_kernel()
        heads = [r for r in kernel.audit if r["event"] == "policy_head_accepted"]
        self.assertEqual(1, len(heads))
        payload = heads[0]["payload"]
        self.assertEqual(1, payload["policy_version"])
        self.assertEqual(kernel.policy_hash, payload["policy_hash"])
        self.assertIsNone(payload["previous_policy_hash"])
        self.assertNotIn("signature", payload)
        self.assertTrue(kernel.verify_audit())

    # (d) The existing ceremony/approval paths still pass under a signed policy.
    def test_ceremony_path_passes_under_a_signed_policy(self):
        ceremony_verifier = HmacCeremonyTestVerifier()
        ceremony_trust = CeremonyTrust(
            authority_id=ceremony_verifier.authority_id,
            verifier_id=ceremony_verifier.verifier_id,
            key_id=ceremony_verifier.key_id,
            algorithm=ceremony_verifier.algorithm,
            key_fingerprint=ceremony_verifier.key_fingerprint,
            method="synthetic-test-ceremony",
            max_evidence_ttl_ns=500,
        )
        policy = replace(
            self.policy,
            ceremony_actions=frozenset({"push"}),
            ceremony_trust=ceremony_trust,
        )
        envelope = signed_policy_envelope(policy, self.verifier)
        kernel = GovernanceKernel(
            policy,
            approval_verifier=self.verifier,
            ceremony_verifier=ceremony_verifier,
            clock=lambda: NOW,
            policy_envelope=envelope,
        )
        approval = signed_envelope(kernel, self.intent, self.verifier, now_ns=NOW)
        trust = policy.ceremony_trust
        values = {
            "evidence_id": "ceremony-evidence-1",
            "authority_id": trust.authority_id,
            "verifier_id": trust.verifier_id,
            "key_id": trust.key_id,
            "method": trust.method,
            "trust_hash": trust.trust_hash,
            "approval_id": approval.approval_id,
            "envelope_hash": approval.envelope_hash,
            "intent_hash": kernel.intent_hash(self.intent),
            "policy_hash": kernel.policy_hash,
            "principal": self.intent.principal,
            "session_id": self.intent.session_id,
            "approval_nonce": approval.nonce,
            "issued_at_ns": NOW,
            "expires_at_ns": NOW + 200,
            "signature": "",
        }
        unsigned = CeremonyEvidence(**values)
        evidence = replace(
            unsigned, signature=ceremony_verifier.sign(unsigned.signing_bytes())
        )
        decision = kernel.evaluate_with_approval(
            self.intent, approval, ceremony_evidence=evidence
        )
        self.assertEqual(("allow", "verified_approval"), (decision.outcome, decision.reason))
        self.assertTrue(kernel.consume(decision.permit, self.intent))


class PolicyEnvelopeP1RegressionTests(unittest.TestCase):
    """Adversarial regressions for the three Codex P1 findings on PR #418.

    Each test is derived from the runtime reproduction in
    ~/workspace/goals/pulpo1-0-development/hidden_files/p1-verification-2026-11-27.md
    (script /tmp/repro418.py) and fails on the pre-fix code.
    """

    def setUp(self):
        self.verifier = HmacTestVerifier()
        self.policy = Policy(
            frozenset({"read", "push"}),
            100,
            frozenset({"push"}),
            authority_trust=trust_for(self.verifier),
        )
        self.envelope = signed_policy_envelope(self.policy, self.verifier)
        self.intent_push = Intent("agent:publisher", "push", "repo:origin/main", 0, SESSION)
        self.intent_read = Intent("agent:publisher", "read", "repo:origin/main", 0, SESSION)

    def make_kernel(self, *, policy=None, envelope=None, state=None):
        return GovernanceKernel(
            policy or self.policy,
            approval_verifier=self.verifier,
            clock=lambda: NOW,
            state=state,
            policy_envelope=self.envelope if envelope is None else envelope,
        )

    def advance_to_v2(self, state, *, max_cost=100):
        policy_v2 = replace(
            self.policy,
            version=2,
            previous_policy_hash=policy_hash_for(self.policy),
            max_cost=max_cost,
        )
        envelope_v2 = signed_policy_envelope(policy_v2, self.verifier)
        return self.make_kernel(policy=policy_v2, envelope=envelope_v2, state=state)

    # Finding 1: a long-lived kernel whose policy head is superseded by
    # another kernel on the same state must refuse at execution time,
    # on both the approval path and the plain evaluate/consume path.
    def test_stale_kernel_refuses_after_head_advances_on_shared_state(self):
        state = InMemoryKernelState()
        stale = self.make_kernel(state=state)
        self.advance_to_v2(state)
        approval = signed_envelope(stale, self.intent_push, self.verifier, now_ns=NOW)
        with self.assertRaisesRegex(PolicyEnvelopeError, "superseded"):
            stale.evaluate_with_approval(self.intent_push, approval)
        with self.assertRaisesRegex(PolicyEnvelopeError, "superseded"):
            stale.evaluate(self.intent_read)

    def test_stale_kernel_cannot_consume_a_permit_issued_before_supersession(self):
        state = InMemoryKernelState()
        stale = self.make_kernel(state=state)
        decision = stale.evaluate(self.intent_read)
        self.assertEqual("allow", decision.outcome)
        self.advance_to_v2(state)
        with self.assertRaisesRegex(PolicyEnvelopeError, "superseded"):
            stale.consume(decision.permit, self.intent_read)

    # Finding 2: two validly signed successors of the same predecessor,
    # constructed concurrently with both head-reads synchronized before
    # either append, cannot both land -- exactly one conflicting head
    # is refused and exactly one v2 head is recorded.
    def test_concurrent_conflicting_policy_heads_cannot_both_land(self):
        import threading

        state = InMemoryKernelState()
        self.make_kernel(state=state)
        policy_a = replace(
            self.policy,
            version=2,
            previous_policy_hash=policy_hash_for(self.policy),
            max_cost=100,
        )
        policy_b = replace(policy_a, max_cost=50)
        envelope_a = signed_policy_envelope(policy_a, self.verifier)
        envelope_b = signed_policy_envelope(policy_b, self.verifier)

        original = GovernanceKernel._recorded_policy_head
        barrier = threading.Barrier(2)

        def synchronized_head(kernel_self):
            head = original(kernel_self)
            envelope = getattr(kernel_self, "_policy_envelope", None)
            if (
                head is not None
                and head.get("policy_version") == 1
                and envelope is not None
                and envelope.version == 2
            ):
                try:
                    barrier.wait(timeout=5)
                except threading.BrokenBarrierError:
                    pass
            return head

        results = {}

        def build(name, policy, envelope):
            try:
                self.make_kernel(policy=policy, envelope=envelope, state=state)
                results[name] = "ACCEPTED"
            except Exception as exc:  # noqa: BLE001 - recorded for assertion
                results[name] = f"{type(exc).__name__}: {exc}"

        GovernanceKernel._recorded_policy_head = synchronized_head
        try:
            threads = [
                threading.Thread(target=build, args=("a", policy_a, envelope_a)),
                threading.Thread(target=build, args=("b", policy_b, envelope_b)),
            ]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(10)
        finally:
            GovernanceKernel._recorded_policy_head = original

        accepted = [name for name, result in results.items() if result == "ACCEPTED"]
        refused = [
            result for result in results.values() if result.startswith("PolicyEnvelopeError")
        ]
        self.assertEqual(1, len(accepted), results)
        self.assertEqual(1, len(refused), results)
        heads_v2 = [
            record["payload"]
            for record in state.audit
            if record["event"] == "policy_head_accepted"
            and record["payload"]["policy_version"] == 2
        ]
        self.assertEqual(1, len(heads_v2))

    # Finding: a malformed policy_head_accepted event was silently
    # skipped when the recorded head was read, so the kernel's view of
    # authority history dropped it. A valid hash chain does not make
    # the event's contents valid: any malformed head event must fail
    # closed instead of disappearing from the interpretation of
    # authority history.
    def test_malformed_policy_head_event_is_refused_not_skipped(self):
        # Each malformed head is refused on the live path by the head
        # reader on the next transition (audit verification does not
        # re-run on every transition, so the reader is the guard
        # there). At boot, the layer that understands the malformation
        # refuses first: a non-dict payload is an audit-malformed
        # record and fails boot verification, while a dict payload
        # with head-wrong fields passes audit shape and is refused by
        # the head reader during admission.
        boot_failures = [
            ({"policy_version": "2", "policy_hash": "a" * 64}, PolicyEnvelopeError, "recorded policy head event is malformed"),
            ({"policy_version": 2}, PolicyEnvelopeError, "recorded policy head event is malformed"),
            (["not", "a", "dict"], StateIntegrityError, "audit chain is invalid"),
        ]
        for malformed, boot_exc, boot_message in boot_failures:
            state = InMemoryKernelState()
            kernel = self.make_kernel(state=state)
            state.append("policy_head_accepted", malformed, NOW)
            with self.assertRaisesRegex(
                PolicyEnvelopeError, "recorded policy head event is malformed"
            ):
                kernel.evaluate(self.intent_push)
            with self.assertRaisesRegex(boot_exc, boot_message):
                self.make_kernel(state=state)
        # A malformed head as the only head event: the kernel must not
        # silently adopt a genesis head over it.
        state = InMemoryKernelState()
        state.append(
            "policy_head_accepted",
            {"policy_version": "1", "policy_hash": "b" * 64},
            NOW,
        )
        with self.assertRaisesRegex(
            PolicyEnvelopeError, "recorded policy head event is malformed"
        ):
            self.make_kernel(state=state)

    # Finding 3: omitting both the envelope and the approval verifier
    # must not construct a versioned kernel, nor a kernel over state
    # that already records a policy head.
    def test_missing_verifier_and_envelope_refused_for_versioned_policy(self):
        policy_v2 = replace(
            self.policy, version=2, previous_policy_hash=policy_hash_for(self.policy)
        )
        with self.assertRaisesRegex(
            PolicyEnvelopeError, "signed policy envelope is required"
        ):
            GovernanceKernel(policy_v2, clock=lambda: NOW)

    def test_missing_verifier_and_envelope_refused_with_recorded_head(self):
        state = InMemoryKernelState()
        self.make_kernel(state=state)
        with self.assertRaisesRegex(
            PolicyEnvelopeError, "signed policy envelope is required"
        ):
            GovernanceKernel(self.policy, clock=lambda: NOW, state=state)

if __name__ == "__main__":
    unittest.main()
