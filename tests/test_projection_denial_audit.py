"""Kernel build item #2 — projection-denial audit persistence.

Port of upstream Ironnember/Pulpo1.0 PR #372.

The gap (Codex P1 on upstream PR #366, P2 on PR #364, verified against
the source at the time): ``GovernedDirectiveProjection.evaluate``
returned its directive-scope denials — directive not active, parent
not active, mandate (``permits``) failure — directly, without a kernel
call, so no audit record was appended for them. Kernel-reached denials
append exactly one record (``decision``); consume denials append
exactly one (``permit_rejected``). A refused attempt at the projection
layer was therefore invisible to the canonical audit and to
reconciliation: ``NO_PERMIT != NO_GOVERNED_EFFECT`` was violated in the
evidence direction — the denial *was* a governed effect (evidence
should have been produced) that left no trace.

The fix pinned here: the projection reports each directive-scope
denial through the kernel's fixed-schema ``record_directive_denial``
verb, appending exactly one ``directive_denial`` record per denied
attempt, with the returned Decision unchanged in every field.

Fork adaptations (vs upstream #372):
- Upstream's budget-early-check path joined Preview when build
  item #1 (PR #369) was ported 2026-12-14, so the projection now
  routes all four denial paths through the verb.
- Preview's first port (3df2ef6) was taken from upstream head
  6eec5e1, before canonical's Codex fix round (merged head
  db372c9): the incident-report near-miss classification landed
  separately, and the denial clock posture (unavailable clock
  stamps 0, Decision unchanged) is pinned by the clock tests
  below.
- Upstream's signer test is NOT ported: Preview has no ``AuditSigner``
  (``InMemoryKernelState`` takes no signer; audit records are
  hash-chained only). The denial record goes through the same
  ``_append`` path as ``decision`` records, and the chain is verified
  by ``verify_audit`` in the tests below.
- The fixture passes a signed policy envelope: Preview's kernel
  requires one for a policy with pinned authority trust.
- The two upstream scenario pin-flips have no Preview target:
  ``tests/test_trajectory_epoch_incident_scenario.py`` and
  ``tests/test_tcp_tls_escape_incident_scenario.py`` do not exist in
  Preview, so that evidence is dropped, not ported.

Honesty label: the approval verifier is a same-process HMAC test
double, as in the facade fixtures.
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from pulpo import GovernanceKernel, Intent, Policy
from pulpo.directives import Directive, DirectiveAuthorityController, GovernedDirectiveProjection
from pulpo.kernel import AgentGrant
from pulpo.state import InMemoryKernelState, SQLiteKernelState
from tests.authority_support import HmacTestVerifier, signed_envelope, signed_policy_envelope, trust_for


NOW = 2_000_000
OPERATOR = "operator:owner"


def directive(**overrides):
    values = dict(
        directive_id="deploy-prod",
        version=1,
        issuer_authority_id="authority:test-owner",
        principal="agent:builder",
        allowed_actions=frozenset({"write"}),
        resource_prefixes=("repo:",),
        max_cost=5,
        issued_at_ns=1_000_000,
        expires_at_ns=3_000_000,
    )
    values.update(overrides)
    return Directive(**values)


class Fixture:
    def __init__(self, state=None, policy=None):
        self.verifier = HmacTestVerifier()
        self.policy = policy or Policy(
            frozenset({"write", "activate_directive", "revoke_directive"}),
            100,
            frozenset({"activate_directive", "revoke_directive"}),
            authority_trust=trust_for(self.verifier),
        )
        self.state = state if state is not None else InMemoryKernelState()
        self.kernel = GovernanceKernel(
            self.policy,
            b"kernel-secret",
            approval_verifier=self.verifier,
            policy_envelope=signed_policy_envelope(self.policy, self.verifier),
            clock=lambda: NOW,
            state=self.state,
        )
        self.controller = DirectiveAuthorityController(self.kernel)
        self.projection = GovernedDirectiveProjection(self.kernel)

    def envelope_for(self, operation, d, approval_id):
        intent = self.controller.authority_intent(operation, d, operator_principal=OPERATOR)
        return signed_envelope(
            self.kernel,
            intent,
            self.verifier,
            now_ns=NOW - 10,
            approval_id=approval_id,
            nonce=f"{approval_id}-nonce",
        )

    def activate(self, d, approval_id="act-1", parent=None):
        decision = self.controller.activate(
            d,
            self.envelope_for("activate_directive", d, approval_id),
            operator_principal=OPERATOR,
            parent_directive=parent,
        )
        assert decision.outcome == "allow", decision
        return decision

    def revoke(self, d, approval_id="rev-1"):
        decision = self.controller.revoke(
            d,
            self.envelope_for("revoke_directive", d, approval_id),
            operator_principal=OPERATOR,
        )
        assert decision.outcome == "allow", decision
        return decision

    def denials(self):
        return [r for r in self.state.audit if r["event"] == "directive_denial"]


class ProjectionDenialRecordTests(unittest.TestCase):
    def test_unknown_directive_denial_is_recorded_with_fixed_schema(self):
        fx = Fixture()
        d = directive()
        intent = Intent("agent:builder", "write", "repo:core", 3, "s1")
        before = len(fx.state.audit)
        decision = fx.projection.evaluate(intent, d)
        self.assertEqual(decision.outcome, "deny")
        self.assertEqual(decision.reason, "directive_not_authorized")
        self.assertEqual(len(fx.state.audit), before + 1)
        self.assertEqual(len(fx.denials()), 1)
        payload = fx.denials()[0]["payload"]
        self.assertEqual(
            payload,
            {
                "schema": "pulpo.directive-denial.v0",
                "directive_id": "deploy-prod",
                "version": 1,
                "directive_hash": d.directive_hash,
                "intent_hash": fx.kernel.intent_hash(intent),
                "principal": "agent:builder",
                "action": "write",
                "resource": "repo:core",
                "cost": 3,
                "session_id": "s1",
                "reason": "directive_not_authorized",
                "authority_effect": "none",
            },
        )
        self.assertTrue(fx.kernel.verify_audit())

    def test_revoked_directive_denial_is_recorded(self):
        fx = Fixture()
        d = directive()
        fx.activate(d)
        fx.revoke(d)
        decision = fx.projection.evaluate(Intent("agent:builder", "write", "repo:core", 1, "s1"), d)
        self.assertEqual(decision.reason, "directive_revoked")
        self.assertEqual(len(fx.denials()), 1)
        self.assertEqual(fx.denials()[0]["payload"]["reason"], "directive_revoked")

    def test_parent_revoked_denial_is_recorded_against_the_child(self):
        fx = Fixture()
        parent = directive()
        fx.activate(parent, "act-parent")
        child = directive(
            directive_id="deploy-child",
            parent_directive_hash=parent.directive_hash,
        )
        fx.activate(child, "act-child", parent=parent)
        fx.revoke(parent, "rev-parent")
        decision = fx.projection.evaluate(
            Intent("agent:builder", "write", "repo:core", 1, "s1"), child
        )
        self.assertEqual(decision.outcome, "deny")
        self.assertEqual(decision.reason, "directive_parent_revoked")
        self.assertEqual(len(fx.denials()), 1)
        payload = fx.denials()[0]["payload"]
        self.assertEqual(payload["directive_id"], "deploy-child")
        self.assertEqual(payload["directive_hash"], child.directive_hash)
        self.assertEqual(payload["reason"], "directive_parent_revoked")

    def test_mandate_failures_are_recorded(self):
        fx = Fixture()
        d = directive()
        fx.activate(d)
        cases = [
            (Intent("agent:builder", "delete", "repo:core", 1, "s1"), "directive_action_not_allowed"),
            (Intent("agent:other", "write", "repo:core", 1, "s1"), "directive_principal_mismatch"),
            (Intent("agent:builder", "write", "repo:core", 6, "s1"), "directive_budget_exceeded"),
            (Intent("agent:builder", "write", "db:core", 1, "s1"), "directive_resource_not_allowed"),
        ]
        for intent, reason in cases:
            decision = fx.projection.evaluate(intent, d)
            self.assertEqual(decision.outcome, "deny")
            self.assertEqual(decision.reason, reason)
        self.assertEqual([r["payload"]["reason"] for r in fx.denials()], [reason for _, reason in cases])
        self.assertTrue(fx.kernel.verify_audit())

    def test_allow_path_appends_no_denial_record(self):
        fx = Fixture()
        d = directive()
        fx.activate(d)
        intent = Intent("agent:builder", "write", "repo:core", 3, "s1")
        decision = fx.projection.evaluate(intent, d)
        self.assertEqual(decision.outcome, "allow")
        self.assertTrue(fx.kernel.consume(decision.permit, intent))
        self.assertEqual(fx.denials(), [])

    def test_kernel_path_denial_is_not_double_recorded(self):
        # The directive permits the intent (cost 4 <= directive max 5),
        # but the kernel's own agent grant caps the principal at 2:
        # the denial is the kernel's, recorded once as a decision —
        # and NOT again as a directive_denial.
        grant = AgentGrant("agent:builder", frozenset({"write"}), ("repo:",), 2)
        operator_grant = AgentGrant(
            OPERATOR, frozenset({"activate_directive", "revoke_directive"}), ("directive:",), 0
        )
        policy = Policy(
            frozenset({"write", "activate_directive", "revoke_directive"}),
            100,
            frozenset({"activate_directive", "revoke_directive"}),
            agent_grants=(grant, operator_grant),
            authority_trust=trust_for(HmacTestVerifier()),
        )
        fx = Fixture(policy=policy)
        d = directive()
        fx.activate(d)
        intent = Intent("agent:builder", "write", "repo:core", 4, "s1")
        decisions_before = len([r for r in fx.state.audit if r["event"] == "decision"])
        decision = fx.projection.evaluate(intent, d)
        self.assertEqual(decision.outcome, "deny")
        self.assertEqual(decision.reason, "agent_budget_exceeded")
        self.assertEqual(fx.denials(), [])
        decisions_after = len([r for r in fx.state.audit if r["event"] == "decision"])
        self.assertEqual(decisions_after, decisions_before + 1)

    def test_repeated_denials_append_one_record_each(self):
        fx = Fixture()
        d = directive()
        intent = Intent("agent:builder", "write", "repo:core", 3, "s1")
        for _ in range(3):
            fx.projection.evaluate(intent, d)
        self.assertEqual(len(fx.denials()), 3)
        self.assertTrue(fx.kernel.verify_audit())

    def test_denial_record_uses_the_kernel_clock(self):
        # The record time is resolved through the kernel's trusted
        # clock, not caller time.
        fx = Fixture()
        d = directive()
        fx.projection.evaluate(Intent("agent:builder", "write", "repo:core", 3, "s1"), d)
        self.assertEqual(len(fx.denials()), 1)
        self.assertEqual(fx.denials()[0]["timestamp_ns"], NOW)
        self.assertTrue(fx.kernel.verify_audit())


class ProjectionDenialClockPostureTests(unittest.TestCase):
    """Codex P2 on canonical PR #372: an unavailable clock must not
    change the fail-closed Decision or lose the denial record."""

    def _broken_clock_fixture(self, clock, state=None):
        fx = Fixture(state=state)
        fx.kernel._clock = clock
        return fx

    def _assert_degraded(self, fx, decision, reason):
        self.assertEqual(decision.outcome, "deny")
        self.assertEqual(decision.reason, reason)
        denials = [r for r in fx.kernel.audit if r["event"] == "directive_denial"]
        self.assertEqual(len(denials), 1)
        self.assertEqual(denials[0]["timestamp_ns"], 0)
        self.assertTrue(fx.kernel.verify_audit())

    def test_raising_and_none_clock_unknown_directive(self):
        for clock in (lambda: (_ for _ in ()).throw(RuntimeError("clock down")),
                      lambda: None):
            with self.subTest(clock=clock):
                fx = self._broken_clock_fixture(clock)
                decision = fx.projection.evaluate(
                    Intent("agent:builder", "write", "repo:core", 3, "s1"), directive())
                self._assert_degraded(fx, decision, "directive_not_authorized")

    def test_raising_and_none_clock_revoked_directive(self):
        for clock in (lambda: (_ for _ in ()).throw(RuntimeError("clock down")),
                      lambda: None):
            with self.subTest(clock=clock):
                fx = Fixture()
                d = directive()
                fx.activate(d)
                fx.revoke(d)
                fx.kernel._clock = clock
                decision = fx.projection.evaluate(
                    Intent("agent:builder", "write", "repo:core", 3, "s1"), d)
                self._assert_degraded(fx, decision, "directive_revoked")

    def test_raising_and_none_clock_parent_revoked(self):
        for clock in (lambda: (_ for _ in ()).throw(RuntimeError("clock down")),
                      lambda: None):
            with self.subTest(clock=clock):
                fx = Fixture()
                parent = directive(directive_id="parent", version=1)
                fx.activate(parent, approval_id="act-parent")
                child = directive(directive_id="child", version=1,
                                  parent_directive_hash=parent.directive_hash)
                fx.activate(child, approval_id="act-child", parent=parent)
                fx.revoke(parent, approval_id="rev-parent")
                fx.kernel._clock = clock
                decision = fx.projection.evaluate(
                    Intent("agent:builder", "write", "repo:core", 3, "s1"), child)
                self._assert_degraded(fx, decision, "directive_parent_revoked")

    def test_unavailable_clock_sqlite_backend(self):
        for clock in (lambda: (_ for _ in ()).throw(RuntimeError("clock down")),
                      lambda: None):
            with self.subTest(clock=clock):
                with tempfile.TemporaryDirectory() as tmp:
                    state = SQLiteKernelState(Path(tmp) / "kernel.db")
                    fx = self._broken_clock_fixture(clock, state=state)
                    decision = fx.projection.evaluate(
                        Intent("agent:builder", "write", "repo:core", 3, "s1"), directive())
                    self._assert_degraded(fx, decision, "directive_not_authorized")


if __name__ == "__main__":
    unittest.main()
