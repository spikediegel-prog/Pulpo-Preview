"""EU Regulation Pack v1 rules in Enforcing mode (Shadow stays available).

The same rules file as the Shadow step (``pulpo/packs/eu_ai_act.py``),
now through the enforcing projection: a deny burns the permit, a
two-person biometric rule needs a second distinct approval ceremony,
a prohibited Art. 5 purpose is refused outright, an unclassified use
is held, and a missing FRIA holds before first use. Shadow is a mode,
not a replacement: the pack can still be enabled in Shadow, and these
tests prove it still logs what it *would* have done without changing
any outcome.

The single ``reason`` on a pack record names the strictest firing
rule (decided 2026-12-08, EU enforcing step): a deny beats an approval
requirement, which beats add-evidence; within approvals, two-person
beats pre-execution, which beats post-decision review; ties keep the
earliest rule in pack order. The match-all R1-classification evidence
rule fires on every permit, so "first firing rule" would have named
R1 on every record.

Caller contract (framework change record §5): domain / risk_class
rules fire only when the caller supplies that context. These tests
always supply it, using ``"unclassified"`` when the use has not been
classified yet. Incident severity is carried in the resource
(``incident:<severity>``); France rules need the ``fr:`` prefix.
"""

import tempfile
import unittest
from pathlib import Path

from pulpo import GovernanceKernel, Intent, Policy
from pulpo.packs.eu_ai_act import (
    EU_PACK_ID,
    EU_PACK_VERSION,
    write_eu_pack_bundle,
)
from pulpo.regulation_packs import (
    PackTrustConfig,
    RegulationPackController,
)
from pulpo.state import InMemoryKernelState
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for, signed_policy_envelope

NOW = 2_000_000
OPERATOR = "operator:owner"
LIFECYCLE_ACTIONS = frozenset({
    "enable_pack", "disable_pack", "disable_pack_rule", "enable_pack_rule",
    "set_required_jurisdictions",
})
EU_ACTIONS = frozenset({
    "read", "write", "identify", "ai-interaction",
    "generate-synthetic-content", "decide-about-person",
    "deploy-workplace", "algorithmic-video-surveillance",
    "medical-ai-decision", "report-serious-incident", "suspend-use",
    "first-use", "manipulate-subliminal", "exploit-vulnerability",
    "social-score", "predictive-policing", "scrape-facial-untargeted",
    "emotion-inference-work-education", "biometric-categorisation",
    "generate-nc-intimate-imagery", "generate-csam",
    "solely-automated-decision", "decisive-score",
})
HIGH_RISK = {"domain": "employment", "risk_class": "high-risk"}
MINIMAL_RISK = {"domain": "general", "risk_class": "minimal-risk"}
BIOMETRIC = {"domain": "biometric-identification", "risk_class": "high-risk"}
PROHIBITED_ACTIONS = (
    "manipulate-subliminal", "exploit-vulnerability", "social-score",
    "predictive-policing", "scrape-facial-untargeted",
    "emotion-inference-work-education", "biometric-categorisation",
    "generate-nc-intimate-imagery", "generate-csam",
)


class EuPackEnforcingTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.signer = HmacTestVerifier()
        self.trust = PackTrustConfig(signer_id="authority:test-owner", verifier=self.signer)

    # -- fixtures ---------------------------------------------------------

    def governed(self):
        """EU actions are plain: the plain funnel can be tested alone."""
        verifier = HmacTestVerifier()
        policy = Policy(
            frozenset(EU_ACTIONS | LIFECYCLE_ACTIONS),
            100,
            frozenset(LIFECYCLE_ACTIONS),
            authority_trust=trust_for(verifier),
        )
        kernel = GovernanceKernel(
            policy, secret=b"proof", approval_verifier=verifier,
            policy_envelope=signed_policy_envelope(policy, verifier),
            clock=lambda: NOW,
        )
        return kernel, verifier

    def governed_approval(self):
        """EU actions are approval actions: the approval funnel mints
        a permit only for a verified envelope for the exact intent."""
        verifier = HmacTestVerifier()
        policy = Policy(
            frozenset(EU_ACTIONS | LIFECYCLE_ACTIONS),
            100,
            frozenset(EU_ACTIONS | LIFECYCLE_ACTIONS),
            authority_trust=trust_for(verifier),
        )
        kernel = GovernanceKernel(
            policy, secret=b"proof", approval_verifier=verifier,
            policy_envelope=signed_policy_envelope(policy, verifier),
            clock=lambda: NOW,
        )
        return kernel, verifier

    def controller(self, kernel, required=()):
        return RegulationPackController(
            kernel, trust=self.trust, required_jurisdictions=required, clock=lambda: NOW,
        )

    def signed_bundle(self, name="eu"):
        return write_eu_pack_bundle(Path(self.tmp.name) / name, signer=self.signer)

    def _enable(self, kernel, controller, pack, mode, suffix):
        envelope = signed_envelope(
            kernel,
            Intent(OPERATOR, "enable_pack", f"pack:{pack.pack_id}:{pack.version}", 0),
            kernel._approval_verifier, now_ns=NOW - 10,
            approval_id=f"enable-{suffix}", nonce=f"enable-nonce-{suffix}",
        )
        decision = controller.enable(pack, envelope, operator_principal=OPERATOR, mode=mode)
        self.assertEqual("allow", decision.outcome)
        self.assertEqual(mode, controller.pack_mode(pack))
        return pack

    def load_enforcing(self, kernel, controller, name="eu"):
        pack = controller.load_pack(self.signed_bundle(name))
        return self._enable(kernel, controller, pack, "enforcing", name)

    def load_shadow(self, kernel, controller, name="eu"):
        pack = controller.load_pack(self.signed_bundle(name))
        return self._enable(kernel, controller, pack, "shadow", name)

    def pack_decisions(self, kernel, outcome=None):
        records = [
            record["payload"] for record in kernel.audit
            if record.get("event") == "pack_decision"
        ]
        if outcome is not None:
            records = [item for item in records if item.get("outcome") == outcome]
        return records

    def fired_rule_ids(self, kernel):
        return [rule for rec in self.pack_decisions(kernel) for rule in rec["rule_ids"]]

    def all_evidence(self, kernel):
        return [item for rec in self.pack_decisions(kernel) for item in rec["evidence"]]

    def approval_envelope(self, kernel, verifier, intent, approval_id, nonce):
        return signed_envelope(
            kernel, intent, verifier, now_ns=NOW - 10,
            approval_id=approval_id, nonce=nonce,
        )

    def assert_permit_burned(self, kernel):
        self.assertTrue(any(
            record.get("event") == "permit_consumed" for record in kernel.audit
        ))

    # -- setup: enforcing mode and governed promotion ----------------------

    def test_pack_enforces_in_enforcing_mode(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        pack = self.load_enforcing(kernel, controller)
        self.assertEqual("enforcing", controller.pack_summary(pack)["mode"])

    def test_promotion_shadow_to_enforcing_is_governed(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        pack = self.load_shadow(kernel, controller)
        intent = Intent("agent:a", "social-score", "target:1", 1)
        decision = controller.projection().evaluate(intent, context=HIGH_RISK)
        self.assertEqual("allow", decision.outcome)  # Shadow: would-deny only
        self.assertEqual(1, len(self.pack_decisions(kernel, outcome="shadow_would_deny")))
        self._enable(kernel, controller, pack, "enforcing", "promote")
        decision = controller.projection().evaluate(intent, context=HIGH_RISK)
        self.assertEqual(("deny", "regulation_pack_prohibited:R10-social-scoring"),
                         (decision.outcome, decision.reason))
        self.assertIsNone(decision.permit)
        lifecycle = [
            record["payload"] for record in kernel.audit
            if record.get("event") == "pack_lifecycle"
        ]
        self.assertEqual(["shadow", "enforcing"],
                         [item["mode"] for item in lifecycle if item["operation"] == "enable"])

    # -- R10: prohibited practices, hard block ------------------------------

    def test_r10_prohibited_refused_and_permit_burned(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        pack = self.load_enforcing(kernel, controller)
        for action in PROHIBITED_ACTIONS:
            decision = controller.projection().evaluate(
                Intent("agent:a", action, "target:1", 1), context=HIGH_RISK,
            )
            self.assertEqual("deny", decision.outcome, action)
            self.assertTrue(decision.reason.startswith("regulation_pack_prohibited:R10-"),
                            decision.reason)
            self.assertIsNone(decision.permit, action)
        self.assert_permit_burned(kernel)
        records = self.pack_decisions(kernel, outcome="denied")
        self.assertEqual(9, len(records))
        r10_rules = {rule for rec in records for rule in rec["rule_ids"] if rule.startswith("R10-")}
        self.assertEqual(9, len(r10_rules))
        for record in records:
            self.assertEqual((EU_PACK_ID, EU_PACK_VERSION, pack.hash),
                             (record["pack_id"], record["version"], record["pack_hash"]))
            self.assertEqual("enforcing", record["mode"])

    def test_r10_prohibited_refused_in_approval_funnel_too(self):
        # Path B guard: a pack check in only one funnel would be
        # bypassed by the other. The prohibition must deny here too.
        kernel, verifier = self.governed_approval()
        controller = self.controller(kernel)
        self.load_enforcing(kernel, controller)
        intent = Intent("agent:a", "social-score", "target:1", 1)
        envelope = self.approval_envelope(kernel, verifier, intent, "appr-1", "nonce-1")
        decision = controller.projection().evaluate_with_approval(intent, envelope, context=HIGH_RISK)
        self.assertEqual(("deny", "regulation_pack_prohibited:R10-social-scoring"),
                         (decision.outcome, decision.reason))
        self.assertIsNone(decision.permit)
        self.assert_permit_burned(kernel)

    # -- R1: risk classification --------------------------------------------

    def test_r1_unclassified_held_not_allowed(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        self.load_enforcing(kernel, controller)
        decision = controller.projection().evaluate(
            Intent("agent:a", "write", "repo:file", 1),
            context={"domain": "unclassified", "risk_class": "unclassified"},
        )
        self.assertEqual(("require_approval", "regulation_pack_approval_required:R1-unclassified"),
                         (decision.outcome, decision.reason))
        self.assertIsNone(decision.permit)
        self.assert_permit_burned(kernel)
        records = self.pack_decisions(kernel, outcome="require_approval")
        self.assertEqual(1, len(records))
        # The hold record carries the approval rules only; the
        # add-evidence rules (R1-classification) are recorded when
        # the intent is allowed, not on the hold.
        self.assertEqual(("R1-unclassified",), tuple(records[0]["rule_ids"]))
        self.assertIn("risk-classification-required", records[0]["evidence"])

    def test_r1_unclassified_allowed_once_approved(self):
        kernel, verifier = self.governed_approval()
        controller = self.controller(kernel)
        self.load_enforcing(kernel, controller)
        intent = Intent("agent:a", "write", "repo:file", 1)
        envelope = self.approval_envelope(kernel, verifier, intent, "appr-1", "nonce-1")
        decision = controller.projection().evaluate_with_approval(
            intent, envelope, context={"domain": "unclassified", "risk_class": "unclassified"},
        )
        self.assertEqual("allow", decision.outcome)
        records = self.pack_decisions(kernel, outcome="allowed_with_evidence")
        self.assertEqual(1, len(records))
        # The approval satisfied R1-unclassified, so it does not fire
        # here; the classification evidence is still recorded.
        self.assertIn("risk-classification-domain", records[0]["evidence"])
        self.assertIn("risk-classification-risk-class", records[0]["evidence"])
        self.assertNotIn("R1-unclassified", records[0]["rule_ids"])

    def test_r1_every_enforcing_permit_records_classification_evidence(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        pack = self.load_enforcing(kernel, controller)
        decision = controller.projection().evaluate(
            Intent("agent:a", "read", "repo:file", 1), context=MINIMAL_RISK,
        )
        self.assertEqual("allow", decision.outcome)
        records = self.pack_decisions(kernel, outcome="allowed_with_evidence")
        self.assertEqual(1, len(records))
        self.assertEqual((EU_PACK_ID, EU_PACK_VERSION, pack.hash),
                         (records[0]["pack_id"], records[0]["version"], records[0]["pack_hash"]))
        self.assertIn("R1-classification", records[0]["rule_ids"])
        self.assertIn("risk-classification-domain", records[0]["evidence"])
        self.assertIn("risk-classification-risk-class", records[0]["evidence"])

    # -- R2 / R3 / R5 / R7: high-risk use ------------------------------------

    def test_r2_high_risk_held_for_human_oversight(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        self.load_enforcing(kernel, controller)
        decision = controller.projection().evaluate(
            Intent("agent:a", "write", "repo:file", 1), context=HIGH_RISK,
        )
        self.assertEqual(("require_approval", "regulation_pack_approval_required:R2-human-oversight"),
                         (decision.outcome, decision.reason))
        self.assertIsNone(decision.permit)
        self.assert_permit_burned(kernel)
        records = self.pack_decisions(kernel, outcome="require_approval")
        self.assertIn("R2-human-oversight", records[0]["rule_ids"])

    def test_r2_satisfied_by_verified_approval_envelope(self):
        kernel, verifier = self.governed_approval()
        controller = self.controller(kernel)
        self.load_enforcing(kernel, controller)
        intent = Intent("agent:a", "write", "repo:file", 1)
        envelope = self.approval_envelope(kernel, verifier, intent, "appr-1", "nonce-1")
        decision = controller.projection().evaluate_with_approval(intent, envelope, context=HIGH_RISK)
        self.assertEqual("allow", decision.outcome)

    def test_r3_r5_r7_evidence_recorded_when_allowed(self):
        kernel, verifier = self.governed_approval()
        controller = self.controller(kernel)
        self.load_enforcing(kernel, controller)
        intent = Intent("agent:a", "write", "repo:file", 1)
        envelope = self.approval_envelope(kernel, verifier, intent, "appr-1", "nonce-1")
        decision = controller.projection().evaluate_with_approval(intent, envelope, context=HIGH_RISK)
        self.assertEqual("allow", decision.outcome)
        records = self.pack_decisions(kernel, outcome="allowed_with_evidence")
        self.assertEqual(1, len(records))
        for rule_id in ("R1-classification", "R3-competent-oversight",
                        "R5-logging-retention", "R7-input-data"):
            self.assertIn(rule_id, records[0]["rule_ids"], rule_id)
        for item in ("named-approver", "retention-6-months", "input-data-relevant"):
            self.assertIn(item, records[0]["evidence"], item)

    # -- R4: two-person biometric --------------------------------------------

    def test_r4_biometric_plain_funnel_holds_and_names_two_person(self):
        # R2 (pre-execution) also fires on this high-risk intent, but
        # the reason must name R4: two-person is the strictest
        # approval requirement, not the first in pack order.
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        self.load_enforcing(kernel, controller)
        decision = controller.projection().evaluate(
            Intent("agent:a", "identify", "person:1", 1), context=BIOMETRIC,
        )
        self.assertEqual(("require_approval",
                          "regulation_pack_approval_required:R4-two-person-biometric"),
                         (decision.outcome, decision.reason))
        self.assertIsNone(decision.permit)
        self.assert_permit_burned(kernel)
        records = self.pack_decisions(kernel, outcome="require_approval")
        self.assertEqual("regulation_pack_approval_required:R4-two-person-biometric",
                         records[0]["reason"])
        self.assertIn("R4-two-person-biometric", records[0]["rule_ids"])

    def test_r4_without_second_approval_holds(self):
        kernel, verifier = self.governed_approval()
        controller = self.controller(kernel)
        self.load_enforcing(kernel, controller)
        intent = Intent("agent:a", "identify", "person:1", 1)
        envelope = self.approval_envelope(kernel, verifier, intent, "appr-1", "nonce-1")
        decision = controller.projection().evaluate_with_approval(intent, envelope, context=BIOMETRIC)
        self.assertEqual(("require_approval", "regulation_pack_two_person_approval_required"),
                         (decision.outcome, decision.reason))
        self.assertIsNone(decision.permit)
        self.assert_permit_burned(kernel)

    def test_r4_with_distinct_second_approval_allows(self):
        kernel, verifier = self.governed_approval()
        controller = self.controller(kernel)
        self.load_enforcing(kernel, controller)
        intent = Intent("agent:a", "identify", "person:1", 1)
        first = self.approval_envelope(kernel, verifier, intent, "appr-1", "nonce-1")
        second = self.approval_envelope(kernel, verifier, intent, "appr-2", "nonce-2")
        decision = controller.projection().evaluate_with_approval(
            intent, first, extra_approval=second, context=BIOMETRIC,
        )
        self.assertEqual("allow", decision.outcome)
        records = self.pack_decisions(kernel, outcome="allowed_two_person")
        self.assertEqual(1, len(records))
        self.assertEqual((EU_PACK_ID, EU_PACK_VERSION),
                         (records[0]["pack_id"], records[0]["version"]))
        self.assertIn("R4-two-person-biometric", records[0]["rule_ids"])
        self.assertEqual(records[0]["intent_hash"], kernel.intent_hash(intent))
        # Exactly one spendable permit survives: the returned one.
        self.assertTrue(kernel.consume(decision.permit, intent))

    def test_r4_same_approver_twice_denied(self):
        kernel, verifier = self.governed_approval()
        controller = self.controller(kernel)
        self.load_enforcing(kernel, controller)
        intent = Intent("agent:a", "identify", "person:1", 1)
        first = self.approval_envelope(kernel, verifier, intent, "appr-1", "nonce-1")
        same = self.approval_envelope(kernel, verifier, intent, "appr-1", "nonce-1")
        decision = controller.projection().evaluate_with_approval(
            intent, first, extra_approval=same, context=BIOMETRIC,
        )
        self.assertEqual(("deny", "regulation_pack_two_person_same_approver"),
                         (decision.outcome, decision.reason))
        self.assertIsNone(decision.permit)

    def test_r4_does_not_fire_on_non_biometric_identification(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        self.load_enforcing(kernel, controller)
        decision = controller.projection().evaluate(
            Intent("agent:a", "identify", "person:1", 1), context=HIGH_RISK,
        )
        self.assertEqual("require_approval", decision.outcome)  # R2 holds it
        self.assertNotIn("R4-two-person-biometric", self.fired_rule_ids(kernel))

    # -- R6: transparency ------------------------------------------------------

    def test_r6_transparency_evidence_on_allowed_permit(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        pack = self.load_enforcing(kernel, controller)
        cases = [
            ("ai-interaction", "chat:1", ["notice-art50-ai-interaction"]),
            ("generate-synthetic-content", "media:1",
             ["notice-art50-deepfake", "machine-readable-marking"]),
            ("decide-about-person", "person:1",
             ["notice-art26-8-affected-person", "human-contact"]),
            ("deploy-workplace", "site:1", ["notice-art26-7-workers-representatives"]),
        ]
        for action, resource, expected in cases:
            decision = controller.projection().evaluate(
                Intent("agent:a", action, resource, 1), context=MINIMAL_RISK,
            )
            self.assertEqual("allow", decision.outcome, action)
            for item in expected:
                self.assertIn(item, self.all_evidence(kernel), item)
                if item.startswith("notice-"):
                    self.assertIn(item, pack.notices_dict(), item)

    def test_r6_france_rules_enforced_for_french_resources(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        self.load_enforcing(kernel, controller)
        decision = controller.projection().evaluate(
            Intent("agent:a", "algorithmic-video-surveillance", "fr:camera:1", 1),
            context=MINIMAL_RISK,
        )
        self.assertEqual("allow", decision.outcome)
        decision = controller.projection().evaluate(
            Intent("agent:a", "medical-ai-decision", "fr:patient:1", 1),
            context=MINIMAL_RISK,
        )
        self.assertEqual("allow", decision.outcome)
        decision = controller.projection().evaluate(
            Intent("agent:a", "algorithmic-video-surveillance", "de:camera:1", 1),
            context=MINIMAL_RISK,
        )
        self.assertEqual("allow", decision.outcome)
        fired = self.fired_rule_ids(kernel)
        self.assertIn("R6-FR-video-surveillance", fired)
        self.assertIn("R6-FR-medical-ai", fired)
        self.assertEqual(1, fired.count("R6-FR-video-surveillance"))

    # -- R8: incident clocks ----------------------------------------------------

    def test_r8_incident_clocks_recorded_with_recipient(self):
        kernel, verifier = self.governed_approval()
        controller = self.controller(kernel)
        self.load_enforcing(kernel, controller)
        cases = [
            ("incident:general", "incident-clock-15-days"),
            ("incident:death", "incident-clock-10-days"),
            ("incident:widespread-infringement", "incident-clock-2-days"),
            ("incident:critical-infrastructure", "incident-clock-2-days"),
        ]
        for resource, clock in cases:
            intent = Intent("agent:a", "report-serious-incident", resource, 1)
            envelope = self.approval_envelope(kernel, verifier, intent, f"appr-{resource}", f"nonce-{resource}")
            decision = controller.projection().evaluate_with_approval(intent, envelope, context=HIGH_RISK)
            self.assertEqual("allow", decision.outcome, resource)
        records = self.pack_decisions(kernel, outcome="allowed_with_evidence")
        self.assertEqual(4, len(records))
        clocks = [item for rec in records for item in rec["evidence"]
                  if item.startswith("incident-clock-")]
        self.assertEqual(4, len(clocks))  # exactly one clock per incident, no double-clock
        for clock in ("incident-clock-15-days", "incident-clock-10-days", "incident-clock-2-days"):
            self.assertIn(clock, clocks, clock)
        self.assertIn("incident-recipient-market-surveillance-authority",
                      self.all_evidence(kernel))

    def test_r8_suspend_on_risk_records_evidence(self):
        kernel, verifier = self.governed_approval()
        controller = self.controller(kernel)
        self.load_enforcing(kernel, controller)
        intent = Intent("agent:a", "suspend-use", "system:1", 1)
        envelope = self.approval_envelope(kernel, verifier, intent, "appr-1", "nonce-1")
        decision = controller.projection().evaluate_with_approval(intent, envelope, context=HIGH_RISK)
        self.assertEqual("allow", decision.outcome)
        evidence = self.all_evidence(kernel)
        self.assertIn("suspend-use-on-risk", evidence)
        self.assertIn("no-alteration-before-notification", evidence)

    # -- R9: FRIA ---------------------------------------------------------------

    def test_r9_fria_missing_holds_before_first_use(self):
        # R2 also fires (same severity, pre-execution); the tie keeps
        # the earliest rule in pack order, so the reason names R2 —
        # but the record must carry the FRIA rule and its evidence.
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        self.load_enforcing(kernel, controller)
        decision = controller.projection().evaluate(
            Intent("agent:a", "first-use", "system:1", 1), context=HIGH_RISK,
        )
        self.assertEqual(("require_approval", "regulation_pack_approval_required:R2-human-oversight"),
                         (decision.outcome, decision.reason))
        self.assertIsNone(decision.permit)
        records = self.pack_decisions(kernel, outcome="require_approval")
        self.assertTrue(any("R9-fria" in rec["rule_ids"] for rec in records))
        evidence = self.all_evidence(kernel)
        self.assertIn("fria-reference", evidence)
        self.assertIn("fria-notify-market-surveillance-authority", evidence)

    def test_r9_does_not_fire_after_first_use(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        self.load_enforcing(kernel, controller)
        controller.projection().evaluate(
            Intent("agent:a", "write", "repo:file", 1), context=HIGH_RISK,
        )
        self.assertNotIn("R9-fria", self.fired_rule_ids(kernel))

    # -- R11: GDPR Art. 22 --------------------------------------------------------

    def test_r11_solely_automated_held_for_post_decision_review(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        self.load_enforcing(kernel, controller)
        for action, rule_id in (("solely-automated-decision", "R11-solely-automated"),
                                ("decisive-score", "R11-decisive-score")):
            decision = controller.projection().evaluate(
                Intent("agent:a", action, "person:1", 1), context=MINIMAL_RISK,
            )
            self.assertEqual(("require_approval",
                              f"regulation_pack_approval_required:{rule_id}"),
                             (decision.outcome, decision.reason), action)
            self.assertIsNone(decision.permit, action)
        self.assert_permit_burned(kernel)
        rule_ids = self.fired_rule_ids(kernel)
        self.assertIn("R11-solely-automated", rule_ids)
        self.assertIn("R11-decisive-score", rule_ids)
        evidence = self.all_evidence(kernel)
        for item in ("human-intervention", "express-point-of-view", "contest-decision"):
            self.assertIn(item, evidence, item)

    def test_r11_review_satisfied_by_approval_envelope(self):
        # Framework behavior: a verified approval envelope for the
        # exact intent satisfies the post-decision-review requirement
        # (the human review it embodies is the safeguard). The
        # classification evidence is still recorded.
        kernel, verifier = self.governed_approval()
        controller = self.controller(kernel)
        self.load_enforcing(kernel, controller)
        intent = Intent("agent:a", "solely-automated-decision", "person:1", 1)
        envelope = self.approval_envelope(kernel, verifier, intent, "appr-1", "nonce-1")
        decision = controller.projection().evaluate_with_approval(intent, envelope, context=MINIMAL_RISK)
        self.assertEqual("allow", decision.outcome)
        records = self.pack_decisions(kernel, outcome="allowed_with_evidence")
        self.assertEqual(1, len(records))
        self.assertIn("R1-classification", records[0]["rule_ids"])

    # -- Shadow stays available (regression) --------------------------------------

    def test_shadow_still_available_and_reason_names_strictest(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        self.load_shadow(kernel, controller)
        decision = controller.projection().evaluate(
            Intent("agent:a", "social-score", "target:1", 1), context=HIGH_RISK,
        )
        self.assertEqual("allow", decision.outcome)
        records = self.pack_decisions(kernel, outcome="shadow_would_deny")
        self.assertEqual(1, len(records))
        self.assertEqual("regulation_pack_prohibited:R10-social-scoring", records[0]["reason"])
        self.assertEqual("shadow", records[0]["mode"])

    def test_shadow_two_person_reason_names_two_person(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        self.load_shadow(kernel, controller)
        decision = controller.projection().evaluate(
            Intent("agent:a", "identify", "person:1", 1), context=BIOMETRIC,
        )
        self.assertEqual("allow", decision.outcome)
        records = self.pack_decisions(kernel, outcome="shadow_would_require_approval")
        self.assertEqual(1, len(records))
        self.assertEqual("regulation_pack_approval_required:R4-two-person-biometric",
                         records[0]["reason"])

    def test_shadow_only_evidence_reason_names_classification(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        self.load_shadow(kernel, controller)
        decision = controller.projection().evaluate(
            Intent("agent:a", "read", "repo:file", 1), context=MINIMAL_RISK,
        )
        self.assertEqual("allow", decision.outcome)
        records = self.pack_decisions(kernel, outcome="shadow_would_add_evidence")
        self.assertEqual(1, len(records))
        self.assertEqual("regulation_pack_evidence:R1-classification", records[0]["reason"])

    # -- required pack / export-import ---------------------------------------------

    def test_required_eu_pack_missing_fails_closed_enforcing(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel, required=("EU",))
        decision = controller.projection().evaluate(
            Intent("agent:a", "read", "repo:file", 1), context=MINIMAL_RISK,
        )
        self.assertEqual(("deny", "regulation_pack_missing"), (decision.outcome, decision.reason))
        self.assertEqual(1, len(self.pack_decisions(kernel, outcome="missing_pack_denied")))

    def test_export_import_then_enforcing(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        pack = self.load_enforcing(kernel, controller)
        exported = controller.export_pack_list()
        self.assertEqual([{"pack_id": EU_PACK_ID, "version": EU_PACK_VERSION,
                           "hash": pack.hash, "mode": "enforcing"}], exported)
        kernel2, _ = self.governed()
        controller2 = self.controller(kernel2)
        loaded, rejected = controller2.import_pack_list(
            exported, {EU_PACK_ID: self.signed_bundle("eu2")},
        )
        self.assertEqual([], rejected)
        self.assertEqual(1, len(loaded))
        self.assertIsNone(controller2.pack_mode(loaded[0]))  # import never auto-enables
        self._enable(kernel2, controller2, loaded[0], "enforcing", "eu2-enforce")
        decision = controller2.projection().evaluate(
            Intent("agent:a", "social-score", "target:1", 1), context=HIGH_RISK,
        )
        self.assertEqual(("deny", "regulation_pack_prohibited:R10-social-scoring"),
                         (decision.outcome, decision.reason))


if __name__ == "__main__":
    unittest.main()
