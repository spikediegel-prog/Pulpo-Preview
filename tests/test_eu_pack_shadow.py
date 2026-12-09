"""EU Regulation Pack v1 rules in Shadow (no EU enforcing yet).

The pack is declarative data (``pulpo/packs/eu_ai_act.py``); these
tests sign a copy with the test double, load it through the merged
framework, enable it in Shadow, and check what it *would* have
done — through the projection, never by calling the rules directly.
Shadow changes no permit outcome: every decision below is still
``allow`` from the kernel, with a ``pack_decision`` Shadow record
beside it. Enforcing is a separate step, not tested here.

Caller contract (framework change record §5): domain / risk_class
rules fire only when the caller supplies that context. These tests
always supply it, using ``"unclassified"`` when the use has not
been classified yet.
"""

import json
import tempfile
import unittest
from pathlib import Path

from pulpo import GovernanceKernel, Intent, Policy
from pulpo.packs.eu_ai_act import (
    EU_EXPIRES_NS,
    EU_PACK_ID,
    EU_PACK_VERSION,
    EU_PROHIBITED,
    EU_RULES,
    write_eu_pack_bundle,
)
from pulpo.regulation_packs import (
    PackRejected,
    PackTrustConfig,
    RegulationPackController,
    load_pack_bundle,
    shadow_evaluate,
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
BIOMETRIC = {"domain": "biometric-identification", "risk_class": "high-risk"}


class EuPackShadowTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.signer = HmacTestVerifier()
        self.trust = PackTrustConfig(signer_id="authority:test-owner", verifier=self.signer)

    # -- fixtures ---------------------------------------------------------

    def governed(self):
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

    def controller(self, kernel):
        return RegulationPackController(
            kernel, trust=self.trust, required_jurisdictions=(), clock=lambda: NOW,
        )

    def signed_bundle(self, name="eu"):
        return write_eu_pack_bundle(Path(self.tmp.name) / name, signer=self.signer)

    def load_shadow(self, kernel, controller, name="eu"):
        pack = controller.load_pack(self.signed_bundle(name))
        envelope = signed_envelope(
            kernel,
            Intent(OPERATOR, "enable_pack", f"pack:{pack.pack_id}:{pack.version}", 0),
            kernel._approval_verifier, now_ns=NOW - 10,
            approval_id=f"enable-{name}", nonce=f"enable-nonce-{name}",
        )
        decision = controller.enable(pack, envelope, operator_principal=OPERATOR, mode="shadow")
        self.assertEqual("allow", decision.outcome)
        self.assertEqual("shadow", controller.pack_mode(pack))
        return pack

    def shadow_records(self, kernel, outcome=None):
        records = [
            record["payload"] for record in kernel.audit
            if record.get("event") == "pack_decision"
        ]
        if outcome is not None:
            records = [item for item in records if item.get("outcome") == outcome]
        return records

    def evaluate_shadow(self, kernel, controller, action, resource, context=None):
        intent = Intent("agent:a", action, resource, 1)
        decision = controller.projection().evaluate(intent, context=context)
        self.assertEqual("allow", decision.outcome)  # Shadow never changes the outcome
        return decision

    # -- the bundle --------------------------------------------------------

    def test_bundle_matches_spec(self):
        pack = load_pack_bundle(self.signed_bundle(), self.trust, clock=lambda: NOW)
        self.assertEqual((EU_PACK_ID, EU_PACK_VERSION, "EU"),
                         (pack.pack_id, pack.version, pack.jurisdiction))
        self.assertEqual(30, len(pack.rules))
        rule_ids = {rule.rule_id for rule in pack.rules}
        for spec_rule in ("R1", "R2", "R3", "R4", "R5", "R6", "R7", "R8", "R9", "R10", "R11"):
            self.assertTrue(any(item.startswith(spec_rule + "-") for item in rule_ids), spec_rule)
        self.assertEqual(EU_EXPIRES_NS, pack.expires_ns)
        self.assertEqual(("en",), pack.languages)
        self.assertIsNotNone(pack.coverage_description("FR"))
        self.assertIn("CNIL", pack.coverage_description("FR"))
        self.assertEqual(pack.hash, pack.content_hash())
        self.assertEqual(9, len(pack.prohibited))

    def test_no_provider_duties_in_pack(self):
        haystack = json.dumps({"rules": EU_RULES, "prohibited": list(EU_PROHIBITED)}).lower()
        for forbidden in ("conformity-assessment", "ce-marking", "eu-database",
                          "gpai", "frontier-model", "risk-management-system",
                          "quality-management-system", "technical-documentation"):
            self.assertNotIn(forbidden, haystack, forbidden)

    def test_reference_bundle_is_unsigned_and_fails_closed(self):
        reference = Path(__file__).resolve().parent.parent / "pulpo" / "packs" / "eu-ai-act"
        with self.assertRaises(PackRejected) as caught:
            load_pack_bundle(reference, self.trust, clock=lambda: NOW)
        self.assertEqual("pack_signature_invalid", caught.exception.reason)

    def test_reference_bundle_matches_module_data(self):
        reference = Path(__file__).resolve().parent.parent / "pulpo" / "packs" / "eu-ai-act"
        self.assertEqual(
            EU_RULES, json.loads((reference / "rules.json").read_text()),
        )
        self.assertEqual(
            list(EU_PROHIBITED), json.loads((reference / "prohibited.json").read_text()),
        )
        manifest = json.loads((reference / "manifest.json").read_text())
        self.assertEqual((EU_PACK_ID, EU_PACK_VERSION), (manifest["pack_id"], manifest["version"]))
        signed = load_pack_bundle(self.signed_bundle(), self.trust, clock=lambda: NOW)
        self.assertEqual(signed.hash, manifest["hash"])

    def test_tampered_signed_bundle_fails_closed(self):
        directory = self.signed_bundle()
        rules = json.loads((directory / "rules.json").read_text())
        rules[0]["evidence"] = ["tampered-evidence"]
        (directory / "rules.json").write_text(json.dumps(rules))
        with self.assertRaises(PackRejected) as caught:
            load_pack_bundle(directory, self.trust, clock=lambda: NOW)
        self.assertEqual("pack_hash_mismatch", caught.exception.reason)

    # -- R1: risk classification -------------------------------------------

    def test_r1_every_permit_records_classification_evidence(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        self.load_shadow(kernel, controller)
        self.evaluate_shadow(kernel, controller, "write", "repo:file", HIGH_RISK)
        records = self.shadow_records(kernel)
        self.assertEqual(1, len(records))
        self.assertIn("R1-classification", records[0]["rule_ids"])
        self.assertIn("risk-classification-domain", records[0]["evidence"])
        self.assertIn("risk-classification-risk-class", records[0]["evidence"])

    def test_r1_unclassified_would_hold_and_high_risk_rules_do_not_fire(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        self.load_shadow(kernel, controller)
        self.evaluate_shadow(
            kernel, controller, "write", "repo:file",
            {"domain": "unclassified", "risk_class": "unclassified"},
        )
        records = self.shadow_records(kernel, outcome="shadow_would_require_approval")
        self.assertEqual(1, len(records))
        # R1-classification (match-all) fires on every permit as well.
        self.assertEqual(("R1-classification", "R1-unclassified"), tuple(records[0]["rule_ids"]))
        self.assertNotIn("R2-human-oversight",
                         [rule for rec in self.shadow_records(kernel) for rule in rec["rule_ids"]])

    # -- R2 / R3 / R5 / R7: high-risk use ----------------------------------

    def test_r2_r3_r5_r7_fire_on_high_risk_use(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        self.load_shadow(kernel, controller)
        self.evaluate_shadow(kernel, controller, "write", "repo:file", HIGH_RISK)
        fired = [rule for rec in self.shadow_records(kernel) for rule in rec["rule_ids"]]
        for rule_id in ("R1-classification", "R2-human-oversight", "R3-competent-oversight",
                        "R5-logging-retention", "R7-input-data"):
            self.assertIn(rule_id, fired, rule_id)
        records = self.shadow_records(kernel, outcome="shadow_would_require_approval")
        self.assertEqual(1, len(records))
        self.assertIn("R2-human-oversight", records[0]["rule_ids"])
        evidence = [item for rec in self.shadow_records(kernel) for item in rec["evidence"]]
        for item in ("human-oversight-override-reverse-stop", "retention-6-months",
                     "input-data-relevant", "named-approver"):
            self.assertIn(item, evidence, item)

    def test_r2_does_not_fire_on_minimal_risk_use(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        self.load_shadow(kernel, controller)
        self.evaluate_shadow(
            kernel, controller, "read", "repo:file",
            {"domain": "general", "risk_class": "minimal-risk"},
        )
        fired = [rule for rec in self.shadow_records(kernel) for rule in rec["rule_ids"]]
        self.assertNotIn("R2-human-oversight", fired)
        self.assertIn("R1-classification", fired)

    # -- R4: two-person biometric ------------------------------------------

    def test_r4_biometric_would_require_two_person(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        self.load_shadow(kernel, controller)
        intent = Intent("agent:a", "identify", "person:1", 1)
        observations = shadow_evaluate(
            intent, controller.loaded_packs()[0], context=BIOMETRIC,
        )
        r4 = [obs for obs in observations if obs.rule_id == "R4-two-person-biometric"]
        self.assertEqual(1, len(r4))
        self.assertEqual("require_approval", r4[0].would)
        decision = controller.projection().evaluate(intent, context=BIOMETRIC)
        self.assertEqual("allow", decision.outcome)
        records = self.shadow_records(kernel, outcome="shadow_would_require_approval")
        self.assertTrue(any("R4-two-person-biometric" in rec["rule_ids"] for rec in records))

    def test_r4_does_not_fire_on_non_biometric_identification(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        self.load_shadow(kernel, controller)
        self.evaluate_shadow(kernel, controller, "identify", "person:1", HIGH_RISK)
        fired = [rule for rec in self.shadow_records(kernel) for rule in rec["rule_ids"]]
        self.assertNotIn("R4-two-person-biometric", fired)

    # -- R6: transparency ---------------------------------------------------

    def test_r6_transparency_notices(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        pack = self.load_shadow(kernel, controller)
        cases = [
            ("ai-interaction", "chat:1", ["notice-art50-ai-interaction"]),
            ("generate-synthetic-content", "media:1",
             ["notice-art50-deepfake", "machine-readable-marking"]),
            ("decide-about-person", "person:1",
             ["notice-art26-8-affected-person", "human-contact"]),
            ("deploy-workplace", "site:1", ["notice-art26-7-workers-representatives"]),
        ]
        for action, resource, expected in cases:
            self.evaluate_shadow(kernel, controller, action, resource, HIGH_RISK)
            evidence = [item for rec in self.shadow_records(kernel) for item in rec["evidence"]]
            for item in expected:
                self.assertIn(item, evidence, item)
            for item in expected:
                if item.startswith("notice-"):
                    self.assertIn(item, pack.notices_dict(), item)

    def test_r6_france_rules_only_fire_for_french_resources(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        self.load_shadow(kernel, controller)
        self.evaluate_shadow(
            kernel, controller, "algorithmic-video-surveillance", "fr:camera:1", HIGH_RISK,
        )
        self.evaluate_shadow(
            kernel, controller, "medical-ai-decision", "fr:patient:1", HIGH_RISK,
        )
        self.evaluate_shadow(
            kernel, controller, "algorithmic-video-surveillance", "de:camera:1", HIGH_RISK,
        )
        fired = [rule for rec in self.shadow_records(kernel) for rule in rec["rule_ids"]]
        self.assertIn("R6-FR-video-surveillance", fired)
        self.assertIn("R6-FR-medical-ai", fired)
        self.assertEqual(1, fired.count("R6-FR-video-surveillance"))

    # -- R8: incident clocks -------------------------------------------------

    def test_r8_incident_clocks_by_severity(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        self.load_shadow(kernel, controller)
        cases = [
            ("incident:general", "incident-clock-15-days"),
            ("incident:death", "incident-clock-10-days"),
            ("incident:widespread-infringement", "incident-clock-2-days"),
            ("incident:critical-infrastructure", "incident-clock-2-days"),
        ]
        for resource, clock in cases:
            self.evaluate_shadow(
                kernel, controller, "report-serious-incident", resource, HIGH_RISK,
            )
            evidence = [item for rec in self.shadow_records(kernel) for item in rec["evidence"]]
            self.assertIn(clock, evidence, clock)
            self.assertIn("incident-recipient-market-surveillance-authority", evidence)
        clocks = [item for rec in self.shadow_records(kernel) for item in rec["evidence"]
                  if item.startswith("incident-clock-")]
        self.assertEqual(4, len(clocks))  # exactly one clock per incident, no double-clock

    def test_r8_suspend_on_risk_records_evidence(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        self.load_shadow(kernel, controller)
        self.evaluate_shadow(kernel, controller, "suspend-use", "system:1", HIGH_RISK)
        evidence = [item for rec in self.shadow_records(kernel) for item in rec["evidence"]]
        self.assertIn("suspend-use-on-risk", evidence)
        self.assertIn("no-alteration-before-notification", evidence)

    # -- R9: FRIA -------------------------------------------------------------

    def test_r9_fria_missing_would_hold_before_first_use(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        self.load_shadow(kernel, controller)
        self.evaluate_shadow(kernel, controller, "first-use", "system:1", HIGH_RISK)
        records = self.shadow_records(kernel, outcome="shadow_would_require_approval")
        self.assertTrue(any("R9-fria" in rec["rule_ids"] for rec in records))
        evidence = [item for rec in self.shadow_records(kernel) for item in rec["evidence"]]
        self.assertIn("fria-reference", evidence)
        self.assertIn("fria-notify-market-surveillance-authority", evidence)

    def test_r9_does_not_fire_after_first_use(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        self.load_shadow(kernel, controller)
        self.evaluate_shadow(kernel, controller, "write", "repo:file", HIGH_RISK)
        fired = [rule for rec in self.shadow_records(kernel) for rule in rec["rule_ids"]]
        self.assertNotIn("R9-fria", fired)

    # -- R10: prohibited practices --------------------------------------------

    def test_r10_prohibited_would_be_refused(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        pack = self.load_shadow(kernel, controller)
        for action in ("manipulate-subliminal", "exploit-vulnerability", "social-score",
                       "predictive-policing", "scrape-facial-untargeted",
                       "emotion-inference-work-education", "biometric-categorisation",
                       "generate-nc-intimate-imagery", "generate-csam"):
            self.evaluate_shadow(kernel, controller, action, "target:1", HIGH_RISK)
        records = self.shadow_records(kernel, outcome="shadow_would_deny")
        self.assertEqual(9, len(records))
        # One record per prohibited intent; each names its R10 rule
        # among the firing rules (R1-classification fires on every
        # permit, so it shares the record). The record's single
        # ``reason`` names the strictest firing rule — the R10
        # prohibition, not R1-classification (enforcing step,
        # 2026-12-08).
        r10_rules = {rule for rec in records for rule in rec["rule_ids"] if rule.startswith("R10-")}
        self.assertEqual(9, len(r10_rules))
        self.assertTrue(all(item.startswith("R10-") for item in r10_rules))
        for rule in pack.rules:
            if rule.rule_id.startswith("R10-"):
                self.assertTrue(rule.prohibited, rule.rule_id)

    def test_r10_prohibited_list_matches_r10_rules(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        pack = self.load_shadow(kernel, controller)
        self.assertEqual(9, len(pack.prohibited))
        self.assertEqual(len(set(pack.prohibited)), len(pack.prohibited))

    # -- R11: GDPR Art. 22 ------------------------------------------------------

    def test_r11_solely_automated_would_require_post_decision_review(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        self.load_shadow(kernel, controller)
        for action in ("solely-automated-decision", "decisive-score"):
            self.evaluate_shadow(kernel, controller, action, "person:1", HIGH_RISK)
        records = self.shadow_records(kernel, outcome="shadow_would_require_approval")
        rule_ids = [rule for rec in records for rule in rec["rule_ids"]]
        self.assertIn("R11-solely-automated", rule_ids)
        self.assertIn("R11-decisive-score", rule_ids)
        evidence = [item for rec in self.shadow_records(kernel) for item in rec["evidence"]]
        for item in ("human-intervention", "express-point-of-view", "contest-decision"):
            self.assertIn(item, evidence, item)

    # -- Shadow evidence ---------------------------------------------------------

    def test_shadow_observations_carry_pack_identity_and_evidence(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        pack = self.load_shadow(kernel, controller)
        self.evaluate_shadow(kernel, controller, "social-score", "target:1", HIGH_RISK)
        records = self.shadow_records(kernel)
        self.assertEqual(1, len(records))
        record = records[0]
        self.assertEqual((EU_PACK_ID, EU_PACK_VERSION, pack.hash),
                         (record["pack_id"], record["version"], record["pack_hash"]))
        self.assertEqual("shadow", record["mode"])
        self.assertEqual("shadow_would_deny", record["outcome"])
        self.assertIn("R10-social-scoring", record["rule_ids"])
        self.assertEqual(record["intent_hash"], kernel.intent_hash(
            Intent("agent:a", "social-score", "target:1", 1)))

    def test_shadow_is_pure_and_exactly_one_record_per_pack_per_intent(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        pack = self.load_shadow(kernel, controller)
        intent = Intent("agent:a", "social-score", "target:1", 1)
        before = kernel.audit_count()
        observations = shadow_evaluate(intent, pack, context=HIGH_RISK)
        self.assertEqual(kernel.audit_count(), before)
        self.assertTrue(any(obs.rule_id == "R10-social-scoring" for obs in observations))
        self.assertEqual("deny", [obs.would for obs in observations
                                  if obs.rule_id == "R10-social-scoring"][0])
        decision = controller.projection().evaluate(intent, context=HIGH_RISK)
        self.assertEqual("allow", decision.outcome)
        self.assertEqual(1, len(self.shadow_records(kernel)))

    def test_disable_warning_names_eu_rules(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        pack = self.load_shadow(kernel, controller)
        self.evaluate_shadow(kernel, controller, "social-score", "target:1", HIGH_RISK)
        warning = controller.disable_warning(pack)
        for rule_id in ("R4-two-person-biometric", "R10-social-scoring",
                        "R5-logging-retention", "R8-incident-15d", "R9-fria"):
            self.assertIn(rule_id, warning.text, rule_id)
        self.assertEqual(1, warning.recent_shadow_would_deny)

    def test_export_import_roundtrip_keeps_pack_shadow_only(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        pack = self.load_shadow(kernel, controller)
        exported = controller.export_pack_list()
        self.assertEqual([{"pack_id": EU_PACK_ID, "version": EU_PACK_VERSION,
                           "hash": pack.hash, "mode": "shadow"}], exported)
        kernel2, _ = self.governed()
        controller2 = self.controller(kernel2)
        loaded, rejected = controller2.import_pack_list(
            exported, {EU_PACK_ID: self.signed_bundle("eu2")},
        )
        self.assertEqual([], rejected)
        self.assertEqual(1, len(loaded))
        self.assertIsNone(controller2.pack_mode(loaded[0]))  # import never auto-enables


if __name__ == "__main__":
    unittest.main()
