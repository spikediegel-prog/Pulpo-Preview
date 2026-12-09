"""California Regulation Pack v1 rules in Shadow (no CA enforcing yet).

The pack is declarative data (``pulpo/packs/california.py``); these
tests sign a copy with the test double, load it through the merged
framework, enable it in Shadow, and check what it *would* have
done — through the projection, never by calling the rules directly.
Shadow changes no permit outcome: every decision below is still
``allow`` from the kernel, with a ``pack_decision`` Shadow record
beside it. Enforcing is a separate step, not tested here.

Caller contract (framework change record §5, EU Shadow change
record §5): domain / risk_class rules fire only when the caller
supplies that context. These tests always supply it, using
``"unclassified"`` when the use has not been classified yet.
Reliance state for SB 947 and opt-out state for CCPA ADMT are
carried in the action itself (see the pack module docstring).

Legal content is Unknown: the SB 947 effective date is disputed in
the survey (DLA/Crowell 1 Jul 2027 vs Foley 1 Jan 2027) and is
flagged, not resolved, here.
"""

import json
import tempfile
import unittest
from pathlib import Path

from pulpo import GovernanceKernel, Intent, Policy
from pulpo.packs.california import (
    CA_EXPIRES_NS,
    CA_MANIFEST,
    CA_PACK_ID,
    CA_PACK_VERSION,
    CA_PROHIBITED,
    CA_RULES,
    write_california_pack_bundle,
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
CA_ACTIONS = frozenset({
    "read", "write",
    "ads-discipline-terminate-sole-reliance",
    "ads-discipline-terminate-primary-reliance",
    "ads-discipline-terminate-uncorroborated",
    "request-data-description",
    "ads-infer-protected-status",
    "ads-predict-retaliate-legal-rights",
    "admt-significant-decision", "admt-opt-out",
    "admt-human-reviewer-appeal", "admt-decision-opted-out-no-appeal",
    "admt-access-request", "bot-interaction", "generate-synthetic-content",
})
EMPLOYMENT = {"domain": "employment", "risk_class": "high-risk"}
SIGNIFICANT_DOMAINS = ("employment", "finance", "housing", "education", "healthcare")


class CaliforniaPackShadowTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.signer = HmacTestVerifier()
        self.trust = PackTrustConfig(signer_id="authority:test-owner", verifier=self.signer)

    # -- fixtures ---------------------------------------------------------

    def governed(self):
        verifier = HmacTestVerifier()
        policy = Policy(
            frozenset(CA_ACTIONS | LIFECYCLE_ACTIONS),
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

    def signed_bundle(self, name="ca"):
        return write_california_pack_bundle(Path(self.tmp.name) / name, signer=self.signer)

    def load_shadow(self, kernel, controller, name="ca"):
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
        self.assertEqual((CA_PACK_ID, CA_PACK_VERSION, "CA"),
                         (pack.pack_id, pack.version, pack.jurisdiction))
        self.assertEqual(21, len(pack.rules))
        rule_ids = {rule.rule_id for rule in pack.rules}
        for spec_rule in ("CA1", "CA2", "CA3", "CA4", "CA5", "CA6"):
            self.assertTrue(any(item.startswith(spec_rule + "-") for item in rule_ids), spec_rule)
        self.assertEqual(CA_EXPIRES_NS, pack.expires_ns)
        self.assertEqual(("en",), pack.languages)
        self.assertIsNotNone(pack.coverage_description("CA"))
        self.assertIn("SB 947", pack.coverage_description("CA"))
        self.assertIn("US states cannot be one US pack", pack.coverage_description("CA"))
        self.assertEqual(pack.hash, pack.content_hash())
        self.assertEqual(5, len(pack.prohibited))

    def test_sb947_effective_date_flagged_unknown_not_resolved(self):
        # Survey dispute: DLA/Crowell 1 Jul 2027 vs Foley 1 Jan 2027.
        # The pack flags it Unknown; it does not pick one as fact.
        date = CA_MANIFEST["law"]["dates"]["sb947_effective"]
        self.assertIn("UNKNOWN", date)
        self.assertIn("1 Jul 2027", date)
        self.assertIn("1 Jan 2027", date)
        manifest = json.loads((self.signed_bundle() / "manifest.json").read_text())
        self.assertEqual(date, manifest["law"]["dates"]["sb947_effective"])

    def test_no_frontier_developer_duties_in_pack(self):
        haystack = json.dumps({"rules": CA_RULES, "prohibited": list(CA_PROHIBITED)}).lower()
        for forbidden in ("sb-53", "frontier-model", "frontier-developer",
                          "safety-framework", "critical-safety-incident", "gpai"):
            self.assertNotIn(forbidden, haystack, forbidden)

    def test_reference_bundle_is_unsigned_and_fails_closed(self):
        reference = Path(__file__).resolve().parent.parent / "pulpo" / "packs" / "california"
        with self.assertRaises(PackRejected) as caught:
            load_pack_bundle(reference, self.trust, clock=lambda: NOW)
        self.assertEqual("pack_signature_invalid", caught.exception.reason)

    def test_reference_bundle_matches_module_data(self):
        reference = Path(__file__).resolve().parent.parent / "pulpo" / "packs" / "california"
        self.assertEqual(
            CA_RULES, json.loads((reference / "rules.json").read_text()),
        )
        self.assertEqual(
            list(CA_PROHIBITED), json.loads((reference / "prohibited.json").read_text()),
        )
        manifest = json.loads((reference / "manifest.json").read_text())
        self.assertEqual((CA_PACK_ID, CA_PACK_VERSION), (manifest["pack_id"], manifest["version"]))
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

    # -- CA1: ADMT significant-decision classification ----------------------

    def test_ca1_every_permit_records_classification_evidence(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        self.load_shadow(kernel, controller)
        self.evaluate_shadow(kernel, controller, "write", "repo:file", EMPLOYMENT)
        records = self.shadow_records(kernel)
        self.assertEqual(1, len(records))
        self.assertIn("CA1-classification", records[0]["rule_ids"])
        self.assertIn("admt-classification-domain", records[0]["evidence"])
        self.assertIn("admt-classification-significant-decision", records[0]["evidence"])

    def test_ca1_unclassified_would_hold_and_significant_rules_do_not_fire(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        self.load_shadow(kernel, controller)
        self.evaluate_shadow(
            kernel, controller, "write", "repo:file",
            {"domain": "unclassified", "risk_class": "unclassified"},
        )
        records = self.shadow_records(kernel, outcome="shadow_would_require_approval")
        self.assertEqual(1, len(records))
        # CA1-classification (match-all) fires on every permit as well.
        self.assertEqual(("CA1-classification", "CA1-unclassified"), tuple(records[0]["rule_ids"]))
        self.assertNotIn("CA1-admt-employment",
                         [rule for rec in self.shadow_records(kernel) for rule in rec["rule_ids"]])

    def test_ca1_significant_decision_domains_fire_with_risk_assessment(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        self.load_shadow(kernel, controller)
        for domain in SIGNIFICANT_DOMAINS:
            self.evaluate_shadow(
                kernel, controller, "read", "repo:file",
                {"domain": domain, "risk_class": "high-risk"},
            )
        fired = [rule for rec in self.shadow_records(kernel) for rule in rec["rule_ids"]]
        for domain in SIGNIFICANT_DOMAINS:
            self.assertIn(f"CA1-admt-{domain}", fired, domain)
        evidence = [item for rec in self.shadow_records(kernel) for item in rec["evidence"]]
        self.assertEqual(len(SIGNIFICANT_DOMAINS), evidence.count("admt-significant-decision"))
        self.assertEqual(len(SIGNIFICANT_DOMAINS), evidence.count("admt-risk-assessment-required"))

    def test_ca1_significant_rules_do_not_fire_on_non_significant_domain(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        self.load_shadow(kernel, controller)
        self.evaluate_shadow(
            kernel, controller, "read", "repo:file",
            {"domain": "general", "risk_class": "minimal-risk"},
        )
        fired = [rule for rec in self.shadow_records(kernel) for rule in rec["rule_ids"]]
        self.assertNotIn("CA1-admt-employment", fired)
        self.assertIn("CA1-classification", fired)

    # -- CA2: SB 947 No Robo Bosses ------------------------------------------

    def test_ca2_sole_reliance_would_be_refused(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        pack = self.load_shadow(kernel, controller)
        self.evaluate_shadow(
            kernel, controller, "ads-discipline-terminate-sole-reliance", "person:1", EMPLOYMENT,
        )
        records = self.shadow_records(kernel, outcome="shadow_would_deny")
        self.assertEqual(1, len(records))
        self.assertIn("CA2-sole-reliance", records[0]["rule_ids"])
        rule = pack.rule("CA2-sole-reliance")
        self.assertTrue(rule.prohibited)

    def test_ca2_primary_reliance_would_require_human_corroboration(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        self.load_shadow(kernel, controller)
        self.evaluate_shadow(
            kernel, controller, "ads-discipline-terminate-primary-reliance", "person:1", EMPLOYMENT,
        )
        records = self.shadow_records(kernel, outcome="shadow_would_require_approval")
        self.assertEqual(1, len(records))
        self.assertIn("CA2-primary-reliance", records[0]["rule_ids"])
        evidence = [item for rec in self.shadow_records(kernel) for item in rec["evidence"]]
        for item in ("human-corroboration-underlying-data", "notice-sb947-post-use-written",
                     "human-contact", "data-description-on-request", "anti-retaliation"):
            self.assertIn(item, evidence, item)

    def test_ca2_uncorroborated_output_would_be_refused(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        self.load_shadow(kernel, controller)
        self.evaluate_shadow(
            kernel, controller, "ads-discipline-terminate-uncorroborated", "person:1", EMPLOYMENT,
        )
        records = self.shadow_records(kernel, outcome="shadow_would_deny")
        self.assertEqual(1, len(records))
        self.assertIn("CA2-uncorroborated", records[0]["rule_ids"])

    def test_ca2_data_description_and_protected_status(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        self.load_shadow(kernel, controller)
        self.evaluate_shadow(kernel, controller, "request-data-description", "person:1", EMPLOYMENT)
        evidence = [item for rec in self.shadow_records(kernel) for item in rec["evidence"]]
        self.assertIn("data-description-meaningful-objective", evidence)
        for action in ("ads-infer-protected-status", "ads-predict-retaliate-legal-rights"):
            self.evaluate_shadow(kernel, controller, action, "person:1", EMPLOYMENT)
        records = self.shadow_records(kernel, outcome="shadow_would_deny")
        rule_ids = [rule for rec in records for rule in rec["rule_ids"]]
        self.assertIn("CA2-infer-protected-status", rule_ids)
        self.assertIn("CA2-predict-retaliate", rule_ids)

    # -- CA3: CCPA ADMT opt-out / appeal / access / notice -------------------

    def test_ca3_pre_use_notice_and_access(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        pack = self.load_shadow(kernel, controller)
        self.evaluate_shadow(
            kernel, controller, "admt-significant-decision", "person:1", EMPLOYMENT,
        )
        evidence = [item for rec in self.shadow_records(kernel) for item in rec["evidence"]]
        for item in ("notice-ccpa-admt-pre-use", "notice-admt-purpose-opt-out-access",
                     "notice-alternative-process"):
            self.assertIn(item, evidence, item)
        self.assertIn("notice-ccpa-admt-pre-use", pack.notices_dict())
        self.evaluate_shadow(kernel, controller, "admt-access-request", "person:1", EMPLOYMENT)
        evidence = [item for rec in self.shadow_records(kernel) for item in rec["evidence"]]
        self.assertIn("access-admt-logic-parameters-output", evidence)

    def test_ca3_opt_out_honoured_within_15_days(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        self.load_shadow(kernel, controller)
        self.evaluate_shadow(kernel, controller, "admt-opt-out", "person:1", EMPLOYMENT)
        evidence = [item for rec in self.shadow_records(kernel) for item in rec["evidence"]]
        self.assertIn("opt-out-honoured-15-days", evidence)
        self.assertIn("opt-out-downstream-notice", evidence)

    def test_ca3_human_reviewer_appeal_would_require_post_decision_review(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        self.load_shadow(kernel, controller)
        intent = Intent("agent:a", "admt-human-reviewer-appeal", "person:1", 1)
        observations = shadow_evaluate(intent, controller.loaded_packs()[0], context=EMPLOYMENT)
        appeal = [obs for obs in observations if obs.rule_id == "CA3-human-reviewer-appeal"]
        self.assertEqual(1, len(appeal))
        self.assertEqual("require_approval", appeal[0].would)
        decision = controller.projection().evaluate(intent, context=EMPLOYMENT)
        self.assertEqual("allow", decision.outcome)
        records = self.shadow_records(kernel, outcome="shadow_would_require_approval")
        self.assertTrue(any("CA3-human-reviewer-appeal" in rec["rule_ids"] for rec in records))
        evidence = [item for rec in self.shadow_records(kernel) for item in rec["evidence"]]
        self.assertIn("human-reviewer-can-overturn", evidence)

    def test_ca3_opted_out_without_appeal_would_be_refused(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        self.load_shadow(kernel, controller)
        self.evaluate_shadow(
            kernel, controller, "admt-decision-opted-out-no-appeal", "person:1", EMPLOYMENT,
        )
        records = self.shadow_records(kernel, outcome="shadow_would_deny")
        self.assertEqual(1, len(records))
        self.assertIn("CA3-opted-out-no-appeal", records[0]["rule_ids"])

    # -- CA4: FEHA ADS employment regs ---------------------------------------

    def test_ca4_employment_ads_records_4_years(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        self.load_shadow(kernel, controller)
        self.evaluate_shadow(kernel, controller, "write", "repo:file", EMPLOYMENT)
        evidence = [item for rec in self.shadow_records(kernel) for item in rec["evidence"]]
        self.assertIn("feha-non-discrimination-check", evidence)
        self.assertIn("employment-records-4-years", evidence)
        self.evaluate_shadow(
            kernel, controller, "write", "repo:file",
            {"domain": "finance", "risk_class": "high-risk"},
        )
        fired = [rule for rec in self.shadow_records(kernel) for rule in rec["rule_ids"]]
        self.assertEqual(1, fired.count("CA4-employment-ads"))

    # -- CA5 / CA6: bot disclosure, content provenance -----------------------

    def test_ca5_bot_disclosure_and_ca6_provenance(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        pack = self.load_shadow(kernel, controller)
        self.evaluate_shadow(kernel, controller, "bot-interaction", "chat:1", EMPLOYMENT)
        self.evaluate_shadow(
            kernel, controller, "generate-synthetic-content", "media:1", EMPLOYMENT,
        )
        evidence = [item for rec in self.shadow_records(kernel) for item in rec["evidence"]]
        for item in ("notice-sb1001-bot-disclosure", "notice-sb942-provenance",
                     "machine-readable-marking"):
            self.assertIn(item, evidence, item)
        for item in ("notice-sb1001-bot-disclosure", "notice-sb942-provenance"):
            self.assertIn(item, pack.notices_dict(), item)

    # -- Shadow evidence ---------------------------------------------------------

    def test_shadow_observations_carry_pack_identity_and_evidence(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        pack = self.load_shadow(kernel, controller)
        self.evaluate_shadow(
            kernel, controller, "ads-discipline-terminate-sole-reliance", "person:1", EMPLOYMENT,
        )
        records = self.shadow_records(kernel)
        self.assertEqual(1, len(records))
        record = records[0]
        self.assertEqual((CA_PACK_ID, CA_PACK_VERSION, pack.hash),
                         (record["pack_id"], record["version"], record["pack_hash"]))
        self.assertEqual("shadow", record["mode"])
        self.assertEqual("shadow_would_deny", record["outcome"])
        self.assertIn("CA2-sole-reliance", record["rule_ids"])
        self.assertEqual(record["intent_hash"], kernel.intent_hash(
            Intent("agent:a", "ads-discipline-terminate-sole-reliance", "person:1", 1)))

    def test_shadow_is_pure_and_exactly_one_record_per_pack_per_intent(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        pack = self.load_shadow(kernel, controller)
        intent = Intent("agent:a", "ads-discipline-terminate-sole-reliance", "person:1", 1)
        before = kernel.audit_count()
        observations = shadow_evaluate(intent, pack, context=EMPLOYMENT)
        self.assertEqual(kernel.audit_count(), before)
        self.assertTrue(any(obs.rule_id == "CA2-sole-reliance" for obs in observations))
        self.assertEqual("deny", [obs.would for obs in observations
                                  if obs.rule_id == "CA2-sole-reliance"][0])
        decision = controller.projection().evaluate(intent, context=EMPLOYMENT)
        self.assertEqual("allow", decision.outcome)
        self.assertEqual(1, len(self.shadow_records(kernel)))

    def test_disable_warning_names_ca_rules(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        pack = self.load_shadow(kernel, controller)
        self.evaluate_shadow(
            kernel, controller, "ads-discipline-terminate-sole-reliance", "person:1", EMPLOYMENT,
        )
        warning = controller.disable_warning(pack)
        for rule_id in ("CA2-sole-reliance", "CA3-opted-out-no-appeal",
                        "CA4-employment-ads", "CA1-admt-employment", "CA3-opt-out-honoured"):
            self.assertIn(rule_id, warning.text, rule_id)
        self.assertEqual(1, warning.recent_shadow_would_deny)

    def test_export_import_roundtrip_keeps_pack_shadow_only(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        pack = self.load_shadow(kernel, controller)
        exported = controller.export_pack_list()
        self.assertEqual([{"pack_id": CA_PACK_ID, "version": CA_PACK_VERSION,
                           "hash": pack.hash, "mode": "shadow"}], exported)
        kernel2, _ = self.governed()
        controller2 = self.controller(kernel2)
        loaded, rejected = controller2.import_pack_list(
            exported, {CA_PACK_ID: self.signed_bundle("ca2")},
        )
        self.assertEqual([], rejected)
        self.assertEqual(1, len(loaded))
        self.assertIsNone(controller2.pack_mode(loaded[0]))  # import never auto-enables


if __name__ == "__main__":
    unittest.main()
