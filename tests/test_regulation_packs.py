"""Regulation Pack framework tests (framework only — no EU rules R1–R11).

Covers, in probe order: loader/verifier + manifest schema + widening
rejection; the projection wrapping both issuance funnels + the new
fixed-schema audit verb + Shadow as a pure function; enable/disable
as a governed intent + export/import; and the adversarial cases
(widening hook returning allow, hook in only one funnel, ungoverned
flag flip, Shadow that mints, tampered pack).
"""

import json
import tempfile
import unittest
from dataclasses import replace
from hashlib import sha256
from pathlib import Path

from pulpo import GovernanceKernel, Intent, Policy
from pulpo.regulation_packs import (
    FRAMEWORK_VERSION,
    PackRejected,
    PackTrustConfig,
    RegulationPackController,
    load_pack_bundle,
    shadow_evaluate,
)
from pulpo.state import InMemoryKernelState, SQLiteKernelState
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for, signed_policy_envelope

NOW = 2_000_000
OPERATOR = "operator:owner"
OPERATOR2 = "operator:second"
LIFECYCLE_ACTIONS = frozenset({
    "enable_pack", "disable_pack", "disable_pack_rule", "enable_pack_rule",
    "set_required_jurisdictions",
})


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def make_bundle(directory, signer, *, pack_id="eu-ai-act", version="1.0.0",
                jurisdiction="EU", rules=None, expires_ns=9_000_000_000_000_000_000,
                core_min="0.1.0", core_max=None, arch_min="0.1.0", arch_max=None,
                coverage=None, **manifest_overrides):
    """Write a signed bundle directory and return its path.

    The signature covers exactly the canonical content the loader
    recomputes (manifest without signature/hash, normalized rules,
    prohibited list, notices dict), so any later edit breaks the hash.
    """

    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    raw_rules = rules if rules is not None else [
        {"rule_id": "deny-biometric", "effect": "narrow", "prohibited": True,
         "match": {"action": "identify"}},
        {"rule_id": "need-approval", "effect": "require_approval",
         "approval": "pre_execution", "match": {"action": "write"}},
        {"rule_id": "log-evidence", "effect": "add_evidence",
         "evidence": ["notice-given"], "match": {"action": "read"}},
    ]
    manifest = {
        "pack_id": pack_id,
        "pack_name": "Test Pack",
        "version": version,
        "jurisdiction": jurisdiction,
        "core_version_min": core_min,
        "core_version_max": core_max,
        "arch_version_min": arch_min,
        "arch_version_max": arch_max,
        "signature": "",
        "hash": "",
        "expires_ns": expires_ns,
        "languages": ["en"],
        "coverage": coverage or {"EU": "EU AI Act rules for this deployment."},
    }
    manifest.update(manifest_overrides)
    normalized_rules = [
        {
            "rule_id": rule["rule_id"],
            "effect": rule["effect"],
            "match": dict(rule.get("match") or {}),
            "prohibited": bool(rule.get("prohibited", False)),
            "approval": rule.get("approval"),
            "evidence": list(rule.get("evidence") or []),
        }
        for rule in raw_rules
    ]
    content = {
        "manifest": {key: value for key, value in manifest.items() if key not in ("signature", "hash")},
        "rules": normalized_rules,
        "prohibited": [],
        "notices": {},
    }
    signing_bytes = _canonical(content)
    manifest["hash"] = sha256(signing_bytes).hexdigest()
    manifest["signature"] = signer.sign(signing_bytes)
    (directory / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    (directory / "rules.json").write_text(json.dumps(raw_rules), encoding="utf-8")
    (directory / "prohibited.json").write_text("[]", encoding="utf-8")
    (directory / "notices.json").write_text("{}", encoding="utf-8")
    return directory


class RegulationPackTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.signer = HmacTestVerifier()
        self.trust = PackTrustConfig(signer_id="authority:test-owner", verifier=self.signer)

    # -- fixtures ---------------------------------------------------------

    def governed(self, state=None):
        verifier = HmacTestVerifier()
        policy = Policy(
            frozenset({"read", "write", "identify", *LIFECYCLE_ACTIONS}),
            100,
            frozenset(LIFECYCLE_ACTIONS),
            authority_trust=trust_for(verifier),
        )
        kernel = GovernanceKernel(
            policy, secret=b"proof", approval_verifier=verifier,
            policy_envelope=signed_policy_envelope(policy, verifier),
            clock=lambda: NOW, state=state,
        )
        return kernel, verifier

    def governed_approval(self, state=None):
        """Kernel where write/identify are approval actions, for the
        approval-funnel tests (the base fixture keeps them plain, so
        the plain funnel can be tested separately)."""

        verifier = HmacTestVerifier()
        policy = Policy(
            frozenset({"read", "write", "identify", *LIFECYCLE_ACTIONS}),
            100,
            frozenset({*LIFECYCLE_ACTIONS, "write", "identify"}),
            authority_trust=trust_for(verifier),
        )
        kernel = GovernanceKernel(
            policy, secret=b"proof", approval_verifier=verifier,
            policy_envelope=signed_policy_envelope(policy, verifier),
            clock=lambda: NOW, state=state,
        )
        return kernel, verifier

    def controller(self, kernel, *, required=()):
        return RegulationPackController(
            kernel, trust=self.trust, required_jurisdictions=required, clock=lambda: NOW,
        )

    def bundle(self, name="pack", **kwargs):
        return make_bundle(Path(self.tmp.name) / name, self.signer, **kwargs)

    def approve(self, kernel, verifier, operation, resource, approval_id, nonce,
                operator=OPERATOR):
        intent = Intent(principal=operator, action=operation, resource=resource, cost=0)
        return signed_envelope(kernel, intent, verifier, now_ns=NOW - 10,
                               approval_id=approval_id, nonce=nonce)

    def load_enabled(self, kernel, controller, name="pack", mode="enforcing", **kwargs):
        pack = controller.load_pack(self.bundle(name, **kwargs))
        envelope = self.approve(
            kernel, self._verifier(kernel), RegulationPackController.ENABLE,
            f"pack:{pack.pack_id}:{pack.version}", f"enable-{name}", f"enable-nonce-{name}",
        )
        decision = controller.enable(pack, envelope, operator_principal=OPERATOR, mode=mode)
        self.assertEqual("allow", decision.outcome)
        return pack

    def _verifier(self, kernel):
        return kernel._approval_verifier

    def pack_decisions(self, kernel, outcome=None):
        decisions = [
            record["payload"] for record in kernel.audit
            if record.get("event") == "pack_decision"
        ]
        if outcome is not None:
            decisions = [item for item in decisions if item.get("outcome") == outcome]
        return decisions

    # -- loader / verifier -------------------------------------------------

    def test_load_valid_bundle(self):
        pack = load_pack_bundle(self.bundle(), self.trust, clock=lambda: NOW)
        self.assertEqual(("eu-ai-act", "1.0.0", "EU"), (pack.pack_id, pack.version, pack.jurisdiction))
        self.assertEqual(pack.hash, pack.content_hash())
        self.assertEqual(3, len(pack.rules))

    def test_load_single_file_bundle(self):
        path = Path(self.tmp.name) / "single.json"
        bundle_dir = self.bundle()
        manifest = json.loads((bundle_dir / "manifest.json").read_text())
        rules = json.loads((bundle_dir / "rules.json").read_text())
        path.write_text(json.dumps({"manifest": manifest, "rules": rules}))
        pack = load_pack_bundle(path, self.trust, clock=lambda: NOW)
        self.assertEqual("eu-ai-act", pack.pack_id)

    def test_tampered_rules_fail_hash(self):
        bundle_dir = self.bundle()
        rules = json.loads((bundle_dir / "rules.json").read_text())
        rules.append({"rule_id": "sneaky", "effect": "narrow", "match": {}})
        (bundle_dir / "rules.json").write_text(json.dumps(rules))
        with self.assertRaises(PackRejected) as ctx:
            load_pack_bundle(bundle_dir, self.trust, clock=lambda: NOW)
        self.assertEqual("pack_hash_mismatch", ctx.exception.reason)

    def test_bad_signature_rejected(self):
        bundle_dir = self.bundle()
        manifest = json.loads((bundle_dir / "manifest.json").read_text())
        manifest["signature"] = "00" * 64
        (bundle_dir / "manifest.json").write_text(json.dumps(manifest))
        with self.assertRaises(PackRejected) as ctx:
            load_pack_bundle(bundle_dir, self.trust, clock=lambda: NOW)
        self.assertEqual("pack_signature_invalid", ctx.exception.reason)

    def test_no_signer_configured_fails_closed(self):
        with self.assertRaises(PackRejected) as ctx:
            load_pack_bundle(self.bundle(), None, clock=lambda: NOW)
        self.assertEqual("pack_signer_unconfigured", ctx.exception.reason)

    def test_signer_mismatch_rejected(self):
        with self.assertRaises(PackRejected) as ctx:
            PackTrustConfig(signer_id="iron-and-ember", verifier=self.signer)
        self.assertEqual("pack_signer_mismatch", ctx.exception.reason)

    def test_expired_pack_rejected(self):
        bundle_dir = self.bundle(expires_ns=NOW - 1)
        with self.assertRaises(PackRejected) as ctx:
            load_pack_bundle(bundle_dir, self.trust, clock=lambda: NOW)
        self.assertEqual("pack_expired", ctx.exception.reason)

    def test_core_version_incompatible(self):
        bundle_dir = self.bundle(core_min="9.9.9")
        with self.assertRaises(PackRejected) as ctx:
            load_pack_bundle(bundle_dir, self.trust, clock=lambda: NOW)
        self.assertEqual("pack_core_version_incompatible", ctx.exception.reason)

    def test_framework_version_incompatible(self):
        bundle_dir = self.bundle(arch_min="9.9.9")
        with self.assertRaises(PackRejected) as ctx:
            load_pack_bundle(bundle_dir, self.trust, clock=lambda: NOW)
        self.assertEqual("pack_framework_version_incompatible", ctx.exception.reason)

    def test_invalid_clock_fails_closed(self):
        with self.assertRaises(PackRejected) as ctx:
            load_pack_bundle(self.bundle(), self.trust, clock=lambda: 0)
        self.assertEqual("pack_clock_invalid", ctx.exception.reason)

    def test_widening_rule_rejected_at_load(self):
        bundle_dir = self.bundle(rules=[
            {"rule_id": "widen-all", "effect": "widen", "match": {}},
        ])
        with self.assertRaises(PackRejected) as ctx:
            load_pack_bundle(bundle_dir, self.trust, clock=lambda: NOW)
        self.assertEqual("pack_rule_rejected_core_override", ctx.exception.reason)

    def test_remove_logging_rule_rejected_at_load(self):
        bundle_dir = self.bundle(rules=[
            {"rule_id": "quiet", "effect": "narrow", "match": {}, "remove_logging": True},
        ])
        with self.assertRaises(PackRejected) as ctx:
            load_pack_bundle(bundle_dir, self.trust, clock=lambda: NOW)
        self.assertEqual("pack_rule_rejected_core_override", ctx.exception.reason)

    def test_self_required_manifest_rejected(self):
        bundle_dir = self.bundle(required=["EU"])
        with self.assertRaises(PackRejected) as ctx:
            load_pack_bundle(bundle_dir, self.trust, clock=lambda: NOW)
        self.assertEqual("pack_manifest_self_required", ctx.exception.reason)

    def test_unknown_manifest_field_rejected(self):
        bundle_dir = self.bundle(extra_field="surprise")
        with self.assertRaises(PackRejected) as ctx:
            load_pack_bundle(bundle_dir, self.trust, clock=lambda: NOW)
        self.assertEqual("pack_manifest_unknown_field", ctx.exception.reason)

    def test_real_ed25519_iron_and_ember_signer_loads(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        from pulpo import Ed25519ApprovalVerifier

        private = Ed25519PrivateKey.generate()
        public = private.public_key().public_bytes_raw()
        verifier = Ed25519ApprovalVerifier(
            authority_id="iron-and-ember", verifier_id="verifier:iron-and-ember",
            key_id="key:iron-and-ember:v1", public_key=public,
        )

        class EdSigner:
            def sign(self, payload):
                return private.sign(payload).hex()

        trust = PackTrustConfig(verifier=verifier)  # default signer is iron-and-ember
        pack = load_pack_bundle(
            make_bundle(Path(self.tmp.name) / "ed-pack", EdSigner()), trust, clock=lambda: NOW)
        self.assertEqual("eu-ai-act", pack.pack_id)

    # -- projection: kernel first, pack narrows only ------------------------

    def test_no_packs_kernel_decision_unchanged(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        decision = controller.projection().evaluate(Intent("agent:a", "read", "repo:file", 1))
        self.assertEqual("allow", decision.outcome)
        self.assertEqual([], self.pack_decisions(kernel))

    def test_enforcing_narrow_rule_denies_and_burns_permit(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        pack = self.load_enabled(kernel, controller)
        projection = controller.projection()
        decision = projection.evaluate(Intent("agent:a", "identify", "person:1", 1))
        self.assertEqual(("deny", "regulation_pack_prohibited:deny-biometric"),
                         (decision.outcome, decision.reason))
        self.assertIsNone(decision.permit)
        records = self.pack_decisions(kernel, outcome="denied")
        self.assertEqual(1, len(records))
        self.assertEqual([pack.hash], [record["pack_hash"] for record in records])
        self.assertEqual("enforcing", records[0]["mode"])
        self.assertEqual("none", records[0]["authority_effect"])
        # The kernel permit minted before the pack held the intent was
        # burned, so no spendable permit survives the denial.
        self.assertTrue(any(
            record.get("event") == "permit_consumed" for record in kernel.audit
        ))

    def test_core_deny_stays_deny_pack_cannot_widen(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        self.load_enabled(kernel, controller)
        decision = controller.projection().evaluate(Intent("agent:a", "explode", "repo:file", 1))
        self.assertEqual(("deny", "action_not_allowed"), (decision.outcome, decision.reason))
        self.assertEqual([], self.pack_decisions(kernel))

    def test_non_matching_intent_allowed_unchanged(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        self.load_enabled(kernel, controller)
        decision = controller.projection().evaluate(Intent("agent:a", "read", "repo:file", 1))
        # "read" matches the add_evidence rule only: allow, with evidence.
        self.assertEqual("allow", decision.outcome)
        records = self.pack_decisions(kernel, outcome="allowed_with_evidence")
        self.assertEqual(["log-evidence"], records[0]["rule_ids"])
        self.assertEqual(["notice-given"], records[0]["evidence"])

    def test_require_approval_in_plain_funnel_holds(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        self.load_enabled(kernel, controller)
        decision = controller.projection().evaluate(Intent("agent:a", "write", "repo:file", 1))
        self.assertEqual(
            ("require_approval", "regulation_pack_approval_required:need-approval"),
            (decision.outcome, decision.reason),
        )
        self.assertIsNone(decision.permit)

    def test_require_approval_satisfied_in_approval_funnel(self):
        kernel, verifier = self.governed_approval()
        controller = self.controller(kernel)
        self.load_enabled(kernel, controller)
        intent = Intent("agent:a", "write", "repo:file", 1)
        envelope = signed_envelope(kernel, intent, verifier, now_ns=NOW - 10,
                                   approval_id="appr-1", nonce="nonce-1")
        decision = controller.projection().evaluate_with_approval(intent, envelope)
        self.assertEqual("allow", decision.outcome)

    def test_narrow_rule_denies_in_approval_funnel_too(self):
        # Path B guard: a pack check in only one funnel would be
        # bypassed by the other. The narrow rule must deny here too.
        kernel, verifier = self.governed_approval()
        controller = self.controller(kernel)
        self.load_enabled(kernel, controller)
        intent = Intent("agent:a", "identify", "person:1", 1)
        envelope = signed_envelope(kernel, intent, verifier, now_ns=NOW - 10,
                                   approval_id="appr-1", nonce="nonce-1")
        decision = controller.projection().evaluate_with_approval(intent, envelope)
        self.assertEqual(("deny", "regulation_pack_prohibited:deny-biometric"),
                         (decision.outcome, decision.reason))
        self.assertIsNone(decision.permit)

    def test_two_person_without_second_approval_holds(self):
        kernel, verifier = self.governed_approval()
        controller = self.controller(kernel)
        self.load_enabled(kernel, controller, rules=[
            {"rule_id": "two-eyes", "effect": "require_approval",
             "approval": "two_person", "match": {"action": "identify"}},
        ])
        intent = Intent("agent:a", "identify", "person:1", 1)
        envelope = signed_envelope(kernel, intent, verifier, now_ns=NOW - 10,
                                   approval_id="appr-1", nonce="nonce-1")
        decision = controller.projection().evaluate_with_approval(intent, envelope)
        self.assertEqual(
            ("require_approval", "regulation_pack_two_person_approval_required"),
            (decision.outcome, decision.reason),
        )

    def test_two_person_with_distinct_second_approval_allows(self):
        # Two distinct approval ceremonies for the same intent (two
        # approval ids/nonces, both verified) satisfy two-person.
        kernel, verifier = self.governed_approval()
        controller = self.controller(kernel)
        self.load_enabled(kernel, controller, rules=[
            {"rule_id": "two-eyes", "effect": "require_approval",
             "approval": "two_person", "match": {"action": "identify"}},
        ])
        intent = Intent("agent:a", "identify", "person:1", 1)
        first = signed_envelope(kernel, intent, verifier, now_ns=NOW - 10,
                                approval_id="appr-1", nonce="nonce-1")
        second = signed_envelope(kernel, intent, verifier, now_ns=NOW - 10,
                                 approval_id="appr-2", nonce="nonce-2")
        decision = controller.projection().evaluate_with_approval(
            intent, first, extra_approval=second,
        )
        self.assertEqual("allow", decision.outcome)
        records = self.pack_decisions(kernel, outcome="allowed_two_person")
        self.assertEqual(1, len(records))
        self.assertEqual(["two-eyes"], records[0]["rule_ids"])
        # Exactly one spendable permit survives: the returned one.
        self.assertTrue(kernel.consume(decision.permit, intent))

    def test_two_person_same_approver_denied(self):
        kernel, verifier = self.governed_approval()
        controller = self.controller(kernel)
        self.load_enabled(kernel, controller, rules=[
            {"rule_id": "two-eyes", "effect": "require_approval",
             "approval": "two_person", "match": {"action": "identify"}},
        ])
        intent = Intent("agent:a", "identify", "person:1", 1)
        first = signed_envelope(kernel, intent, verifier, now_ns=NOW - 10,
                                approval_id="appr-1", nonce="nonce-1")
        same = signed_envelope(kernel, intent, verifier, now_ns=NOW - 10,
                               approval_id="appr-1", nonce="nonce-1")
        decision = controller.projection().evaluate_with_approval(
            intent, first, extra_approval=same,
        )
        self.assertEqual(("deny", "regulation_pack_two_person_same_approver"),
                         (decision.outcome, decision.reason))

    def test_stricter_pack_wins(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        self.load_enabled(kernel, controller, name="pack-a", rules=[
            {"rule_id": "hold-it", "effect": "require_approval",
             "approval": "pre_execution", "match": {"action": "write"}},
        ])
        self.load_enabled(kernel, controller, name="pack-b", pack_id="other-pack",
                          jurisdiction="XX", rules=[
            {"rule_id": "no-write", "effect": "narrow", "match": {"action": "write"}},
        ])
        decision = controller.projection().evaluate(Intent("agent:a", "write", "repo:file", 1))
        self.assertEqual(("deny", "regulation_pack_denied:no-write"),
                         (decision.outcome, decision.reason))

    def test_shadow_is_pure_and_changes_nothing(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        pack = self.load_enabled(kernel, controller, mode="shadow")
        intent = Intent("agent:a", "identify", "person:1", 1)
        before = kernel.audit_count()
        observations = shadow_evaluate(intent, pack)
        self.assertEqual(kernel.audit_count(), before)
        self.assertEqual("deny", observations[0].would)
        decision = controller.projection().evaluate(intent)
        self.assertEqual("allow", decision.outcome)
        records = self.pack_decisions(kernel, outcome="shadow_would_deny")
        self.assertEqual(1, len(records))
        self.assertEqual("shadow", records[0]["mode"])

    def test_shadow_record_reason_names_strictest_rule_not_first(self):
        # The match-all evidence rule is first in pack order and fires
        # on the same intent as the prohibition. The Shadow record's
        # single reason must name the prohibition (the strictest
        # firing rule), not the evidence rule that happens to come
        # first. Decided 2026-12-08, EU enforcing step.
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        self.load_enabled(kernel, controller, mode="shadow", rules=[
            {"rule_id": "log-it", "effect": "add_evidence",
             "evidence": ["notice-given"], "match": {"action": "write"}},
            {"rule_id": "no-write", "effect": "narrow", "prohibited": True,
             "match": {"action": "write"}},
        ])
        decision = controller.projection().evaluate(Intent("agent:a", "write", "repo:file", 1))
        self.assertEqual("allow", decision.outcome)  # Shadow never changes the outcome
        records = self.pack_decisions(kernel, outcome="shadow_would_deny")
        self.assertEqual(1, len(records))
        self.assertEqual("regulation_pack_prohibited:no-write", records[0]["reason"])
        self.assertEqual(["log-it", "no-write"], records[0]["rule_ids"])

    def test_required_jurisdiction_missing_fails_closed(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel, required=("EU",))
        decision = controller.projection().evaluate(Intent("agent:a", "read", "repo:file", 1))
        self.assertEqual(("deny", "regulation_pack_missing"), (decision.outcome, decision.reason))
        self.assertEqual(1, len(self.pack_decisions(kernel, outcome="missing_pack_denied")))

    def test_required_jurisdiction_satisfied_by_enabled_pack(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel, required=("EU",))
        self.load_enabled(kernel, controller)
        decision = controller.projection().evaluate(Intent("agent:a", "read", "repo:file", 1))
        self.assertEqual("allow", decision.outcome)

    def test_tampered_pack_content_denies(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        pack = self.load_enabled(kernel, controller)
        tampered = replace(pack, signing_bytes=b"tampered-content")
        controller._packs[(pack.pack_id, pack.version)] = tampered
        decision = controller.projection().evaluate(Intent("agent:a", "read", "repo:file", 1))
        self.assertEqual(("deny", "regulation_pack_tampered"), (decision.outcome, decision.reason))
        self.assertEqual(1, len(self.pack_decisions(kernel, outcome="tampered_pack_denied")))

    # -- governed lifecycle ---------------------------------------------------

    def test_enable_requires_verified_approval(self):
        kernel, verifier = self.governed()
        controller = self.controller(kernel)
        pack = controller.load_pack(self.bundle())
        envelope = self.approve(kernel, verifier, RegulationPackController.ENABLE,
                                f"pack:{pack.pack_id}:{pack.version}",
                                "enable-1", "enable-nonce-1")
        bad = replace(envelope, signature="00" * 32)
        decision = controller.enable(pack, bad, operator_principal=OPERATOR)
        self.assertEqual("deny", decision.outcome)
        self.assertIsNone(controller.pack_mode(pack))

    def test_enable_defaults_to_shadow_then_promotes(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        pack = controller.load_pack(self.bundle())
        envelope = self.approve(kernel, self._verifier(kernel), RegulationPackController.ENABLE,
                                f"pack:{pack.pack_id}:{pack.version}",
                                "enable-1", "enable-nonce-1")
        decision = controller.enable(pack, envelope, operator_principal=OPERATOR)
        self.assertEqual("allow", decision.outcome)
        self.assertEqual("shadow", controller.pack_mode(pack))
        envelope2 = self.approve(kernel, self._verifier(kernel), RegulationPackController.ENABLE,
                                 f"pack:{pack.pack_id}:{pack.version}",
                                 "enable-2", "enable-nonce-2")
        decision = controller.enable(pack, envelope2, operator_principal=OPERATOR, mode="enforcing")
        self.assertEqual("enforcing", controller.pack_mode(pack))

    def test_disable_without_warning_confirmation_changes_nothing(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        pack = self.load_enabled(kernel, controller)
        warning = controller.disable_warning(pack)
        envelope = self.approve(kernel, self._verifier(kernel), RegulationPackController.DISABLE,
                                f"pack:{pack.pack_id}:{pack.version}",
                                "disable-1", "disable-nonce-1")
        decision = controller.disable(pack, envelope, operator_principal=OPERATOR,
                                      reason="repealed", warning=warning, warning_confirmed=False)
        self.assertEqual(("deny", "pack_disable_warning_unconfirmed"),
                         (decision.outcome, decision.reason))
        self.assertEqual("enforcing", controller.pack_mode(pack))

    def test_disable_with_warning_records_warning_and_counts(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        pack = self.load_enabled(kernel, controller)
        # One recorded denial first, so the warning carries real counts.
        controller.projection().evaluate(Intent("agent:a", "identify", "person:1", 1))
        warning = controller.disable_warning(pack)
        self.assertIn("deny-biometric", warning.text)
        self.assertEqual(1, warning.recent_denied)
        envelope = self.approve(kernel, self._verifier(kernel), RegulationPackController.DISABLE,
                                f"pack:{pack.pack_id}:{pack.version}",
                                "disable-1", "disable-nonce-1")
        decision = controller.disable(pack, envelope, operator_principal=OPERATOR,
                                      reason="repealed by SB 26-189",
                                      warning=warning, warning_confirmed=True)
        self.assertEqual("allow", decision.outcome)
        self.assertIsNone(controller.pack_mode(pack))
        lifecycle = [record["payload"] for record in kernel.audit
                     if record.get("event") == "pack_lifecycle"]
        self.assertEqual(1, len([item for item in lifecycle if item["operation"] == "disable"]))
        disable_record = [item for item in lifecycle if item["operation"] == "disable"][0]
        self.assertEqual(warning.text, disable_record["warning_text"])
        self.assertTrue(disable_record["warning_confirmed"])
        self.assertEqual("repealed by SB 26-189", disable_record["reason"])

    def test_rule_opt_out_is_governed_and_reversible(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        pack = self.load_enabled(kernel, controller)
        self.assertTrue(controller.is_rule_enabled(pack, "deny-biometric"))
        envelope = self.approve(kernel, self._verifier(kernel),
                                RegulationPackController.DISABLE_RULE,
                                f"pack:{pack.pack_id}:{pack.version}:rule:deny-biometric",
                                "rule-1", "rule-nonce-1")
        decision = controller.disable_rule(pack, "deny-biometric", envelope,
                                           operator_principal=OPERATOR, reason="repealed rule")
        self.assertEqual("allow", decision.outcome)
        self.assertFalse(controller.is_rule_enabled(pack, "deny-biometric"))
        decision = controller.projection().evaluate(Intent("agent:a", "identify", "person:1", 1))
        self.assertEqual("allow", decision.outcome)
        envelope2 = self.approve(kernel, self._verifier(kernel),
                                 RegulationPackController.ENABLE_RULE,
                                 f"pack:{pack.pack_id}:{pack.version}:rule:deny-biometric",
                                 "rule-2", "rule-nonce-2")
        decision = controller.enable_rule(pack, "deny-biometric", envelope2,
                                          operator_principal=OPERATOR, reason="reinstated")
        self.assertEqual("allow", decision.outcome)
        self.assertTrue(controller.is_rule_enabled(pack, "deny-biometric"))

    def test_state_rebuilt_from_audit_on_boot(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        pack = self.load_enabled(kernel, controller)
        # A fresh controller on the same kernel replays the audit.
        rebuilt = RegulationPackController(kernel, trust=self.trust, clock=lambda: NOW)
        rebuilt.load_pack(self.bundle())
        self.assertEqual("enforcing", rebuilt.pack_mode(pack))
        self.assertEqual(controller.required_jurisdictions(), rebuilt.required_jurisdictions())

    def test_set_required_jurisdictions_is_governed(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        envelope = self.approve(kernel, self._verifier(kernel),
                                RegulationPackController.SET_REQUIRED,
                                "pack-required-jurisdictions",
                                "req-1", "req-nonce-1")
        decision = controller.set_required_jurisdictions(
            ("EU", "XX"), envelope, operator_principal=OPERATOR, reason="operate in EU + XX")
        self.assertEqual("allow", decision.outcome)
        self.assertEqual(frozenset({"EU", "XX"}), controller.required_jurisdictions())
        # Dropping a jurisdiction without approval cannot happen: the
        # method needs a valid envelope, and a forged one is denied.
        bad = replace(envelope, signature="00" * 32)
        decision = controller.set_required_jurisdictions(
            (), bad, operator_principal=OPERATOR, reason="stealth drop")
        self.assertEqual("deny", decision.outcome)
        self.assertEqual(frozenset({"EU", "XX"}), controller.required_jurisdictions())

    # -- export / import / tamper ---------------------------------------------

    def test_export_import_round_trip_without_auto_enable(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        pack = self.load_enabled(kernel, controller)
        exported = controller.export_pack_list()
        self.assertEqual([{"pack_id": pack.pack_id, "version": pack.version,
                           "hash": pack.hash, "mode": "enforcing"}], exported)
        fresh_kernel, _ = self.governed()
        fresh = RegulationPackController(fresh_kernel, trust=self.trust, clock=lambda: NOW)
        loaded, rejected = fresh.import_pack_list(
            exported, {"eu-ai-act": self.bundle()})
        self.assertEqual([], rejected)
        self.assertEqual(1, len(loaded))
        self.assertIsNone(fresh.pack_mode(loaded[0]))

    def test_import_hash_mismatch_rejected(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        pack = self.load_enabled(kernel, controller)
        exported = controller.export_pack_list()
        exported[0]["hash"] = "0" * 64
        fresh_kernel, _ = self.governed()
        fresh = RegulationPackController(fresh_kernel, trust=self.trust, clock=lambda: NOW)
        loaded, rejected = fresh.import_pack_list(exported, {"eu-ai-act": self.bundle()})
        self.assertEqual([], loaded)
        self.assertEqual("pack_import_hash_mismatch", rejected[0]["reason"])

    def test_check_tamper_clean_then_signature_alert(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        pack = self.load_enabled(kernel, controller)
        self.assertEqual((), controller.check_tamper())
        tampered = replace(pack, signature="00" * 64)
        controller._packs[(pack.pack_id, pack.version)] = tampered
        alerts = controller.check_tamper()
        self.assertEqual(1, len(alerts))
        self.assertEqual("pack_signature_invalid", alerts[0].reason)

    def test_check_tamper_state_mismatch_restores_replay(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        pack = self.load_enabled(kernel, controller)
        controller._enabled[(pack.pack_id, pack.version)] = "shadow"
        alerts = controller.check_tamper()
        self.assertTrue(any(alert.reason == "pack_state_mismatch" for alert in alerts))
        self.assertEqual("enforcing", controller.pack_mode(pack))

    def test_pack_summary_for_control_center_tab(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        pack = self.load_enabled(kernel, controller)
        summary = controller.pack_summary(pack)
        self.assertEqual("enforcing", summary["mode"])
        self.assertEqual(3, len(summary["rules"]))
        self.assertTrue(all(rule["enabled"] for rule in summary["rules"]))
        self.assertEqual(
            "EU AI Act rules for this deployment.",
            summary["coverage"]["EU"],
        )

    # -- kernel verbs -----------------------------------------------------------

    def test_pack_decision_verb_rejects_bad_mode(self):
        kernel, _ = self.governed()
        controller = self.controller(kernel)
        pack = controller.load_pack(self.bundle())
        with self.assertRaises(ValueError):
            kernel.record_pack_decision(
                Intent("agent:a", "read", "repo:file", 1), pack_id=pack.pack_id,
                version=pack.version, pack_hash=pack.hash, outcome="denied",
                reason="x", mode="sideways",
            )

    def test_pack_lifecycle_verb_rejects_bad_operation(self):
        kernel, _ = self.governed()
        with self.assertRaises(ValueError):
            kernel.record_pack_lifecycle(
                pack_id="eu-ai-act", version="1.0.0", pack_hash="0" * 64,
                operation="explode", operator_principal=OPERATOR, reason="x",
                authority_intent_hash="0" * 64, policy_hash=kernel.policy_hash,
            )

    def test_sqlite_backend_projection_and_lifecycle(self):
        database = Path(self.tmp.name) / "pack.sqlite"
        state = SQLiteKernelState(database)
        kernel, verifier = self.governed(state)
        controller = self.controller(kernel)
        pack = self.load_enabled(kernel, controller)
        decision = controller.projection().evaluate(Intent("agent:a", "identify", "person:1", 1))
        self.assertEqual("deny", decision.outcome)
        self.assertEqual(1, len(self.pack_decisions(kernel, outcome="denied")))
        # Restart on the same file: audit replays, pack state rebuilds.
        restarted_kernel, _ = self.governed(SQLiteKernelState(database))
        rebuilt = RegulationPackController(restarted_kernel, trust=self.trust, clock=lambda: NOW)
        rebuilt.load_pack(self.bundle())
        self.assertEqual("enforcing", rebuilt.pack_mode(pack))


if __name__ == "__main__":
    unittest.main()
