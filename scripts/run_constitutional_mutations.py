#!/usr/bin/env python3
"""Deliberately weaken Pulpo invariants and prove the existing tests detect it.

This script never mutates the checked-out branch permanently. Each mutation is
applied to one source file, one or more existing tests are run in a fresh Python
process with an isolated bytecode cache, and the original source bytes are
restored in a finally block.

A mutation is "killed" only when the selected existing regression test fails.
A surviving mutation means the test suite did not detect that constitutional
control being weakened and this proof fails closed.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from typing import Sequence


@dataclass(frozen=True)
class Mutation:
    name: str
    path: str
    old: str
    new: str
    tests: tuple[str, ...]


MUTATIONS: tuple[Mutation, ...] = (
    Mutation(
        # The verify_audit cache (PR #205) split the old one-liner
        # `return engine.verify_rows(raw_reader())` so a full
        # verification can record the fingerprint it covered. The
        # anchor follows the consultation there: bypassing it must
        # skip both the read and the verify, or the tamper test
        # would still pass via the head check in raw_reader().
        # Re-anchored 2026-12-09 (poisoned-pool fix): the
        # consultation is now a try/except that falls back to the
        # serial report on engine failure, so the anchor spans the
        # try line as well. The mutation still returns True
        # immediately without reading or verifying anything.
        "accelerated_kernel_verification_bypassed",
        "pulpo/kernel.py",
        'rows = raw_reader()\n            try:\n                ok = engine.verify_rows(rows)',
        'rows = []\n            try:\n                ok = True',
        ("tests.test_audit_acceleration_boundary.AccelerationBoundaryTests.test_kernel_checks_accelerated_sqlite_hash_on_every_pass",),
    ),
    Mutation(
        "audit_trigger_definition_check_removed",
        "pulpo/state.py",
        'if not isinstance(actual, str) or _normalized_trigger_sql(actual) != _normalized_trigger_sql(expected):',
        'if not isinstance(actual, str):',
        ("tests.test_audit_adversarial.AuditAdversarialTests.test_same_name_trigger_substitution_is_rejected",),
    ),
    Mutation(
        "audit_head_strict_types_removed",
        "pulpo/state.py",
        'if not valid_types or heads != [(1, *tip)]:',
        'if heads != [(1, *tip)]:',
        ("tests.test_audit_adversarial.AuditAdversarialTests.test_malformed_preexisting_heads_fail_without_mutation",),
    ),
    Mutation(
        "sqlite_upgrade_transaction_removed",
        "pulpo/state.py",
        'self._connection.execute("BEGIN IMMEDIATE")\n            if expected_recovery_checkpoint is not None:',
        'if expected_recovery_checkpoint is not None:',
        ("tests.test_audit_integrity_migration.AuditIntegrityMigrationTests.test_failed_alter_rolls_back_all_schema_changes",),
    ),
    Mutation(
        "recovery_current_checkpoint_comparison_removed",
        "pulpo/state.py",
        'if not hmac.compare_digest(actual, expected_recovery_checkpoint):',
        'if False and not hmac.compare_digest(actual, expected_recovery_checkpoint):',
        ("tests.test_guarded_recovery.GuardedRecoveryTests.test_stale_valid_backup_rejected_before_initialization_or_any_write",),
    ),
    Mutation(
        "durable_audit_head_comparison_removed",
        "pulpo/state.py",
        'if not valid_types or heads != [(1, *tip)]:',
        'if False and (not valid_types or heads != [(1, *tip)]):',
        ("tests.test_audit_integrity_migration.AuditIntegrityMigrationTests.test_preexisting_mismatched_head_rejects_and_rolls_back",),
    ),
    Mutation(
        "audit_insert_head_guard_removed",
        "pulpo/state.py",
        "THEN RAISE(ABORT, 'audit head missing or mismatched') END;",
        "THEN NULL END;",
        ("tests.test_audit_integrity_migration.AuditIntegrityMigrationTests.test_tail_deletion_rejects_before_restart_or_another_append",),
    ),
    Mutation(
        "global_budget_upper_bound_removed",
        "pulpo/kernel.py",
        'if intent.cost < 0 or intent.cost > self.policy.max_cost:\n            return "budget_exceeded"',
        'if intent.cost < 0:\n            return "budget_exceeded"',
        ("tests.test_kernel.GovernanceKernelTests.test_fail_closed_policy_boundaries",),
    ),
    Mutation(
        "global_action_allowlist_removed",
        "pulpo/kernel.py",
        'if intent.action not in self.policy.allowed_actions:\n            return "action_not_allowed"',
        'if False and intent.action not in self.policy.allowed_actions:\n            return "action_not_allowed"',
        ("tests.test_kernel.GovernanceKernelTests.test_fail_closed_policy_boundaries",),
    ),
    Mutation(
        "agent_action_scope_removed",
        "pulpo/kernel.py",
        'if intent.action not in grant.allowed_actions:\n                return "agent_action_not_allowed"',
        'if False and intent.action not in grant.allowed_actions:\n                return "agent_action_not_allowed"',
        ("tests.test_kernel.GovernanceKernelTests.test_agent_role_cannot_expand_its_action_or_resource",),
    ),
    Mutation(
        "agent_resource_scope_removed",
        "pulpo/kernel.py",
        'if not any(intent.resource.startswith(prefix) for prefix in grant.resource_prefixes):\n                return "agent_resource_not_allowed"',
        'if False and not any(intent.resource.startswith(prefix) for prefix in grant.resource_prefixes):\n                return "agent_resource_not_allowed"',
        ("tests.test_kernel.GovernanceKernelTests.test_agent_role_cannot_expand_its_action_or_resource",),
    ),
    Mutation(
        "agent_budget_upper_bound_removed",
        "pulpo/kernel.py",
        'if intent.cost > grant.max_cost:\n                return "agent_budget_exceeded"',
        'if False and intent.cost > grant.max_cost:\n                return "agent_budget_exceeded"',
        ("tests.test_kernel.GovernanceKernelTests.test_agent_budget_is_stricter_than_global_budget",),
    ),
    Mutation(
        "target_hash_binding_removed",
        "pulpo/kernel.py",
        'elif not hmac.compare_digest(target.target_hash, expected_target_hash):\n                result = TargetResolution("deny", "target_hash_mismatch", target_id, version, expected_target_hash)',
        'elif False and not hmac.compare_digest(target.target_hash, expected_target_hash):\n                result = TargetResolution("deny", "target_hash_mismatch", target_id, version, expected_target_hash)',
        (
            "tests.test_targets.TargetLockTests.test_exact_target_resolves_but_hash_mismatch_fails_closed",
            "tests.test_targets.TargetLockTests.test_mismatched_target_never_reaches_authority_evaluation",
        ),
    ),
    Mutation(
        "approval_intent_binding_removed",
        "pulpo/kernel.py",
        'if envelope.intent_hash != digest:\n            return self._approval_decide("approval_intent_mismatch", digest, envelope)',
        'if False and envelope.intent_hash != digest:\n            return self._approval_decide("approval_intent_mismatch", digest, envelope)',
        ("tests.test_authority.VerifiedApprovalTests.test_envelope_bindings_fail_closed_even_with_valid_authority_signature",),
    ),
    Mutation(
        "approval_policy_binding_removed",
        "pulpo/kernel.py",
        'if envelope.policy_hash != self.policy_hash:\n            return self._approval_decide("approval_policy_mismatch", digest, envelope)',
        'if False and envelope.policy_hash != self.policy_hash:\n            return self._approval_decide("approval_policy_mismatch", digest, envelope)',
        ("tests.test_authority.VerifiedApprovalTests.test_envelope_bindings_fail_closed_even_with_valid_authority_signature",),
    ),
    Mutation(
        "approval_signature_verdict_ignored",
        "pulpo/kernel.py",
        'if signature_valid is not True:\n            return self._approval_decide("approval_signature_invalid", digest, envelope)',
        'if False and signature_valid is not True:\n            return self._approval_decide("approval_signature_invalid", digest, envelope)',
        ("tests.test_authority.VerifiedApprovalTests.test_invalid_or_missing_signature_fails_closed",),
    ),
    Mutation(
        "approval_id_replay_guard_removed",
        "pulpo/state.py",
        'if approval_id in self._approval_ids: return "approval_id_replayed"',
        'if False and approval_id in self._approval_ids: return "approval_id_replayed"',
        ("tests.test_authority.VerifiedApprovalTests.test_approval_id_and_nonce_are_each_single_use",),
    ),
    Mutation(
        "approval_nonce_replay_guard_removed",
        "pulpo/state.py",
        'if nonce in self._approval_nonces: return "approval_nonce_replayed"',
        'if False and nonce in self._approval_nonces: return "approval_nonce_replayed"',
        ("tests.test_authority.VerifiedApprovalTests.test_approval_id_and_nonce_are_each_single_use",),
    ),
    Mutation(
        "permit_spent_guard_removed",
        "pulpo/state.py",
        'valid = self._issued.get(permit) == intent_hash and permit not in self._spent',
        'valid = self._issued.get(permit) == intent_hash',
        ("tests.test_kernel.GovernanceKernelTests.test_allowed_intent_gets_bound_one_use_permit",),
    ),
    Mutation(
        "directive_revocation_guard_removed",
        "pulpo/state.py",
        'return "directive_revoked" if revoked else "active"',
        'return "active"',
        ("tests.test_directives.DirectiveProofTests.test_revoked_directive_invalidates_previously_issued_permit",),
    ),
    Mutation(
        # The #420 audit-signing port moved the record hash check out of
        # verify_audit's unkeyed loop and into verify_audit_report
        # (verify_audit now delegates to the report). The anchor follows
        # the check there; disabling it must still let the tamper test
        # fail, or the mutation survives.
        "audit_record_hash_check_removed",
        "pulpo/kernel.py",
        'if not hmac.compare_digest(str(record["hash"]), expected):\n                        report.update({"ok": False, "reason": "audit_hash_mismatch", "failed_record": index})\n                        return report',
        'if False and not hmac.compare_digest(str(record["hash"]), expected):\n                        report.update({"ok": False, "reason": "audit_hash_mismatch", "failed_record": index})\n                        return report',
        ("tests.test_kernel.GovernanceKernelTests.test_audit_chain_detects_tampering",),
    ),
    Mutation(
        # Phase 3, Item 3B: the service boundary's request MAC is the
        # authentication control — a request that does not authenticate
        # must never reach a verb. Weakening it must be detected by the
        # boundary tests.
        "service_request_mac_check_removed",
        "pulpo/service.py",
        '            if not isinstance(claimed_mac, str) or not hmac.compare_digest(claimed_mac, expected):\n                raise ServiceRefusal("request_mac_invalid")',
        '            if False and (not isinstance(claimed_mac, str) or not hmac.compare_digest(claimed_mac, expected)):\n                raise ServiceRefusal("request_mac_invalid")',
        (
            "tests.test_service_boundary.AdversarialBoundaryTests.test_wrong_secret_and_tampered_args_refused_without_state_change",
        ),
    ),
    Mutation(
        # Phase 3, Item 3B: the nonce replay check is what makes a
        # captured request frame single-use at the protocol layer, on
        # top of the kernel's own permit single-use.
        "service_replay_check_removed",
        "pulpo/service.py",
        '                if nonce in self._seen_nonces:\n                    raise ServiceRefusal("request_replayed")',
        '                if False and nonce in self._seen_nonces:\n                    raise ServiceRefusal("request_replayed")',
        (
            "tests.test_service_boundary.AdversarialBoundaryTests.test_replayed_request_refused",
        ),
    ),
    Mutation(
        # Phase 3, Item 3B: request freshness — an expired request must
        # fail closed before any verb runs.
        "service_expiry_check_removed",
        "pulpo/service.py",
        '            if expires <= now_ns:\n                raise ServiceRefusal("request_expired")',
        '            if False and expires <= now_ns:\n                raise ServiceRefusal("request_expired")',
        (
            "tests.test_service_boundary.AdversarialBoundaryTests.test_expired_and_not_yet_valid_requests_refused",
        ),
    ),
    Mutation(
        # Phase 3, Item 3B: the client verifies the response MAC
        # before trusting any result; a tampered response must be
        # refused, never consumed.
        "service_response_mac_check_removed",
        "pulpo/service.py",
        '        if not isinstance(claimed_mac, str) or not hmac.compare_digest(claimed_mac, expected):\n            raise ServiceRefusal("response_mac_invalid")',
        '        if False and (not isinstance(claimed_mac, str) or not hmac.compare_digest(claimed_mac, expected)):\n            raise ServiceRefusal("response_mac_invalid")',
        (
            "tests.test_service_boundary.AdversarialBoundaryTests.test_response_tampering_detected_by_client",
        ),
    ),
    Mutation(
        # Port of upstream PR #372 (kernel build item #2): the
        # projection's denial record call is what makes a
        # directive-scope denial visible to the canonical audit.
        # Removing it must be detected by the item #2 tests.
        "projection_denial_record_removed",
        "pulpo/directives.py",
        '        self.kernel.record_directive_denial(\n            intent,',
        '        None and self.kernel.record_directive_denial(\n            intent,',
        (
            "tests.test_projection_denial_audit.ProjectionDenialRecordTests.test_unknown_directive_denial_is_recorded_with_fixed_schema",
            "tests.test_projection_denial_audit.ProjectionDenialRecordTests.test_mandate_failures_are_recorded",
        ),
    ),
    Mutation(
        # Codex P2 fix on canonical PR #372: the denial record time
        # must resolve through the trusted clock (stamp 0 when
        # unavailable), never the raw clock -- a raising clock must
        # not propagate out of evaluate(), a None clock must not
        # write an invalid timestamp. Reverting to the raw clock
        # must be detected by the clock-posture tests.
        "directive_denial_clock_unchecked",
        "pulpo/kernel.py",
        '        trusted_time = self._trusted_now()\n        record_time = 0 if trusted_time is None else trusted_time',
        '        record_time = self._clock()',
        (
            "tests.test_projection_denial_audit.ProjectionDenialClockPostureTests.test_raising_and_none_clock_unknown_directive",
            "tests.test_projection_denial_audit.ProjectionDenialClockPostureTests.test_unavailable_clock_sqlite_backend",
        ),
    ),
    Mutation(
        # Codex P1 fix on canonical PR #372: directive_denial is a
        # refusal before any effect, so incident reports must
        # derive a near-miss from it. Unclassifying it must be
        # detected by the incident-channel refusal test.
        "incident_channel_directive_denial_unclassified",
        "pulpo/incident_channel.py",
        '_AUDIT_NEAR_MISS_EVENTS = frozenset({"purchase_revalidation_failed", "permit_rejected", "approval_rejected", "directive_denial"})',
        '_AUDIT_NEAR_MISS_EVENTS = frozenset({"purchase_revalidation_failed", "permit_rejected", "approval_rejected"})',
        (
            "tests.test_incident_channel.IncidentChannelAuditFeedTests.test_refusal_audit_events_are_near_misses",
        ),
    ),
    Mutation(
        # Actuation lease port (canonical PR #383): the lease consume
        # path enforces the signed expiry at the kernel layer before
        # the store is consulted, exactly as the permit path does --
        # an expired lease fails closed into its journaled safe
        # fallback. Weakening that check must be detected by the
        # lease acceptance tests (the layer pin in test 4 makes the
        # kernel-layer refusal distinguishable from the store's).
        "lease_expiry_check_removed",
        "pulpo/kernel.py",
        'if now_ns >= expires_at_ns:\n            self._append_lease_rejection(lease_digest, lease.intent_hash, command.sequence, "lease_expired")',
        'if False and now_ns >= expires_at_ns:\n            self._append_lease_rejection(lease_digest, lease.intent_hash, command.sequence, "lease_expired")',
        ("tests.test_canonical_lease.LeaseAcceptanceTests.test_4_expired_lease_fails_and_journals_the_fallback",),
    ),
    Mutation(
        # Codex P1 fix on canonical PR #383: lease issuance through
        # the approval path must verify the envelope against the
        # lease approval hash (every authority-bearing claim), not
        # the bare intent hash. Reverting to the intent hash must be
        # detected by the approval-binding tests.
        "lease_approval_claims_binding_removed",
        "pulpo/kernel.py",
        "            approval_digest=approval_digest,",
        "            approval_digest=digest,",
        (
            "tests.test_canonical_lease.LeaseApprovalBindingTests.test_each_altered_claim_under_a_genuine_approval_is_refused",
            "tests.test_canonical_lease.LeaseIssuanceTests.test_approval_action_mints_only_through_the_approval_path",
        ),
    ),
    Mutation(
        # Codex P2 fix on canonical PR #383: the in-memory store's
        # own consume transition enforces the signed sequence floor,
        # so a direct store call cannot record consumption below it.
        "lease_store_floor_check_removed_inmemory",
        "pulpo/state.py",
        "elif sequence < entry.sequence_floor:",
        "elif False and sequence < entry.sequence_floor:",
        ("tests.test_canonical_lease.LeaseStoreFloorTests.test_inmemory_store_rejects_first_consume_below_floor",),
    ),
    Mutation(
        # Codex P2 fix on canonical PR #383: the same floor
        # enforcement on the SQLite backend's consume transition.
        "lease_store_floor_check_removed_sqlite",
        "pulpo/state.py",
        "elif sequence < sequence_floor:",
        "elif False and sequence < sequence_floor:",
        ("tests.test_canonical_lease.LeaseStoreFloorTests.test_sqlite_store_rejects_first_consume_below_floor",),
    ),
    Mutation(
        # Preview integration (#237): the store consume transition
        # re-checks the stored budget lineage, so a budget policy
        # appearing after issuance stops actuation instead of letting
        # it escape the directive ceiling. Removing the in-memory
        # re-check must be detected by the budget-interaction tests.
        "lease_budget_lineage_recheck_removed_inmemory",
        "pulpo/state.py",
        "elif (budget_failure := self.lease_directive_budget_failure(entry.binding)) is not None:",
        "elif False and (budget_failure := self.lease_directive_budget_failure(entry.binding)) is not None:",
        ("tests.test_canonical_lease.LeaseBudgetInteractionTests.test_budget_recorded_after_issuance_stops_consumption_inmemory",),
    ),
    Mutation(
        # Phase 3, Item 4B: the consume-side presenter gate is what
        # makes a bound permit unspendable by a token thief. Removing
        # it must be detected by the presenter-binding tests.
        "presenter_binding_check_removed",
        "pulpo/kernel.py",
        "            refusal = self._presenter_refusal(claims, digest, permit, presenter, presenter_proof)",
        "            refusal = None and self._presenter_refusal(claims, digest, permit, presenter, presenter_proof)",
        (
            "tests.test_presenter_binding.BoundConsumeTests.test_wrong_presenter_refused_and_permit_not_burned",
            "tests.test_presenter_binding.BoundConsumeTests.test_missing_proof_refused_and_permit_not_burned",
        ),
    ),
    Mutation(
        # Harvest of canonical #342/#345: ceremony single-use is
        # enforced by scanning recorded approval_verified payloads,
        # so the backend must record the checked evidence id itself.
        # Recording the caller payload verbatim again (omitted or
        # misstated id records nothing the replay scan can find)
        # must be detected by the ceremony concurrency tests.
        "ceremony_evidence_record_caller_supplied",
        "pulpo/state.py",
        'return {**approval.audit_payload, "ceremony_evidence_id": approval.ceremony_evidence_id}',
        "return approval.audit_payload",
        (
            "tests.test_inmemory_ceremony_concurrency.InMemoryCeremonyConcurrencyTests.test_scheduler_forced_race_issues_exactly_once",
            "tests.test_inmemory_ceremony_concurrency.SQLiteCeremonyRecordTests.test_payload_omitting_evidence_id_still_single_use",
        ),
    ),
    Mutation(
        # Harvest of canonical #338: dropping the ceremony gate in
        # evaluate_with_approval (a valid approval signature alone
        # admitting a ceremony-required action) must be detected.
        "ceremony_gate_removed",
        "pulpo/kernel.py",
        "        if intent.action in self.policy.ceremony_actions:",
        "        if False and intent.action in self.policy.ceremony_actions:",
        (
            "tests.test_ceremony_evidence.CeremonyEvidenceTests.test_missing_ceremony_denies_even_with_valid_approval_signature",
            "tests.test_ceremony_harvest.CeremonyExactnessPinTests.test_invalid_evidence_object_is_distinct_from_missing",
        ),
    ),
    Mutation(
        # Harvest of canonical #351: returning the live in-memory
        # audit list again (read path rewriting the stored trail)
        # must be detected.
        "audit_read_live_reference",
        "pulpo/state.py",
        "            return copy.deepcopy(self._audit)",
        "            return self._audit",
        (
            "tests.test_inmemory_audit_detached_copies.DetachedAuditReadTests.test_audit_list_mutation_does_not_reach_store",
            "tests.test_inmemory_audit_detached_copies.DetachedAuditReadTests.test_kernel_audit_tamper_via_read_no_longer_reaches_chain",
        ),
    ),
    Mutation(
        # Harvest of canonical #355 Repro C: embedding the caller's
        # payload by reference again must be detected.
        "audit_payload_caller_reference",
        "pulpo/state.py",
        "        payload = copy.deepcopy(payload)\n        with self._audit_lock:",
        "        with self._audit_lock:",
        ("tests.test_token_generation_harvest.WriterCustodyTests.test_append_payload_detached",),
    ),
    Mutation(
        # Harvest of canonical #355 Repro D: dropping the policy pin
        # check must be detected.
        "policy_pin_check_removed",
        "pulpo/kernel.py",
        "        if not hmac.compare_digest(policy_hash_for(self.policy), self._pinned_policy_hash):",
        "        if False and not hmac.compare_digest(policy_hash_for(self.policy), self._pinned_policy_hash):",
        ("tests.test_token_generation_harvest.WriterCustodyTests.test_policy_reassignment_fails_closed",),
    ),
    Mutation(
        # Harvest of canonical #358: dropping the 24h TTL ceiling
        # must be detected.
        "permit_ttl_ceiling_removed",
        "pulpo/kernel.py",
        "        if self.permit_ttl_ns > MAX_PERMIT_TTL_NS:",
        "        if False and self.permit_ttl_ns > MAX_PERMIT_TTL_NS:",
        ("tests.test_token_generation_harvest.PermitTtlCeilingTests.test_ceiling_boundary",),
    ),
    Mutation(
        # Harvest of canonical #371 Codex P1: serving past a full
        # live-nonce cache (the eviction shape) must be detected.
        "nonce_cache_full_refusal_removed",
        "pulpo/service.py",
        "                if len(self._seen_nonces) >= self._nonce_cache_limit:",
        "                if False and len(self._seen_nonces) >= self._nonce_cache_limit:",
        ("tests.test_token_generation_harvest.ServiceCodexFixTests.test_full_nonce_cache_refuses_instead_of_evicting",),
    ),
)


def _run_tests(root: Path, tests: Sequence[str]) -> subprocess.CompletedProcess[str]:
    # CPython's timestamp/size bytecode cache can otherwise reuse the previous
    # mutant when several same-sized source mutations happen within one second.
    # Give every mutant a unique cache so the subprocess must compile exactly
    # the source bytes currently on disk.
    with tempfile.TemporaryDirectory(prefix="pulpo-mutation-pycache-") as cache:
        env = os.environ.copy()
        env["PYTHONPYCACHEPREFIX"] = cache
        return subprocess.run(
            [sys.executable, "-W", "error", "-m", "unittest", *tests, "-v"],
            cwd=root,
            env=env,
            text=True,
            capture_output=True,
            check=False,
        )


def run(root: Path) -> dict[str, object]:
    results: list[dict[str, object]] = []
    for mutation in MUTATIONS:
        path = root / mutation.path
        original = path.read_text(encoding="utf-8")
        occurrences = original.count(mutation.old)
        if occurrences != 1:
            results.append(
                {
                    "name": mutation.name,
                    "path": mutation.path,
                    "status": "invalid",
                    "reason": f"expected one mutation anchor, found {occurrences}",
                    "tests": list(mutation.tests),
                }
            )
            continue

        path.write_text(original.replace(mutation.old, mutation.new, 1), encoding="utf-8")
        try:
            completed = _run_tests(root, mutation.tests)
        finally:
            path.write_text(original, encoding="utf-8")

        status = "killed" if completed.returncode != 0 else "survived"
        results.append(
            {
                "name": mutation.name,
                "path": mutation.path,
                "status": status,
                "test_returncode": completed.returncode,
                "tests": list(mutation.tests),
            }
        )

    killed = sum(item["status"] == "killed" for item in results)
    survived = sum(item["status"] == "survived" for item in results)
    invalid = sum(item["status"] == "invalid" for item in results)
    total = len(results)
    return {
        "schema": "pulpo.constitutional-survival.v0",
        "authority_effect": "none",
        "provider_write_attempted": False,
        "mutations_total": total,
        "mutations_killed": killed,
        "mutations_survived": survived,
        "mutations_invalid": invalid,
        "survival_score": killed / total if total else 0.0,
        "result": "pass" if killed == total and survived == 0 and invalid == 0 else "fail",
        "mutations": results,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    report = run(root)
    encoded = json.dumps(report, sort_keys=True, indent=2) + "\n"
    if args.output:
        Path(args.output).write_text(encoded, encoding="utf-8")
    print(encoded, end="")
    return 0 if report["result"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
