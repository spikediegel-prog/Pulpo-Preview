"""Feature-flagged kernel/service adoption of the Austin-sequence libraries.

Safe default: every flag is False and GovernanceKernel(wiring=None)
behaves exactly as before. When a deployment opts a lane in, this gate
can only narrow a decision the kernel would otherwise make: DENY or
REQUIRE_APPROVAL. It has no allow/permit path, creates no second
ledger/router/executor, and permit consume is untouched (never
group-commit). Enabled-but-missing/malformed/unavailable components
fail closed as UNKNOWN denials, never silent passes.

Lanes: revocation generation source, canonical workspace validation,
signer-adapter act verification, GROM/bank canonical subject check,
GPL policy bytecode. Providers are deployment-supplied callables that
return the already-constructed artifact for an intent; this module
never creates, holds, or derives signing credentials.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from . import policy_bytecode
from .revocation_wiring import CURRENT, REFUSED, UNKNOWN

SCHEMA = "pulpo.kernel-wiring.v1"
DENY = "deny"
REQUIRE_APPROVAL = "require_approval"


@dataclass(frozen=True)
class WiringConfig:
    """Opt-in flags (all default off) plus deployment components."""

    revocation: bool = False
    workspace: bool = False
    signer: bool = False
    grom_bank: bool = False
    bytecode: bool = False
    authority: Any = None            # CanonicalRevocationAuthority
    workspace_gate: Any = None       # CanonicalWorkspaceGate
    workspace_provider: Optional[Callable[..., Any]] = None
    signer_registry: Any = None      # SignerRegistry
    signed_act_provider: Optional[Callable[..., Any]] = None
    grom_bank_gate: Any = None       # CanonicalGromBankGate
    grom_subject_provider: Optional[Callable[..., Any]] = None
    bytecode_program: Any = None     # policy_bytecode.Program

    def __post_init__(self) -> None:
        for name in ("revocation", "workspace", "signer", "grom_bank",
                     "bytecode"):
            if not isinstance(getattr(self, name), bool):
                raise ValueError(f"wiring flag {name} must be bool")

    @property
    def any_enabled(self) -> bool:
        return any((self.revocation, self.workspace, self.signer,
                    self.grom_bank, self.bytecode))


@dataclass(frozen=True)
class NarrowVerdict:
    outcome: Optional[str]  # None = no opinion; else DENY/REQUIRE_APPROVAL
    reason: str
    evidence: dict = field(default_factory=dict)


def _evidence(parts: dict) -> str:
    return hashlib.sha256(json.dumps(
        parts, sort_keys=True, separators=(",", ":"),
        default=str).encode()).hexdigest()


class KernelWiringGate:
    """Narrow-only decide-path gate adopted by kernel/service."""

    def __init__(self, config: WiringConfig) -> None:
        if not isinstance(config, WiringConfig):
            raise ValueError("wiring config invalid")
        self._config = config
        # Adoption marks components wired only for enabled lanes.
        for enabled, component in (
                (config.revocation, config.authority),
                (config.workspace, config.workspace_gate),
                (config.grom_bank, config.grom_bank_gate)):
            if enabled and component is not None:
                try:
                    component.wired = True
                except Exception:
                    pass  # malformed component fails closed at narrow()

    def reading(self) -> dict:
        c = self._config
        return {
            "schema": SCHEMA,
            "flags": {"revocation": c.revocation, "workspace": c.workspace,
                      "signer": c.signer, "grom_bank": c.grom_bank,
                      "bytecode": c.bytecode},
            "generation": (c.authority.current()
                           if c.revocation and c.authority is not None
                           else None),
            "authority_effect": "narrow_only",
            "permit_consume": "untouched_never_group_commit",
            "boundary": ("disabled lanes are inert; enabled lanes can "
                         "only deny or require approval"),
        }

    def narrow(self, intent: Any, *, intent_hash: str, policy_hash: str,
               presenter: Optional[str] = None) -> NarrowVerdict:
        c = self._config
        if not c.any_enabled:
            return NarrowVerdict(None, "wiring_disabled")
        checks: dict[str, str] = {}

        def deny(reason: str) -> NarrowVerdict:
            return NarrowVerdict(DENY, reason,
                                 {"checks": dict(checks),
                                  "evidence_hash": _evidence(checks)})

        generation: Optional[int] = None
        if c.revocation or c.signer or c.bytecode:
            if c.authority is None:
                checks["revocation"] = UNKNOWN
                return deny("wiring_unknown_revocation_authority")
            try:
                generation = c.authority.current()
            except Exception:
                generation = None
            if generation is None or isinstance(generation, bool) \
                    or not isinstance(generation, int) or generation < 0:
                checks["revocation"] = UNKNOWN
                return deny("wiring_unknown_generation")
            checks["revocation"] = CURRENT

        if c.workspace:
            if c.workspace_gate is None or c.workspace_provider is None:
                checks["workspace"] = UNKNOWN
                return deny("wiring_unknown_workspace")
            try:
                block = c.workspace_provider(intent, presenter)
                verdict = c.workspace_gate.validate(block)
                bound = (
                    block.principal == intent.principal
                    and block.session_id == intent.session_id
                    and block.intent_hash == intent_hash
                    and block.policy_hash == policy_hash)
            except Exception:
                checks["workspace"] = UNKNOWN
                return deny("wiring_unknown_workspace")
            checks["workspace"] = verdict
            if verdict == REFUSED or not bound:
                return deny("wiring_workspace_refused")
            if verdict != CURRENT:
                return deny("wiring_unknown_workspace")

        if c.signer:
            if c.signer_registry is None or c.signed_act_provider is None:
                checks["signer"] = UNKNOWN
                return deny("wiring_unknown_signer")
            try:
                signed = c.signed_act_provider(intent, presenter)
                act = signed.act
                matches = (
                    isinstance(act, dict)
                    and act.get("verb") == intent.action
                    and act.get("target") == intent.resource
                    and act.get("amount") == intent.cost)
                verdict = c.signer_registry.verify_act(
                    signed, current_generation=generation)
            except Exception:
                checks["signer"] = UNKNOWN
                return deny("wiring_unknown_signer")
            checks["signer"] = verdict.status
            if not matches:
                return deny("wiring_signer_act_mismatch")
            if verdict.status == REFUSED:
                return deny("wiring_signer_refused")
            if verdict.status != "OK":
                return deny("wiring_unknown_signer")

        if c.grom_bank:
            if c.grom_bank_gate is None or c.grom_subject_provider is None:
                checks["grom_bank"] = UNKNOWN
                return deny("wiring_unknown_grom_bank")
            try:
                subject = c.grom_subject_provider(intent, presenter)
                kind, subject_hash = subject
                verdict = c.grom_bank_gate.check_subject(kind, subject_hash)
                chain_ok = c.grom_bank_gate.verify_chain() is True
            except Exception:
                checks["grom_bank"] = UNKNOWN
                return deny("wiring_unknown_grom_bank")
            checks["grom_bank"] = verdict
            if not chain_ok:
                return deny("wiring_unknown_grom_bank_chain")
            if verdict == REFUSED:
                return deny("wiring_grom_bank_refused")
            if verdict != CURRENT:
                return deny("wiring_unknown_grom_bank")

        if c.bytecode:
            if c.bytecode_program is None:
                checks["bytecode"] = UNKNOWN
                return deny("wiring_unknown_bytecode")
            verdict = policy_bytecode.evaluate(c.bytecode_program, {
                "verb": intent.action, "target": intent.resource,
                "amount": intent.cost, "generation": generation})
            checks["bytecode"] = verdict.result
            evidence = {"checks": dict(checks),
                        "bytecode_evidence_hash": verdict.evidence_hash,
                        "evidence_hash": _evidence(checks)}
            if verdict.result == policy_bytecode.DENY:
                return NarrowVerdict(DENY, "wiring_bytecode_deny", evidence)
            if verdict.result == policy_bytecode.REQUIRE_APPROVAL:
                return NarrowVerdict(REQUIRE_APPROVAL,
                                     "wiring_bytecode_require_approval",
                                     evidence)
            if verdict.result != policy_bytecode.NO_OPINION:
                return NarrowVerdict(DENY, "wiring_unknown_bytecode",
                                     evidence)

        return NarrowVerdict(None, "wiring_no_opinion",
                             {"checks": checks,
                              "evidence_hash": _evidence(checks)})
