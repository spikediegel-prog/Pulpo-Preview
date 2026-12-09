"""Modular regulation packs for Pulpo: one kernel, attachable country packs.

Design authority: the EU Regulation Pack v1 spec
(``goals/pulpo-ai-governance-layer/files/regulation-pack-eu-v1-spec-2026-12-08.md``)
and the framework compatibility probe
(``regulation-pack-framework-compatibility-probe-2026-12-08.md``).

A pack is signed declarative data only — no code, no network, no
credentials. It can only narrow a permit, add an approval step, or add
evidence; it can never widen a permit, remove logging, remove
override/stop, or remove the prohibited-practice block. A pack that
cannot be expressed in those three effects is rejected at load; that
is the load-time enforcement of the hard rule (a pack must never be
able to override Pulpo's core governance — if it does, it comes off
the list, removed, not accommodated).

Shape, per the probe's design correction:

- The loader is a pure function: it returns a frozen verified pack and
  holds no kernel, no state backend, and no writer.
- Pack evaluation lives in ``RegulationPackProjection``, like
  ``GovernedDirectiveProjection``: kernel first, pack narrows only.
  The projection wraps BOTH issuance funnels (``evaluate`` and
  ``evaluate_with_approval``); a pack check in only one funnel would
  be bypassed by the other. ``GovernanceKernel.evaluate``'s allow
  logic is untouched.
- Pack decisions and lifecycle changes reach the canonical audit only
  through the kernel's fixed-schema verbs (``record_pack_decision``,
  ``record_pack_lifecycle``), mirroring ``record_directive_denial``.
- Shadow is a pure function over ``(intent, pack)``: it never calls
  the kernel, never mints or consumes, never returns a permit.
- Enable/disable is a pack-specific governed intent reusing the
  authorize-then-consume-then-append shape, with resource
  ``pack:<pack_id>:<version>`` — NOT a ``Directive`` object. A pack
  is not a directive, and pretending it is one would misrepresent
  its scope in the audit.
- Pack state is derived from the canonical audit on boot
  (``pack_lifecycle`` events, in audit order). There is no second
  state store in v1.

Decided framework questions (Mike, 2026-12-08):

1. Enable/disable: pack-specific governed intent (above). HITL only
   for lifecycle actions; routine permit evaluations are the
   deterministic kernel.
2. Versioning: ``core_version_min``/``max`` and
   ``arch_version_min``/``max``, semantic ``major.minor.patch``,
   compared against ``pulpo.__version__`` and
   ``REGULATION_PACK_FRAMEWORK_VERSION``. Git hashes are provenance
   only, never the comparison.
3. Expiry: ``expires_ns``, Unix nanoseconds, checked against a
   trusted clock (injected, like the kernel's), not wall-clock date
   strings.
4. Required jurisdictions: a deployment configuration, signed and
   controlled like policy, read at construction. A pack must not
   declare itself required — the manifest has no ``required`` field,
   and a manifest carrying one is rejected.
5. Signer: Iron & Ember. The trust configuration names Iron &
   Ember; no signer configured means no pack loads.
"""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from typing import Any, Callable, Mapping

from .authority import ApprovalVerifier
from .kernel import Decision, GovernanceKernel, Intent

__all__ = [
    "FRAMEWORK_VERSION",
    "IRON_AND_EMBER_SIGNER_ID",
    "PackRejected",
    "PackRule",
    "RegulationPack",
    "PackTrustConfig",
    "DisableWarning",
    "ShadowObservation",
    "TamperAlert",
    "RegulationPackController",
    "RegulationPackProjection",
    "load_pack_bundle",
    "shadow_evaluate",
]

FRAMEWORK_VERSION = "0.1.0"
IRON_AND_EMBER_SIGNER_ID = "iron-and-ember"

PACK_EFFECTS = frozenset({"narrow", "require_approval", "add_evidence"})
PACK_APPROVAL_MODES = frozenset({"pre_execution", "two_person", "post_decision_review"})
PACK_MODES = frozenset({"shadow", "enforcing"})
PACK_DECISION_SCHEMA = "pulpo.pack-decision.v0"
PACK_LIFECYCLE_SCHEMA = "pulpo.pack-lifecycle.v0"

# Manifest keys a pack may carry. Anything else is refused at load:
# the loader must not silently accept a field whose meaning it does
# not understand, and a pack must not smuggle authority in an
# unrecognized field.
_MANIFEST_KEYS = frozenset({
    "pack_id", "pack_name", "version", "jurisdiction",
    "core_version_min", "core_version_max",
    "arch_version_min", "arch_version_max",
    "core_provenance", "law", "signature", "hash",
    "expires_ns", "expires_note", "languages", "coverage",
})

# Keys that, anywhere in a rule, mean the rule is trying to widen,
# remove a safeguard, or carry code. Rejected at load, never
# accommodated.
_FORBIDDEN_RULE_KEYS = frozenset({
    "widen", "allow", "remove_logging", "remove_override",
    "remove_prohibited_block", "code", "executable", "script",
    "network", "credentials", "credential",
})

_MATCH_KEYS = frozenset({"action", "resource_prefix", "domain", "risk_class"})
_SEMVER_RE = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class PackRejected(ValueError):
    """A pack failed load-time verification. ``reason`` is the fixed code."""

    def __init__(self, reason: str, detail: str = "") -> None:
        self.reason = reason
        message = reason if not detail else f"{reason}: {detail}"
        super().__init__(message)


def _canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def _sha256_hex(data: bytes) -> str:
    return sha256(data).hexdigest()


def _is_sha256(value: Any) -> bool:
    return isinstance(value, str) and _SHA256_RE.match(value) is not None


def _parse_semver(value: Any) -> tuple[int, int, int]:
    if not isinstance(value, str) or _SEMVER_RE.match(value) is None:
        raise PackRejected("pack_version_invalid", f"not semantic major.minor.patch: {value!r}")
    return tuple(int(part) for part in value.split("."))  # type: ignore[return-value]


def _version_in_range(version: str, minimum: str | None, maximum: str | None) -> bool:
    parsed = _parse_semver(version)
    if minimum is not None and parsed < _parse_semver(minimum):
        return False
    if maximum is not None and parsed > _parse_semver(maximum):
        return False
    return True


def _require_text(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value:
        raise PackRejected("pack_manifest_invalid", f"{field} must be a non-empty string")
    return value


@dataclass(frozen=True)
class PackRule:
    """One declarative pack rule. Effect is the whole authority story.

    ``narrow`` denies a matching intent (``prohibited=True`` names it
    as a prohibited-practice refusal). ``require_approval`` holds a
    matching intent for human approval — ``pre_execution`` before the
    permit is issued, ``two_person`` before the permit is issued with
    two distinct approvers, ``post_decision_review`` after the
    decision, recorded as evidence. ``add_evidence`` lets the permit
    through and records the named evidence requirements with it.

    There is deliberately no effect that allows, widens, or removes
    anything: the loader rejects any rule whose effect is not in
    ``PACK_EFFECTS``.
    """

    rule_id: str
    effect: str
    match: tuple[tuple[str, str], ...] = ()
    prohibited: bool = False
    approval: str | None = None
    evidence: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not self.rule_id:
            raise PackRejected("pack_rule_invalid", "rule_id must be non-empty")
        if self.effect not in PACK_EFFECTS:
            raise PackRejected(
                "pack_rule_rejected_core_override",
                f"effect {self.effect!r} is not narrow/require_approval/add_evidence",
            )
        for key, _value in self.match:
            if key not in _MATCH_KEYS:
                raise PackRejected("pack_rule_invalid", f"unknown match key {key!r}")
        if self.effect == "require_approval" and self.approval not in PACK_APPROVAL_MODES:
            raise PackRejected(
                "pack_rule_invalid",
                f"require_approval rule {self.rule_id!r} needs an approval mode",
            )
        if self.effect == "add_evidence" and not self.evidence:
            raise PackRejected(
                "pack_rule_invalid",
                f"add_evidence rule {self.rule_id!r} needs named evidence",
            )
        if self.effect != "narrow" and self.prohibited:
            raise PackRejected(
                "pack_rule_invalid",
                f"only a narrow rule may be prohibited: {self.rule_id!r}",
            )

    def matches(self, intent: Intent, context: Mapping[str, str] | None = None) -> bool:
        """True when every match clause holds for this intent.

        ``action`` and ``resource_prefix`` match the intent itself.
        ``domain`` and ``risk_class`` match caller-supplied context
        (the EU rules step supplies it); a rule that needs context
        the caller did not supply does not fire — it is not guessed
        at. That is a boundary, not a widening: the rule cannot be
        proved to apply, so it does not apply, and the missing
        context is visible in the rule file.
        """

        context = context or {}
        for key, value in self.match:
            if key == "action":
                if intent.action != value:
                    return False
            elif key == "resource_prefix":
                if not intent.resource.startswith(value):
                    return False
            elif key in ("domain", "risk_class"):
                if context.get(key) != value:
                    return False
            else:  # pragma: no cover - guarded by __post_init__
                return False
        return True


@dataclass(frozen=True)
class RegulationPack:
    """A verified regulation pack: signed declarative data, nothing else.

    Frozen: a pack that has passed verification cannot be edited in
    place. Any change is a new signed version, loaded the same way
    as an install. ``signing_bytes`` is the canonical bundle the
    signature covers; the content hash is the SHA-256 of those bytes,
    so tampering with any bundled file changes the hash.
    """

    pack_id: str
    pack_name: str
    version: str
    jurisdiction: str
    core_version_min: str
    core_version_max: str | None
    arch_version_min: str
    arch_version_max: str | None
    expires_ns: int
    signature: str
    hash: str
    rules: tuple[PackRule, ...]
    prohibited: tuple[str, ...] = ()
    notices: tuple[tuple[str, str], ...] = ()
    coverage: tuple[tuple[str, str], ...] = ()
    languages: tuple[str, ...] = ()
    signing_bytes: bytes = b""

    def __post_init__(self) -> None:
        if not self.pack_id or not self.jurisdiction or not self.version:
            raise PackRejected("pack_manifest_invalid", "pack identity must be non-empty")
        if not _is_sha256(self.hash):
            raise PackRejected("pack_manifest_invalid", "hash must be a SHA-256 hex digest")
        if not self.signature:
            raise PackRejected("pack_manifest_invalid", "signature must be non-empty")
        if isinstance(self.expires_ns, bool) or not isinstance(self.expires_ns, int) or self.expires_ns <= 0:
            raise PackRejected("pack_manifest_invalid", "expires_ns must be a positive integer")

    @property
    def pack_hash(self) -> str:
        return self.hash

    def content_hash(self) -> str:
        """Recompute the bundle hash from the signed bytes (tamper check)."""
        return _sha256_hex(self.signing_bytes)

    def rule(self, rule_id: str) -> PackRule | None:
        for item in self.rules:
            if item.rule_id == rule_id:
                return item
        return None

    def coverage_description(self, entity: str) -> str | None:
        for key, value in self.coverage:
            if key == entity:
                return value
        return None

    def notices_dict(self) -> dict[str, str]:
        return dict(self.notices)


@dataclass(frozen=True)
class PackTrustConfig:
    """Who may sign a pack. Decided: Iron & Ember (decision #5).

    The verifier is injected, like the kernel's approval verifier;
    the module never holds a key and never invents a signer. No
    trust configuration means no pack loads — there is no default
    trust, no test key shipped as trusted.
    """

    signer_id: str = IRON_AND_EMBER_SIGNER_ID
    verifier: ApprovalVerifier | None = None

    def __post_init__(self) -> None:
        if not self.signer_id:
            raise PackRejected("pack_signer_unconfigured", "signer_id must be named")
        if self.verifier is None:
            raise PackRejected("pack_signer_unconfigured", "no pack signer verifier configured")
        if getattr(self.verifier, "authority_id", None) != self.signer_id:
            raise PackRejected(
                "pack_signer_mismatch",
                "pack signer verifier does not match the named signer",
            )


def _validate_manifest(manifest: Any) -> dict[str, Any]:
    if not isinstance(manifest, dict):
        raise PackRejected("pack_manifest_invalid", "manifest must be a JSON object")
    if "required" in manifest:
        # Decision #4: a pack must not declare itself required.
        raise PackRejected(
            "pack_manifest_self_required",
            "a pack must not declare itself required",
        )
    unknown = sorted(set(manifest) - _MANIFEST_KEYS)
    if unknown:
        raise PackRejected("pack_manifest_unknown_field", f"unknown manifest fields: {unknown}")
    for field in (
        "pack_id", "pack_name", "version", "jurisdiction",
        "core_version_min", "arch_version_min", "signature", "hash",
    ):
        _require_text(manifest.get(field), field)
    for field in ("core_version_min", "arch_version_min"):
        _parse_semver(manifest[field])
    for field in ("core_version_max", "arch_version_max"):
        if manifest.get(field) is not None:
            _parse_semver(manifest[field])
    _parse_semver(manifest["version"])
    expires_ns = manifest.get("expires_ns")
    if isinstance(expires_ns, bool) or not isinstance(expires_ns, int) or expires_ns <= 0:
        raise PackRejected("pack_manifest_invalid", "expires_ns must be a positive integer (Unix ns)")
    if not _is_sha256(manifest["hash"]):
        raise PackRejected("pack_manifest_invalid", "hash must be a SHA-256 hex digest")
    languages = manifest.get("languages")
    if languages is not None and (
        not isinstance(languages, list) or not all(isinstance(item, str) and item for item in languages)
    ):
        raise PackRejected("pack_manifest_invalid", "languages must be a list of non-empty strings")
    coverage = manifest.get("coverage")
    if coverage is not None and (
        not isinstance(coverage, dict)
        or not all(isinstance(key, str) and isinstance(value, str) for key, value in coverage.items())
    ):
        raise PackRejected("pack_manifest_invalid", "coverage must map entity to short description")
    return manifest


def _validate_rules(raw_rules: Any) -> tuple[PackRule, ...]:
    if not isinstance(raw_rules, list):
        raise PackRejected("pack_rules_invalid", "rules must be a JSON list")
    seen: set[str] = set()
    rules: list[PackRule] = []
    for raw in raw_rules:
        if not isinstance(raw, dict):
            raise PackRejected("pack_rule_invalid", "each rule must be a JSON object")
        forbidden = sorted(set(raw) & _FORBIDDEN_RULE_KEYS)
        if forbidden:
            raise PackRejected(
                "pack_rule_rejected_core_override",
                f"rule {raw.get('rule_id')!r} carries forbidden keys: {forbidden}",
            )
        rule_id = raw.get("rule_id")
        if not isinstance(rule_id, str) or not rule_id:
            raise PackRejected("pack_rule_invalid", "rule_id must be a non-empty string")
        if rule_id in seen:
            raise PackRejected("pack_rule_invalid", f"duplicate rule_id {rule_id!r}")
        seen.add(rule_id)
        effect = raw.get("effect")
        if effect not in PACK_EFFECTS:
            raise PackRejected(
                "pack_rule_rejected_core_override",
                f"rule {rule_id!r} effect {effect!r} is not narrow/require_approval/add_evidence",
            )
        match_raw = raw.get("match") or {}
        if not isinstance(match_raw, dict):
            raise PackRejected("pack_rule_invalid", f"rule {rule_id!r} match must be an object")
        match: list[tuple[str, str]] = []
        for key, value in sorted(match_raw.items()):
            if key not in _MATCH_KEYS:
                raise PackRejected("pack_rule_invalid", f"rule {rule_id!r} unknown match key {key!r}")
            if not isinstance(value, str) or not value:
                raise PackRejected("pack_rule_invalid", f"rule {rule_id!r} match {key!r} must be text")
            match.append((key, value))
        evidence_raw = raw.get("evidence") or []
        if not isinstance(evidence_raw, list) or not all(
            isinstance(item, str) and item for item in evidence_raw
        ):
            raise PackRejected("pack_rule_invalid", f"rule {rule_id!r} evidence must be a list of text")
        rules.append(
            PackRule(
                rule_id=rule_id,
                effect=str(effect),
                match=tuple(match),
                prohibited=bool(raw.get("prohibited", False)),
                approval=raw.get("approval"),
                evidence=tuple(evidence_raw),
            )
        )
    return tuple(rules)


def _validate_bundle_lists(raw: Any, field: str) -> tuple[str, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list) or not all(isinstance(item, str) and item for item in raw):
        raise PackRejected("pack_bundle_invalid", f"{field} must be a list of text")
    return tuple(raw)


def _bundle_content(manifest: dict[str, Any], rules: tuple[PackRule, ...],
                    prohibited: tuple[str, ...], notices: Mapping[str, str]) -> dict[str, Any]:
    """The signed content: everything the hash and signature cover."""

    manifest_signed = {key: value for key, value in manifest.items() if key not in ("signature", "hash")}
    return {
        "manifest": manifest_signed,
        "rules": [
            {
                "rule_id": rule.rule_id,
                "effect": rule.effect,
                "match": dict(rule.match),
                "prohibited": rule.prohibited,
                "approval": rule.approval,
                "evidence": list(rule.evidence),
            }
            for rule in rules
        ],
        "prohibited": list(prohibited),
        "notices": dict(notices),
    }


def load_pack_bundle(
    path: str | Path,
    trust: PackTrustConfig | None,
    *,
    clock: Callable[[], int] | None = None,
    core_version: str | None = None,
    framework_version: str | None = None,
) -> RegulationPack:
    """Verify and load one regulation-pack bundle. Fail closed, always.

    ``path`` is a directory holding ``manifest.json`` + ``rules.json``
    (plus optional ``prohibited.json`` / ``notices.json``), or a single
    JSON file holding ``{"manifest": ..., "rules": [...]}``. The loader
    holds no kernel, no state backend, and no writer: it returns a
    frozen verified pack, or raises ``PackRejected`` and loads nothing.

    Checks, in order: bundle completeness, manifest schema (including
    the no-self-required rule), rule schema and widening rejection,
    signer configured and matching, content hash, signature, core and
    framework version ranges, expiry against the trusted clock.
    """

    if trust is None:
        raise PackRejected("pack_signer_unconfigured", "no pack signer trust configured")
    # PackTrustConfig.__post_init__ already enforced signer/verifier
    # match; re-checking here keeps the loader safe when a caller
    # bypasses the dataclass (it cannot — frozen, validated — but the
    # check costs nothing and the failure must stay closed).
    if trust.verifier is None or getattr(trust.verifier, "authority_id", None) != trust.signer_id:
        raise PackRejected("pack_signer_mismatch", "pack signer verifier does not match the named signer")

    path = Path(path)
    try:
        if path.is_dir():
            manifest_raw = (path / "manifest.json").read_text(encoding="utf-8")
            rules_raw = (path / "rules.json").read_text(encoding="utf-8")
            prohibited_raw = (path / "prohibited.json").read_text(encoding="utf-8") if (path / "prohibited.json").exists() else None
            notices_raw = (path / "notices.json").read_text(encoding="utf-8") if (path / "notices.json").exists() else None
            manifest = json.loads(manifest_raw)
            raw_rules = json.loads(rules_raw)
            prohibited = _validate_bundle_lists(
                json.loads(prohibited_raw) if prohibited_raw is not None else None, "prohibited"
            )
            notices_obj = json.loads(notices_raw) if notices_raw is not None else None
            if notices_obj is not None and (
                not isinstance(notices_obj, dict)
                or not all(isinstance(k, str) and isinstance(v, str) for k, v in notices_obj.items())
            ):
                raise PackRejected("pack_bundle_invalid", "notices must map name to text")
            notices: Mapping[str, str] = notices_obj or {}
        elif path.is_file():
            bundle = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(bundle, dict) or "manifest" not in bundle or "rules" not in bundle:
                raise PackRejected("pack_bundle_incomplete", "single-file bundle needs manifest + rules")
            manifest = bundle["manifest"]
            raw_rules = bundle["rules"]
            prohibited = _validate_bundle_lists(bundle.get("prohibited"), "prohibited")
            notices = bundle.get("notices") or {}
            if not isinstance(notices, dict) or not all(
                isinstance(k, str) and isinstance(v, str) for k, v in notices.items()
            ):
                raise PackRejected("pack_bundle_invalid", "notices must map name to text")
        else:
            raise PackRejected("pack_bundle_incomplete", f"no pack bundle at {path}")
    except PackRejected:
        raise
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        raise PackRejected("pack_bundle_incomplete", f"bundle unreadable: {exc}") from exc

    manifest = _validate_manifest(manifest)
    rules = _validate_rules(raw_rules)
    content = _bundle_content(manifest, rules, prohibited, notices)
    signing_bytes = _canonical(content)

    if manifest["hash"] != _sha256_hex(signing_bytes):
        raise PackRejected("pack_hash_mismatch", "bundle hash does not match the manifest hash")
    try:
        signature_valid = trust.verifier.verify(signing_bytes, manifest["signature"])  # type: ignore[union-attr]
    except Exception:
        signature_valid = False
    if signature_valid is not True:
        raise PackRejected("pack_signature_invalid", "pack signature does not verify")

    from . import __version__ as _core_version

    if not _version_in_range(
        core_version or _core_version,
        manifest["core_version_min"],
        manifest.get("core_version_max"),
    ):
        raise PackRejected(
            "pack_core_version_incompatible",
            f"core {core_version or _core_version} outside "
            f"{manifest['core_version_min']}..{manifest.get('core_version_max')}",
        )
    if not _version_in_range(
        framework_version or FRAMEWORK_VERSION,
        manifest["arch_version_min"],
        manifest.get("arch_version_max"),
    ):
        raise PackRejected(
            "pack_framework_version_incompatible",
            f"framework {framework_version or FRAMEWORK_VERSION} outside "
            f"{manifest['arch_version_min']}..{manifest.get('arch_version_max')}",
        )
    trusted_now = (clock or time.time_ns)()
    if isinstance(trusted_now, bool) or not isinstance(trusted_now, int) or trusted_now <= 0:
        raise PackRejected("pack_clock_invalid", "trusted clock returned no usable time")
    if trusted_now >= manifest["expires_ns"]:
        raise PackRejected("pack_expired", "pack expiry has passed")

    coverage = manifest.get("coverage") or {}
    return RegulationPack(
        pack_id=manifest["pack_id"],
        pack_name=manifest["pack_name"],
        version=manifest["version"],
        jurisdiction=manifest["jurisdiction"],
        core_version_min=manifest["core_version_min"],
        core_version_max=manifest.get("core_version_max"),
        arch_version_min=manifest["arch_version_min"],
        arch_version_max=manifest.get("arch_version_max"),
        expires_ns=manifest["expires_ns"],
        signature=manifest["signature"],
        hash=manifest["hash"],
        rules=rules,
        prohibited=prohibited,
        notices=tuple(sorted(notices.items())),
        coverage=tuple(sorted(coverage.items())),
        languages=tuple(manifest.get("languages") or ()),
        signing_bytes=signing_bytes,
    )


@dataclass(frozen=True)
class ShadowObservation:
    """What one pack rule *would* have done to one intent, in Shadow.

    Pure data. Shadow evaluation never calls the kernel, never mints
    or consumes, never returns a permit, and never appends anything:
    recording an observation is the caller's choice, through
    ``record_pack_decision`` with mode ``shadow``.
    """

    pack_id: str
    version: str
    pack_hash: str
    rule_id: str
    would: str  # "deny" | "require_approval" | "add_evidence"
    reason: str
    evidence: tuple[str, ...] = ()


@dataclass(frozen=True)
class DisableWarning:
    """The concrete disable warning shown before a pack is turned off.

    Generated from the pack's own rules plus recent audit counts, not
    a generic message. The human must explicitly confirm they saw it,
    and the warning text plus the confirmation are recorded in the
    same audit entry as the disable.
    """

    pack_id: str
    version: str
    pack_hash: str
    rules_stopped: tuple[str, ...]
    recent_denied: int
    recent_require_approval: int
    recent_shadow_would_deny: int
    text: str


@dataclass(frozen=True)
class TamperAlert:
    """A state-change alert: something about a pack no longer matches.

    Covers a pack file whose hash no longer matches its manifest, a
    signature that no longer verifies, and pack state that does not
    match what the audit chain says it should be. A tampered pack
    fails closed (no permit for its regulated actions) until a human
    with authority reviews it and re-verifies or replaces the pack
    through the governed path.
    """

    pack_id: str
    version: str
    reason: str
    detected_at_ns: int
    detail: str = ""


def _rule_severity(rule: PackRule) -> tuple[int, int]:
    """How strict one firing rule is, for naming a single reason.

    The single ``reason`` on a pack record must name the strictest
    firing rule, not the first rule in pack order — the match-all
    R1-classification evidence rule fires on every permit, so
    "first firing rule" would always name R1 even when a
    prohibition or a two-person rule also fired. Ordering: a deny
    beats an approval requirement, which beats add-evidence. Within
    a deny, a prohibited-practice refusal beats a plain deny;
    within an approval requirement, two-person beats pre-execution,
    which beats post-decision review. Ties keep the earliest rule
    in pack order (first wins, deterministic).
    """

    if rule.effect == "narrow":
        return (3, 1 if rule.prohibited else 0)
    if rule.effect == "require_approval":
        return (2, {"two_person": 2, "pre_execution": 1, "post_decision_review": 0}.get(rule.approval or "", 0))
    return (1, 0)


def _strictest_rule(rules: list[PackRule]) -> PackRule:
    """The strictest rule in ``rules``; earliest wins ties."""

    best = rules[0]
    for rule in rules[1:]:
        if _rule_severity(rule) > _rule_severity(best):
            best = rule
    return best


def _strictest_observation(
    observations: list[ShadowObservation], pack: RegulationPack
) -> ShadowObservation:
    """The strictest Shadow observation, by the rule that made it."""

    best = observations[0]
    best_severity = _rule_severity(pack.rule(best.rule_id)) if pack.rule(best.rule_id) is not None else ({"deny": 3, "require_approval": 2}.get(best.would, 1), 0)
    for obs in observations[1:]:
        rule = pack.rule(obs.rule_id)
        severity = _rule_severity(rule) if rule is not None else ({"deny": 3, "require_approval": 2}.get(obs.would, 1), 0)
        if severity > best_severity:
            best, best_severity = obs, severity
    return best


def _firing_rules(
    pack: RegulationPack,
    intent: Intent,
    context: Mapping[str, str] | None,
    disabled_rule_ids: frozenset[str],
) -> list[PackRule]:
    return [
        rule
        for rule in pack.rules
        if rule.rule_id not in disabled_rule_ids and rule.matches(intent, context)
    ]


def shadow_evaluate(
    intent: Intent,
    pack: RegulationPack,
    *,
    context: Mapping[str, str] | None = None,
    disabled_rule_ids: frozenset[str] = frozenset(),
) -> tuple[ShadowObservation, ...]:
    """Pure Shadow evaluation: what *would* this pack have done.

    Never calls the kernel, never mints or consumes, never appends.
    The caller decides whether to record the observations (through
    ``record_pack_decision`` with mode ``shadow``) — the function
    itself has no side effect of any kind.
    """

    observations: list[ShadowObservation] = []
    for rule in _firing_rules(pack, intent, context, disabled_rule_ids):
        if rule.effect == "narrow":
            would, reason = "deny", (
                f"regulation_pack_prohibited:{rule.rule_id}"
                if rule.prohibited
                else f"regulation_pack_denied:{rule.rule_id}"
            )
        elif rule.effect == "require_approval":
            would, reason = "require_approval", f"regulation_pack_approval_required:{rule.rule_id}"
        else:
            would, reason = "add_evidence", f"regulation_pack_evidence:{rule.rule_id}"
        observations.append(
            ShadowObservation(
                pack_id=pack.pack_id,
                version=pack.version,
                pack_hash=pack.hash,
                rule_id=rule.rule_id,
                would=would,
                reason=reason,
                evidence=rule.evidence,
            )
        )
    return tuple(observations)


class RegulationPackProjection:
    """Bind the kernel's one-use permit to the enabled regulation packs.

    Kernel first, pack narrows only — the same shape as
    ``GovernedDirectiveProjection``. The projection never constructs
    a ``Decision`` with a permit of its own and never returns
    ``allow``: it returns the kernel's ``Decision`` unchanged, or a
    ``deny`` / ``require_approval`` with ``permit=None``. A kernel
    permit the pack then holds is burned (consumed) so it can never
    be spent afterwards; the token string is never exposed.
    """

    def __init__(self, kernel: GovernanceKernel, controller: "RegulationPackController") -> None:
        self.kernel = kernel
        self.controller = controller

    # -- internal helpers -------------------------------------------------

    def _trusted_now(self) -> int:
        now_ns = self.kernel._trusted_now()
        if now_ns is None:
            raise RuntimeError("pack_clock_invalid")
        return now_ns

    def _burn(self, permit: str, intent: Intent) -> bool:
        try:
            return bool(self.kernel.consume(permit, intent))
        except Exception:
            return False

    def _record(
        self,
        intent: Intent,
        pack: RegulationPack,
        *,
        outcome: str,
        reason: str,
        mode: str,
        rule_ids: tuple[str, ...] = (),
        evidence: tuple[str, ...] = (),
    ) -> None:
        self.kernel.record_pack_decision(
            intent,
            pack_id=pack.pack_id,
            version=pack.version,
            pack_hash=pack.hash,
            outcome=outcome,
            reason=reason,
            mode=mode,
            rule_ids=rule_ids,
            evidence=evidence,
        )

    def _check_required_and_integrity(self, intent: Intent, digest: str) -> Decision | None:
        """Tamper first, then required-pack presence. Returns a deny or None.

        Runs before the kernel is consulted: a missing or tampered
        required pack must not mint a permit first and discard it
        after. A pack whose content hash no longer matches is
        tampered; a required jurisdiction with no enabled pack is
        missing. Both fail closed, with exactly one audit record.
        """

        for pack in self.controller.enabled_packs():
            if pack.content_hash() != pack.hash:
                reason = "regulation_pack_tampered"
                self._record(intent, pack, outcome="tampered_pack_denied", reason=reason, mode="enforcing")
                return Decision("deny", reason, digest)
        for jurisdiction in sorted(self.controller.required_jurisdictions()):
            if not any(pack.jurisdiction == jurisdiction for pack in self.controller.enabled_packs()):
                # No pack identity exists to record against; use the
                # missing-pack reason on a synthetic identity. The
                # record is still joined by intent_hash.
                self.kernel.record_pack_decision(
                    intent,
                    pack_id=f"__missing__:{jurisdiction}",
                    version="0.0.0",
                    pack_hash="0" * 64,
                    outcome="missing_pack_denied",
                    reason="regulation_pack_missing",
                    mode="enforcing",
                )
                return Decision("deny", "regulation_pack_missing", digest)
        return None

    def _apply_packs(
        self,
        intent: Intent,
        decision: Decision,
        digest: str,
        *,
        approved_already: bool,
        context: Mapping[str, str] | None,
        extra_approval: Any | None = None,
        primary_envelope: Any | None = None,
    ) -> Decision:
        """Narrow a kernel-allowed decision with the enabled packs.

        Stricter wins: any deny beats any approval requirement, which
        beats allow-with-evidence. Shadow packs never change the
        outcome; their observations are recorded and the kernel
        decision is returned unchanged.
        """

        # Shadow observations first: they never change the outcome,
        # and they are recorded even when an enforcing pack denies.
        shadow_outcomes: list[ShadowObservation] = []
        for pack in self.controller.enabled_packs():
            if self.controller.pack_mode(pack) != "shadow":
                continue
            shadow_outcomes.extend(
                shadow_evaluate(
                    intent, pack, context=context,
                    disabled_rule_ids=self.controller.disabled_rule_ids_for(pack),
                )
            )
        shadow_by_pack: dict[tuple[str, str], list[ShadowObservation]] = {}
        for obs in shadow_outcomes:
            shadow_by_pack.setdefault((obs.pack_id, obs.version), []).append(obs)
        for (pack_id, version), observations in sorted(shadow_by_pack.items()):
            pack = self.controller.loaded_pack(pack_id, version)
            if pack is None:  # pragma: no cover - enabled implies loaded
                continue
            would_deny = any(obs.would == "deny" for obs in observations)
            would_approve = any(obs.would == "require_approval" for obs in observations)
            outcome = (
                "shadow_would_deny" if would_deny
                else "shadow_would_require_approval" if would_approve
                else "shadow_would_add_evidence"
            )
            # The record's single reason names the strictest firing
            # rule, not the first in pack order (the match-all
            # R1-classification rule fires on every permit and would
            # otherwise name every record). Rule ids and outcome
            # carry the full strict result either way.
            self._record(
                intent, pack, outcome=outcome,
                reason=_strictest_observation(observations, pack).reason, mode="shadow",
                rule_ids=tuple(obs.rule_id for obs in observations),
                evidence=tuple(item for obs in observations for item in obs.evidence),
            )

        # Enforcing packs.
        firing: list[tuple[RegulationPack, list[PackRule]]] = []
        for pack in self.controller.enabled_packs():
            if self.controller.pack_mode(pack) != "enforcing":
                continue
            rules = _firing_rules(
                pack, intent, context, self.controller.disabled_rule_ids_for(pack)
            )
            if rules:
                firing.append((pack, rules))

        if not firing:
            return decision

        denies: list[tuple[RegulationPack, PackRule]] = []
        approvals: list[tuple[RegulationPack, PackRule]] = []
        evidences: list[tuple[RegulationPack, PackRule]] = []
        for pack, rules in firing:
            for rule in rules:
                if rule.effect == "narrow":
                    denies.append((pack, rule))
                elif rule.effect == "require_approval":
                    if approved_already and rule.approval != "two_person":
                        # A verified approval envelope for this exact
                        # intent already satisfies pre-execution and
                        # post-decision-review requirements; only
                        # two-person approval still needs a second human.
                        continue
                    approvals.append((pack, rule))
                else:
                    evidences.append((pack, rule))

        if denies:
            for pack, rules in firing:
                pack_denies = [rule for rule in rules if rule.effect == "narrow"]
                if not pack_denies:
                    continue
                strictest = _strictest_rule(pack_denies)
                reason = (
                    f"regulation_pack_prohibited:{strictest.rule_id}"
                    if strictest.prohibited
                    else f"regulation_pack_denied:{strictest.rule_id}"
                )
                self._record(
                    intent, pack, outcome="denied", reason=reason, mode="enforcing",
                    rule_ids=tuple(rule.rule_id for rule in pack_denies),
                    # The evidence names the denying rules require
                    # (usually none for a narrow rule) — a held or
                    # denied intent's record must say what was
                    # required, not only which rule fired.
                    evidence=tuple(item for rule in pack_denies for item in rule.evidence),
                )
            if decision.permit is not None:
                self._burn(decision.permit, intent)
            strictest = _strictest_rule([rule for _pack, rule in denies])
            reason = (
                f"regulation_pack_prohibited:{strictest.rule_id}"
                if strictest.prohibited
                else f"regulation_pack_denied:{strictest.rule_id}"
            )
            return Decision("deny", reason, digest)

        if approvals:
            two_person = [item for item in approvals if item[1].approval == "two_person"]
            if two_person and approved_already:
                resolved = self._resolve_two_person(
                    intent, decision, digest, extra_approval, primary_envelope, context
                )
                if resolved is not None:
                    return resolved
            for pack, rules in firing:
                pack_approvals = [rule for rule in rules if rule.effect == "require_approval"]
                if not pack_approvals:
                    continue
                self._record(
                    intent, pack, outcome="require_approval",
                    reason=f"regulation_pack_approval_required:{_strictest_rule(pack_approvals).rule_id}",
                    mode="enforcing",
                    rule_ids=tuple(rule.rule_id for rule in pack_approvals),
                    # Evidence names the holding rules require (e.g.
                    # the FRIA reference for R9, the two-person
                    # verification for R4): the hold must be
                    # explainable from its own record, not only from
                    # the record of the later allowed decision.
                    evidence=tuple(item for rule in pack_approvals for item in rule.evidence),
                )
            if decision.permit is not None:
                self._burn(decision.permit, intent)
            return Decision(
                "require_approval",
                f"regulation_pack_approval_required:{_strictest_rule([rule for _pack, rule in approvals]).rule_id}",
                digest,
            )

        for pack, rules in firing:
            pack_evidence = [rule for rule in rules if rule.effect == "add_evidence"]
            if not pack_evidence:
                continue
            self._record(
                intent, pack, outcome="allowed_with_evidence",
                reason=f"regulation_pack_evidence:{pack_evidence[0].rule_id}",
                mode="enforcing",
                rule_ids=tuple(rule.rule_id for rule in pack_evidence),
                evidence=tuple(item for rule in pack_evidence for item in rule.evidence),
            )
        return decision

    def _resolve_two_person(
        self,
        intent: Intent,
        decision: Decision,
        digest: str,
        extra_approval: Any | None,
        primary_envelope: Any | None,
        context: Mapping[str, str] | None,
    ) -> Decision | None:
        """Resolve a two-person rule in the approval funnel.

        Returns a Decision when the two-person requirement is settled
        (allowed, or denied/held), or None when no second approval
        was offered and the caller must go and get one. The primary
        permit is burned whenever the outcome is not a return of
        that permit: a permit minted for an intent still waiting on
        a second human must never stay spendable.
        """

        if extra_approval is None or primary_envelope is None:
            if decision.permit is not None:
                self._burn(decision.permit, intent)
            return Decision(
                "require_approval",
                "regulation_pack_two_person_approval_required",
                digest,
            )
        # Two natural persons, in this kernel's terms, are two distinct
        # approval ceremonies for the same intent: two envelopes with
        # different approval ids and nonces, both verified. The
        # envelope's principal is the intent's principal, not the
        # approver — comparing principals would compare the wrong
        # identity. A second envelope reusing the first ceremony's
        # approval id or nonce is the same approval offered twice.
        if (
            getattr(extra_approval, "approval_id", None) == getattr(primary_envelope, "approval_id", None)
            or getattr(extra_approval, "nonce", None) == getattr(primary_envelope, "nonce", None)
        ):
            if decision.permit is not None:
                self._burn(decision.permit, intent)
            return Decision("deny", "regulation_pack_two_person_same_approver", digest)
        second = self.kernel.evaluate_with_approval(intent, extra_approval)
        if second.outcome != "allow" or second.permit is None:
            if decision.permit is not None:
                self._burn(decision.permit, intent)
            return second
        # Both humans approved this exact intent. The second permit
        # is burned — the first is the one returned — so exactly one
        # spendable permit exists for the intent.
        self._burn(second.permit, intent)
        for pack, rules in self._two_person_packs(intent, context):
            self._record(
                intent, pack, outcome="allowed_two_person",
                reason=f"regulation_pack_two_person:{rules[0].rule_id}",
                mode="enforcing",
                rule_ids=tuple(rule.rule_id for rule in rules),
                evidence=tuple(item for rule in rules for item in rule.evidence),
            )
        return decision

    def _two_person_packs(
        self, intent: Intent, context: Mapping[str, str] | None
    ) -> list[tuple[RegulationPack, list[PackRule]]]:
        found: list[tuple[RegulationPack, list[PackRule]]] = []
        for pack in self.controller.enabled_packs():
            if self.controller.pack_mode(pack) != "enforcing":
                continue
            rules = [
                rule
                for rule in _firing_rules(
                    pack, intent, context, self.controller.disabled_rule_ids_for(pack)
                )
                if rule.effect == "require_approval" and rule.approval == "two_person"
            ]
            if rules:
                found.append((pack, rules))
        return found

    # -- the two issuance funnels ------------------------------------------

    def evaluate(
        self,
        intent: Intent,
        *,
        presenter: str | None = None,
        context: Mapping[str, str] | None = None,
    ) -> Decision:
        """Kernel first, then pack-narrows-only. Never returns allow itself."""

        digest = self.kernel.intent_hash(intent)
        blocked = self._check_required_and_integrity(intent, digest)
        if blocked is not None:
            return blocked
        decision = self.kernel.evaluate(intent, presenter=presenter)
        if decision.outcome != "allow":
            return decision
        return self._apply_packs(
            intent, decision, digest,
            approved_already=False, context=context,
        )

    def evaluate_with_approval(
        self,
        intent: Intent,
        envelope: Any,
        *,
        ceremony_evidence: Any | None = None,
        presenter: str | None = None,
        context: Mapping[str, str] | None = None,
        extra_approval: Any | None = None,
    ) -> Decision:
        """Approval funnel, same pack narrowing as ``evaluate``.

        A verified approval envelope for this exact intent satisfies
        pre-execution and post-decision-review rules; a two-person
        rule still needs a second distinct approval, supplied as
        ``extra_approval`` (a second envelope for the same intent,
        from a second approval ceremony — different approval id and
        nonce). Without it the outcome is ``require_approval`` and
        the minted permit is burned.
        """

        digest = self.kernel.intent_hash(intent)
        blocked = self._check_required_and_integrity(intent, digest)
        if blocked is not None:
            return blocked
        decision = self.kernel.evaluate_with_approval(
            intent, envelope, ceremony_evidence=ceremony_evidence, presenter=presenter
        )
        if decision.outcome != "allow":
            return decision
        return self._apply_packs(
            intent, decision, digest,
            approved_already=True, context=context,
            extra_approval=extra_approval, primary_envelope=envelope,
        )


# The pack identity used for required-jurisdiction lifecycle records.
# Changing the required list is a governed intent, but there is no
# pack to bind it to, so the record carries this fixed identity and
# the jurisdiction list as its hash input.
_REQUIRED_JURISDICTIONS_PACK_ID = "pack-required-jurisdictions"
_REQUIRED_JURISDICTIONS_VERSION = "1"


class RegulationPackController:
    """Own the pack registry and every governed pack lifecycle change.

    The controller holds the loaded packs, which packs are enabled
    and in which mode, which rules are opted out, and which
    jurisdictions are required. That state is derived from the
    canonical audit on boot (``pack_lifecycle`` events, in audit
    order) — there is no second state store. The controller never
    touches a state backend itself: lifecycle changes reach the
    audit only through ``record_pack_lifecycle``, after the
    authorize-then-consume step.

    Enable/disable is a pack-specific governed intent, NOT a
    ``Directive``: the resource is ``pack:<pack_id>:<version>`` (or
    ``pack:<pack_id>:<version>:rule:<rule_id>`` for a rule opt-out).
    A plain in-memory flag flip is not an interface here at all —
    every mutation goes through approval + one-use permit + audit.
    """

    ENABLE = "enable_pack"
    DISABLE = "disable_pack"
    DISABLE_RULE = "disable_pack_rule"
    ENABLE_RULE = "enable_pack_rule"
    SET_REQUIRED = "set_required_jurisdictions"

    def __init__(
        self,
        kernel: GovernanceKernel,
        *,
        trust: PackTrustConfig | None = None,
        required_jurisdictions: tuple[str, ...] = (),
        clock: Callable[[], int] | None = None,
    ) -> None:
        self.kernel = kernel
        self.trust = trust
        self._clock = clock or time.time_ns
        self._packs: dict[tuple[str, str], RegulationPack] = {}
        self._enabled: dict[tuple[str, str], str] = {}
        self._disabled_rules: set[tuple[str, str, str]] = set()
        self._required: frozenset[str] = frozenset(required_jurisdictions)
        self.replay_from_audit()

    # -- reads (the projection's only view of pack state) -----------------

    def loaded_packs(self) -> tuple[RegulationPack, ...]:
        return tuple(sorted(self._packs.values(), key=lambda pack: (pack.pack_id, pack.version)))

    def loaded_pack(self, pack_id: str, version: str) -> RegulationPack | None:
        return self._packs.get((pack_id, version))

    def enabled_packs(self) -> tuple[RegulationPack, ...]:
        packs = [self._packs[key] for key in sorted(self._enabled) if key in self._packs]
        return tuple(packs)

    def pack_mode(self, pack: RegulationPack) -> str | None:
        return self._enabled.get((pack.pack_id, pack.version))

    def disabled_rule_ids_for(self, pack: RegulationPack) -> frozenset[str]:
        return frozenset(
            rule_id
            for (pack_id, version, rule_id) in self._disabled_rules
            if pack_id == pack.pack_id and version == pack.version
        )

    def is_rule_enabled(self, pack: RegulationPack, rule_id: str) -> bool:
        return (pack.pack_id, pack.version, rule_id) not in self._disabled_rules

    def required_jurisdictions(self) -> frozenset[str]:
        return self._required

    def projection(self) -> RegulationPackProjection:
        return RegulationPackProjection(self.kernel, self)

    def pack_summary(self, pack: RegulationPack) -> dict[str, Any]:
        """One pack's Control Center tab view: status, rules, coverage.

        Plain data for the UI; the tab itself is a Control Center
        concern. The short coverage description comes from the pack's
        own coverage map, so it cannot drift from what the pack
        enforces.
        """

        return {
            "pack_id": pack.pack_id,
            "pack_name": pack.pack_name,
            "version": pack.version,
            "jurisdiction": pack.jurisdiction,
            "hash": pack.hash,
            "expires_ns": pack.expires_ns,
            "mode": self.pack_mode(pack) or "disabled",
            "rules": [
                {
                    "rule_id": rule.rule_id,
                    "effect": rule.effect,
                    "approval": rule.approval,
                    "enabled": self.is_rule_enabled(pack, rule.rule_id),
                }
                for rule in pack.rules
            ],
            "coverage": dict(pack.coverage),
            "languages": list(pack.languages),
        }

    # -- audit replay ------------------------------------------------------

    def replay_from_audit(self) -> None:
        """Rebuild pack state from ``pack_lifecycle`` audit events.

        Idempotent: resets derived state, then applies the events in
        audit order. Records with the wrong schema or missing fields
        are ignored — they could not have been written by the
        fixed-schema verb. Called at construction (boot) and
        available for an explicit re-replay.
        """

        enabled: dict[tuple[str, str], str] = {}
        disabled_rules: set[tuple[str, str, str]] = set()
        required: frozenset[str] = self._required
        for record in self.kernel.audit:
            if record.get("event") != "pack_lifecycle":
                continue
            payload = record.get("payload")
            if not isinstance(payload, dict) or payload.get("schema") != PACK_LIFECYCLE_SCHEMA:
                continue
            operation = payload.get("operation")
            pack_id = payload.get("pack_id")
            version = payload.get("version")
            if not isinstance(pack_id, str) or not isinstance(version, str):
                continue
            key = (pack_id, version)
            if operation == "enable":
                mode = payload.get("mode")
                if mode in PACK_MODES:
                    enabled[key] = mode
            elif operation == "disable":
                enabled.pop(key, None)
            elif operation == "disable_rule":
                rule_id = payload.get("rule_id")
                if isinstance(rule_id, str):
                    disabled_rules.add((pack_id, version, rule_id))
            elif operation == "enable_rule":
                rule_id = payload.get("rule_id")
                if isinstance(rule_id, str):
                    disabled_rules.discard((pack_id, version, rule_id))
            elif operation == "set_required_jurisdictions":
                jurisdictions = payload.get("jurisdictions")
                if isinstance(jurisdictions, list) and all(
                    isinstance(item, str) for item in jurisdictions
                ):
                    required = frozenset(jurisdictions)
        self._enabled = enabled
        self._disabled_rules = disabled_rules
        self._required = required

    # -- loading / export / import -----------------------------------------

    def load_pack(self, path: str | Path, *, clock: Callable[[], int] | None = None) -> RegulationPack:
        """Verify and load a bundle. Loaded is not enabled (spec §E3)."""

        pack = load_pack_bundle(
            path, self.trust, clock=clock or self._clock,
        )
        self._packs[(pack.pack_id, pack.version)] = pack
        return pack

    def export_pack_list(self) -> list[dict[str, Any]]:
        """Exportable reinstall list: pack ID + version + hash + mode.

        Reinstall re-imports this list; the import re-verifies every
        signature, hash, version range, and expiry before anything
        loads, and import never auto-enables a pack.
        """

        return [
            {
                "pack_id": pack.pack_id,
                "version": pack.version,
                "hash": pack.hash,
                "mode": self.pack_mode(pack) or "disabled",
            }
            for pack in self.loaded_packs()
        ]

    def import_pack_list(
        self,
        entries: list[dict[str, Any]],
        bundles: Mapping[str, str | Path],
        *,
        clock: Callable[[], int] | None = None,
    ) -> tuple[list[RegulationPack], list[dict[str, Any]]]:
        """Re-import an exported pack list. Verifies everything again.

        Returns ``(loaded, rejected)``. A rejected entry names its
        reason and loads nothing; a loaded pack is not enabled —
        enabling after import is the governed-intent step.
        """

        loaded: list[RegulationPack] = []
        rejected: list[dict[str, Any]] = []
        for entry in entries:
            pack_id = entry.get("pack_id") if isinstance(entry, dict) else None
            version = entry.get("version") if isinstance(entry, dict) else None
            expected_hash = entry.get("hash") if isinstance(entry, dict) else None
            if not isinstance(pack_id, str) or not isinstance(version, str) or not _is_sha256(expected_hash):
                rejected.append({"pack_id": pack_id, "reason": "pack_import_entry_invalid"})
                continue
            bundle_path = bundles.get(pack_id)
            if bundle_path is None:
                rejected.append({"pack_id": pack_id, "reason": "pack_import_bundle_missing"})
                continue
            try:
                pack = load_pack_bundle(
                    bundle_path, self.trust, clock=clock or self._clock,
                )
            except PackRejected as exc:
                rejected.append({"pack_id": pack_id, "reason": exc.reason})
                continue
            if pack.version != version:
                rejected.append({"pack_id": pack_id, "reason": "pack_import_version_mismatch"})
                continue
            if pack.hash != expected_hash:
                # Rejected entries register nothing: the pack is not
                # stored, so a hash-mismatched bundle cannot linger
                # in the registry behind the rejection.
                rejected.append({"pack_id": pack_id, "reason": "pack_import_hash_mismatch"})
                continue
            self._packs[(pack.pack_id, pack.version)] = pack
            loaded.append(pack)
        return loaded, rejected

    # -- tamper / state-change alert ---------------------------------------

    def check_tamper(self) -> tuple[TamperAlert, ...]:
        """Re-verify every loaded pack and the derived state.

        Content hash is re-checked per permit evaluation by the
        projection; this check additionally re-verifies signatures
        and compares in-memory pack state against an audit replay.
        A tampered pack is never silently accepted and never
        silently dropped — the alert stays until a human reviews it.
        """

        now_ns = self._trusted_now_or_zero()
        alerts: list[TamperAlert] = []
        for pack in self.loaded_packs():
            if pack.content_hash() != pack.hash:
                alerts.append(
                    TamperAlert(
                        pack_id=pack.pack_id, version=pack.version,
                        reason="pack_content_hash_mismatch", detected_at_ns=now_ns,
                        detail="bundle content hash no longer matches the manifest hash",
                    )
                )
                continue
            if self.trust is None or self.trust.verifier is None:
                alerts.append(
                    TamperAlert(
                        pack_id=pack.pack_id, version=pack.version,
                        reason="pack_signer_unconfigured", detected_at_ns=now_ns,
                        detail="no pack signer trust configured",
                    )
                )
                continue
            try:
                valid = self.trust.verifier.verify(pack.signing_bytes, pack.signature)
            except Exception:
                valid = False
            if valid is not True:
                alerts.append(
                    TamperAlert(
                        pack_id=pack.pack_id, version=pack.version,
                        reason="pack_signature_invalid", detected_at_ns=now_ns,
                        detail="pack signature no longer verifies",
                    )
                )
        # State that does not match the audit chain.
        enabled_before, disabled_before, required_before = (
            self._enabled, self._disabled_rules, self._required,
        )
        self.replay_from_audit()
        if (
            self._enabled != enabled_before
            or self._disabled_rules != disabled_before
            or self._required != required_before
        ):
            alerts.append(
                TamperAlert(
                    pack_id=_REQUIRED_JURISDICTIONS_PACK_ID,
                    version=_REQUIRED_JURISDICTIONS_VERSION,
                    reason="pack_state_mismatch", detected_at_ns=now_ns,
                    detail="in-memory pack state did not match the audit chain; replayed state restored",
                )
            )
        return tuple(alerts)

    def _trusted_now_or_zero(self) -> int:
        now_ns = self.kernel._trusted_now()
        return 0 if now_ns is None else now_ns

    # -- disable warning ----------------------------------------------------

    def disable_warning(self, pack: RegulationPack) -> DisableWarning:
        """Generate the concrete warning shown before a pack is disabled.

        From the pack's own rules plus recent audit counts: which
        rules stop applying, and how many decisions the pack made
        recently (denied, held for approval, Shadow would-deny).
        """

        rules_stopped = tuple(
            f"{rule.rule_id} ({rule.effect}"
            + (f", {rule.approval}" if rule.approval else "")
            + (", prohibited" if rule.prohibited else "")
            + ")"
            for rule in pack.rules
            if self.is_rule_enabled(pack, rule.rule_id)
        )
        denied = require_approval = shadow_would_deny = 0
        for record in self.kernel.audit:
            if record.get("event") != "pack_decision":
                continue
            payload = record.get("payload")
            if not isinstance(payload, dict):
                continue
            if payload.get("pack_id") != pack.pack_id or payload.get("version") != pack.version:
                continue
            outcome = payload.get("outcome")
            if outcome == "denied":
                denied += 1
            elif outcome == "require_approval":
                require_approval += 1
            elif outcome == "shadow_would_deny":
                shadow_would_deny += 1
        lines = [
            f"Turning off {pack.pack_name} ({pack.pack_id} v{pack.version}) will stop these rules:",
        ]
        lines.extend(f"  - {item}" for item in rules_stopped)
        lines.append(
            "Permits those rules held or denied will then be allowed by the kernel "
            "unless another pack or the core policy holds them."
        )
        lines.append(
            f"Recent pack decisions on record: {denied} denied, "
            f"{require_approval} held for approval, {shadow_would_deny} Shadow would-deny."
        )
        lines.append(
            "This does not rewrite history: past decisions stay auditable under this pack version and hash."
        )
        return DisableWarning(
            pack_id=pack.pack_id,
            version=pack.version,
            pack_hash=pack.hash,
            rules_stopped=rules_stopped,
            recent_denied=denied,
            recent_require_approval=require_approval,
            recent_shadow_would_deny=shadow_would_deny,
            text="\n".join(lines),
        )

    # -- governed lifecycle --------------------------------------------------

    @staticmethod
    def authority_intent(
        operation: str,
        *,
        pack: RegulationPack | None = None,
        rule_id: str | None = None,
        operator_principal: str,
        session_id: str = "default",
    ) -> Intent:
        if operation == RegulationPackController.SET_REQUIRED:
            resource = _REQUIRED_JURISDICTIONS_PACK_ID
        elif pack is None:
            raise ValueError("pack lifecycle intent requires a pack")
        elif rule_id is not None:
            resource = f"pack:{pack.pack_id}:{pack.version}:rule:{rule_id}"
        else:
            resource = f"pack:{pack.pack_id}:{pack.version}"
        return Intent(
            principal=operator_principal,
            action=operation,
            resource=resource,
            cost=0,
            session_id=session_id,
        )

    def _authorize(
        self,
        operation: str,
        resource: str,
        envelope: Any,
        *,
        operator_principal: str,
        session_id: str,
    ) -> tuple[Decision, Intent]:
        """Authorize-then-consume, mirroring DirectiveAuthorityController.

        The approval envelope must bind this exact authority intent;
        the kernel verifies it and mints a one-use permit, which is
        consumed here before any state changes. A failed authorization
        returns the kernel's decision and changes nothing.
        """

        authority_intent = Intent(
            principal=operator_principal, action=operation, resource=resource,
            cost=0, session_id=session_id,
        )
        decision = self.kernel.evaluate_with_approval(authority_intent, envelope)
        if decision.outcome != "allow" or decision.permit is None:
            return decision, authority_intent
        if not self.kernel.consume(decision.permit, authority_intent):
            digest = self.kernel.intent_hash(authority_intent)
            return Decision("deny", "pack_authority_permit_rejected", digest), authority_intent
        return decision, authority_intent

    def _record_lifecycle(
        self,
        *,
        pack: RegulationPack | None,
        operation: str,
        operator_principal: str,
        reason: str,
        authority_intent: Intent,
        mode: str | None = None,
        rule_id: str | None = None,
        warning: DisableWarning | None = None,
        jurisdictions: tuple[str, ...] | None = None,
    ) -> None:
        if pack is not None:
            pack_id, version, pack_hash = pack.pack_id, pack.version, pack.hash
        else:
            pack_id = _REQUIRED_JURISDICTIONS_PACK_ID
            version = _REQUIRED_JURISDICTIONS_VERSION
            pack_hash = _sha256_hex(_canonical({"jurisdictions": sorted(jurisdictions or ())}))
        self.kernel.record_pack_lifecycle(
            pack_id=pack_id,
            version=version,
            pack_hash=pack_hash,
            operation=operation,
            operator_principal=operator_principal,
            reason=reason,
            authority_intent_hash=self.kernel.intent_hash(authority_intent),
            policy_hash=self.kernel.policy_hash,
            mode=mode,
            rule_id=rule_id,
            warning_text=warning.text if warning is not None else None,
            warning_confirmed=True if warning is not None else None,
            jurisdictions=jurisdictions,
        )

    def enable(
        self,
        pack: RegulationPack,
        envelope: Any,
        *,
        operator_principal: str,
        mode: str = "shadow",
        reason: str = "pack enabled",
        session_id: str = "default",
    ) -> Decision:
        """Enable a loaded pack. New packs start in Shadow (spec §E3).

        Nothing is activated until Apply — this method IS the Apply:
        it requires the approval envelope, consumes the one-use
        permit, and records the evidence. ``mode`` is ``shadow`` or
        ``enforcing``; promoting Shadow to enforcing is a second
        governed enable.
        """

        if (pack.pack_id, pack.version) not in self._packs:
            raise ValueError("pack_not_loaded")
        if mode not in PACK_MODES:
            raise ValueError("pack_mode_invalid")
        decision, authority_intent = self._authorize(
            self.ENABLE, f"pack:{pack.pack_id}:{pack.version}", envelope,
            operator_principal=operator_principal, session_id=session_id,
        )
        if decision.outcome != "allow":
            return decision
        self._record_lifecycle(
            pack=pack, operation="enable", operator_principal=operator_principal,
            reason=reason, authority_intent=authority_intent, mode=mode,
        )
        self._enabled[(pack.pack_id, pack.version)] = mode
        return decision

    def disable(
        self,
        pack: RegulationPack,
        envelope: Any,
        *,
        operator_principal: str,
        reason: str,
        warning: DisableWarning,
        warning_confirmed: bool,
        session_id: str = "default",
    ) -> Decision:
        """Disable an enabled pack, through the warning + HITL + Apply path.

        Disabling widens future permits, so it is at least as
        consequential as enabling. The caller must pass the warning
        generated by ``disable_warning`` for this exact pack and
        confirm they saw it; otherwise nothing changes.
        """

        if (pack.pack_id, pack.version) not in self._packs:
            raise ValueError("pack_not_loaded")
        authority_intent = self.authority_intent(
            self.DISABLE, pack=pack, operator_principal=operator_principal, session_id=session_id,
        )
        digest = self.kernel.intent_hash(authority_intent)
        if (
            not warning_confirmed
            or warning.pack_id != pack.pack_id
            or warning.version != pack.version
            or warning.pack_hash != pack.hash
        ):
            return Decision("deny", "pack_disable_warning_unconfirmed", digest)
        decision, authority_intent = self._authorize(
            self.DISABLE, f"pack:{pack.pack_id}:{pack.version}", envelope,
            operator_principal=operator_principal, session_id=session_id,
        )
        if decision.outcome != "allow":
            return decision
        self._record_lifecycle(
            pack=pack, operation="disable", operator_principal=operator_principal,
            reason=reason, authority_intent=authority_intent, warning=warning,
        )
        self._enabled.pop((pack.pack_id, pack.version), None)
        return decision

    def disable_rule(
        self,
        pack: RegulationPack,
        rule_id: str,
        envelope: Any,
        *,
        operator_principal: str,
        reason: str,
        session_id: str = "default",
    ) -> Decision:
        """Opt one rule out (default is all rules selected, spec §E4).

        Unchecking a rule is an opt-out, not a default: it goes
        through the same governed path as disabling the pack.
        """

        if (pack.pack_id, pack.version) not in self._packs:
            raise ValueError("pack_not_loaded")
        if pack.rule(rule_id) is None:
            raise ValueError("pack_rule_unknown")
        resource = f"pack:{pack.pack_id}:{pack.version}:rule:{rule_id}"
        decision, authority_intent = self._authorize(
            self.DISABLE_RULE, resource, envelope,
            operator_principal=operator_principal, session_id=session_id,
        )
        if decision.outcome != "allow":
            return decision
        self._record_lifecycle(
            pack=pack, operation="disable_rule", operator_principal=operator_principal,
            reason=reason, authority_intent=authority_intent, rule_id=rule_id,
        )
        self._disabled_rules.add((pack.pack_id, pack.version, rule_id))
        return decision

    def enable_rule(
        self,
        pack: RegulationPack,
        rule_id: str,
        envelope: Any,
        *,
        operator_principal: str,
        reason: str,
        session_id: str = "default",
    ) -> Decision:
        """Re-enable a rule previously opted out, through the governed path."""

        if (pack.pack_id, pack.version) not in self._packs:
            raise ValueError("pack_not_loaded")
        if pack.rule(rule_id) is None:
            raise ValueError("pack_rule_unknown")
        resource = f"pack:{pack.pack_id}:{pack.version}:rule:{rule_id}"
        decision, authority_intent = self._authorize(
            self.ENABLE_RULE, resource, envelope,
            operator_principal=operator_principal, session_id=session_id,
        )
        if decision.outcome != "allow":
            return decision
        self._record_lifecycle(
            pack=pack, operation="enable_rule", operator_principal=operator_principal,
            reason=reason, authority_intent=authority_intent, rule_id=rule_id,
        )
        self._disabled_rules.discard((pack.pack_id, pack.version, rule_id))
        return decision

    def set_required_jurisdictions(
        self,
        jurisdictions: tuple[str, ...],
        envelope: Any,
        *,
        operator_principal: str,
        reason: str,
        session_id: str = "default",
    ) -> Decision:
        """Change the required-jurisdictions deployment configuration.

        The list lives in deployment configuration, not in any pack.
        Changing it is itself a governed intent, with HITL approval,
        Apply, and an audit entry — so a jurisdiction cannot be
        silently dropped from the required list (which would be a
        repeal by stealth; a real repeal updates this list through
        this same path, with the repealing instrument named in
        ``reason``).
        """

        decision, authority_intent = self._authorize(
            self.SET_REQUIRED, _REQUIRED_JURISDICTIONS_PACK_ID, envelope,
            operator_principal=operator_principal, session_id=session_id,
        )
        if decision.outcome != "allow":
            return decision
        self._record_lifecycle(
            pack=None, operation="set_required_jurisdictions",
            operator_principal=operator_principal, reason=reason,
            authority_intent=authority_intent,
            jurisdictions=tuple(jurisdictions),
        )
        self._required = frozenset(jurisdictions)
        return decision
