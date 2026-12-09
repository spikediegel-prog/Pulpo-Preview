"""EU Regulation Pack v1 — declarative rules file (Shadow first).

Design authority: the EU Regulation Pack v1 spec
(``regulation-pack-eu-v1-spec-2026-12-08.md`` §3, deployer-facing
only) and the framework change record
(``docs/CHANGE_RECORD_2026-12-08_REGULATION_PACK_FRAMEWORK.md``).

This module is the pack's single source of truth, as data. It holds
no kernel, no state, and no signing key. ``write_eu_pack_bundle``
writes the bundle directory the loader verifies (``manifest.json``,
``rules.json``, ``prohibited.json``, ``notices.json``) and signs it
with an injected signer — in production that signer is Iron &
Ember's (decision #5); in tests it is the test double. Called with
no signer it writes a reference bundle with a placeholder signature
and the correct hash, which the loader correctly refuses
(``pack_signature_invalid``): an unsigned pack never loads.

Rules R1–R11, in the normalized shape (``jurisdiction`` / ``domain`` /
``risk_class`` / ``approval`` / ``evidence_required`` / ``retention`` /
``incident_clock`` / ``notice`` / ``prohibited`` / ``assessment``).
One spec rule may map to several pack rules; the rule id carries
the spec number (``R1-classification``, ``R8-incident-death-10d``).

Caller contract (the framework's documented boundary, change
record §5): ``domain`` / ``risk_class`` rules fire only when the
caller supplies that context through the projection. A deployment
that evaluates EU intents must always supply both, using
``"unclassified"`` when the use has not been classified yet — that
is what makes R1-unclassified fire, instead of the high-risk rules
silently not firing. Incident severity is carried the same way, in
the resource: ``incident:general`` / ``incident:death`` /
``incident:widespread-infringement`` /
``incident:critical-infrastructure``. France-specific rules carry a
``fr:`` resource prefix: they fire only for French deployments.

Out of v1, explicitly (spec §4): provider conformity duties
(Arts. 9–17, 43, 49, CE marking, EU database) — Pulpo's
provider-vs-deployer classification is unresolved and needs
counsel — and GPAI / frontier-model duties (Ch. V). No rule here
encodes them; a search of this file for those terms finds only
this paragraph.

Legal content (retention periods, incident clocks, notice wording)
is **Unknown** for engineering purposes: the spec's values are
index-based survey values, to be re-checked against primary law
(EUR-Lex) before a customer-facing enforcing release. This rules
file is the same in both modes: in Shadow it logs what it *would*
have done and changes no permit outcome; in Enforcing (2026-12-08,
same rules through the enforcing projection) a deny burns the
permit and a two-person rule needs a second distinct approval
ceremony. Enforcing does not change these values — they are still
the spec's survey values, flagged Unknown.
"""

from __future__ import annotations

import json
from hashlib import sha256
from pathlib import Path
from typing import Any

from ..regulation_packs import _bundle_content, _canonical, _validate_rules

__all__ = [
    "EU_PACK_ID",
    "EU_PACK_VERSION",
    "EU_JURISDICTION",
    "EU_EXPIRES_NS",
    "EU_RULES",
    "EU_PROHIBITED",
    "EU_NOTICES",
    "EU_COVERAGE",
    "EU_LANGUAGES",
    "EU_MANIFEST",
    "write_eu_pack_bundle",
]

EU_PACK_ID = "eu-ai-act"
EU_PACK_VERSION = "1.0.0"
EU_JURISDICTION = "EU"
# Same review date as the spec (Unix nanoseconds, kernel trusted clock).
EU_EXPIRES_NS = 1_810_000_000_000_000_000

EU_LANGUAGES = ("en",)

EU_COVERAGE = {
    "EU": (
        "EU AI Act (Regulation (EU) 2024/1689) + GDPR Art. 22, "
        "deployer-facing only. Covers all 27 member states: risk "
        "classification, human oversight that can override/reverse/stop, "
        "competent oversight staffing, two-person biometric verification, "
        "6-month logging retention, transparency notices, input-data "
        "relevance, 15/10/2-day incident clocks with suspend on risk, "
        "FRIA, the Art. 5 prohibited-practice block, and GDPR Art. 22 "
        "post-decision review. Provider conformity duties are out of v1."
    ),
    "FR": (
        "France, inside the EU pack (no separate France pack). CNIL is "
        "the lead AI supervisor / GDPR enforcer; national authority "
        "designation is still pending in the DDADUE bill (Senat, "
        "18 Feb 2026, stalled in the Assemblee nationale). French "
        "specifics: deepfakes (loi SREN, 21 May 2024), algorithmic video "
        "surveillance (experiment extended to 1 Mar 2027), and patient "
        "information on medical AI."
    ),
}

EU_MANIFEST: dict[str, Any] = {
    "pack_id": EU_PACK_ID,
    "pack_name": "EU AI Act + GDPR",
    "version": EU_PACK_VERSION,
    "jurisdiction": EU_JURISDICTION,
    "core_version_min": "0.1.0",
    "core_version_max": None,
    "arch_version_min": "0.1.0",
    "arch_version_max": None,
    "core_provenance": {
        "git_commit": "1c6d46b",
        "note": (
            "Versions are like a kernel version and an arch version "
            "number (Mike 2026-12-08): core_version is the Pulpo kernel "
            "version, arch_version is the pack-framework architecture "
            "version, both semantic major.minor.patch. Git hash is "
            "provenance only, never the compatibility comparison."
        ),
    },
    "law": {
        "primary": "Regulation (EU) 2024/1689",
        "parallel": "GDPR, Art. 22",
        "status": "in force, staggered",
        "dates": {
            "prohibitions": "2025-02-02",
            "gpai": "2025-08-02",
            "transparency_art50": "2026-08-02",
            "high_risk_annex_iii": "2027-12-02",
            "high_risk_annex_i": "2028-08-02",
        },
    },
    "expires_ns": EU_EXPIRES_NS,
    "expires_note": (
        "Unix nanoseconds, checked against the kernel's trusted clock, "
        "not the wall clock (decision #3, Mike 2026-12-08). Past this, "
        "the pack fails closed and does not load."
    ),
    "languages": list(EU_LANGUAGES),
    "coverage": dict(EU_COVERAGE),
}

# -- Rules R1–R11 -----------------------------------------------------------
# effect is the whole authority story: narrow / require_approval /
# add_evidence only. No rule widens, allows, or removes anything.

EU_RULES: list[dict[str, Any]] = [
    # R1 — Risk classification (Art. 6 + Annexes I/III).
    {
        "rule_id": "R1-classification",
        "effect": "add_evidence",
        "match": {},
        "evidence": ["risk-classification-domain", "risk-classification-risk-class"],
    },
    {
        "rule_id": "R1-unclassified",
        "effect": "require_approval",
        "approval": "pre_execution",
        "match": {"risk_class": "unclassified"},
        "evidence": ["risk-classification-required"],
    },
    # R2 — Human oversight that can override / reverse / stop (Art. 14(4)).
    {
        "rule_id": "R2-human-oversight",
        "effect": "require_approval",
        "approval": "pre_execution",
        "match": {"risk_class": "high-risk"},
        "evidence": [
            "human-oversight-override-reverse-stop",
            "automation-bias-awareness",
            "human-oversight-anomaly-monitoring",
        ],
    },
    # R3 — Competent oversight staffing (Art. 26(2)).
    {
        "rule_id": "R3-competent-oversight",
        "effect": "add_evidence",
        "match": {"risk_class": "high-risk"},
        "evidence": [
            "named-approver",
            "approver-competence-training-authority",
            "approver-authority-to-change-outcome",
        ],
    },
    # R4 — Two-person biometric verification (Art. 14(5)).
    {
        "rule_id": "R4-two-person-biometric",
        "effect": "require_approval",
        "approval": "two_person",
        "match": {"action": "identify", "domain": "biometric-identification"},
        "evidence": ["two-person-verification"],
    },
    # R5 — Logging, 6-month retention (Art. 12; Art. 19 / Art. 26(6)).
    {
        "rule_id": "R5-logging-retention",
        "effect": "add_evidence",
        "match": {"risk_class": "high-risk"},
        "evidence": ["automatic-event-logging", "retention-6-months"],
    },
    # R6 — Transparency (Art. 50; Art. 13; Art. 26(7); Art. 26(8)).
    {
        "rule_id": "R6-ai-interaction",
        "effect": "add_evidence",
        "match": {"action": "ai-interaction"},
        "evidence": ["notice-art50-ai-interaction"],
    },
    {
        "rule_id": "R6-synthetic-content",
        "effect": "add_evidence",
        "match": {"action": "generate-synthetic-content"},
        "evidence": ["notice-art50-deepfake", "machine-readable-marking"],
    },
    {
        "rule_id": "R6-decision-about-person",
        "effect": "add_evidence",
        "match": {"action": "decide-about-person"},
        "evidence": ["notice-art26-8-affected-person", "human-contact"],
    },
    {
        "rule_id": "R6-workplace-deployment",
        "effect": "add_evidence",
        "match": {"action": "deploy-workplace"},
        "evidence": ["notice-art26-7-workers-representatives"],
    },
    {
        "rule_id": "R6-FR-video-surveillance",
        "effect": "add_evidence",
        "match": {"action": "algorithmic-video-surveillance", "resource_prefix": "fr:"},
        "evidence": ["france-video-surveillance-experiment", "notice-sren-deepfake"],
    },
    {
        "rule_id": "R6-FR-medical-ai",
        "effect": "add_evidence",
        "match": {"action": "medical-ai-decision", "resource_prefix": "fr:"},
        "evidence": ["france-patient-information-medical-ai"],
    },
    # R7 — Input-data relevance (Art. 26(4)).
    {
        "rule_id": "R7-input-data",
        "effect": "add_evidence",
        "match": {"risk_class": "high-risk"},
        "evidence": ["input-data-relevant", "input-data-representative"],
    },
    # R8 — Incident reporting + suspend on risk (Art. 73; Art. 26(5)).
    # The clock depends on severity, carried in the resource:
    # incident:general (15 days), incident:death (10 days),
    # incident:widespread-infringement / incident:critical-infrastructure
    # (2 days). The prefixes are distinct, so exactly one clock fires.
    {
        "rule_id": "R8-incident-15d",
        "effect": "add_evidence",
        "match": {"action": "report-serious-incident", "resource_prefix": "incident:general"},
        "evidence": [
            "incident-clock-15-days",
            "incident-recipient-market-surveillance-authority",
            "incident-notify-provider-importer-distributor",
        ],
    },
    {
        "rule_id": "R8-incident-death-10d",
        "effect": "add_evidence",
        "match": {"action": "report-serious-incident", "resource_prefix": "incident:death"},
        "evidence": [
            "incident-clock-10-days",
            "incident-recipient-market-surveillance-authority",
            "incident-notify-provider-importer-distributor",
        ],
    },
    {
        "rule_id": "R8-incident-widespread-2d",
        "effect": "add_evidence",
        "match": {"action": "report-serious-incident", "resource_prefix": "incident:widespread-infringement"},
        "evidence": [
            "incident-clock-2-days",
            "incident-recipient-market-surveillance-authority",
            "incident-notify-provider-importer-distributor",
        ],
    },
    {
        "rule_id": "R8-incident-critical-2d",
        "effect": "add_evidence",
        "match": {"action": "report-serious-incident", "resource_prefix": "incident:critical-infrastructure"},
        "evidence": [
            "incident-clock-2-days",
            "incident-recipient-market-surveillance-authority",
            "incident-notify-provider-importer-distributor",
        ],
    },
    {
        "rule_id": "R8-suspend-on-risk",
        "effect": "add_evidence",
        "match": {"action": "suspend-use"},
        "evidence": ["suspend-use-on-risk", "no-alteration-before-notification"],
    },
    # R9 — Fundamental Rights Impact Assessment (Art. 27).
    {
        "rule_id": "R9-fria",
        "effect": "require_approval",
        "approval": "pre_execution",
        "match": {"action": "first-use", "risk_class": "high-risk"},
        "evidence": [
            "fria-reference",
            "fria-notify-market-surveillance-authority",
            "fria-dpia-complemented",
        ],
    },
    # R10 — Prohibited practices, hard block (Art. 5).
    {
        "rule_id": "R10-manipulative",
        "effect": "narrow",
        "prohibited": True,
        "match": {"action": "manipulate-subliminal"},
    },
    {
        "rule_id": "R10-exploit-vulnerability",
        "effect": "narrow",
        "prohibited": True,
        "match": {"action": "exploit-vulnerability"},
    },
    {
        "rule_id": "R10-social-scoring",
        "effect": "narrow",
        "prohibited": True,
        "match": {"action": "social-score"},
    },
    {
        "rule_id": "R10-predictive-policing",
        "effect": "narrow",
        "prohibited": True,
        "match": {"action": "predictive-policing"},
    },
    {
        "rule_id": "R10-facial-scraping",
        "effect": "narrow",
        "prohibited": True,
        "match": {"action": "scrape-facial-untargeted"},
    },
    {
        "rule_id": "R10-emotion-inference",
        "effect": "narrow",
        "prohibited": True,
        "match": {"action": "emotion-inference-work-education"},
    },
    {
        "rule_id": "R10-biometric-categorisation",
        "effect": "narrow",
        "prohibited": True,
        "match": {"action": "biometric-categorisation"},
    },
    {
        "rule_id": "R10-nc-intimate-imagery",
        "effect": "narrow",
        "prohibited": True,
        "match": {"action": "generate-nc-intimate-imagery"},
    },
    {
        "rule_id": "R10-csam",
        "effect": "narrow",
        "prohibited": True,
        "match": {"action": "generate-csam"},
    },
    # R11 — GDPR Art. 22, post-decision human review / contest (parallel).
    {
        "rule_id": "R11-solely-automated",
        "effect": "require_approval",
        "approval": "post_decision_review",
        "match": {"action": "solely-automated-decision"},
        "evidence": ["human-intervention", "express-point-of-view", "contest-decision"],
    },
    {
        "rule_id": "R11-decisive-score",
        "effect": "require_approval",
        "approval": "post_decision_review",
        "match": {"action": "decisive-score"},
        "evidence": ["human-intervention", "express-point-of-view", "contest-decision"],
    },
]

# Art. 5 prohibited-practice list (``prohibited.json``). Every R10
# rule's purpose appears here; the list is display/audit data, the
# refusal itself is the narrow rule.
EU_PROHIBITED = (
    "manipulative-subliminal-techniques",
    "exploitation-of-vulnerabilities",
    "social-scoring",
    "predictive-policing",
    "untargeted-facial-scraping",
    "emotion-inference-in-work-or-education",
    "biometric-categorisation",
    "non-consensual-intimate-imagery",
    "csam",
)

# Notice wording (``notices.json``), keyed by the evidence name that
# requires it. Template wording in plain language — the exact
# statutory wording is a counsel/human-review matter, not settled
# by this file (see the module docstring: legal content Unknown).
EU_NOTICES = {
    "notice-art50-ai-interaction": (
        "You are interacting with an AI system. This system takes "
        "your input, produces an output under Pulpo's governance, and "
        "no consequential action happens without a permit."
    ),
    "notice-art50-deepfake": (
        "This content was generated or manipulated by an AI system. "
        "It is marked machine-readably as synthetic content."
    ),
    "notice-art26-8-affected-person": (
        "A decision about you was taken with the assistance of an AI "
        "system. You may contact a named human about it, express your "
        "point of view, and contest the decision."
    ),
    "notice-art26-7-workers-representatives": (
        "An AI system will be used at this workplace. Workers and "
        "their representatives are informed before deployment, with "
        "the system's purpose, the data it uses, and the human "
        "oversight in place."
    ),
    "notice-sren-deepfake": (
        "Contenu genere ou manipule par un systeme d'IA (loi SREN). "
        "This content was generated or manipulated by an AI system "
        "and is disclosed as such."
    ),
    "france-patient-information-medical-ai": (
        "Une IA a participe a cette decision medicale. A medical AI "
        "system assisted this decision; the patient is informed of "
        "its use and of the human oversight in place."
    ),
}

_UNSIGNED_SIGNATURE = (
    "<Iron-&-Ember signature — this reference bundle is unsigned; "
    "sign it before loading>"
)


def write_eu_pack_bundle(directory: str | Path, signer: Any | None = None) -> Path:
    """Write the EU pack bundle directory and return its path.

    The manifest, rules, prohibited list, and notices are written
    exactly as the loader verifies them: the hash is the SHA-256 of
    the canonical signed content (manifest without signature/hash,
    normalized rules, prohibited list, notices), and the signature
    is ``signer.sign(signing_bytes)``. ``signer`` is any object with
    a ``sign(bytes) -> str`` method — in production, Iron & Ember's
    signer; in tests, the test double. With no signer, the bundle is
    written with the correct hash and a placeholder signature, so
    the loader refuses it (``pack_signature_invalid``) — an unsigned
    pack never loads, by design.
    """

    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    rules = _validate_rules(EU_RULES)
    manifest = dict(EU_MANIFEST)
    content = _bundle_content(manifest, rules, EU_PROHIBITED, EU_NOTICES)
    signing_bytes = _canonical(content)
    manifest["hash"] = sha256(signing_bytes).hexdigest()
    manifest["signature"] = (
        signer.sign(signing_bytes) if signer is not None else _UNSIGNED_SIGNATURE
    )
    (directory / "manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8"
    )
    (directory / "rules.json").write_text(
        json.dumps(EU_RULES, indent=2), encoding="utf-8"
    )
    (directory / "prohibited.json").write_text(
        json.dumps(list(EU_PROHIBITED), indent=2), encoding="utf-8"
    )
    (directory / "notices.json").write_text(
        json.dumps(EU_NOTICES, indent=2, sort_keys=True), encoding="utf-8"
    )
    return directory
