"""California Regulation Pack v1 — declarative rules file (Shadow first).

Design authority: the Pulpo AI Regulations Survey
(``~/workspace/research_notes/pulpo-ai-regulations-survey-20261208-2115/``,
notes ``us.md`` §California and ``report.md`` §3a / U3 / U9, index-based,
8 Dec 2026, **not legal advice**) and the EU Regulation Pack v1 spec
(``regulation-pack-eu-v1-spec-2026-12-08.md`` — pack-as-node, abstraction
layer, public word "plugin (interface)", hard rule: a pack can only
narrow, never override core). California is its own pack: US states
cannot be one US pack (``regulation-packs-list-2026-12-08.md``).

This module is the pack's single source of truth, as data. It holds
no kernel, no state, and no signing key. ``write_california_pack_bundle``
writes the bundle directory the loader verifies (``manifest.json``,
``rules.json``, ``prohibited.json``, ``notices.json``) and signs it
with an injected signer — in production that signer is Iron &
Ember's (decision #5); in tests it is the test double. Called with
no signer it writes a reference bundle with a placeholder signature
and the correct hash, which the loader correctly refuses
(``pack_signature_invalid``): an unsigned pack never loads.

Rules CA1–CA6, in the normalized shape (``jurisdiction`` / ``domain`` /
``risk_class`` / ``approval`` / ``evidence_required`` / ``retention`` /
``incident_clock`` / ``notice`` / ``prohibited`` / ``assessment``).
One survey duty may map to several pack rules; the rule id carries
the section number (``CA2-sole-reliance``, ``CA3-opt-out-honoured``).

California instruments in this pack, from the survey:

- CA1 — CCPA ADMT Regulations (CPPA, 11 CCR Div. 6, Art. 11):
  approved 23 Sep 2025, regs effective 1 Jan 2026, ADMT compliance
  1 Jan 2027. ADMT = technology replacing or substantially replacing
  human decision-making for a significant decision (finance, housing,
  education, employment, healthcare). Pre-use notice, opt-out unless
  a compliant human-reviewer appeal is offered (or, in
  education/employment, the ADMT is not unlawfully discriminatory),
  access to logic/parameters/output, risk assessments, opt-out
  honoured within 15 days including downstream notice.
- CA2 — SB 947 "No Robo Bosses Act" (Lab. Code §§1520–1526.7):
  signed 30 Sep 2026. Effective date **Unknown — disputed in the
  survey: DLA Piper and Crowell say 1 Jul 2027; Foley says
  1 Jan 2027**. Flagged, not resolved. No sole reliance on an ADS
  for discipline/termination; if primarily relied on, a human must
  corroborate with underlying/other data, and the output may not be
  used if uncorroborated or inaccurate; written post-use notice,
  data description on request, anti-retaliation, burden-shifting.
  Also bans using an ADS to violate labour/safety/civil-rights law,
  infer protected status, or predict/retaliate for exercising legal
  rights.
- CA3 — CCPA ADMT opt-out / human-reviewer appeal / access, the
  same instrument as CA1, split out because it is the opt-out
  route (survey U9, California only).
- CA4 — Civil Rights Council ADS employment regs (FEHA, tit. 2,
  §§11008–11079): in force 1 Oct 2025. Anti-discrimination law
  applies to automated-decision systems in employment; records
  kept 4 years.
- CA5 — SB 1001 B.O.T. Act (in force 2019): bot disclosure when
  a person interacts with a bot.
- CA6 — SB 942 CA AI Transparency Act (operative 2 Aug 2026,
  duties phasing to 2028): GenAI content labelling/provenance.
  Content, not execution — this rule fires only where Pulpo itself
  emits content.

Out of v1, explicitly: SB 53 Transparency in Frontier AI Act
(frontier model developers only — excluded for Pulpo except as
upstream evidence); any other model-developer duty. No rule here
encodes them; a search of this file for those terms finds only
this paragraph.

Caller contract (the framework's documented boundary, EU Shadow
change record §5): ``domain`` / ``risk_class`` rules fire only when
the caller supplies that context through the projection. A
deployment that evaluates California intents must always supply
both, using ``"unclassified"`` when the use has not been classified
yet — that is what makes CA1-unclassified fire, instead of the
significant-decision rules silently not firing. The ADMT
significant-decision domains are ``finance`` / ``housing`` /
``education`` / ``employment`` / ``healthcare``. Reliance state for
SB 947 is carried in the action itself
(``ads-discipline-terminate-sole-reliance`` /
``ads-discipline-terminate-primary-reliance`` /
``ads-discipline-terminate-uncorroborated``), as is opt-out state
(``admt-decision-opted-out-no-appeal``, ``admt-opt-out``). The
education/employment exception to the opt-out (no opt-out where
the ADMT is not unlawfully discriminatory) is a deployment
judgement: the deployment must not raise the opted-out-no-appeal
action for an education/employment ADMT that qualifies for the
exception — the pack cannot express the exception as a match rule.

Legal content (retention periods, the 15-day opt-out clock, notice
wording, and above all the SB 947 effective date) is **Unknown**
for engineering purposes: the spec's values are index-based survey
values, to be re-checked against primary law (leginfo / CPPA text)
before a customer-facing enforcing release. This rules file is the
same in both modes: in Shadow it logs what it *would* have done
and changes no permit outcome; in Enforcing (a separate step) a
deny burns the permit and a require-approval rule needs the
approval ceremony. Enforcing does not change these values — they
are still the survey values, flagged Unknown.
"""

from __future__ import annotations

import json
from hashlib import sha256
from pathlib import Path
from typing import Any

from ..regulation_packs import _bundle_content, _canonical, _validate_rules

__all__ = [
    "CA_PACK_ID",
    "CA_PACK_VERSION",
    "CA_JURISDICTION",
    "CA_EXPIRES_NS",
    "CA_RULES",
    "CA_PROHIBITED",
    "CA_NOTICES",
    "CA_COVERAGE",
    "CA_LANGUAGES",
    "CA_MANIFEST",
    "write_california_pack_bundle",
]

CA_PACK_ID = "california"
CA_PACK_VERSION = "1.0.0"
CA_JURISDICTION = "CA"
# Same review date as the EU pack (Unix nanoseconds, kernel trusted clock).
CA_EXPIRES_NS = 1_810_000_000_000_000

CA_LANGUAGES = ("en",)

CA_COVERAGE = {
    "CA": (
        "California CCPA ADMT Regulations + SB 947 No Robo Bosses + "
        "FEHA ADS employment regs, deployer-facing only. Covers ADMT "
        "significant decisions (finance, housing, education, "
        "employment, healthcare) with pre-use notice, opt-out honoured "
        "within 15 days or a compliant human-reviewer appeal, access "
        "to ADMT logic/parameters/output, and risk assessments; the "
        "SB 947 sole-reliance ban for discipline/termination with "
        "human corroboration, post-use notice, and anti-retaliation; "
        "FEHA anti-discrimination for ADS with 4-year employment "
        "records; SB 1001 bot disclosure; SB 942 content provenance "
        "only where Pulpo itself emits content. SB 947's effective "
        "date is disputed (1 Jul 2027 vs 1 Jan 2027) — flagged "
        "Unknown, verify against leginfo. SB 53 (frontier developers) "
        "is out. California is its own pack: US states cannot be one "
        "US pack."
    ),
}

CA_MANIFEST: dict[str, Any] = {
    "pack_id": CA_PACK_ID,
    "pack_name": "California CCPA ADMT + SB 947 + FEHA ADS",
    "version": CA_PACK_VERSION,
    "jurisdiction": CA_JURISDICTION,
    "core_version_min": "0.1.0",
    "core_version_max": None,
    "arch_version_min": "0.1.0",
    "arch_version_max": None,
    "core_provenance": {
        "git_commit": "5410ea7",
        "note": (
            "Versions are like a kernel version and an arch version "
            "number (Mike 2026-12-08): core_version is the Pulpo kernel "
            "version, arch_version is the pack-framework architecture "
            "version, both semantic major.minor.patch. Git hash is "
            "provenance only, never the compatibility comparison."
        ),
    },
    "law": {
        "primary": (
            "CCPA ADMT Regulations (11 CCR Div. 6, Art. 11) + SB 947 "
            "No Robo Bosses (Lab. Code §§1520–1526.7) + FEHA ADS regs "
            "(tit. 2, §§11008–11079)"
        ),
        "parallel": "SB 1001 B.O.T. Act; SB 942 CA AI Transparency Act (content only)",
        "status": "in force, staggered",
        "dates": {
            "admt_regs_approved": "2025-09-23",
            "admt_regs_effective": "2026-01-01",
            "admt_compliance": "2027-01-01",
            "sb947_signed": "2026-09-30",
            "sb947_effective": (
                "UNKNOWN — disputed: DLA Piper and Crowell say "
                "1 Jul 2027; Foley says 1 Jan 2027, verify against leginfo"
            ),
            "feha_ads_effective": "2025-10-01",
            "sb1001": "2019 (in force)",
            "sb942_operative": "2026-08-02",
        },
    },
    "expires_ns": CA_EXPIRES_NS,
    "expires_note": (
        "Unix nanoseconds, checked against the kernel's trusted clock, "
        "not the wall clock (decision #3, Mike 2026-12-08). Past this, "
        "the pack fails closed and does not load."
    ),
    "languages": list(CA_LANGUAGES),
    "coverage": dict(CA_COVERAGE),
}

# -- Rules CA1–CA6 -----------------------------------------------------------
# effect is the whole authority story: narrow / require_approval /
# add_evidence only. No rule widens, allows, or removes anything.

CA_RULES: list[dict[str, Any]] = [
    # CA1 — ADMT significant-decision classification (CCPA ADMT).
    {
        "rule_id": "CA1-classification",
        "effect": "add_evidence",
        "match": {},
        "evidence": ["admt-classification-domain", "admt-classification-significant-decision"],
    },
    {
        "rule_id": "CA1-unclassified",
        "effect": "require_approval",
        "approval": "pre_execution",
        "match": {"risk_class": "unclassified"},
        "evidence": ["admt-classification-required"],
    },
    {
        "rule_id": "CA1-admt-employment",
        "effect": "add_evidence",
        "match": {"domain": "employment"},
        "evidence": ["admt-significant-decision", "admt-risk-assessment-required"],
    },
    {
        "rule_id": "CA1-admt-finance",
        "effect": "add_evidence",
        "match": {"domain": "finance"},
        "evidence": ["admt-significant-decision", "admt-risk-assessment-required"],
    },
    {
        "rule_id": "CA1-admt-housing",
        "effect": "add_evidence",
        "match": {"domain": "housing"},
        "evidence": ["admt-significant-decision", "admt-risk-assessment-required"],
    },
    {
        "rule_id": "CA1-admt-education",
        "effect": "add_evidence",
        "match": {"domain": "education"},
        "evidence": ["admt-significant-decision", "admt-risk-assessment-required"],
    },
    {
        "rule_id": "CA1-admt-healthcare",
        "effect": "add_evidence",
        "match": {"domain": "healthcare"},
        "evidence": ["admt-significant-decision", "admt-risk-assessment-required"],
    },
    # CA2 — SB 947 No Robo Bosses (Lab. Code §§1520–1526.7).
    {
        "rule_id": "CA2-sole-reliance",
        "effect": "narrow",
        "prohibited": True,
        "match": {"action": "ads-discipline-terminate-sole-reliance"},
    },
    {
        "rule_id": "CA2-primary-reliance",
        "effect": "require_approval",
        "approval": "pre_execution",
        "match": {"action": "ads-discipline-terminate-primary-reliance"},
        "evidence": [
            "human-corroboration-underlying-data",
            "notice-sb947-post-use-written",
            "human-contact",
            "data-description-on-request",
            "anti-retaliation",
        ],
    },
    {
        "rule_id": "CA2-uncorroborated",
        "effect": "narrow",
        "prohibited": True,
        "match": {"action": "ads-discipline-terminate-uncorroborated"},
    },
    {
        "rule_id": "CA2-data-description",
        "effect": "add_evidence",
        "match": {"action": "request-data-description"},
        "evidence": ["data-description-meaningful-objective"],
    },
    {
        "rule_id": "CA2-infer-protected-status",
        "effect": "narrow",
        "prohibited": True,
        "match": {"action": "ads-infer-protected-status"},
    },
    {
        "rule_id": "CA2-predict-retaliate",
        "effect": "narrow",
        "prohibited": True,
        "match": {"action": "ads-predict-retaliate-legal-rights"},
    },
    # CA3 — CCPA ADMT opt-out / human-reviewer appeal / access / notice.
    {
        "rule_id": "CA3-pre-use-notice",
        "effect": "add_evidence",
        "match": {"action": "admt-significant-decision"},
        "evidence": [
            "notice-ccpa-admt-pre-use",
            "notice-admt-purpose-opt-out-access",
            "notice-alternative-process",
        ],
    },
    {
        "rule_id": "CA3-opt-out-honoured",
        "effect": "add_evidence",
        "match": {"action": "admt-opt-out"},
        "evidence": ["opt-out-honoured-15-days", "opt-out-downstream-notice"],
    },
    {
        "rule_id": "CA3-human-reviewer-appeal",
        "effect": "require_approval",
        "approval": "post_decision_review",
        "match": {"action": "admt-human-reviewer-appeal"},
        "evidence": ["human-reviewer-can-overturn", "appeal-decision-recorded"],
    },
    {
        "rule_id": "CA3-opted-out-no-appeal",
        "effect": "narrow",
        "prohibited": True,
        "match": {"action": "admt-decision-opted-out-no-appeal"},
    },
    {
        "rule_id": "CA3-access-logic",
        "effect": "add_evidence",
        "match": {"action": "admt-access-request"},
        "evidence": ["access-admt-logic-parameters-output"],
    },
    # CA4 — FEHA ADS employment regs (tit. 2, §§11008–11079).
    {
        "rule_id": "CA4-employment-ads",
        "effect": "add_evidence",
        "match": {"domain": "employment"},
        "evidence": ["feha-non-discrimination-check", "employment-records-4-years"],
    },
    # CA5 — SB 1001 B.O.T. Act (bot disclosure).
    {
        "rule_id": "CA5-bot-disclosure",
        "effect": "add_evidence",
        "match": {"action": "bot-interaction"},
        "evidence": ["notice-sb1001-bot-disclosure"],
    },
    # CA6 — SB 942 CA AI Transparency Act (content only: fires only
    # where Pulpo itself emits content).
    {
        "rule_id": "CA6-synthetic-content-provenance",
        "effect": "add_evidence",
        "match": {"action": "generate-synthetic-content"},
        "evidence": ["notice-sb942-provenance", "machine-readable-marking"],
    },
]

# Prohibited-practice list (``prohibited.json``). Every CA2/CA3 narrow
# rule's purpose appears here; the list is display/audit data, the
# refusal itself is the narrow rule.
CA_PROHIBITED = (
    "sole-reliance-discipline-termination",
    "uncorroborated-ads-output-use",
    "infer-protected-status",
    "predict-retaliate-legal-rights",
    "opted-out-admt-without-human-reviewer-appeal",
)

# Notice wording (``notices.json``), keyed by the evidence name that
# requires it. Template wording in plain language — the exact
# statutory wording is a counsel/human-review matter, not settled
# by this file (see the module docstring: legal content Unknown).
CA_NOTICES = {
    "notice-ccpa-admt-pre-use": (
        "Before this decision, you are told that an automated "
        "decisionmaking technology (ADMT) will be used, what it does, "
        "what data affects its output, what its outputs are and how "
        "they are used, how to opt out, and what alternative process "
        "is available."
    ),
    "notice-sb947-post-use-written": (
        "This discipline or termination decision primarily relied on "
        "an automated decision system (ADS). A human reviewed and "
        "corroborated the output with underlying data. You may request "
        "a meaningful, objective description of the data used, and "
        "you may contact a named human about it. No retaliation for "
        "asking."
    ),
    "notice-sb1001-bot-disclosure": (
        "You are interacting with a bot, not a human. This disclosure "
        "is made before the interaction proceeds."
    ),
    "notice-sb942-provenance": (
        "This content was generated by an AI system. Its provenance "
        "is disclosed and marked machine-readably."
    ),
}

_UNSIGNED_SIGNATURE = (
    "<Iron-&-Ember signature — this reference bundle is unsigned; "
    "sign it before loading>"
)


def write_california_pack_bundle(directory: str | Path, signer: Any | None = None) -> Path:
    """Write the California pack bundle directory and return its path.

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
    rules = _validate_rules(CA_RULES)
    manifest = dict(CA_MANIFEST)
    content = _bundle_content(manifest, rules, CA_PROHIBITED, CA_NOTICES)
    signing_bytes = _canonical(content)
    manifest["hash"] = sha256(signing_bytes).hexdigest()
    manifest["signature"] = (
        signer.sign(signing_bytes) if signer is not None else _UNSIGNED_SIGNATURE
    )
    (directory / "manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8"
    )
    (directory / "rules.json").write_text(
        json.dumps(CA_RULES, indent=2), encoding="utf-8"
    )
    (directory / "prohibited.json").write_text(
        json.dumps(list(CA_PROHIBITED), indent=2), encoding="utf-8"
    )
    (directory / "notices.json").write_text(
        json.dumps(CA_NOTICES, indent=2, sort_keys=True), encoding="utf-8"
    )
    return directory
