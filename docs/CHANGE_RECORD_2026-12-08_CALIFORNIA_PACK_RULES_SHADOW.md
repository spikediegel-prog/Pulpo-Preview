# Change record — California Regulation Pack v1 rules in Shadow (no enforcing)

Build authorized by Mike, 2026-12-08 ("yes", after the EU pack
framework PR #211, Shadow PR #212, and Enforcing PR #213 merged,
and the merged-main gate on `5410ea7` passed green modulo the known
failure). Base: Preview main `5410ea7`. Branch:
`feature/california-pack-rules-shadow-2026-12-08`. Local only: no
push, no PR, no merge — Mike merges himself. Beta was running the
LLM stress test (Ollama bench) in another chat during this build;
Beta was not used and not touched.

Design authority: the Pulpo AI Regulations Survey (index-based,
8 Dec 2026, **not legal advice** — notes `us.md` §California and
`report.md` §3a / U3 / U9), the EU Regulation Pack v1 spec
(`regulation-pack-eu-v1-spec-2026-12-08.md` — pack-as-node,
abstraction layer, public word "plugin (interface)", hard rule: a
pack can only narrow, never override core), the packs list
(`regulation-packs-list-2026-12-08.md` — California is Tier 1, its
own pack; US states cannot be one US pack), and the EU Shadow
change record (`docs/CHANGE_RECORD_2026-12-08_EU_PACK_RULES_SHADOW.md`),
whose pattern this step follows. This step is Shadow first, as the
spec requires: the pack logs what it *would* have held, denied, or
escalated, and changes no permit outcome. Enforcing is a separate
step and is NOT done here.

## 1. Invariant or failure addressed

The framework and the EU pack had no California rule file: a
deployment operating in California had no pack to apply. This step
supplies the California pack as declarative data — 21 pack rules
implementing the survey's California duties (CCPA ADMT, SB 947,
FEHA ADS, SB 1001, SB 942) — running in Shadow through the merged
framework, with no change to any permit outcome.

## 2. Authority gained, narrowed, or left unchanged

- **Gained:** no new authority plane, no new capability. The pack
  is data; it is loaded by the framework loader, evaluated by the
  framework projection, and enabled by the framework controller.
  In Shadow it gains nothing even in effect: the projection
  returns the kernel's decision unchanged.
- **Narrowed:** nothing yet — Shadow narrows nothing. In the
  enforcing step, the same rules will narrow exactly as stated
  here, and only through governed enablement.
- **Unchanged:** the kernel's allow logic, `Decision`, permit
  issuance, the framework loader/verifier/projection/controller
  (no changes to `pulpo/regulation_packs.py` or `pulpo/kernel.py`
  in this step), the EU pack, and every other pack's surface.

## 3. Canonical state mutations introduced or exposed, and the governed capability boundary

- Shadow observations reach the canonical audit only through the
  framework's fixed-schema `record_pack_decision` verb (mode
  `shadow`, outcomes `shadow_would_deny` /
  `shadow_would_require_approval` / `shadow_would_add_evidence`),
  exactly one record per pack per intent, joined by `intent_hash`.
  Boundary: the Shadow function itself never appends; the
  projection records, and only in the Shadow branch of
  `_apply_packs`.
- Pack enablement in Shadow is the framework's governed intent
  (approval envelope + one-use permit + `pack_lifecycle` record);
  new packs start in Shadow by framework default. Boundary: the
  same authorize-then-consume-then-append shape as the framework.
- The checked-in reference bundle (`pulpo/packs/california/`) is
  unsigned by design and the loader refuses it
  (`pack_signature_invalid`). Boundary: no private authority
  material enters the repo — signing is Iron & Ember's, outside
  it; tests sign with the test double only.
- No other canonical mutation. No second router, executor, ledger,
  memory system, audit source, or authority plane.

## 4. Success and adversarial evidence

New tests: `tests/test_california_pack_shadow.py`, 24 tests, all passing.

- Bundle: loads with the spec identity (`california`, `1.0.0`,
  `CA`), 21 rules covering CA1–CA6, `expires_ns` as specced,
  languages `("en",)`, CA coverage naming SB 947 and stating US
  states cannot be one US pack, hash matches content; the unsigned
  reference bundle fails closed (`pack_signature_invalid`); the
  reference bundle matches the module data exactly (rules,
  prohibited list, manifest hash); a tampered signed bundle fails
  closed (`pack_hash_mismatch`).
- SB 947 effective date flagged Unknown, not resolved: the manifest
  carries "UNKNOWN — disputed: DLA Piper and Crowell say 1 Jul
  2027; Foley says 1 Jan 2027, verify against leginfo", and the
  test asserts both candidate dates are present and the word
  UNKNOWN is present — the pack does not pick one as fact.
- No frontier-developer duties in the pack: the rules + prohibited
  list contain no SB 53 / frontier-model / frontier-developer /
  safety-framework / critical-safety-incident / GPAI content.
- CA1: every permit records classification evidence; an
  unclassified use would-be-holds (`CA1-unclassified`) and the
  significant-decision rules do not fire for it; all five
  significant-decision domains (employment, finance, housing,
  education, healthcare) fire with the risk-assessment evidence,
  exactly once each; a non-significant domain fires none of them.
- CA2: sole reliance on an ADS for discipline/termination
  would-be-refused (`CA2-sole-reliance`, prohibited); primary
  reliance would-require pre-execution approval with human
  corroboration, post-use written notice, human contact,
  data-description right, and anti-retaliation evidence;
  uncorroborated output would-be-refused; a data-description
  request records its evidence; inferring protected status and
  predicting/retaliating for exercising legal rights
  would-be-refused.
- CA3: pre-use notice and access-to-logic evidence fire on the
  ADMT decision and access request, and the notice wording exists
  in the pack; an opt-out records the 15-day honouring plus
  downstream notice; a human-reviewer appeal would-require
  post-decision review with a reviewer who can overturn; an ADMT
  decision for a person who opted out with no compliant appeal
  offered would-be-refused.
- CA4: an employment-domain use records the FEHA
  non-discrimination check and 4-year employment records; a
  finance-domain use does not fire the employment rule.
- CA5/CA6: bot interaction records the SB 1001 disclosure;
  synthetic content generated by Pulpo itself records SB 942
  provenance plus machine-readable marking; both notice wordings
  exist in the pack.
- Evidence: a Shadow record carries pack ID + version + hash,
  mode `shadow`, the firing rule ids, the evidence names, and the
  intent hash; `shadow_evaluate` is pure (audit count unchanged)
  and the projection records exactly one pack record per intent
  and returns the kernel's `allow`; the disable warning names
  the California rules (CA2-sole-reliance, CA3-opted-out-no-appeal,
  CA4-employment-ads, CA1-admt-employment, CA3-opt-out-honoured)
  with recent Shadow counts; export/import round-trips the pack
  in Shadow and import never auto-enables.

Full suite on the branch (local venv, `PYTHONPATH=tests:. pytest
tests/`, 97s): **2526 passed, 98 skipped, 1 xfailed, 6 failed**.
The 6 failures were reproduced identically on a clean worktree of
main `5410ea7` (same 6 tests, same command, scoped to the three
files), so they are pre-existing in this environment, not caused
by this change:

- `test_accountability_context.py::test_context_activation_requires_existing_independent_approval_path`
  — asserts a bad decision is `deny`, got `allow`, on clean main too.
- `test_disk_installer.py` (2) and `test_installation_observation.py`
  (3) — root-user environment failures (the observer refuses to run
  as root); this shell runs as root. These are the known
  pre-existing disk-installer env failures.
- The new tests are 24 of the 2526 passed (2502 on main `5410ea7`
  in this local runner + 24 new = 2526; the Dev VM gate on
  `5410ea7` reported 2,581 tests, so the local count differs by
  runner as before).

## 5. Boundary the evidence does not prove

- **Shadow is not enforcing.** Nothing here proves the rules
  behave the same when enforced — the enforcing step must re-run
  every test through the enforcing projection (deny burns the
  permit, primary reliance needs the corroboration approval, the
  opt-out refusal holds) and is a separate PR.
- **Caller context supply** (framework §5, carried over): a
  `domain` / `risk_class` rule fires only when the caller supplies
  that context. Deployments evaluating California intents must
  always supply both, using `"unclassified"` when not yet
  classified, and must carry SB 947 reliance state and CCPA ADMT
  opt-out state in the action itself
  (`ads-discipline-terminate-sole-reliance` /
  `ads-discipline-terminate-primary-reliance` /
  `ads-discipline-terminate-uncorroborated`,
  `admt-decision-opted-out-no-appeal`, `admt-opt-out`). A caller
  that supplies no context gets only the match-all
  CA1-classification observation — visible, not silent, but the
  significant-decision rules do not fire. This is the pack's
  documented caller contract (`pulpo/packs/california.py` module
  docstring).
- **The education/employment opt-out exception is a deployment
  judgement, not a rule.** The CCPA ADMT opt-out does not apply in
  education/employment where the ADMT is not unlawfully
  discriminatory, but the match language cannot express that
  exception — the deployment must not raise the
  opted-out-no-appeal action for an education/employment ADMT that
  qualifies for it. A deployment that raises it anyway gets the
  refusal. Named here, not assumed away.
- **SB 942 fires only where Pulpo itself emits content.** The
  CA6 provenance rule is scoped by its action
  (`generate-synthetic-content`); a deployment that raises that
  action for content Pulpo did not emit over-applies the rule.
  The scoping is the caller's, named here.
- **Legal content is Unknown**: the SB 947 effective date is
  disputed (1 Jul 2027 vs 1 Jan 2027), the 15-day opt-out clock,
  the 4-year employment records, and the notice wording are
  index-based survey values, not re-checked against primary law
  (leginfo / CPPA text). Nothing here is legal advice, and
  enforcing must not start until that re-check happens.
- **SB 947 corroboration is an approval ceremony, not a proven
  human.** The primary-reliance rule requires pre-execution
  approval with corroboration evidence; the *human* doing the
  corroborating, and the truth of the underlying data, are
  enforced by the approval ceremony outside Pulpo — the same
  boundary as the EU two-person rule.
- The accountability-context failure above was confirmed
  pre-existing on clean main but its exact cause was not
  investigated here; it is out of scope for this change.

## 6. Claim classification

- California pack Shadow behavior as tested: **Verified** (24 new
  tests + full-suite run on the branch, with the 6 pre-existing
  failures reproduced on clean main).
- "Shadow observations prove what enforcing would do":
  **Proposed** — the same rules and the same projection code run
  in both modes, but enforcing adds permit-burning and approval
  resolution that Shadow never exercises.
- California legal content (SB 947 effective date, 15-day opt-out
  clock, 4-year records, notice wording): **Unknown** for
  engineering purposes — see §5.
- "No frontier-developer duties in the pack": **Verified** by the
  negative-content test (§4), scoped to the listed terms.
- "SB 947 effective date is flagged, not resolved": **Verified**
  by the manifest test (§4).

## 7. Legacy behavior source used without copying its control path

The EU pack's module (`pulpo/packs/eu_ai_act.py`) and its Shadow
tests (`tests/test_eu_pack_shadow.py`) supplied the shape for
building a signed bundle, a governed kernel, and a Shadow test
suite; the California module and tests reuse that shape, not its
control path. The bundle writer (`write_california_pack_bundle`)
reuses the loader's own canonicalization (`_bundle_content`,
`_canonical`, `_validate_rules`) so the signed bytes it produces
are exactly the bytes the loader recomputes — the writer cannot
drift from the verifier. No directive, kernel, or approval control
path was copied. The framework's own test fixtures
(`tests/test_regulation_packs.py`, `make_bundle` +
`HmacTestVerifier` signing) were not re-implemented; the EU
tests' fixture shape was followed.

## 8. Adversarial transformation review (SOP, 2026-12-08)

Purpose: the California Regulation Pack v1 rules file in Shadow.
Exact requested outcome: CA1–CA6 log what they would have done,
and change no permit outcome.

- **Flip:** if the pack or its rules were hostile: the loader
  already rejects any effect outside
  `{narrow, require_approval, add_evidence}` and any forbidden
  key, so a hostile rule file cannot widen, allow, or remove a
  safeguard — it is refused at load. In Shadow, even a
  would-be-deny cannot deny: the projection returns the kernel's
  decision unchanged. The one cooperative-behavior dependency is
  the caller supplying context and raising the right actions
  (§5); a caller that withholds context or raises a generic
  action silently disables the context rules, which is named, not
  assumed away.
- **Reverse:** for Shadow to change a permit outcome, the
  projection would need to return something other than the
  kernel's decision in the Shadow branch, or `shadow_evaluate`
  would need a side effect. Neither exists: `shadow_evaluate` is
  pure (tested: audit count unchanged), and the Shadow branch
  records and returns the kernel decision.
- **Invert:** a pack-denied intent allowed through a bypass
  (calling `kernel.evaluate` directly) is not a success — it is
  an ungoverned alternate path, the same standing limitation as
  the framework. In Shadow the bypass is invisible in a
  different way: no Shadow record is written at all, so a
  deployment that bypasses the projection gets neither narrowing
  nor observation. Deployment routing, named here.
- **Inside-Out:** can the component enforcing the rule also
  originate it? The pack module writes bundles but holds no key
  and cannot sign for Iron & Ember — signing needs an injected
  signer, and the checked-in bundle is unsigned. The tests sign
  with the test double only. No self-authorization path was found.
- **Darken:** worst credible bounded case: a tampered rules file,
  a caller supplying wrong context, a pack enabled in Shadow and
  mistaken for enforcing, a deployment raising the opted-out
  action for an education/employment ADMT that qualifies for the
  exception. A tampered file fails the hash check (tested); wrong
  context makes rules not fire, which the CA1-unclassified test
  makes visible for the common case (unclassified use
  would-be-holds only when the caller says `"unclassified"` — a
  caller that says nothing gets only the CA1-classification
  observation, and that silence is itself visible in the audit);
  a Shadow pack mistaken for enforcing is a deployment error, not
  a code property — the mode is recorded in the audit and in
  `pack_summary`, and promotion to enforcing is a second governed
  enable; the opt-out exception over-application is a deployment
  judgement error, bounded to one refusal, and named in §5.
- **Lighten:** least severe reading: the pack behaves as tested;
  the 6 suite failures are pre-existing environment failures, not
  regressions; no outcome changed in Shadow.
- **Amplify:** across many packs, retries, and deployments:
  Shadow observations are one record per pack per intent, bounded
  by firing packs; the 21 California rules fire as a set per
  intent, so a significant-decision employment intent records one
  Shadow record carrying all firing rule ids, not one record per
  rule. The EU and California packs each record their own pack
  record for the same intent — two records, one per pack, which
  is the framework's per-pack design.
- **Negate:** the smallest clean path without the risky
  capability: Shadow needs no enforcing capability at all — the
  same rules file, loaded in Shadow, proves the rule set before
  any permit is ever held. Removing Shadow would remove the only
  safe way to learn what enforcing will do.
- **Stop/continue:** no stop condition fired. No alternate provider
  route, no credential-bearing state copied or exposed, no
  execution mechanism changed after approval, no unverified
  cleanup. Continue to review.
- **Smallest next proof:** the enforcing step for the same rules
  file, as a separate PR — same tests through the enforcing
  projection, plus the leginfo / CPPA re-check of §5 legal values.
- **Remaining unknowns:** §5 boundaries (context supply, opt-out
  exception judgement, SB 942 scoping, legal re-check, SB 947
  corroboration ceremony, accountability test cause).

## 9. Temporal-transfer evidence

No relevant historical checkpoint exists for this new rules file:
the EU Shadow change record (2026-12-08, main `1c6d46b` →
`2b85e84`) is the applicable historical design, not a reusable
lesson — its findings were re-proved here with the California
pack's own 24 tests on this branch at `5410ea7`, and where this
step differs from the EU Shadow step (California duties vs EU
duties, reliance/opt-out state carried in the action, the
education/employment opt-out exception as a deployment
judgement), the difference is stated in §5 and tested. The survey
(Proposed, index-based) transferred as the rule list; where the
pack's match language could not express a survey duty directly
(the opt-out exception, SB 942's content-only scope), the caller
convention that expresses it is stated in §5 and in the module
docstring, not assumed.

## Files

- `pulpo/packs/__init__.py`: pack package exports (California added).
- `pulpo/packs/california.py` (new): the California pack as
  declarative data — manifest, 21 rules (CA1–CA6), prohibited
  list, notices — plus `write_california_pack_bundle`.
- `pulpo/packs/california/` (new): the reference bundle generated
  from the module (unsigned by design) + README.
- `pulpo/__init__.py`: exports for `CA_PACK_ID`,
  `CA_PACK_VERSION`, `write_california_pack_bundle`.
- `tests/test_california_pack_shadow.py` (new): 24 tests.
- This change record.
