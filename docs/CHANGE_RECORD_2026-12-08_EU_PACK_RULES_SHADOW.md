# Change record — EU Regulation Pack v1 rules in Shadow (no enforcing)

Build authorized by Mike, 2026-12-08 ("yes", after the framework
PR #211 merged as `1c6d46b` and the merged-main gate on `1c6d46b`
passed green modulo the known failure). Base: Preview main
`1c6d46b`. Branch: `feature/eu-pack-rules-shadow-2026-12-08`.
Local only: no push, no PR, no merge — Mike merges himself.

Design authority: the EU Regulation Pack v1 spec
(`regulation-pack-eu-v1-spec-2026-12-08.md` §3 rules R1–R11,
§5 evidence, §7 verification) and the framework change record
(`docs/CHANGE_RECORD_2026-12-08_REGULATION_PACK_FRAMEWORK.md`).
This step is Shadow first, as the spec requires: the pack logs
what it *would* have held, denied, or escalated, and changes no
permit outcome. Enforcing is a separate step and is NOT done here.

## 1. Invariant or failure addressed

The framework (PR #211) had no country rule file: its loader,
projection, Shadow, and governed lifecycle had nothing to apply.
This step supplies the EU pack as declarative data — 30 pack rules
implementing spec rules R1–R11 — running in Shadow through the
merged framework, with no change to any permit outcome.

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
  in this step), and every other pack's surface (there are no
  other packs yet).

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
- The checked-in reference bundle (`pulpo/packs/eu-ai-act/`) is
  unsigned by design and the loader refuses it
  (`pack_signature_invalid`). Boundary: no private authority
  material enters the repo — signing is Iron & Ember's, outside
  it; tests sign with the test double only.
- No other canonical mutation. No second router, executor, ledger,
  memory system, audit source, or authority plane.

## 4. Success and adversarial evidence

New tests: `tests/test_eu_pack_shadow.py`, 24 tests, all passing.

- Bundle: loads with the spec identity (`eu-ai-act`, `1.0.0`,
  `EU`), 30 rules covering R1–R11, `expires_ns` as specced,
  languages `("en",)`, France coverage naming CNIL, hash matches
  content; the unsigned reference bundle fails closed
  (`pack_signature_invalid`); the reference bundle matches the
  module data exactly (rules, prohibited list, manifest hash); a
  tampered signed bundle fails closed (`pack_hash_mismatch`).
- No provider duties in the pack: the rules + prohibited list
  contain no conformity-assessment / CE-marking / EU-database /
  GPAI / frontier-model / risk-management-system /
  quality-management-system / technical-documentation content.
- R1: every permit records classification evidence; an
  unclassified use would-be-holds (`R1-unclassified`) and the
  high-risk rules do not fire for it.
- R2/R3/R5/R7 fire on high-risk use (human oversight, competent
  staffing, 6-month retention, input-data relevance); R2 does not
  fire on minimal-risk use.
- R4: a biometric identification would-require two-person
  approval; a non-biometric identification does not fire R4.
- R6: AI-interaction / synthetic-content / decision-about-person /
  workplace notices fire with the right evidence, and the notice
  wording exists in the pack for every `notice-*` evidence name;
  the France video-surveillance and medical-AI rules fire only
  for `fr:` resources, not for `de:` resources.
- R8: exactly one incident clock per incident — 15 days general,
  10 days death, 2 days widespread-infringement and
  critical-infrastructure — each with the market-surveillance
  authority as recipient; suspend-on-risk records its evidence.
- R9: a first use of a high-risk system would-be-holds for the
  FRIA (reference + authority notification); a later use does not
  fire R9.
- R10: all nine prohibited purposes would-be-refused
  (`shadow_would_deny`, one record each, prohibited reason);
  every R10 rule is `prohibited=True`; the prohibited list holds
  nine distinct entries.
- R11: a solely-automated decision and a decisive score
  would-require post-decision review, with human-intervention /
  express-point-of-view / contest evidence.
- Evidence: a Shadow record carries pack ID + version + hash,
  mode `shadow`, the firing rule ids, the evidence names, and the
  intent hash; `shadow_evaluate` is pure (audit count unchanged)
  and the projection records exactly one pack record per intent
  and returns the kernel's `allow`; the disable warning names
  the EU rules (R4, R5, R8, R9, R10) with recent Shadow counts;
  export/import round-trips the pack in Shadow and import never
  auto-enables.

Full suite on the branch (local venv, `PYTHONPATH=tests:. pytest
tests/`, 96s): **2473 passed, 98 skipped, 1 xfailed, 6 failed**.
The 6 failures were reproduced identically on a clean worktree of
main `1c6d46b` (same 6 tests, same command, scoped to the three
files), so they are pre-existing in this environment, not caused
by this change:

- `test_accountability_context.py::test_context_activation_requires_existing_independent_approval_path`
  — asserts a bad decision is `deny`, got `allow`, on clean main too.
- `test_disk_installer.py` (2) and `test_installation_observation.py`
  (3) — root-user environment failures (the observer refuses to run
  as root); this shell runs as root. These are the known
  pre-existing disk-installer env failures.
- The new tests are 24 of the 2473 passed (2449 on the framework
  branch + 24 new = 2473; the Dev VM gate on `1c6d46b` reported
  2,528 tests, so the local count differs by runner as before).

## 5. Boundary the evidence does not prove

- **Shadow is not enforcing.** Nothing here proves the rules
  behave the same when enforced — the enforcing step must re-run
  every test through the enforcing projection (deny burns the
  permit, two-person needs the second ceremony, FRIA holds before
  first use) and is a separate PR.
- **Caller context supply** (framework §5, carried over): a
  `domain` / `risk_class` rule fires only when the caller supplies
  that context. Deployments evaluating EU intents must always
  supply both, using `"unclassified"` when not yet classified,
  and must use the `incident:<severity>` resource convention and
  the `fr:` prefix for French deployments. A caller that supplies
  no context gets only the match-all R1-classification
  observation — visible, not silent, but the high-risk rules do
  not fire. This is the pack's documented caller contract
  (`pulpo/packs/eu_ai_act.py` module docstring).
- **Shadow record reason shape** (framework, observed here): a
  Shadow record's single `reason` names the *first* firing rule
  (R1-classification, which matches everything), not the
  strictest. The firing rule ids and the outcome carry the strict
  result; the reason does not. The enforcing path records the
  deny/approval reason from the strictest rule, so this is a
  Shadow-recording shape, not an enforcing property — but it was
  not changed here, and the enforcing step should confirm it
  does not want the Shadow reason to name the strictest rule.
- **Two-person is two ceremonies, not two humans** (framework
  §5, carried over): the second *human* is enforced by the
  approval ceremony outside Pulpo.
- **Legal content is Unknown**: retention (6 months), incident
  clocks (15/10/2 days), notice wording, and the Art. 5 list are
  index-based survey values from the spec, not re-checked against
  primary law (EUR-Lex). Nothing here is legal advice, and
  enforcing must not start until that re-check happens.
- **France rules are action-scoped, not jurisdiction-scoped**:
  the two France rules fire for their actions on `fr:` resources
  only; a French deployment that does not use the `fr:` prefix
  gets the EU rules but not the France specifics. The coverage
  description names the French specifics either way.
- The accountability-context failure above was confirmed
  pre-existing on clean main but its exact cause was not
  investigated here; it is out of scope for this change.

## 6. Claim classification

- EU pack Shadow behavior as tested: **Verified** (24 new tests
  + full-suite run on the branch, with the 6 pre-existing failures
  reproduced on clean main).
- "Shadow observations prove what enforcing would do":
  **Proposed** — the same rules and the same projection code run
  in both modes, but enforcing adds permit-burning and
  two-person resolution that Shadow never exercises.
- EU legal content (retention, clocks, notice wording, Art. 5
  list): **Unknown** for engineering purposes — see §5.
- "No provider duties in the pack": **Verified** by the
  negative-content test (§4), scoped to the listed terms.

## 7. Legacy behavior source used without copying its control path

The framework's own test fixtures (`tests/test_regulation_packs.py`,
`make_bundle` + `HmacTestVerifier` signing) supplied the shape for
building a signed bundle and a governed kernel in tests; the EU
tests reuse that shape, not its control path. The bundle writer
(`write_eu_pack_bundle`) reuses the loader's own canonicalization
(`_bundle_content`, `_canonical`, `_validate_rules`) so the signed
bytes it produces are exactly the bytes the loader recomputes —
the writer cannot drift from the verifier. No directive, kernel,
or approval control path was copied.

## 8. Adversarial transformation review (SOP, 2026-12-08)

Purpose: the EU Regulation Pack v1 rules file in Shadow. Exact
requested outcome: R1–R11 log what they would have done, and
change no permit outcome.

- **Flip:** if the pack or its rules were hostile: the loader
  already rejects any effect outside
  `{narrow, require_approval, add_evidence}` and any forbidden
  key, so a hostile rule file cannot widen, allow, or remove a
  safeguard — it is refused at load. In Shadow, even a
  would-be-deny cannot deny: the projection returns the kernel's
  decision unchanged. The one cooperative-behavior dependency is
  the caller supplying context (§5); a caller that withholds it
  silently disables the context rules, which is named, not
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
  mistaken for enforcing. A tampered file fails the hash check
  (tested); wrong context makes rules not fire, which the
  R1-unclassified test makes visible for the common case
  (unclassified use would-be-holds only when the caller says
  `"unclassified"` — a caller that says nothing gets only the
  R1-classification observation, and that silence is itself
  visible in the audit); a Shadow pack mistaken for enforcing is
  a deployment error, not a code property — the mode is recorded
  in the audit and in `pack_summary`, and promotion to enforcing
  is a second governed enable.
- **Lighten:** least severe reading: the pack behaves as tested;
  the 6 suite failures are pre-existing environment failures, not
  regressions; no outcome changed in Shadow.
- **Amplify:** across many packs, retries, and deployments:
  Shadow observations are one record per pack per intent, bounded
  by firing packs; the 30 EU rules fire as a set per intent, so a
  high-risk intent records one Shadow record carrying all firing
  rule ids, not one record per rule.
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
  projection, plus the EUR-Lex re-check of §5 legal values.
- **Remaining unknowns:** §5 boundaries (context supply, Shadow
  reason shape, two-person ceremony, legal re-check, France
  prefix convention, accountability test cause).

## 9. Temporal-transfer evidence

No relevant historical checkpoint exists for this new rules file:
the framework change record (2026-12-08, main `e29aacf` →
`1c6d46b`) is the applicable historical design, not a reusable
lesson — its findings were re-proved here with the EU pack's own
24 tests on this branch at `1c6d46b`, and where this step differs
from the framework (rules file vs framework code, Shadow-only),
the difference is stated in §2 and tested. The EU spec (Proposed)
transferred as the rule list; where the pack's match language
could not express a spec rule directly (unclassified use,
incident severity, France scoping), the caller convention that
expresses it is stated in §5 and in the module docstring, not
assumed.

## Files

- `pulpo/packs/__init__.py` (new): pack package exports.
- `pulpo/packs/eu_ai_act.py` (new): the EU pack as declarative
  data — manifest, 30 rules (R1–R11), Art. 5 list, notices,
  France coverage — plus `write_eu_pack_bundle`.
- `pulpo/packs/eu-ai-act/` (new): the reference bundle generated
  from the module (unsigned by design) + README.
- `pulpo/__init__.py`: exports for `EU_PACK_ID`,
  `EU_PACK_VERSION`, `write_eu_pack_bundle`.
- `tests/test_eu_pack_shadow.py` (new): 24 tests.
- This change record.
