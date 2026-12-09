# Change record — EU Regulation Pack v1 rules in Enforcing (Shadow stays available)

Build authorized by Mike, 2026-12-08 ("yes", after the EU Shadow
PR #212 merged as `2b85e84` and the merged-main gate on `2b85e84`
passed green modulo the known failure). Base: Preview main
`2b85e84`. Branch: `feature/eu-pack-rules-enforcing-2026-12-08`.
Local only: no push, no PR, no merge — Mike merges himself.

Design authority: the EU Regulation Pack v1 spec
(`regulation-pack-eu-v1-spec-2026-12-08.md` §3 rules R1–R11,
§5 evidence, §7 verification), the framework change record
(`docs/CHANGE_RECORD_2026-12-08_REGULATION_PACK_FRAMEWORK.md`),
and the Shadow change record
(`docs/CHANGE_RECORD_2026-12-08_EU_PACK_RULES_SHADOW.md` §5,
whose open boundaries this step settles or carries over).

This step is the same rules file through the enforcing projection.
No rule was added, removed, or re-valued: the 30 pack rules are
exactly the Shadow step's rules, and the legal values (6-month
retention, 15/10/2-day clocks, notice wording, Art. 5 list) are
unchanged — they are still the spec's index-based survey values,
**Unknown** for engineering purposes, and changing them needs
primary law text (EUR-Lex). Enforcing here means the projection
now acts on the rules; it does not mean the legal values are
verified.

## 1. Invariant or failure addressed

Shadow proved what the EU rules *would* do; nothing enforced
them. A deployment that enabled the EU pack in Shadow and
mistook observation for enforcement would have had no
protection at all — the gap this step closes, by running the
same rules through the enforcing projection: a deny burns the
permit, a two-person biometric rule needs a second distinct
approval ceremony, a prohibited Art. 5 purpose is refused
outright, an unclassified use is held, and a missing FRIA holds
before first use. Shadow stays available as a mode — enforcing
is a mode, not a replacement.

Two recording-shape decisions from the Shadow record are
settled here:

- **Shadow reason names the strictest firing rule.** A Shadow
  record's single `reason` named the *first* firing rule, which
  was always the match-all R1-classification evidence rule.
  The reason now names the strictest firing rule: a deny beats
  an approval requirement, which beats add-evidence; within an
  approval requirement, two-person beats pre-execution, which
  beats post-decision review; ties keep the earliest rule in
  pack order. The same ordering now names the strictest rule in
  the enforcing deny and approval records and in the enforcing
  `Decision` reason. Rule ids and outcome already carried the
  strict result; the reason now matches them.
- **Hold and deny records carry the evidence their rules
  require.** A `require_approval` / `denied` record previously
  carried rule ids but no evidence, so a held first-use said
  nothing about the FRIA reference it was waiting for. The
  records now carry the evidence names of the rules that caused
  the hold or denial (e.g. `fria-reference`,
  `two-person-verification`, `risk-classification-required`).
  The add-evidence rules of a held intent are still recorded
  when the intent is allowed, not on the hold — the hold record
  says what the hold is waiting for.

## 2. Authority gained, narrowed, or left unchanged

- **Gained:** no new authority plane, no new capability. The
  pack is still data; it is loaded by the framework loader,
  evaluated by the framework projection, and enabled by the
  framework controller. What changes is the mode in which an
  enabled pack runs: in enforcing mode the projection's
  existing narrow / require-approval / add-evidence effects
  now take effect on permits, exactly as the framework (PR
  #211) already implemented and tested generically.
- **Narrowed:** in enforcing mode, the EU rules narrow as
  stated in §4: prohibited purposes are refused, unclassified
  and high-risk uses are held for approval, biometric
  identification is held for a second approval ceremony.
  Nothing is narrowed in Shadow mode, which is unchanged.
- **Unchanged:** the kernel's allow logic, `Decision`, permit
  issuance, the loader/verifier, the governed lifecycle
  (promotion from Shadow to enforcing is a second governed
  enable, not a flag flip), the rules file itself (no rule
  added, removed, or re-valued), and every other pack's surface
  (there are no other packs yet). The only framework code
  changed is the reason/evidence recording in
  `RegulationPackProjection._apply_packs` and
  `_resolve_two_person` (§3).

## 3. Canonical state mutations introduced or exposed, and the governed capability boundary

- Enforcing decisions reach the canonical audit only through
  the framework's fixed-schema `record_pack_decision` verb,
  exactly one record per pack per intent, joined by
  `intent_hash`: outcomes `denied`, `require_approval`,
  `allowed_with_evidence`, `allowed_two_person`, plus the
  unchanged Shadow outcomes. Boundary: the projection records,
  and only in the enforcing branch of `_apply_packs` (and in
  `_resolve_two_person` for the two-person allow); the pack
  itself never appends.
- A denied or held kernel permit is burned (consumed) by the
  projection before the deny/hold is returned, so no spendable
  permit survives a refusal or a hold. Boundary: the burn goes
  through `kernel.consume` with the exact intent; the token
  string is never exposed.
- Promotion from Shadow to enforcing is a governed enable
  (approval envelope + one-use permit + `pack_lifecycle`
  record, mode `enforcing`). Boundary: the same
  authorize-then-consume-then-append shape as every lifecycle
  change; there is no ungoverned mode switch anywhere in the
  code.
- No other canonical mutation. No second router, executor,
  ledger, memory system, audit source, or authority plane.
  No private authority material enters the repo — tests sign
  with the test double only.

## 4. Success and adversarial evidence

New tests: `tests/test_eu_pack_enforcing.py`, 29 tests, all
passing. Framework tests gained 1 test
(`test_shadow_record_reason_names_strictest_rule_not_first`).

- Setup: the pack enables in enforcing mode; promotion from
  Shadow to enforcing is a second governed enable (Shadow
  would-deny first, then deny after promotion; two enable
  lifecycle records, modes `shadow` then `enforcing`).
- R10: all nine prohibited purposes refused in the plain
  funnel and in the approval funnel, each with reason
  `regulation_pack_prohibited:R10-<purpose>`, permit `None`,
  permit burned, and a `denied` record with pack ID + version
  + hash and mode `enforcing`.
- R1: an unclassified use is held (`require_approval`,
  reason `R1-unclassified`, permit burned); the same intent
  with a verified envelope is allowed, with classification
  evidence recorded; every enforcing permit records the
  classification evidence.
- R2/R3/R5/R7: a high-risk use is held for human oversight
  (reason `R2-human-oversight`, permit burned); a verified
  envelope satisfies it; when allowed, the record carries
  R1/R3/R5/R7 with `named-approver`, `retention-6-months`,
  and `input-data-relevant` evidence.
- R4: a biometric identification in the plain funnel is held
  with reason naming `R4-two-person-biometric` — the
  strictest approval requirement, not R2, which also fires;
  without a second approval the approval funnel holds with
  the generic two-person reason and burns the permit; with a
  distinct second approval ceremony it is allowed, with an
  `allowed_two_person` record (pack identity, intent hash)
  and exactly one spendable permit surviving; the same
  approval offered twice is denied
  (`regulation_pack_two_person_same_approver`); a
  non-biometric identification does not fire R4.
- R6: transparency notices are recorded on allowed permits
  with the notice wording present in the pack; the France
  video-surveillance and medical-AI rules fire only for `fr:`
  resources, not for `de:` resources.
- R8: exactly one incident clock per incident — 15 days
  general, 10 days death, 2 days widespread-infringement and
  critical-infrastructure — each with the
  market-surveillance authority as recipient; suspend-on-risk
  records its evidence.
- R9: a first use of a high-risk system is held, with the
  FRIA rule and its evidence (`fria-reference`,
  `fria-notify-market-surveillance-authority`) in the hold
  record (the reason names R2: R2 and R9 are the same
  severity, pre-execution, and the tie keeps the earliest
  rule in pack order); a later use does not fire R9.
- R11: a solely-automated decision and a decisive score are
  held for post-decision review with
  human-intervention / express-point-of-view / contest
  evidence; a verified envelope satisfies the review (the
  framework's documented behavior: the envelope is the human
  review the rule requires) while the classification evidence
  is still recorded.
- Shadow regression: in Shadow the same intents are still
  allowed with `shadow_would_deny` /
  `shadow_would_require_approval` /
  `shadow_would_add_evidence` records — and the Shadow
  reason now names the strictest rule (R10 prohibition, R4
  two-person, R1-classification where only evidence fires).
- Required pack: with `EU` required and no pack loaded, an
  enforcing evaluation fails closed
  (`regulation_pack_missing`).
- Export/import: an enforcing pack round-trips and, after
  re-import and a governed enforcing enable, refuses a
  prohibited purpose; import never auto-enables.
- No provider duties, no GPAI: unchanged from the Shadow
  step — the rules file is untouched, and the Shadow step's
  negative-content test still passes on the same file.

Full suite on the branch (local venv,
`PYTHONPATH=tests:. pytest tests/`): **2502 passed, 98
skipped, 1 xfailed, 6 failed**. The 6 failures were
reproduced identically on a clean worktree of main `2b85e84`
(same 6 tests, same command, scoped to the three files), so
they are pre-existing in this environment, not caused by this
change:

- `test_accountability_context.py::test_context_activation_requires_existing_independent_approval_path`
  — asserts a bad decision is `deny`, got `allow`, on clean main too.
- `test_disk_installer.py` (2) and `test_installation_observation.py`
  (3) — root-user environment failures (the observer refuses to run
  as root); this shell runs as root. These are the known
  pre-existing disk-installer env failures.
- The new tests are 29 of the 2502 passed, plus 1 new
  framework test (2473 on the Shadow branch + 30 new = 2502;
  the Dev VM gate on `2b85e84` reported 2,552 tests, so the
  local count differs by runner as before).

## 5. Boundary the evidence does not prove

- **Legal content is Unknown — enforcing does not verify it.**
  Retention (6 months), incident clocks (15/10/2 days),
  notice wording, and the Art. 5 list are the spec's
  index-based survey values, not re-checked against primary
  law (EUR-Lex). They are unchanged by this step, on purpose:
  nothing here is legal advice, and a customer-facing
  enforcing release still needs that re-check. The values a
  re-check must cover, verbatim: 6-month log retention (Art.
  12 / Art. 19 / Art. 26(6)); incident clocks 15 days
  general / 10 days death / 2 days widespread infringement
  or serious irreversible critical-infrastructure disruption
  (Art. 73; Art. 26(5)); the Art. 50 / Art. 26(7) / Art.
  26(8) notice wording; the nine-item Art. 5 prohibited list
  including the 2 Dec 2026 extension; the Annex III high-risk
  dates as moved by the Digital Omnibus (Reg. (EU) 2026/1744).
- **Caller context supply** (framework §5, carried over): a
  `domain` / `risk_class` rule fires only when the caller
  supplies that context. Deployments evaluating EU intents
  must always supply both, using `"unclassified"` when not
  yet classified, and must use the `incident:<severity>`
  resource convention and the `fr:` prefix for French
  deployments. A caller that supplies no context gets only
  the match-all R1-classification observation — visible, not
  silent, but the high-risk rules do not fire.
- **Two-person is two ceremonies, not two humans** (framework
  §5, carried over): the second *human* is enforced by the
  approval ceremony outside Pulpo. The tests prove two
  distinct approval ceremonies (different approval ids and
  nonces, both verified); they cannot prove two different
  people held the keys.
- **Post-decision review satisfied by the envelope** is
  framework behavior, carried over, not re-decided here: a
  verified approval envelope for the exact intent satisfies
  R11's post-decision-review requirement in the approval
  funnel. A deployment that wants a *separate* post-decision
  human review after an approval must build that workflow
  outside the projection; the projection does not add one.
- **France rules are action-scoped, not jurisdiction-scoped**:
  the two France rules fire for their actions on `fr:`
  resources only; a French deployment that does not use the
  `fr:` prefix gets the EU rules but not the France specifics.
  The coverage description names the French specifics either
  way.
- **The hold record carries the holding rules' evidence
  only.** An intent held for R2 does not record the
  add-evidence rules' evidence (R3/R5/R7) on the hold; that
  evidence is recorded when the intent is allowed. A reader
  of the hold record alone sees why it is held, not the full
  evidence the allowed decision will carry.
- The accountability-context failure above was confirmed
  pre-existing on clean main but its exact cause was not
  investigated here; it is out of scope for this change.

## 6. Claim classification

- EU pack enforcing behavior as tested: **Verified** (29 new
  enforcing tests + 1 new framework test + full-suite run on
  the branch, with the 6 pre-existing failures reproduced on
  clean main).
- "The Shadow reason names the strictest firing rule":
  **Verified** (framework test with a custom pack + EU
  Shadow regression tests naming R10, R4, and R1).
- "Hold/deny records carry the evidence their rules
  require": **Verified** (R9 FRIA evidence and R11 review
  evidence on hold records, R1-unclassified evidence on the
  hold record).
- EU legal content (retention, clocks, notice wording, Art. 5
  list, Annex III dates): **Unknown** for engineering
  purposes — see §5. Enforcing does not change that
  classification.
- "No provider duties in the pack": **Verified** by the
  Shadow step's negative-content test on the unchanged rules
  file (§4).

## 7. Legacy behavior source used without copying its control path

The framework's own test fixtures (`tests/test_regulation_packs.py`,
`make_bundle` + `HmacTestVerifier` signing, `governed` /
`governed_approval` kernels) supplied the shape for the
enforcing tests; the EU tests reuse that shape, not its control
path. The Shadow step's fixtures (`tests/test_eu_pack_shadow.py`,
signed EU bundle + governed kernel) supplied the EU fixture
shape; the enforcing tests extend it with an approval-action
kernel variant and a promotion helper. No directive, kernel,
or approval control path was copied. The strictest-reason
helper (`_rule_severity` / `_strictest_rule` /
`_strictest_observation`) is new framework code in
`pulpo/regulation_packs.py`, reviewed against the projection's
existing stricter-wins ordering (deny > approval > evidence),
which it now matches in the reason as well as in the outcome.

## 8. Adversarial transformation review (SOP, 2026-12-08)

Purpose: the EU Regulation Pack v1 rules in Enforcing, same
rules file as Shadow. Exact requested outcome: a deny burns
the permit, two-person needs a second ceremony, prohibited
purposes are refused, unclassified use and missing FRIA hold,
and Shadow stays available without changing outcomes.

- **Flip:** if the pack or its rules were hostile: the loader
  already rejects any effect outside
  `{narrow, require_approval, add_evidence}` and any forbidden
  key, so a hostile rule file cannot widen, allow, or remove a
  safeguard — it is refused at load. In enforcing, a hostile
  rule can only deny or hold more, never allow more; the
  worst case is a denial-of-service on permits, which is
  visible in the audit and reversible by a governed disable.
  The strictest-reason change cannot widen anything: it
  changes only which firing rule's name is written in the
  `reason` field, never the outcome, the rule ids, or the
  evidence.
- **Reverse:** for an enforcing deny to leak a spendable
  permit, the projection would need to return a permit after
  a deny, or skip the burn. The burn happens before every
  deny/hold return in `_apply_packs` and in
  `_resolve_two_person`, and is tested (a `permit_consumed`
  record exists after every deny/hold in the new tests). The
  two-person allow burns the second permit and returns the
  first, so exactly one spendable permit exists — tested by
  consuming the returned permit.
- **Invert:** a pack-denied intent allowed through a bypass
  (calling `kernel.evaluate` directly) is not a success — it
  is an ungoverned alternate path, the same standing
  limitation as the framework and Shadow steps. Deployment
  routing, named here. The enforcing step adds no new bypass:
  the projection is the only route that applies packs.
- **Inside-Out:** can the component enforcing the rule also
  originate it? The pack module writes bundles but holds no
  key and cannot sign for Iron & Ember — signing needs an
  injected signer, and the checked-in bundle is unsigned. The
  strictest-reason helper reads rule data only; it cannot
  create, edit, or re-sign a rule. Promotion to enforcing is
  a governed enable, not a self-promotion by the pack.
- **Darken:** worst credible bounded case: a tampered rules
  file, a caller supplying wrong context, a pack enabled in
  enforcing before the EUR-Lex re-check, a Shadow pack
  mistaken for enforcing. A tampered file fails the hash check
  (tested in Shadow, unchanged); wrong context makes rules
  not fire, which the R1-unclassified test makes visible for
  the common case; enforcing before the re-check is the
  known Unknown in §5 — the values are flagged, not
  silently adopted, and a customer-facing enforcing release
  is blocked on the re-check, not on this merge; a Shadow
  pack mistaken for enforcing is a deployment error, not a
  code property — the mode is recorded in the audit and in
  `pack_summary`, and promotion is a second governed enable.
- **Lighten:** least severe reading: the pack behaves as
  tested; the 6 suite failures are pre-existing environment
  failures, not regressions; Shadow is unchanged in behavior
  except for the reason field now naming the strictest rule.
- **Amplify:** across many packs, retries, and deployments:
  enforcing records are one record per pack per intent,
  bounded by firing packs; a deny burns exactly the permit
  minted for that intent, and a retry mints a fresh permit
  that the pack evaluates again — no permit is ever reused
  across intents. The strictest-reason ordering is a pure
  function over the firing rules; it cannot amplify across
  packs because each pack's record names its own strictest
  rule.
- **Negate:** the smallest clean path without the risky
  capability: Shadow needs no enforcing capability at all,
  and enforcing needs no new capability beyond the
  framework's already-tested narrow/hold/burn. Removing the
  enforcing mode would leave Shadow only, which is the
  previous step — the safe fallback is a governed disable or
  a demotion to Shadow, both already tested paths.
- **Stop/continue:** no stop condition fired. No alternate
  provider route, no credential-bearing state copied or
  exposed, no execution mechanism changed after approval, no
  unverified cleanup. Continue to review.
- **Smallest next proof:** the EUR-Lex re-check of §5 legal
  values, then California as the next pack (a rule file, not
  a new mechanism).
- **Remaining unknowns:** §5 boundaries (legal re-check,
  context supply, two-person ceremony, post-decision-review
  envelope behavior, France prefix convention, hold-record
  evidence scope, accountability test cause).

## 9. Temporal-transfer evidence

No relevant historical checkpoint exists for this enforcing
step as a reusable lesson: the framework change record
(2026-12-08, main `e29aacf` → `1c6d46b`) and the Shadow
change record (2026-12-08, main `1c6d46b` → `2b85e84`) are
the applicable historical designs, not reusable lessons —
their findings were re-proved here with the EU pack's own 29
enforcing tests on this branch at `2b85e84`, and where this
step differs from Shadow (enforcing outcomes, permit burning,
two-person resolution, strictest reason, hold-record
evidence), the difference is stated in §§1–3 and tested.
The EU spec (Proposed) transferred as the rule list; where
the pack's match language could not express a spec rule
directly (unclassified use, incident severity, France
scoping), the caller convention that expresses it is stated
in §5 and in the module docstring, not assumed.

## Files

- `pulpo/regulation_packs.py`: strictest-reason helpers
  (`_rule_severity`, `_strictest_rule`,
  `_strictest_observation`) and their use in the Shadow
  record reason, the enforcing deny/approval record reasons
  and Decision reasons; hold/deny/two-person records now
  carry the evidence their rules require.
- `pulpo/packs/eu_ai_act.py`: module docstring only — the
  Shadow-only paragraph now states enforcing exists (same
  rules, same values, still Unknown). No rule, manifest,
  prohibited list, or notice changed; the reference bundle
  is byte-identical.
- `tests/test_eu_pack_enforcing.py` (new): 29 tests.
- `tests/test_regulation_packs.py`: 1 new framework test
  (Shadow reason names strictest).
- `tests/test_eu_pack_shadow.py`: 1 comment updated (the
  stale "reason names the first firing rule" note).
- This change record.
