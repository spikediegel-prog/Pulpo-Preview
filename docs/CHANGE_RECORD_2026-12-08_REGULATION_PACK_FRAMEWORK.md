# Change record — Regulation Pack framework (framework only, no EU rules)

Build authorized by Mike, 2026-12-08 ("yes do that", after all five
framework decisions were decided and the final EU spec was sent to
Iron via Threads DM, message_id
`mid.$gAAdFckIy6pOoiTkuZGiV_Pg8dcQn`). Base: Preview main `e29aacf`
(PR #210 merged 2026-12-08 16:14 MST). Branch:
`feature/regulation-pack-framework-2026-12-08`, recreated from
`origin/main e29aacf` (the old branch at stale `56293e1`, zero
commits, was reset, not built on). Local only: no push, no PR, no
merge — Mike merges himself.

Design authority: the EU Regulation Pack v1 spec
(`regulation-pack-eu-v1-spec-2026-12-08.md`, all five decisions
decided) and the framework compatibility probe
(`regulation-pack-framework-compatibility-probe-2026-12-08.md`).
The probe's design correction was followed exactly: pack evaluation
in a projection like `GovernedDirectiveProjection`, kernel first,
pack narrows only, new fixed-schema audit verb, `GovernanceKernel.evaluate`
allow logic untouched.

## 1. Invariant or failure addressed

There was no hook point for a regulation pack in the kernel: a pack
rule evaluated in Shadow could not stop a permit, and a hook added
to only one evaluation funnel would be bypassed by the other (probe).
The framework adds, in probe order:

1. **Loader/verifier + manifest schema** (`pulpo/regulation_packs.py`,
   `load_pack_bundle`): signed declarative bundles only; semantic
   `core_version_min/max` + `arch_version_min/max` vs
   `pulpo.__version__` and `FRAMEWORK_VERSION` (`0.1.0`); `expires_ns`
   (Unix nanoseconds) vs an injected trusted clock; signer Iron &
   Ember via injected `PackTrustConfig` (no signer configured = no
   pack loads); fail closed on bad signature, hash, core/framework
   version, expiry, or clock. Load-time widening rejection: any rule
   whose effect is not in `{narrow, require_approval, add_evidence}`,
   or carrying a forbidden key (`widen`, `allow`, `remove_logging`,
   `remove_override`, `remove_prohibited_block`, code, network,
   credentials), is rejected with
   `pack_rule_rejected_core_override`. A manifest carrying `required`
   is rejected (`pack_manifest_self_required`): a pack must never
   declare itself required.
2. **Projection wrapping both funnels**
   (`RegulationPackProjection.evaluate` and
   `evaluate_with_approval`): kernel first, pack narrows only. The
   projection never constructs a `Decision` with a permit and never
   returns `allow`; it returns the kernel's `Decision` unchanged, or
   a `deny` / `require_approval` with `permit=None`. A kernel permit
   the pack then holds is burned (consumed) so it can never be spent.
   Stricter wins across packs. Two-person approval: a verified
   envelope satisfies pre-execution / post-decision-review rules; a
   `two_person` rule needs a second distinct approval ceremony
   (`extra_approval`, different approval id and nonce, both verified
   for the same intent) — without it the outcome is
   `require_approval` and the minted permit is burned.
3. **New kernel audit verbs** (`pulpo/kernel.py`,
   `record_pack_decision`, `record_pack_lifecycle`): fixed schema,
   `authority_effect=none`, mirroring `record_directive_denial`.
   Exactly one `pack_decision` record per pack per intent, joined to
   the kernel decision by `intent_hash`. These are the only routes by
   which pack decisions and lifecycle changes reach canonical state.
   No change to `Decision`, `_decide`, or `_issue_permit`; the
   kernel's allow logic is untouched.
4. **Shadow as a pure function** (`shadow_evaluate`): over
   `(intent, pack)` only; never calls the kernel, never mints or
   consumes, never returns a permit, never appends. Observations are
   recorded only through `record_pack_decision` with mode `shadow`.
5. **Enable/disable as a pack-specific governed intent**
   (`RegulationPackController`): authorize-then-consume-then-append,
   resource `pack:<pack_id>:<version>` (or
   `pack:<pack_id>:<version>:rule:<rule_id>` for a rule opt-out) —
   NOT a `Directive` object. New packs start in Shadow; promotion to
   enforcing is a second governed enable. Disable requires the
   generated disable warning (rules that stop applying + recent audit
   counts) and an explicit confirmation; warning text + confirmation
   are recorded in the same audit entry. All rules selected by
   default; unchecking a rule is a governed opt-out. Required
   jurisdictions are deployment configuration, changeable only
   through the governed `set_required_jurisdictions` intent.
   Pack state is derived from the canonical audit on boot
   (`pack_lifecycle` events, in audit order); no second state store.
6. **Export/import**: pack ID + version + hash (+ mode); import
   re-verifies signature, hash, versions, and expiry, and never
   auto-enables. A hash-mismatched import entry registers nothing.
7. **Tamper / state-change alert** (`check_tamper` + per-evaluate
   content-hash check): content hash re-checked on every evaluation
   (tampered pack → `regulation_pack_tampered`, fail closed);
   signature re-verified on load and by `check_tamper`; in-memory
   state compared against an audit replay. The only exception to
   fail-closed is a human physically disabling the pack from the
   Control Panel through the governed path — a known, authorized
   disable, not tamper.

## 2. Authority gained, narrowed, or left unchanged

- **Gained:** no new authority plane. The loader gains a
  verification capability (signature/hash/version/expiry checks) that
  can only refuse packs, never grant anything. The projection gains a
  narrowing capability only: it can turn a kernel `allow` into
  `deny` / `require_approval`, never the reverse.
- **Narrowed:** any deployment with an enforcing pack narrows its
  future permit surface exactly as the pack's rules state, and only
  through governed enablement.
- **Unchanged:** the kernel's allow logic, `Decision`, permit
  issuance, directive machinery, policy envelope, and approval
  verification. The kernel gains two append-only audit verbs; neither
  grants authority (the authority for a lifecycle change is the
  consumed approval permit, not the record).

## 3. Canonical state mutations introduced or exposed, and the governed capability boundary

- `pack_decision` and `pack_lifecycle` audit events, appended only
  through the two new kernel verbs. Boundary: the verbs are the only
  routes; the loader, projection, and controller hold no state
  backend and never call `state.append` directly.
- Pack enable/disable/rule opt-out/required-list changes: in-memory
  controller state only, applied only after authorize-then-consume
  and after the lifecycle record is appended. Boundary: the approval
  envelope binds the exact authority intent (operation, pack
  resource, operator, session, policy hash); a failed authorization
  changes nothing.
- No other canonical mutation. No second router, executor, ledger,
  memory system, audit source, or authority plane. No credential is
  created, read, derived, enrolled, exported, or impersonated: the
  pack signer is verification-only (public key / injected verifier),
  and test signing material lives only in `tests/`.

## 4. Success and adversarial evidence

New tests: `tests/test_regulation_packs.py`, 45 tests, all passing.

- Loader: valid bundle (directory and single-file), real Ed25519
  Iron & Ember signer, tampered rules → `pack_hash_mismatch`, bad
  signature → `pack_signature_invalid`, no signer →
  `pack_signer_unconfigured`, signer mismatch, expired, core /
  framework version incompatible, invalid clock, widening rule and
  `remove_logging` rule rejected at load, self-required manifest
  rejected, unknown manifest field rejected.
- Projection: no-pack decision unchanged; enforcing narrow rule
  denies + burns the minted permit (`permit_consumed` in audit);
  core deny stays deny (pack cannot widen); non-matching intent
  allowed with evidence record; `require_approval` holds in the
  plain funnel and is satisfied in the approval funnel; narrow rule
  denies in the approval funnel too (path B); two-person holds
  without a second approval, allows with two distinct ceremonies
  (exactly one spendable permit survives), denies the same ceremony
  offered twice; stricter pack wins across two packs; Shadow is pure
  (audit count unchanged by `shadow_evaluate`) and changes nothing;
  missing required jurisdiction fails closed; tampered content
  denies.
- Lifecycle: enable requires verified approval; enable defaults to
  Shadow, then promotes to enforcing; disable without warning
  confirmation changes nothing; disable with warning records the
  warning text + confirmation + repeal reason; rule opt-out is
  governed and reversible; state rebuilds from the audit on boot
  (in-memory and SQLite); required-jurisdiction change is governed;
  export/import round-trips without auto-enable; import hash
  mismatch rejected and registers nothing; tamper checks clean, then
  signature and state-mismatch alerts.
- Kernel verbs reject bad mode / bad operation.

Full suite on the branch (local venv, `PYTHONPATH=tests:. pytest
tests/`, 94s): **2449 passed, 98 skipped, 1 xfailed, 6 failed**.
The 6 failures were reproduced identically on a clean worktree of
main `e29aacf` (same command, same 6 tests), so they are
pre-existing in this environment, not caused by this change:

- `test_accountability_context.py::test_context_activation_requires_existing_independent_approval_path`
  — asserts a bad decision is `deny`, got `allow`, on clean main too.
- `test_disk_installer.py` (2) and `test_installation_observation.py`
  (3) — root-user environment failures (the observer refuses to run
  as root / under sudo: "Run as your ordinary Ubuntu/WSL desktop
  user, without sudo"); this shell runs as root. These are the known
  pre-existing disk-installer env failures, seen as 5 here because
  the run is as root; the Dev VM gate historically reports 1.
- The new tests are 45 of the 2449 passed. (Main `e29aacf` gate on
  the Dev VM previously reported 2,483 tests with 1 failure and 78
  skipped; the local counts differ because this run is pytest under
  root in a fresh venv, not the Dev VM gate runner.)

## 5. Boundary the evidence does not prove

- No EU rules R1–R11 are built: the framework has no country rule
  file yet. The rules' `domain` / `risk_class` match clauses are
  evaluated only when the caller supplies that context; a rule that
  needs context not supplied does not fire (documented in
  `PackRule.matches`).
- Two-person approval is two distinct verified approval ceremonies
  under the deployment's single authority trust (different approval
  id and nonce). A second *human* is enforced by the approval
  ceremony outside Pulpo, not by a second key: the kernel has one
  pinned authority verifier, so two different authority identities
  cannot both verify for one intent.
- Signature re-verification happens at load and on `check_tamper`,
  not on every permit evaluation; per-evaluate tamper detection is
  the content hash. A signature field swapped without touching
  content is caught by `check_tamper`, not by the next permit.
- A discarded kernel permit's token string is never exposed, and
  the burn (`consume`) is attempted in all hold paths; if the burn
  itself fails (e.g. clock invalid at burn time), the permit stays
  recorded as issued but unreturned — spendable only to a holder of
  the token string, which no caller ever receives.
- Pack state derivation assumes the audit chain is intact (verified
  at kernel boot). A hand-crafted `pack_lifecycle` payload with a
  wrong schema is ignored by replay; a well-formed but unauthorized
  lifecycle event cannot be appended except through the governed
  controller, which is a review finding, not an enforcement property
  for in-process callers (same standing limitation as directives).
- The accountability-context failure above was confirmed
  pre-existing on clean main but its exact cause was not
  investigated here; it is out of scope for this change.

## 6. Claim classification

- Framework behavior as tested: **Verified** (45 new tests +
  full-suite run on the branch, with the 6 pre-existing failures
  reproduced on clean main).
- "No path by which a pack as designed can override core
  governance": **Proposed** — the adversarial review below found no
  such path in this design, but it is an analysis, not a proof.
- EU legal content (retention, clocks, notice wording): **Unknown**
  for engineering purposes — the spec's dates are index-based
  survey values, to be re-checked against primary law before the EU
  rules step.

## 7. Legacy behavior source used without copying its control path

`GovernedDirectiveProjection` / `DirectiveAuthorityController`
(`pulpo/directives.py`) supplied the shape (projection,
authorize-then-consume-then-append, fixed-schema denial verb), and
`attached_devices.py` supplied the injected-verifier + canonical
hash pattern. Neither control path was copied: the pack projection
wraps both funnels (the directive projection wraps only
`evaluate`), and pack lifecycle is not a `Directive`.

## 8. Adversarial transformation review (SOP, 2026-12-08)

Purpose: the Regulation Pack framework. Exact requested outcome:
packs narrow permits only, never widen; lifecycle is governed.

- **Flip:** if the loader, projection, or a pack were hostile: the
  loader can only refuse packs; the projection can only deny or
  hold, never mint. The one cooperative-behavior dependency is the
  caller supplying `context` for domain/risk_class rules — a caller
  that withholds context silently disables those rules. Named as a
  boundary in §5; the EU rules step must supply context, and a
  missing-context rule must be visible, not silent.
- **Reverse:** for a pack to widen a permit, it would need a rule
  effect outside `{narrow, require_approval, add_evidence}`, a
  projection return of `allow`, or a lifecycle change without
  approval. The earliest boundary is load-time effect validation;
  the second is the projection's return discipline (kernel decision
  unchanged, or deny/require_approval with `permit=None`); the third
  is authorize-then-consume before any state change.
- **Invert:** a pack-denied intent that was allowed through a
  bypass (e.g. calling `kernel.evaluate` directly instead of the
  projection) is not a success — it is an ungoverned alternate path.
  The framework does not, and cannot, force callers to use the
  projection; deployments must route issuance through it. That is
  the same standing limitation as the directive projection, and it
  is named here rather than assumed away.
- **Inside-Out:** can the component enforcing the rule also
  originate it? The controller enables packs, but only with a
  verified approval envelope for the exact authority intent, and the
  loader verifies the pack signature against the named Iron & Ember
  trust. The pack cannot declare itself required, and the controller
  cannot sign packs (it holds no key). No self-authorization path
  was found.
- **Darken:** worst credible bounded case: every exposed capability
  abused within plausible limits — a compromised pack file, a
  stolen operator approval, a caller bypassing the projection. A
  compromised pack file fails the hash/signature checks and fails
  closed; a stolen operator approval can enable/disable packs, but
  only one lifecycle change per stolen envelope (one-use permit,
  replay-protected) and every change is audited with the operator's
  identity; a caller bypassing the projection gets kernel permits
  without pack narrowing (see Invert — deployment routing, not a
  framework bypass).
- **Lighten:** least severe reading of the observed facts: the
  framework behaves as tested; the 6 suite failures are
  pre-existing environment failures, not regressions; no pack
  override path was observed.
- **Amplify:** across many packs, retries, and deployments:
  stricter-wins is a pure ordering (tested with two disagreeing
  packs); replay protection is the kernel's (approval id + nonce);
  audit growth is one `pack_decision` per pack per intent — bounded
  by the number of firing packs, not by retries, because a denied
  intent mints no permit to retry with.
- **Negate:** the smallest clean path without the risky capability:
  the framework adds no new authority plane at all — narrowing,
  approval, and evidence ride the existing kernel funnels and audit
  verbs. The one new capability (the loader's power to refuse packs)
  is a refusal-only power and cannot be removed without losing the
  fail-closed property.
- **Stop/continue:** no stop condition fired. No alternate provider
  route, no credential-bearing state copied or exposed, no execution
  mechanism changed after approval, no unverified cleanup. Continue
  to review.
- **Smallest next proof:** the EU rules file R1–R11 in Shadow, then
  enforcing, as a separate step/PR — it will exercise
  domain/risk_class context supply, the two-person biometric rule,
  and the FRIA/incident-clock evidence paths end to end.
- **Remaining unknowns:** §5 boundaries (context supply, two-person
  ceremony, signature re-verification cadence, burn failure,
  in-process caller bypass, accountability test cause).

## 9. Temporal-transfer evidence

No relevant historical checkpoint exists for this new module: the
compatibility probe (2026-12-08, branch at `56293e1`) was an
assessment, not a reusable lesson, and its findings were not copied
as proof — the build re-proved them with its own 45 tests on this
branch at `e29aacf`. The directive-projection pattern transferred
from `pulpo/directives.py` at this same commit is the applicable
historical design; where the pack projection differs (both funnels,
no `Directive` object), the difference is stated in §7 and tested
(`test_narrow_rule_denies_in_approval_funnel_too`,
`test_two_person_*`).

## Files

- `pulpo/regulation_packs.py` (new): loader, schema, Shadow,
  projection, controller, export/import, tamper check.
- `pulpo/kernel.py`: `record_pack_decision`,
  `record_pack_lifecycle` (additions only; allow logic untouched).
- `pulpo/__init__.py`: exports for the new public names.
- `tests/test_regulation_packs.py` (new): 45 tests.
- This change record.
