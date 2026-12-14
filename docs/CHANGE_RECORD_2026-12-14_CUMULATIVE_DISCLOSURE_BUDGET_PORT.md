# Change record — Cumulative disclosure budget port (canonical PR #369 → Preview)

Base: Preview `origin/main` at `aa7f128e` (PR #236 merged).
Branch: `feat/disclosure-budget-2026-12-14`, worktree on the Dev VM.
Authority: Mike approved the port 2026-12-14. **Draft PR; the merge
is Mike's.** Beta was not touched and the bench was not run (this is
a correctness port, not a performance change).

Source: canonical Ironnember/Pulpo1.0 PR #369, "Cumulative
disclosure budget" (kernel build item #1), including its Codex P1
fix addendum (lineage charging; missing-policy fail-closed). This
is a **re-implementation against the Preview kernel, not a
cherry-pick**: Preview's directives/kernel/state have diverged
(presenter binding, policy envelopes, dict authority evidence,
PR #372 denial recording, guarded recovery, service boundary,
conversation directives), so each canonical hunk was re-derived
against the Preview equivalent and the Preview-only integration
points were wired explicitly (§3, §5).

The pinned design (canonical record §8 addenda) is the
specification; this port does not redesign it:

1. **Enforcement at consumption, atomically.** Projection-time
   refusal is an early optimization only. The decisive check is an
   atomic check-and-debit at permit consumption, before any data
   release: the state backend debits the aggregate budget in the
   same transition that spends the permit, and a consumption that
   would cross the budget is refused with the permit unspent.
2. **The release boundary enforces the permitted quantity.** A
   permit for 10 records releases at most 10 (see §5 for the exact
   boundary of this claim in a kernel with no general execution
   gateway).
3. **Budget scope is explicit policy.** The budget's scope (per
   directive, per session, per principal, or a stated combination
   that includes the directive) is defined in the policy itself,
   including whether opening a new session resets the allowance.
   No silent reset.

## 1. Invariant or failure addressed

Failure addressed (established canonically by PR #368, **Verified**
there; the same shape held in Preview at `aa7f128e`): cost binding
was per intent only. `Directive.permits` checked each intent
against `max_cost` individually; neither state backend accumulated
spend — `consume_permit` was never passed a cost. A sequence of
individually in-limit reads could therefore compose into an
aggregate the mandate forbids (canonical walk: 210 reads of 25
against a 5,000 limit, all served). Aggregate disclosure under a
directive mandate was a detection posture, not a prevention
posture.

Invariant: **a mandate's aggregate bound must be enforced at the
same atomic point as the spend it limits**, including across
derivation lineage: acts under different directives of one lineage
must not compose into a total an ancestor's mandate forbids.

## 2. Authority gained, narrowed, or left unchanged

No actor gains authority.

- **Enforcement is narrowed against spenders:** consumption under
  a budgeted directive (or a budgeted ancestor) can now be refused
  for one new reason (the aggregate budget), recorded in the
  canonical audit as `budget_status` on the `permit_rejected`
  record — never a bare silent False. The refusal taxonomy is
  fail-closed throughout: `aggregate_budget_exceeded`,
  `budget_context_missing`, `budget_context_invalid`,
  `budget_policy_missing`, `budget_policy_invalid`,
  `budget_ledger_invalid`, `budget_lineage_unresolvable`.
- **Directive issuers gain a policy term, not a capability:** a
  directive definition may now declare `aggregate_budget`,
  `budget_scope`, and `budget_session_reset`, set only through the
  existing governed activation path, bound into the directive
  hash, and derivation is narrowed accordingly: a child may narrow
  a parent's ceiling but may not drop it, raise it, or reshape its
  scope (`directive_parent_aggregate_budget_broadened`).
- **Unchanged when no budget is configured:** with
  `aggregate_budget` unset (the default), behavior is the
  pre-port behavior exactly — pinned executably (§4), including
  byte-identical directive hashes and audit payloads.

## 3. Canonical state mutations introduced or exposed

All new state lives in the state backends' canonical store. There
is no second ledger and no new module or subpackage
(`pyproject.toml` untouched).

- **Budget policy (new stored fact):** at directive activation,
  each backend records the directive's budget policy (ceiling,
  scope, session-reset) keyed by (directive_id, version) —
  in-memory dict; SQLite `directive_budgets` table. A malformed
  policy refuses activation before any mutation (DirectiveBudget
  validation at Directive construction and again at the storage
  surface). Preview note: authority evidence here is the
  controller's dict, not canonical's typed
  VerifiedAuthorityEvidence; the budget validation runs before
  the lock/transaction either way.
- **Budget ledger (new stored fact):** per-bucket consumed totals
  — in-memory dict; SQLite `budget_spend` table. The ONLY writer
  is `consume_permit`'s transition: the debit lands in the same
  lock (in-memory) / same BEGIN IMMEDIATE transaction (SQLite) as
  the permit spend, and only when the spend lands. No issuance
  path reserves or debits; no path decrements; revocation does
  not refund. In-memory, the spend line keeps its exact one-line
  form (a Preview race test anchors its trace on that line's
  text); the debits land immediately after it inside the same
  locked transition.
- **Parent link per directive (new stored fact):** each backend
  records a directive's parent hash at activation — in-memory
  map; SQLite `directives.parent_directive_hash` column (CREATE +
  ALTER migration; legacy rows keep NULL). This is what lets
  consume walk the lineage and charge budgeted ancestors; the
  permit binding format was not changed to carry it.
- **Binding facts:** `DirectivePermitBinding` gains three nullable
  fields (`budget_principal`, `budget_session_id`, `budget_cost`),
  set by the projection from the evaluated intent when the
  governing directive is budgeted. SQLite stores them in three new
  nullable `permit_directives` columns (ALTER migration; existing
  rows keep NULLs). Binding a budgeted permit against a schema
  without the columns refuses loudly; activating a budgeted
  directive against a schema without the budget tables likewise.
- **Audit payloads:** for budgeted permits only,
  `permit_consumed`/`permit_rejected` payloads gain `budget_scope`,
  `budget_ceiling`, and — when the recorded facts are usable —
  `budget_amount`, `budget_spent_before`, `budget_status`, on a
  successful debit `budget_spent`, and `budget_lineage` when an
  ancestor debit was planned. Budget-less permits' payloads are
  byte-identical to before. The projection's issuance early check
  denies through the existing PR #372 `directive_denial` recording
  path (Preview already routed its other three denial paths
  there), so an early-check refusal is audit-visible exactly once.
- **Schema/migration:** SQLite mutating opens gain
  `directive_budgets` and `budget_spend` via CREATE TABLE IF NOT
  EXISTS plus the ALTER columns above. Read-only opens
  (`migrate_schema=False`) over pre-budget databases report the
  budget surfaces absent and the budget path stays inert — sound,
  because a budgeted directive can only have been activated
  through a mutating (migrating) open. The budget tables are
  deliberately not in the read-only required-table set.
- **Guarded recovery (Preview-only integration):** the recovery
  pin's table allowlist now accepts exactly the pre-budget table
  set or that set plus both budget tables, and the digest covers
  the budget policy and ledger rows when present — a restore that
  dropped or rewrote the ledger breaks the pin. Pins captured
  over pre-budget databases digest byte-identically to before
  (same table set, same order). A partial budget schema (one
  table only) is refused.
- **Service boundary (Preview-only integration):** the service
  port had dropped the budget branches while build item #1 was
  unported. They are restored: `directive_to_dict`/`from_dict`
  carry the budget terms only when a budget is set (budget-less
  dicts keep their pre-budget shape; dropping the terms fails
  closed on the directive-hash check), binding dicts carry the
  budget facts, and a `budget_spent` verb + client read expose
  the advisory figure. No verb accepts authority evidence or
  appends caller-shaped records; that posture is unchanged.
- **Conversation directives (Preview-only integration):** a
  candidate carries no budget proposal, so
  `materialize_narrowed_directive` inherits the parent's aggregate
  terms exactly (narrowing-equal). Without this, materialization
  under a budgeted parent would fail derivation as broadening;
  with it, lineage charging still bounds the total.
- **`revalidate_consumed_permit` is deliberately unchanged:** it
  re-checks the state consume validated, after the debit landed.
  Re-checking the budget there would refuse a valid consumed
  permit against its own debit.

## 4. Exact success and adversarial evidence

New modules, adapted from canonical with no case dropped:
`tests/test_cumulative_disclosure_budget.py` (42 tests) and
`tests/test_cumulative_disclosure_budget_fixes.py` (19 canonical
tests + 3 Preview-integration tests). The behavior contract runs
against BOTH state backends (shared mixin), with backend-specific
tests for concurrency shape and restart durability. Harness
adaptation: Preview kernels pinning an authority trust require
the signed policy envelope, so `make_kernel` passes it. One
existing test was updated for the schema change
(`test_guarded_recovery`: positional INSERT into `directives`
now names its columns; the tamper it exercises is unchanged).

- **Pinned acceptance regression:** two permits issued while both
  fit individually (20 each, ceiling 30); consumed in sequence —
  exactly one release, verified store-side; the refused permit is
  verified unspent in the store, refusal audit-recorded with
  `budget_status = aggregate_budget_exceeded`, and re-presenting
  it refuses again for the same reason. Concurrent forms:
  in-memory threads against the backend lock; SQLite two kernels
  (two connections) over one file. Exactly one wins each time.
- **Quantity case:** a 10-record permit presented with a request
  for 250 releases exactly 10, store-side; debit is the permitted
  quantity. Negative control: an uncapped boundary double
  releases 250, proving the cap is the boundary's governed use of
  the bound quantity (§5).
- **The incident walk:** 210 permits issue first; exactly 200
  served, store total exactly 5,000, last 10 refused at consume,
  audit debit ladder climbs 25, 50, …, 5,000 with no gaps.
- **Scope/reset semantics:** session scope with declared reset
  spends against a fresh bucket per session; directive scope
  without reset refuses a second session against the shared
  bucket. Bucket keys are hashes of canonical JSON
  (separator-injection resistant).
- **Issuance early check:** once 20 of 30 is consumed, the
  projection refuses a further 20 at evaluation
  (`directive_aggregate_budget_exceeded`, no permit minted, denial
  audit-recorded via `directive_denial`) and still allows 10.
- **Fail closed:** missing budget facts
  (`budget_context_missing`), forged negative cost
  (`budget_context_invalid`), corrupted stored policy
  (`budget_policy_invalid`), corrupted ledger total
  (`budget_ledger_invalid`), missing policy row/entry
  (`budget_policy_missing`), unwalkable lineage — parent record
  deleted or parent link cycled (`budget_lineage_unresolvable`),
  zero ceiling, and malformed policies at construction.
- **Lineage:** parent cap 30 / child cap 30 in both consumption
  orders, multiple children sharing the parent cap, ancestor
  scope resolution (per-session parent charges the child's
  session bucket), child's own tighter cap still binds, lineage
  debit survives SQLite restart. Negative control: budget-less
  lineage behaves exactly as pre-port, no `budget_*` keys.
- **Durability:** SQLite debit survives restart; fresh kernel
  sees the spent total and refuses further issuance.
- **Backwards compatibility:** budget-less directive serves
  repeated reads with no accumulation, no budget keys in audit
  payloads, directive hash byte-identical to the pre-budget hash.
- **Preview integration:** service dict round-trip preserves
  budget terms and hash, stripped terms fail closed, budget-less
  dict shape unchanged, binding facts round-trip; conversation
  child inherits parent terms and passes derivation; recovery
  pin captures over the budget schema and a ledger rewrite
  (`UPDATE budget_spend SET spent = 0`) breaks recovery.

Test counts (Dev VM, `~/venv-pulpo`, `-W error`): targeted
budget modules **64/64 OK** (42 + 19 canonical cases, none
dropped, + 3 Preview-integration). Related suites
(directives/kernel/permit/service/conversation/recovery/
differential/signer/migration/governance regressions): 166 ran,
one error in `test_guarded_recovery` from the positional INSERT
noted above; fixed and re-ran that module 12/12 OK. Full suite
(`unittest discover -s tests`): **2,800 ran, failures=2,
skipped=78, expected failures=1** — both failures are
`test_disk_installer` environment fixtures
(`test_real_cli_import_as_non_root`,
`test_iso_mode_extracts_squashfs_from_a_real_iso`), verified
failing identically on a clean `aa7f128e` worktree in this
environment, i.e. pre-existing and unrelated to this port. No
new failures.

## 5. Boundary the evidence does not prove

Canonical boundaries carry over unchanged:

- **Quantity enforcement is bounded by the architecture:** the
  kernel has no general execution/release gateway. What this
  binds: the permitted quantity is the intent's cost inside the
  signed intent hash; consume debits exactly that quantity and
  records it in the chained audit. An executor that releases
  without consuming, or ignores the bound quantity, is off the
  governed path — detectable by reconciliation, not prevented.
- **The ledger is enforcement state, not evidence state:** a
  direct store writer can rewrite `budget_spend` without touching
  the audit; every debit is in the chained audit, so the rewrite
  is detectable by reconstructing the debit ladder, but no budget
  reconciliation verb ships here. (Preview addition: the guarded
  recovery pin does cover the ledger, so a restore-and-rewrite
  against a captured pin is refused — §3.)
- **Debit facts are projection-recorded:** enforcement runs
  against the binding's recorded (principal, session, cost). A
  state-handle caller binding fabricated facts gets enforcement
  against the fabricated record — the binding's existing custody
  posture, not a new one.
- **Scope narrowing, deliberate:** scope must include the
  directive component; pure per-principal/per-session budgets
  spanning directives are not expressible.
- **Sessions are names, not boundaries:** under a session-scoped
  budget, a new session id receives the fresh allowance the
  policy explicitly declares.
- **Versions are new buckets:** a successor directive version
  starts a fresh aggregate; nothing totals across versions, and
  an ancestor's successor version is not an ancestor of existing
  permits.
- **Issuance early check is own-bucket only:** after an
  ancestor's bucket fills through lineage debits, the projection
  may still issue a permit consumption refuses. Designed
  optimization/decider split.
- **Ancestor revocation is not re-checked by the walk:** consume
  re-checks the immediate parent's status as before; the walk
  charges a budgeted ancestor without re-checking its revocation.
  Direction is fail-closed, and governed derivation is one level
  deep.
- **Concurrency evidence is bounded:** in-memory races are
  threads; SQLite races are two kernels in one process over one
  file. Multi-process contention follows BEGIN IMMEDIATE semantics
  and is not separately exercised. Ceilings are Python ints in
  memory and int64 in SQLite; a ceiling beyond int64 fails closed
  at activation rather than truncating.

Preview-specific boundaries:

- **Directive memory snapshot unchanged:** the capability-stripped
  read snapshot (`directive_memory_surface`) does not surface
  budget terms. It is authority-none and informational; canonical
  re-evaluation enforces the budget. A proposal that looks in
  scope against the snapshot can still be refused at issuance or
  consume for aggregate reasons.
- **Sideband/sensors untouched:** no sensor, sideband, pack, or
  Control Center surface was modified. Budget state is not
  surfaced there; that is future work if wanted, not claimed here.

## 6. Claim classification

- The gap at the base commit: **Verified** canonically (PR #368);
  the same per-intent-only shape in Preview at `aa7f128e` is
  **Recorded** from source inspection for this port.
- The pinned design: **Recorded** (canonical change record,
  Austin's direction 2026-11-18/19).
- Kernel behavior asserted by the new tests: **Verified**
  (executable evidence on the Dev VM at the PR head).
- Build item status: implemented in this PR, NOT merged.
  Merging is Mike's decision. Until then, on Preview main,
  `max_cost` remains a per-act bound only.
- Any claim that this prevents the incident class in a deployed
  system: **Proposed** — not made by this PR. §5 bounds what the
  governed path proves.

## 7. Legacy behavior source

Canonical PR #369 is the design and semantics source; this port
re-implements it against Preview rather than cherry-picking,
because the surrounding code diverged. The commerce pilot's
budget (`pulpo/commerce.py`) remains untouched and unimported by
this path, as canonically. State-layer patterns followed are the
repository's own: the `parent_directive_hash` ALTER migration
shape, fail-closed stored-policy handling, and Preview's
read-only-open surface reporting (`_audit_has_signature`
precedent) for the budget schema flags.

## 8. Temporal-transfer evidence

No historical checkpoint replay is manufactured. The transfer
property that matters — directives and deployments predating the
budget keep their identity and behavior — is pinned executably:
budget-less directive hash byte-identical, budget-less
consumption behavior-identical with no budget audit keys,
read-only opens over pre-budget databases inert, and recovery
pins over pre-budget table sets digest-identical. The change
narrows consequential authority only for directives whose issuers
opt into a budget through the governed activation path
(`authority_effect` for all existing directives: none).

Rollback: revert the PR's commits. Budget-less directives and
databases are unaffected either way; a database that recorded
budgeted directives keeps the extra tables/columns (inert under
pre-port code, which ignores them), and permits bound with budget
facts under this code read as ordinary bindings there — so
rollback after budgeted directives have been activated restores
the per-act-only posture and must be treated as an authority
decision, not a neutral revert.
