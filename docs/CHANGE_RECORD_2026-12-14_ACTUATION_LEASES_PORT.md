# Change record — Actuation leases port (canonical PR #383 → Preview)

Base: Preview `origin/main` at `5ba0f7c` (PR #237, the cumulative
disclosure budget port, merged).
Branch: `feat/actuation-leases-2026-12-14`, worktree on the Dev VM.
Authority: Mike approved the port 2026-12-14. **Draft PR; the merge
is Mike's.** Beta was not touched and the bench was not run (this is
a correctness port, not a performance change).

Source: canonical Ironnember/Pulpo1.0 PR #383, "Canonical Lease
PR1: kernel-bound actuation leases" (merged 2026-11-24, head
`50f2b27`), including its Codex P1 fix (approval binds every lease
claim via `lease_approval_hash`) and P2 fix (store transitions
enforce the sequence floor). This is a **re-implementation against
the Preview kernel, not a cherry-pick**: Preview's kernel/state have
diverged (policy envelopes and head checks, presenter binding with
the default-secret fall-through, trusted-clock posture, cumulative
disclosure budget with lineage charging, guarded recovery,
verification-only signer atomicity), so each canonical hunk was
re-derived against the Preview equivalent and the Preview-only
integration points were wired explicitly (§3, §5).

Canonical PR 1 of 3 scope is preserved exactly: the kernel-bound
lease artifact, issuance, and §4-order verification. PR 2 (offline
state machine, consumption records, reconciliation) and PR 3
(bounded intake, signed boot attestation, domain-safety
composition) are not in this port and not claimed.

## 1. Invariant or failure addressed

The failure (canonical diff check §5.4, **Verified** there): the
Autonomous physical layer's leases were locally mintable
dataclasses — any caller could construct one and an execution
tracker would act on it with no kernel permit ever issued.
Preview at `5ba0f7c` had no actuation lease in the kernel at all
("lease" existed only in commerce/activity surfaces), so the
governed physical-actuation artifact was simply absent: there was
no kernel-minted, presenter-bound, budget- and sequence-bounded
authorization a device layer could verify.

Invariant: **an artifact that authorizes bounded physical
actuation must be mintable only by the kernel, from an evaluated
intent under a live directive, with its full claim set inside the
signed token** — `GOVERNED_PATH + UNGOVERNED_ALTERNATE_PATH !=
GOVERNED_SYSTEM`.

What was built, preserving canonical semantics:

- **`Lease` / `LeaseCommand` / `LeaseDecision`** (kernel.py,
  exported): the lease digest hashes every claim; the token is the
  v3 discipline
  (`digest:nonce:issued:expires:presenter_hash:signature`) with
  the lease digest as its digest, so the HMAC authenticates the
  full claim set (command budget, disconnected window, mandatory
  safe fallback, sequence floor, boot counter, directive/policy/
  deployment/presenter binding).
- **Issuance only by the kernel**: `issue_lease` mirrors
  `evaluate` (policy-head check, policy failure, directive gate
  with `record_directive_denial` evidence, approval gate returning
  `require_approval`); `issue_lease_with_approval` verifies the
  envelope — and, for ceremony actions, the ceremony evidence —
  through `_verify_approval`, extracted from
  `evaluate_with_approval` behind a finisher callback (one
  verification implementation for permits and leases; the only
  deleted kernel lines are that extraction's head/tail). The
  envelope and ceremony evidence must bind the lease approval
  hash of the exact claim set, not the bare intent hash.
  Presenter binding is mandatory and must be registered; TTL is
  clamped by `Policy.permit_ttl_ns` (canonical
  `max_permit_ttl_ns`); the store records the lease + directive
  binding atomically at issuance.
- **Verification in spec §4 order** (`consume_lease_command`):
  (1) token signature + full-claim cross-check; (2) signed expiry
  at the kernel layer before the store, journaling
  `lease_fallback`; (3) presenter proof over token + command hash;
  (4) exact intent binding (action, target, payload digest) +
  signed sequence floor; (5) the store's locked transition on
  both backends (directive status/revocation and window, stored
  expiry, sequence monotonicity, budget check-and-debit).
  Kernel-layer refusals never debit the budget. New audit events
  `lease_issued` / `lease_command_consumed` / `lease_rejected` /
  `lease_fallback` ride the existing signed chain; SQLite gains
  one additive `leases` table.

## 2. Authority gained, narrowed, or left unchanged

- **Gained:** none. No new principal, action, or resource class
  is authorized. A lease can only be minted for an intent the
  existing policy + directive mandate already allow, through the
  existing approval/ceremony verification where those apply, and
  only under a live directive.
- **Narrowed:** the class of artifacts that can authorize
  physical actuation is "a token signed under the kernel secret,
  recorded at issuance, presented by its named device with a valid
  proof, inside its budget, sequence, and validity bounds, under
  a live directive" — never a locally constructed dataclass,
  never a bearer token.
- **Left unchanged:** every permit behavior. The kernel diff
  deletes only the `_verify_approval` extraction lines; the state
  diff deletes only the recovery table-set condition (widened to
  accept the leases table). Lease-less paths — evaluate, consume,
  presenter binding, disclosure budgets, revocation, audit
  verification — are byte-identical in behavior, and the full
  suite is the evidence (§4). Sideband/sensors are untouched.
- **Refused rather than widened:** leases under an
  aggregate-budgeted directive are denied
  (`lease_directive_budget_unsupported`), as canonically. Lease
  commands debit the lease budget and never a directive ceiling;
  issuing anyway would let actuation escape the ceiling silently.
  Preview extends the same refusal to the stored budget lineage
  (§3), because Preview charges budgeted ancestors at permit
  consumption.

## 3. Canonical state mutations introduced or exposed

- New audit events, all through the existing signed chain:
  `lease_issued`, `lease_command_consumed`, `lease_rejected`,
  `lease_fallback`. Issuance under an approval also appends the
  existing `approval_verified`; issuance denials append the
  existing `decision` / `directive_denial` shapes; approval
  denials append `approval_rejected` + `decision` speaking about
  the lease approval hash.
- New store surface on both backends, behind the kernel only:
  `issue_lease` / `consume_lease_command` /
  `lease_directive_budget_failure` on the `KernelState` protocol.
  In-memory: a `_leases` map with counters, mutated only under
  the audit lock, with the Finding 7 signing-availability probe
  before the first mutation. SQLite: one additive `leases` table
  created by the mutating-open DDL; a legacy read-only open
  reports no table, treats every lease as not issued, and
  issuance on such an open raises (the established fail-loud
  posture). No existing table, column, or record shape changes.
- **Disclosure-budget integration (#237):** the decisive budget
  check for permits is the atomic check-and-debit inside
  `consume_permit`, including lineage charging of budgeted
  ancestors. Lease commands do not consume permits and debit only
  the lease's own command budget, so the port guarantees no
  bypass by refusal: `lease_directive_budget_failure` reads the
  *stored* budget policies and walks the recorded lineage to its
  root — a budgeted directive or ancestor, a cycle, or an
  unresolvable link (`budget_lineage_unresolvable`) refuses
  issuance at the kernel gate and is re-checked inside both
  store transitions (issuance and consume), so a budget policy
  appearing after issuance (only an out-of-band writer can do
  that; governed directives are immutable) stops further
  actuation without debiting. The disclosure ledger is never
  debited by lease commands, and permit consumption under a
  budgeted directive debits exactly as before.
- **Recovery pin:** the `leases` table is canonical state, so
  `_recovery_checkpoint` covers it when present — a restore that
  dropped it would restore spent command budget and replay
  protection. Pre-lease table sets (with or without the budget
  tables) remain accepted with digests unchanged from pins
  captured before this port over databases that never gained the
  table.
- **Preview postures carried into the lease path:** policy-head
  re-check at every lease transition (`_require_current_policy_head`,
  the evaluate/consume precedent); trusted-clock sampling —
  a broken clock mints nothing (`lease_clock_invalid`) and
  consume refuses without debiting, stamped with the
  no-trusted-time sentinel; strict lease signature verification
  on every kernel including default-secret ones (leases have no
  legacy shared-state population, so the permit path's
  default-secret fall-through does not apply — a default-secret
  lease is spendable only by its minting kernel instance, and
  cross-kernel actuation requires an explicitly configured
  secret, failing closed otherwise); store issuance ordering
  follows `issue_permit` (replayed token and budget refusal are
  decided before any approval is consumed).
- Governed capability boundary: lease state mutates only through
  `GovernanceKernel.issue_lease*` / `consume_lease_command` (and
  the store transitions they call). The in-process honest scope
  applies unchanged: discipline + evidence inside one process,
  not process-boundary enforcement.

## 4. Exact success and adversarial evidence

`tests/test_canonical_lease.py`: all canonical tests carried over
(none dropped; adapted only for the TTL cap name and Preview's
signed policy envelope at construction), plus Preview-only
budget-interaction and integration tests. **33 tests, OK** on the
Dev VM. Adjacent suites (kernel, authority, ceremony, directives,
presenter binding, disclosure budget + fixes, guarded recovery,
backend differential, verification-only signer, projection
denial, permit lifetime): **194 tests, OK**. Full suite:
**2833 tests ran, failures=2, skipped=78, expected failures=1** — both failures are the known pre-existing `test_disk_installer` fixture failures, verified identical on clean `origin/main` (`5ba0f7c`) in a separate worktree; no new failures. Constitutional mutations: **32/32 killed, survival 1.0**
(five lease mutations added: kernel expiry check, approval-claims
binding, store floor both backends, budget-lineage re-check).

Canonical acceptance mapping (spec §11):

- **Test 1 — forged lease:** locally assembled `Lease`, honestly
  computed digest, fabricated token → `lease_signature_invalid`.
- **Test 2 — replay:** consumed command again, and older sequence
  after newer → `lease_replayed`.
- **Test 4 — expiry:** past signed expiry → `lease_expired` at
  the kernel layer (layer-pinned: no store markers in the
  rejection payload) + `lease_fallback` journaled.
- **Test 6 — command swap:** same-length substituted payload →
  `lease_command_mismatch`.
- **Test 11 — modified signed lease:** inflated `max_commands`
  and extended expiry both fail at the signature step; the
  genuine lease still spends.
- **Test 12 — wrong presenter:** registered device with a proof
  for its own identity → `lease_presenter_mismatch`; named
  presenter without proof → `lease_presenter_proof_required`;
  neither debits — the genuine command spends as command one.
- **Test 13 — positive control:** genuine lease, named presenter,
  exact commands consume through the full budget
  (commands_remaining 2, 1, 0).
- Supporting canonical: issuance gating (inactive directive,
  mandate mismatch, unregistered presenter, missing fallback,
  budgeted directive), TTL clamp, approval-action leases mint
  only via the approval path (bare-intent envelope refused),
  each altered claim under a genuine approval refused, store
  floor both backends via direct store calls, budget exhaustion
  journals fallback, revocation blocks consumption, sequence
  floor, signed-audit coverage, SQLite persistence across reopen,
  SQLite forgery.
- Preview-only: budgeted ancestor refuses issuance on both
  backends (out-of-band child recorded at the state layer);
  budget recorded after issuance stops consumption on both
  backends without debit, and consumption resumes as command one
  when it is removed; lease commands do not debit the disclosure
  ledger while a budgeted permit consume debits exactly its cost;
  ceremony-gated lease requires ceremony evidence bound to the
  lease approval hash (missing → `ceremony_evidence_missing`,
  bare-intent evidence → `ceremony_intent_mismatch`, exact
  evidence issues and spends); recovery pin covers the leases
  table (stale pin refused after a consumption, fresh pin
  recovers and spends); read-only legacy schema issuance raises;
  default-secret lease not spendable by another kernel; invalid
  clock consume fails closed without debit.

## 5. Boundary the evidence does not prove

- No device executed anything. This is the kernel-side binding
  and its reference verifier; on-device verification, offline
  state machine, consumption records, and reconciliation are
  canonical PR 2, and bounded intake / boot attestation /
  domain-safety composition are PR 3. Neither is implemented or
  claimed here.
- Revocation is checked live in the store transition (the
  verifier is the kernel itself). The offline "revocation as last
  reconciled" device posture is neither implemented nor claimed.
- Incident channel: lease refusals are recorded in the signed
  audit only. Near-miss derivation for lease events is not wired
  (Preview's `_AUDIT_NEAR_MISS_EVENTS` does not include
  `lease_rejected`), the same named gap canonical carried
  (#375); closing it is that issue's scope, not this port's.
  Decision-explorer/evidence counters likewise do not group lease
  events yet.
- A holder of the raw state handle can call the store's
  `consume_lease_command` directly with a genuine token and skip
  the presenter gate — the in-process boundary, unchanged and not
  claimed otherwise. The store transition still enforces
  directive status, budget lineage, expiry, floor, monotonicity,
  and budget there.
- Many leases under one budget-less directive are bounded per
  lease, not in aggregate; fleet-wide lease accounting is open
  (canonical PR 2 reconciliation is its natural home). Leases
  under budgeted directives/ancestors are refused outright, so
  no aggregate ceiling is escapable in the meantime.
- The lease validity window may extend past the approving
  envelope's expiry: the approval binds the requested TTL
  (clamped by policy), and that approved TTL is the bound —
  canonical semantics, preserved. Permit expiry clamping to the
  envelope is a permit-path rule, not silently imported.
- Presenter verifiers in tests are same-process HMAC doubles;
  production presenters sign with their own keys and the kernel
  holds verification only. Nothing here proves a device key
  custody story.

## 6. Claim classification

- The §1–§4 mechanics and test outcomes: **Verified** at this
  commit by the executed suites on the Dev VM.
- The Autonomous failure shape: **Verified** canonically
  (2026-11-22 diff check); the absence of a kernel lease in
  Preview at `5ba0f7c`: **Recorded** from source inspection for
  this port.
- Canonical PR 2 / PR 3 contents: **Proposed** (the adopted
  canonical spec), not built here.
- Any claim that this prevents an incident class in a deployed
  system: **Proposed** — not made by this PR. §5 bounds what the
  governed path proves.
- Build status: implemented in this PR, NOT merged. Merging is
  Mike's decision. Until then, Preview main has no kernel
  actuation lease.

## 7. Legacy behavior source

Canonical PR #383 is the design and semantics source; this port
re-implements it against Preview rather than cherry-picking,
because the surrounding code diverged. Autonomous contributed
only the claim shapes canonically (command budget, disconnected
window, mandatory safe fallback, authority binding tuple); no
Autonomous code is imported. Preview patterns followed are the
repository's own: `_require_current_policy_head` transition
checks, trusted-clock sampling with the 0 sentinel, Finding 7
signing probe, `issue_permit` issuance ordering, budget-lineage
walking from the #237 port, read-only-open surface reporting
(`_has_budget_tables` precedent) for `_has_lease_table`, and the
recovery table-set pattern from the budget tables.

## 8. Temporal-transfer evidence

No historical checkpoint replay is manufactured. The transfer
property that matters — deployments and databases predating
leases keep their identity and behavior — is pinned executably:
lease-less permit paths unchanged (full suite), read-only opens
over pre-lease databases report no leases table and issuance
fails loudly, recovery pins over pre-lease table sets are
accepted with unchanged digests, and the new table/events are
additive only. The change narrows consequential authority only
for the new lease artifact (`authority_effect` for every
existing permit/directive: none).

Rollback: revert the PR's commits. Databases that recorded
leases keep the extra table (inert under pre-port code, which
ignores it — but a recovery pin captured with the table present
will not verify under pre-port code, whose table-set allowlist
refuses it; capture a fresh pin after rollback). Rollback after
leases have been issued restores the no-kernel-lease posture and
must be treated as an authority decision, not a neutral revert:
outstanding leases become unverifiable by the rolled-back kernel,
which fails closed for actuation but strands any device layer
depending on them.

## Adversarial transformation review (eight passes)

- **Flip.** A hostile device presenter holds a genuine lease and
  its key: it can execute only the exact bound command, at most
  `max_commands` times, inside the TTL, under a live directive —
  the authorized envelope, nothing wider. A hostile caller without
  the key stops at the proof gate. A hostile state writer can
  insert rows, but a row without a kernel-signed token is
  unspendable through the kernel; a writer who instead inserts a
  budget policy into the lineage stops actuation (fail-closed),
  and a writer who deletes the leases table is caught by the
  recovery pin, which now covers it.
- **Reverse.** Unauthorized actuation needs one of: a forged or
  altered artifact (signature/digest gate, strict even for
  default-secret kernels), a stolen token *and* presenter key
  (bounded by budget, expiry, revocation), a replay (store
  sequence), a payload swap (digest binding), an approval replay
  (shared one-use approval store), or issuance under a
  revoked/inactive/budgeted-lineage directive (gate at issuance,
  re-checked in both store transitions). The earliest unreachable
  point is issuance itself: no governed record, no artifact.
- **Invert.** A command that actuated without a
  `lease_command_consumed` record is a failure by definition
  here; outcome correctness never launders an unrecorded
  transition — the audit is the success criterion, and canonical
  PR 2 reconciliation is designed against exactly these records.
- **Inside-Out.** The kernel mints and verifies, as with permits;
  nothing in the lease path lets a governed agent register a
  presenter, alter policy, or mint outside the evaluate paths.
  The presenter registry is construction-time deployment
  configuration (Item 4B posture). No second router, ledger, or
  authority plane is added: one verification implementation
  (`_verify_approval`), one audit chain, the existing store lock
  and transaction discipline.
- **Darken.** Worst credible bounded case: a compromised
  presenter with a maximum-budget lease repeats the one bound
  command up to its budget inside its TTL. The blast radius is
  the issued envelope — one action, one target, one payload —
  and directive revocation closes it at the next consume.
- **Lighten.** The change is additive: new dataclasses, two
  issuance verbs, one consume verb, three store methods per
  backend, one new table, new audit events, five constitutional
  mutations. The single edit to existing behavior, the
  `_verify_approval` extraction, is verified behavior-identical
  by the full suite in the same run; the only other deleted line
  widens the recovery table-set allowlist.
- **Amplify.** Aggregation is the real risk and is answered in
  §2/§3: aggregate-budgeted directives *and* budgeted ancestors
  refuse leases outright, re-checked atomically at issuance and
  consume, so lease actuation cannot compose past a disclosure
  ceiling the permit path would have charged. Every issuance is
  itself a governed, audited act (approval actions additionally
  consume a one-use envelope binding every claim). Per-lease
  budgets under a budget-less directive remain the stated §5
  boundary.
- **Negate.** The smaller alternative — one permit per command —
  cannot express a disconnection window, a command budget, a
  sequence, or a safe fallback, and would leave no device-side
  artifact to verify offline; it also re-mints a bearer token per
  command. The lease is the smallest artifact that carries the
  physical semantics, and it reuses the permit machinery rather
  than duplicating it.

Decision: continue. Smallest next proof: canonical PR 2's
reconciliation round-trip — device consumption records reconciled
against this PR's `lease_issued` / `lease_command_consumed`
chain, ported the same way when Mike directs it.
