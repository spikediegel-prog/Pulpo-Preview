# Change record — Workspace-pointer blocks (TMS9900 BLWP library)

Base: Preview `main` at `e3f28fd` (PR #240 merged by Mike).
Branch: `feat/workspace-blocks-2026-12-16`.
Authority: Mike directed "Design workspace-pointer blocks", then
"Build workspace blocks library", and explicitly approved proceeding
through the execution-risk check branch creation stopped at.
**Draft PR; the merge is Mike's.** PRs #241/#242 untouched.

Design: `docs/WORKSPACE_BLOCKS.md`.

## 1. Invariant or failure addressed

Governed job context today is reconstructed per verb and inherited
ambiently through serialized service state: nothing structural stops
context smearing between jobs, a saved context resumed after policy
advance/revocation has no stated stale rule, and "which context
decided this" is not one digest. Invariant: **job context is a
fixed-size hashable block, switched by pointer, describing context and
granting nothing** — cache the road, never authority.

## 2. Authority gained, narrowed, or left unchanged

Unchanged. Library surface only, unwired from kernel/service/CLI/CC;
module imports no kernel/permit/policy/state/service code
(AST-enforced). Permit slot is reference-only; canonical atomic
consume, presenter binding, and TTL are untouched. The job receives a
read-only view with no write verbs; allocation/gate writes live on the
trusted caller side. `authority_effect=none`, and the library mutates
no canonical state (in-memory lane/registry only).

## 3. Canonical state mutations introduced or exposed

None. Revocation generation is read from a caller-supplied source;
no counter is invented here. Update 2026-12-16: the counter library
merged in PR #244 (`pulpo/pinned_hot_set.py`) is still library-level
over caller-owned storage, not canonical state, so revocation without
policy change may not stale a block until a canonical counter is
wired. Canonical counter ownership and schema as a canonical surface
are Austin-visible calls.

## 4. Exact success and adversarial evidence

- `tests.test_workspace_blocks`: **20 tests OK** — 16 slots/hash/cap,
  over-cap refusal, frozen block + job view without write verbs,
  gate-write hash chain with sealed slots unchanged, sealed-slot write
  refusal, cursor regression refusal, switch in/out evidence hashes,
  no ambient context/intent mismatch, forged block UNKNOWN, stale
  policy and stale generation refusal (never refreshed), generation
  gap stated in reading, double-resume other-lane and terminal,
  spawn/return exact parent restore, bounds/pack widening refusal,
  depth cap, stale parent on return, crash UNKNOWN until reconciled
  with no-replay note, no-authority AST imports, reading counts.
- Related: `tests.test_execution_context_binding` +
  `tests.test_paged_sensor_store` — combined 66 tests OK.
- Beta (idle, loadavg 0.62, repeats 5, scratch): switch pair
  13,021 ns, spawn+return 68,576 ns, near-cap verify 10,788 ns,
  save/restore+hash baseline 11,595 ns. Cost is hash verification;
  semantic win at noise cost beside a durable verb.

## 5. Boundary the evidence does not prove

Production switch frequency and cost under load: Unknown.
Evidence-per-switch chain cost not built (callback only; Mike's
cadence decision open). Revocation shootdown incomplete until a
canonical generation counter exists. Schema not canonical-hardened;
Austin's read pending. Nothing wired into a caller surface.

## 6. Claim classification

Mechanism and refusals: Verified (tests at this commit). Beta numbers:
Recorded (idle class, stated repeats). Design origin (TMS9900 BLWP):
Recorded. Production benefit: Unknown. Schema/counter: Proposed.

## 7. Legacy behavior source

TMS9900 workspace-pointer/BLWP/RTWP semantics as mechanism source
only; no legacy control path copied. ExecutionContext
canonical-hash discipline reused as pattern, not code path.

## 8. Temporal-transfer evidence

No relevant historical checkpoint exists for workspace blocks in this
tree; the lesson (pointer-swap context, stale-total refusal) is new
here and recorded without manufactured temporal proof.
