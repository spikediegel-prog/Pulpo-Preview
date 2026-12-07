# PSAT two-store crash window — what closed, what remains

**Status: Partial — the anchor-write sub-window is closed (in-process
and on restart, with proof); the kernel-consume / replay-commit
window is bounded and proven fail-closed, not closed.** Code:
`pulpo/psat/store.py` (`recover_anchor`, startup reconciliation),
`pulpo/psat/node.py` (in-process recovery in `execute`); tests:
`tests/test_psat_crash_window.py` (6 tests). PSAT suite 70/70
after this item.

## The window, precisely

`DestinationNode.execute()` performs two spends in two stores,
in order:

1. **Kernel consume** — `GovernanceKernel.consume(token, intent)`
   burns the kernel permit in kernel state (the authority).
2. **Replay spend** — `ReplayStore.spend(permit_id, envelope_id,
   nonce, now)` records the spend in PSAT's SQLite replay store
   + ledger + recovery checkpoint anchor (dedup only).

A crash between 1 and 2 leaves the kernel permit burned with no
replay record and no execution. There is no way to make the two
atomic in this build (see "Why no shared transaction" below),
so the question is what the disagreement can do — and the answer,
proven by test, is: it can waste a permit, it cannot double
execute.

## What was closed: the anchor-write sub-window

`ReplayStore.spend()` itself has two steps: DB commit, then
anchor write. A crash/failure between them used to leave the
store UNPROVEN until an operator re-issued. That sub-window is
now closed, in both places it can surface:

- **In-process** (`node.execute`): `spend()` raises
  `StoreUnprovenError` only after the DB commit landed, so the
  spend is in the DB and only the checkpoint is stale, by
  exactly this spend. `execute` calls `recover_anchor()`; on
  success execution proceeds with the spend durable; on
  failure it refuses `replay_spend_failed` as before.
- **On restart** (`ReplayStore.__init__`): when the anchor
  loads but the store does not verify, the open attempts the
  same recovery before declaring the store UNPROVEN.

`recover_anchor()` rewrites the checkpoint only when the DB is
**exactly one ledger append ahead of the anchor**, with the
ledger chain and the spent / nonce cross-checks holding and the
revoked state identical. The proof: `spend()` advances the
anchor after every commit, so in normal operation the anchor
never lags the DB. The DB can be exactly one append ahead only
if a spend committed and the anchor write then failed or the
process crashed before it. A restore can only move the DB
*behind* the anchor (it loses spends); it can never move it
exactly one append ahead with the chain and cross-checks still
holding. So the condition proves the spend is genuine and the
anchor is merely stale. Anything else — a wipe, corruption, a
missing anchor, the DB behind the anchor, more than one append
ahead — returns False and the store stays UNPROVEN. Tests prove
the recovery cannot bless a consistent restore, a corrupt
ledger, or a missing anchor.

## What remains: kernel-consume → replay-commit

If the process crashes after the kernel consume but before the
replay DB commit lands, the disagreement is real and cannot be
reconciled in-process (there is no process) — and, in this
build, cannot be reconciled on restart either:

- The kernel's spent record is the backstop. A re-delivery of
  the same envelope passes `deliver` (the replay store still
  says unspent) and is refused at `execute` by the kernel
  itself (`kernel_permit` — the token is already spent in
  kernel state). Test
  `test_crash_between_consume_and_spend_is_fail_closed`
  proves the chain: named refusal, no execution evidence, no
  replay record, kernel token burned, re-delivery refused at
  the kernel, replay store still provable. **No double
  execution is possible in this window.** The cost is
  liveness, not safety: one permit is burned with no effect,
  and the operator must issue a fresh permit for a retry.
- A restart reconciliation of the kernel↔replay disagreement
  would need two things that do not exist in this build: (a) a
  **durable permit registry** mapping PSAT `permit_id` to the
  kernel token (the registry is in-memory only, by design G5:
  a destination restart loses every live permit, fail-closed),
  so after a restart there is nothing to reconcile *against*;
  and (b) an **enumerable kernel audit** of consumed permits
  to compare with the replay store. Building (a) changes the
  fail-closed-on-restart property — a destination that
  remembers permits across a restart is a different trust
  posture — and is a design decision for Mike, not a fix to
  make unilaterally in this step. Recorded here; not claimed
  as closed.

## Why no shared transaction

A single transaction spanning both spends would require the
kernel to expose its state connection/transaction to PSAT.
It does not: kernel state is an abstract backend
(`KernelState` protocol) — in-memory in the PSAT fixture,
`SQLiteKernelState` in a durable deployment, a different
file and a different connection owned by the kernel. PSAT
owning a second connection to the kernel's state file would
be PSAT reaching into Preview's canonical kernel state —
a second writer on canonical state, which the repo's
invariants forbid. Restructuring the kernel to offer a
shared transaction is a kernel change, not a transport
change, and is out of scope for this item. Recorded; not
attempted.

## Why this order (kernel first, replay second)

The reverse order would be worse. Spending the replay record
first and crashing before the kernel consume leaves a live
kernel permit that PSAT can never spend (the replay store
refuses it as spent) — the same liveness loss, but with the
disagreement pointing the wrong way: the authority says live,
the dedup says spent, and the operator cannot tell from
either store whether the effect happened. Kernel-first keeps
the authority as the source of truth: any disagreement
resolves fail-closed at the kernel, and the replay store can
only ever refuse *more*, never authorize. The order is
deliberate and stays.

## Change record (repo AGENTS.md)

1. **Invariant / failure addressed:** the two-store crash
   window between kernel consume and replay spend — a crash
   there burned a permit with no execution and no recovery
   path, and the anchor-write sub-case left the store
   UNPROVEN until an operator re-issued.
2. **Authority:** unchanged. Recovery rewrites a checkpoint
   (a freshness/spend-state proof), never a permit: it cannot
   create, extend, or revive authority, and it refuses
   anything but the exactly-one-append-ahead proof.
3. **Canonical state mutations:** the anchor file (PSAT
   replay-store checkpoint) may now be rewritten at open or
   in `execute`, but only under the proven precondition above.
   No kernel state, permit registry, or ledger row is written
   by recovery.
4. **Evidence:** 6 new tests in
   `tests/test_psat_crash_window.py` (crash fail-closed +
   kernel backstop, anchor-failure in-process recovery,
   restart healing, wipe/corrupt/missing-anchor refusals);
   PSAT suite 70/70; full suite unchanged from baseline
   (same 5 pre-existing installer/observation failures).
5. **Boundary the evidence does not prove:** the
   kernel-consume → replay-commit window itself (see
   "What remains"); recovery of a *revoke* whose anchor
   write failed (revoke is not covered by the
   exactly-one-ledger-append check — a failed revoke anchor
   write still leaves the store UNPROVEN until an operator
   re-issues); behavior under a durable kernel state backend
   (`SQLiteKernelState`) is reasoned, not run — the fixture
   kernel is in-memory, so the restart case for a durable
   kernel is covered by argument + the replay-store tests,
   not by an end-to-end durable-kernel run.
6. **Claim classification:** Verified (anchor-write
   sub-window closed, in-process + restart; crash case
   fail-closed with kernel backstop); Recorded (residual
   window + durable-registry decision for Mike).
7. **Legacy behavior source:** none.
8. **Temporal transfer:** no relevant historical checkpoint
   exists for the two-store window (the anchor-recovery
   condition is new); no temporal replay was run.
