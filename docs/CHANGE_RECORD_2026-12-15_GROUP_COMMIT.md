# Change record — opportunistic group commit, bulk appends first (2026-12-15)

1. **Invariant/failure addressed.** Durable append is 98.1% fsync
   (Dec 10 Beta profile, Recorded); serialized callers each pay a
   full fsync. Failure addressed: wasted fsyncs on already-queued
   bulk/evidence appends, without weakening durability or adding
   idle latency.
2. **Authority.** Unchanged. No permit/policy/directive path moves;
   permit consume does not batch (canonical-visible, Austin's
   call). Authority-shaped events refuse at the committer door.
3. **Canonical state mutation.** New governed writer surface:
   `GroupCommitter` appends eligible-class audit records and
   `group_commit_dedupe` rows in one `BEGIN IMMEDIATE` transaction
   (WAL + synchronous=FULL unchanged). Library surface constructed
   explicitly by the state owner; not a service verb or transport.
   Dedupe table is recovery-pin covered (optional-table variant,
   like budget/lease tables).
4. **Evidence.** `tests/test_group_commit.py` 11 tests: idle
   batch=1, concurrent coalescing (17 requests ≤2 commits),
   dedupe retry/mismatch, timeout UNKNOWN + reconcile,
   authority/ineligible pre-enqueue refusal, queue-full refusal,
   barrier never overtaken, chain verifies, subprocess kill
   mid-batch wholly-absent + same-key retry, batch cap/FIFO.
   Broader: persistence+sideband 53 OK; guarded-recovery, audit
   integrity migration, batch recovery, service boundary, unique
   audit scan 61 OK. Adversarial review (AGENTS.md SOP): Flip —
   ack-before-fsync would be a durability lie, pinned absent;
   Reverse — dedupe ledger dropped by restore would double-append,
   pin covers it; Invert — authority event through bulk door,
   refused; Inside-Out — queue-full silent drop, stated refusal;
   Darken — UNKNOWN assumed either way, reconcile-by-key only;
   Lighten — wait window trading idle latency, none; Amplify —
   unbounded queue/batch, capped; Negate — barrier overtaken by
   queued append, flush-first pinned.
5. **Boundary not proven.** Beta (idle class, repeats 3,
   corrected harness 2026-12-16 vs today's serialized shape):
   throughput 2.63× at concurrency 8, 8.30× at 32, coalescing
   ~4.3/18.0 req/fsync; ack p95 beats serialized baseline at
   concurrency ≥2 (41.68 → 12.18 ms at 8, 163.18 → 16.90 ms at
   32), +0.10 ms at concurrency 1 (thread handoff). The first
   run's p95-regression verdict was a harness artifact
   (per-connection baseline, no barrier, p95-only) and is
   superseded. Production queueing frequency, WAL checkpoint
   under sustained load, Beta crash-injection, and consume
   batching (not built) remain unproven.
6. **Claim classification.** Verified: semantics/tests at head;
   Beta throughput/coalescing/p95 at stated conditions.
   Recorded: Dec 10 profile. Proposed: bounds 64/1 MiB, queue
   1024/16 MiB, stop rule <1.2. Unknown: §5 unproven items.
7. **Legacy source.** `_append_many` batch primitive and
   budget/lease optional-table recovery pattern reused; no control
   path copied.
8. **Temporal transfer.** No relevant historical checkpoint for
   group commit exists; the Dec 10 profile is the recorded
   baseline, not a checkpoint replay.
