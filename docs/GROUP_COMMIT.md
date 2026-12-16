# Opportunistic group commit — bulk/evidence appends

Status: **Proposed implementation** (2026-12-15), draft PR, merge is
Mike's. Design record: goal-workspace
`group-commit-design-2026-12-15.md`.

## Why

Recorded (Dec 10 Beta profile): commit/fsync is **98.1%** of a
durable append (3.28 ms vs 0.063 ms in-transaction); batch=1000
group commit measured **52,488 durable rec/s (~125×)** for bulk.
Callers already queue at the service lock, each paying its own
fsync. `GroupCommitter` (`pulpo/group_commit.py`) makes that queue
visible and shares one fsync across requests **already queued** at
commit time. It never waits: idle = batch of 1, zero added latency.

## Semantics (test-pinned, `tests/test_group_commit.py`)

- **Eligible only:** `evidence.*`, `bulk.*`, `sensor.*`, `ingest.*`
  append events. Authority-shaped events (`decision`, `permit_*`,
  `directive_*`, `policy_*`, …) refuse at the door. Permit consume
  does not join — canonical-visible, Austin's call.
- **No ack before fsync.** WAL + `synchronous=FULL` unchanged.
  Whole-batch ack; per-request sequence/hash after commit.
- **Dedupe keys mandatory**, stored in the same transaction as the
  audit record (`group_commit_dedupe` table, recovery-pin covered).
  Retry returns the original outcome; key reuse with a different
  payload refuses. Timeout/crash = **UNKNOWN**; reconcile by key
  before retry.
- **Total order = commit order**, sequence assigned in-transaction,
  hash chain intact. FIFO; batch cap 64 / 1 MiB; queue cap
  1024 / 16 MiB, full = stated `queue_full` refusal, never a drop.
- **Barriers flush first:** `barrier(fn)` runs after queued appends
  commit. Barriers executed elsewhere must `flush()` first.
- **Validate before enqueue:** shape, eligibility, key format, JSON
  serializability, size. Poison never enters a batch.
- **Failure:** store error = whole batch unacked, committer stops
  accepting appends until recreated after health re-verification.
- **Sensors:** `reading()` — coalescing requests/fsync, batch-size
  mean, ack p50/p95, refusals, barrier flushes; optional sideband
  publish, scalars only. **Stop rule:** sustained coalescing
  <1.2 requests/fsync (≥20 commits) trips `stop_rule_tripped` —
  the reading says don't build/disable; it does not decide.

## Governed-capability boundary

The committer is a canonical writer (`CANONICAL_STATE_MUTATION ==
GOVERNED_CAPABILITY`). It is a library surface constructed
explicitly by the state owner — not a service verb, transport
route, or plugin surface — and its eligible-class refusal keeps
authority events on the kernel path. Wiring it into service/CLI/
Control Center construction is a separate decision.

## Claims

- **Verified:** semantics above at the PR head (11 tests incl.
  crash-kill mid-batch, coalescing commit-count, barrier order).
- **Recorded:** Dec 10 fsync profile; batch=1000 bulk rate.
- **Verified (Beta, idle class, repeats 3, corrected harness
  2026-12-16):** vs today's serialized shape (service lock, each
  append its own fsync), throughput 2.63× at concurrency 8,
  8.30× at 32; coalescing ~4.3 req/fsync at 8, ~18.0 at 32,
  ~1.0 at concurrency 1–2 (correctly does nothing). Ack p95
  beats the serialized baseline wherever queueing exists
  (41.68 → 12.18 ms at 8; 163.18 → 16.90 ms at 32); at
  concurrency 1 p95 is +0.10 ms (thread handoff, stated).
  The first Beta run's p95-regression verdict was a harness
  artifact (per-caller-connection baseline, no barrier, p95-only
  reporting hiding busy-handler starvation) and is superseded;
  its throughput/coalescing numbers stand.
- **Unknown:** production queueing frequency, checkpoint behavior
  under sustained load, crash-injection on Beta.
