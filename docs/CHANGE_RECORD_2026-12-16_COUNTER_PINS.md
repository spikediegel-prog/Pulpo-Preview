# Change record — revocation counter + pinned hot set library (2026-12-16)

1. **Invariant/failure addressed.** Gate reads re-check policy/
   audit-head canonically per verb; no revocation-generation
   counter exists, so revocation without policy change cannot stale
   saved context (workspace #243 gap). Failure addressed: enumerated
   pinned compare path + monotonic generation, without a pin ever
   granting. Eligibility rule: stale use may at worst refuse or
   slow-recheck, never grant — directive status and permit
   spent-state banned by name, admission refuses.
2. **Authority.** Unchanged. Pin speeds comparison only; mismatch/
   UNKNOWN/generation doubt slow-paths to canonical state. Permit
   consume canonical atomic, consults no pin. Jobs get read-only
   view, no pin/shootdown/bump verb. Library unwired from
   kernel/service/CLI/Control Center.
3. **Canonical state mutation.** None introduced or claimed.
   Counter is a library component over caller-owned durable store
   (reference in-memory + SQLite/FULL); canonical ownership/wiring
   is Austin's call, gap stated in every reading. Shootdown:
   barrier-flush → bump → shoot lanes, one act; incomplete reads
   UNKNOWN and refuses new evaluations; in-flight decision-point
   re-check fail-closed, no grandfathering.
4. **Evidence.** `tests/test_pinned_hot_set.py` 19 adversarial
   tests: slot-table hash pinned, banned/unenumerated/reserved
   admission refusal, over-cap refuse-never-truncate, counter
   monotonic/rollback-UNKNOWN/unreadable-UNKNOWN, SQLite store
   persistence + rollback guard, cold UNKNOWN, compare-only,
   shootdown clears lanes, revoke-race decision re-check, missed
   lane stale slow-path, incomplete shootdown UNKNOWN + reconcile,
   barrier exception, no grandfathering, job view no write verb,
   AST no-authority imports. Combined with group-commit +
   paged-store suites: 79 OK on base `48539f6`. Adversarial
   review: Flip — pin granting, banned slots + compare-only;
   Reverse — rollback re-issuing generation, monotonic UNKNOWN;
   Invert — job poisoning pin, no verb; Inside-Out — shootdown
   reported success incomplete, UNKNOWN + refuse evaluations;
   Darken — stale read as hit, generation in every slot;
   Lighten — grandfather in-flight, decision re-check; Amplify —
   slot creep/learned admission, enumerated table hash-pinned;
   Negate — silent lane blocking revoker, lazy ack slow-paths.
5. **Boundary not proven.** Beta (scratch, repeats 5, loadavg
   1.44→1.39 decaying residue stated): pinned mean ≤0.0019 ms at
   1% revocation churn, concurrency 1/8/32, vs canonical median
   0.0175/0.0461/0.0463 ms (today's serialized shape, real audit
   schema). 10% churn concurrency 32 reaches parity with canonical
   mean (1.38 vs 1.34 ms) — stop-rule bound stated: do-not-wire
   if churn approaches 10% at high concurrency. Two discarded
   harness artifacts recorded in results note (missing PK schema;
   per-caller connection starvation). Production churn rate,
   multi-lane need today, canonical counter wiring unproven.
6. **Claim classification.** Verified: semantics/tests at head;
   Beta numbers at stated conditions. Recorded: policy-hash cache
   13.62 → 0.20 ms. Proposed: 16 slots/4 KiB, stop-rule bound.
   Unknown: §5 items; counter canonical ownership (Austin).
7. **Legacy source.** C64 zero page / TI-99 scratchpad enumeration
   discipline; workspace-blocks JobView structural pattern. No
   control path copied.
8. **Temporal transfer.** No relevant historical checkpoint for
   pinned hot set exists; design note is the recorded baseline,
   not a checkpoint replay.
