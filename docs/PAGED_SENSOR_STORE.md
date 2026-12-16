# Paged sensor store — paging + predictive cache + sensors + Hamming + PRML

**Date:** 2026-12-15 · **Origin:** Mike — old-school hardware paging and a
predictive cache for Pulpo, sensor design in SQLite, plus PRML and
Hamming. **Status:** ported into Pulpo-Preview as a library surface
(`pulpo/paged_sensor_store.py`, `pulpo/hamming_secded.py`,
`pulpo/prml_reconstruct.py`, `pulpo/sensor_page_adapter.py`) on branch
`feat/paged-sensor-store-2026-12-15` off main `91f5b6b`, draft PR #240 for
Mike to merge, left unmerged as the workbench by his decision.
Live-wiring update (same branch): the store now subscribes to the
sideband `audit.dispatch` topic through `DispatchPageSubscriber`.
Still not wired into kernel/service/CLI/Control Center construction
-- attaching is an explicit caller act. Canonical Pulpo1.0
untouched. No production-readiness claim; Beta measurement is the
separate stage recorded in the change record.

```
python3 -m unittest tests.test_paged_sensor_store -v
```

38 tests.

## The mechanism, hardware first

| Hardware concept | Seat in this prototype |
|---|---|
| Paging / page table | Observations are written into fixed-size logical pages (`records_per_page`). SQLite holds the page table (`pages`: first/last seq, count, state, page hash, ECC) and the observations with their `page_id`. |
| Resident set / page fault / eviction | A bounded set of pages lives in RAM. Touching a non-resident sealed page faults it in from SQLite and verifies it. Eviction drops the RAM copy, never the data. The open append page is pinned. |
| Predictive cache / prefetcher | Stride prediction (repeated delta → next page at that stride), a Markov next-page predictor learned from demand transitions, sequential fallback. Prefetched pages land in probation. |
| Scan-resistant admission | Segmented: probation + protected (protected capped at half the resident set, LRU demotion). Scan/prefetch admissions evict probation only and never an unused prefetch; protection is earned by a resident demand hit, never first touch. A full sequential scan cannot flush the hot set, and a sequential demand stream cannot starve its own prefetcher. |
| Sensors | Cache/paging counters (hits, misses, faults, prefetches issued/useful, mispredictions, evictions) are exposed as a sensor reading. Dispatch-shaped observations flow in through the adapter and a reading comes back out. |
| Hamming SECDED | (72,64) ECC over sealed page payload bytes: 7 Hamming parity bits + overall parity per 8-byte word. Syndrome locates single-bit damage, detects double-bit damage. |
| PRML / Viterbi | Pure-function decoder over a damaged observation sequence (dropped / duplicated / reordered / corrupt), branch-metric costs in plain units, legal-transition grammar, best path + margin over second-best. |

SQLite's own paging is set and read back, not assumed: `page_size=8192`
(set before creation), `journal_mode=WAL` where supported, bounded
`cache_size` (2 MiB default). `settings()` reports the actual pragma
values, including `page_count` and `freelist_count`.

## The rules (invariants and boundaries)

- **Separate, deletable, non-canonical.** This is a telemetry database.
  It is not canonical Pulpo state, not a second ledger, not an audit
  source, not a memory system, and holds no authority. Deleting the
  file loses sensor history and nothing else.
- **Telemetry durability ≠ evidence durability.** The store runs
  `synchronous=NORMAL` under WAL, deliberately weaker than canonical
  evidence at `synchronous=FULL`. A crash may lose recent observations;
  the reading then goes UNKNOWN, never green. The two are never
  conflated.
- **Eviction ≠ amnesia; absence ≠ evidence.** A missing, retained-out,
  or unverifiable page reads UNKNOWN. Retention bounds sealed pages by
  deleting the oldest telemetry pages; what retention removed can never
  later be read as "nothing happened."
- **Prefetch data only; no speculative authority.** A CPU rolls back a
  mispredicted branch; a mispredicted permit cannot be rolled back, so
  prediction here moves pages and nothing else. Misprediction cost is
  one wasted read, counted as a sensor signal.
- **Hash first; correction proposes, the hash disposes.** The page
  hash is exactness, ECC is redundancy for locating damage. A
  hash-exact page reads VERIFIED_CLEAN without paying the
  pure-Python syndrome walk (Beta: ECC verify dominated cold-fault
  cost), with `ecc_checked=False` / `ecc_status=
  not_checked_hash_exact` stated on the result and priced into the
  sensor reading (`ecc_checks` vs `ecc_skipped_hash_exact`) --
  never a silent claim ECC was verified. Corrupt/forged ECC beside
  a hash-exact payload does not impeach the payload and is not
  reported known-good; ECC state stays "not checked" until a scrub
  or a damaged read checks it. Only when the hash fails does ECC
  run: Hamming locates single-bit damage and proposes the fix,
  accepted only if the corrected payload then hashes exactly,
  every corrected bit reported. Double-bit damage, forged ECC
  beside damaged payload, or hash mismatch after correction all
  read UNKNOWN. Nothing is silently repaired.
- **PRML never manufactures PASS and never sits at a gate.** Exact
  verification runs first and is untouched. Reconstruction speaks only
  after exactness has failed: wide margin →
  `RECONSTRUCTED_WITH_BOUNDARIES` at most; thin margin or no legal
  path → UNKNOWN. Never intent matching, never transport repair.
  Bounded work, stated: span/observation cap 256 (a page holds 64)
  and a 250,000-state trellis budget; beyond either, UNKNOWN --
  the Beta run OOM-killed the unbounded build at 512 records
  (5.0 GB RSS), and one huge seq could build a billion-entry list.
  Reachable-states-only settling, last-emitted canonicalization,
  and backpointer completions keep semantics identical (1,200-case
  fuzz equivalence vs the original build, 0 mismatches).
- **Sensors price, the gate decides, the chain proves.** Readings are
  Recorded, never Verified. Drop rate over 5%, stale over 30 s, or an
  empty window read UNKNOWN, in the dispatch-sensor discipline.
- **No authority surface.** No module imports kernel/permit/policy/
  state/service code; a test asserts it by AST inspection.

## Design decisions worth arguing with

- **Page payload** is the canonical JSON lines of the page's records;
  hash and ECC are computed over those bytes at seal time. On fault-in
  the payload is rebuilt from stored rows and verified; if a flipped
  byte broke JSON parsing, the raw stored bytes are reconstructed so
  the syndrome can still locate the damage — the hash still disposes,
  so a wrong reconstruction reads UNKNOWN.
- **PRML costs** (plain units): missing 4, duplicate 1, reorder 2,
  corrupt 8, extra 5; margin threshold 3. Shape from the Dec 11
  sketch (missing > duplicate, corrupt ≫ missing, illegal transitions
  are not priced — they are not legal paths). The numbers are policy,
  set in the open, not measured channel constants.
- **Predictive cache ceiling, stated plainly:** the Dec 10 Beta
  profile measured commit/fsync at 98.1% of a durable append
  (3.28 ms vs 0.063 ms in-transaction), so a predictive cache caps
  durable-append gain at ~1.9% (~1.019×). It earns its keep on
  read/verify paths and cold/large histories. Group commit — the
  write-side version — stays design-first (ack/retry/recovery) and is
  out of scope here except as this documented boundary.
- **Adapter uses the real dispatch shape:** the full published
  `audit.dispatch` field shape from `pulpo/audit_parallel.py`
  (rows/depth/pool/utilization/load/collect_wait_s/digest_s/coord_s/
  batches/ready_batches/rows_remaining/workers, plus source and
  timestamp_ns) is preserved verbatim in the pages; the drop-rate
  calibration is imported from `dispatch_sensors` so the two sensor
  surfaces cannot drift.
- **Live wiring is observation-only and loss-priced.**
  `attach_dispatch_subscriber(store, bus)` subscribes to
  `audit.dispatch`; each observation is one bounded store append on
  the bus dispatcher thread, never a producer thread. The callback
  never raises into the bus: append failures are counted on the
  subscriber and force the reading UNKNOWN. If appends fall behind
  a flood, the bounded bus queue drops oldest and counts them;
  past the 5% drop threshold the reading is UNKNOWN. Telemetry
  loss degrades the reading, never the verify path, and never
  back-pressures it. `detach()` stops ingestion immediately (the
  bus has no unsubscribe; the inert callback is reclaimed at bus
  close). Staleness is measured from the last appended
  observation's timestamp. The store serializes appends/reads
  across threads (one connection, one lock) because callbacks and
  readings live on different threads; a reading holds that lock
  across scan + open page so a seal mid-reading cannot
  double-count or drop a page from the window.
- **Locality trains the predictor (Mike, 2026-12-15).** Main traffic is
  mostly common calls and common data — evaluate / issue / consume /
  append over the same policy, directives, audit head/tail, and permit
  index — so the working set is small and repeats. That is what the
  predictive cache is for: frequency admission (a page earns residency
  by repeated demand hits on the main road, not one scan touch),
  verb-transition prefetch (evaluate predicts issue, issue predicts
  consume), and per-action working sets faulted in as a burst. The
  Because Pulpo's scope is limited — a small enumerable verb/state
  space — the transition table can be near-complete, so the sensor
  reading reports predictor **recall** explicitly (useful
  prefetches / demands that could have been prefetched) alongside
  precision (useful / issued), demand coverage, mispredict waste,
  and transition-table size (states and entries learned) so a
  measurement can state how complete the table is against the
  scope. The boundary is unchanged: cache the road, never cache authority —
  cached copies are epoch-keyed, revocation is a shootdown, and the
  spent-permit check always goes to canonical state atomically. This
  PR implements the page-level mechanism (stride + Markov + frequency
  protection) on telemetry pages; applying the same discipline to
  canonical read paths is a later, separately approved step.


## Verb-grammar seeding (Mike, 2026-12-15 23:41)

Mike's principle: Pulpo's scope is limited -- govern and report --
so the verb/state space is small and enumerable, and recall can be
improved by seeding the predictor from the grammar instead of
learning cold. Enumerated from Preview code, not invented:

- **21 service verbs** (`KernelService._verbs`, `pulpo/service.py`):
  evaluate, evaluate_with_approval, consume, lock_target,
  get_locked_target, resolve_locked_target, evaluate_locked_target,
  projection_evaluate, activate_directive, revoke_directive,
  bind_permit_to_directive, record_target_completion,
  record_domain_outcome_memory, directive_status,
  directive_hash_status, budget_spent, audit, verify_audit,
  verify_audit_report, state_source_id, policy_hash. Callable.
- **29 audit events** appended to canonical audit
  (`pulpo/kernel.py`, `pulpo/state.py`, `pulpo/accountability.py`):
  decision, permit_consumed, permit_rejected,
  permit_consumption_rejected, permit_bound_to_directive,
  approval_rejected, directive_activated, directive_revoked,
  directive_denial, target_locked, target_resolution,
  target_completed, evidence_created, retention_evaluated,
  deletion_rejected, deletion_executed, lease_command_consumed,
  lease_rejected, lease_fallback, pack_decision, pack_lifecycle,
  accountability_context_activated/_observation/_revoked, and the
  five policy_veto_* events. Audit-only: appended, not callable.
  "issue" and "expire" are **not** Preview verbs -- evaluate
  returns a Decision carrying a permit; expiry surfaces as
  permit_rejected. A test pins their absence.
- **2 sideband topics** actually published: `audit.dispatch`
  (`pulpo/audit_parallel.py`), `net.hello`
  (`pulpo/sideband_net.py` HELLO_TOPIC).

52 grammar topics, 47 seeded transitions. The sensor modules
import none of those files (no-authority AST test); the names are
copied as data, like a page table copied from ROM.

**Mapping, stated honestly:** the store keys page prediction by
page_id; the grammar keys by topic. A demanded page's topic is its
last record's topic; the predicted next topic maps to the earliest
sealed page after the demanded page containing that topic,
prefetched into probation (one bounded prefetch, counted). The
existing stride/Markov page predictor is unchanged and runs
alongside.

**Seeding/blending:** default-on (`seed_grammar=True`, caller can
disable -- disabled is exactly prior behavior, test-pinned).
Prior weights are pseudo-counts (main road 4, side roads 1-3).
Score = prior + learned demand-transition count (1 per observed
demand transition; appends do not train, so filling the store
does not contaminate cold-start measurement). No decay term:
priors wash out naturally -- five contrary learned transitions
outweigh a prior of 4 (test-pinned). Priors move pages only;
cache the road, never cache authority.

**Off-grammar visibility:** an appended topic outside the 52, or
a known-topic transition the grammar does not contain, increments
`off_grammar_transitions` with bounded examples (8) in the sensor
reading -- counted, never silently absorbed. It is an anomaly
signal, not a verdict: it does not force UNKNOWN by itself, and
the reading's RECORDED/UNKNOWN discipline is unchanged. Because
the normal shape is enumerable, deviation is loud.

## Claim classification

- **Proposed:** the whole design. Nothing here is adopted Pulpo
  architecture until Mike says so.
- **Verified:** only what the 38 tests ran — seal/fault/evict/
  retention, missing-page UNKNOWN, prefetch hit and mispredict
  counting, scan resistance, Hamming single-bit correct-and-hash-verify
  (including through the store), double-bit detection, forged-ECC
  fail-closed, PRML drop/duplicate/reorder recovery at wide margin,
  thin-margin and illegal-transition UNKNOWN, determinism, the
  no-authority import check, and dispatch observations flowing through
  pages to a reading with drop/stale/empty UNKNOWN, live
  publish -> pages -> reading with the full field shape preserved,
  bus drop counters forcing UNKNOWN under a blocked-dispatcher
  flood, stale live reading UNKNOWN, subscriber append-error
  isolation (publisher and other subscribers unaffected, reading
  UNKNOWN), detach stopping ingestion, and a real
  AuditVerificationEngine publishing dispatch observations into
  the pages (pool and bus shut down in the test).
- **Recorded:** the Dec 10 Beta numbers and Dec 11/12 sketch findings
  quoted above.
- **Unknown:** performance on real hardware, behavior at production
  chain sizes, overhead per observation, prefetch hit rate on real
  access patterns. That is what the Beta plan below is for.

## What this does not prove

Not production readiness, not a throughput claim, not evidence
integrity for canonical state, not a replacement for exact
verification, and not a durability story. The ECC protects telemetry
pages against bit damage; it does not make telemetry into evidence,
and a corrected page is reported as corrected, forever distinguishable
from a clean one.

## Beta-only measurement plan (not run here)

Bench rule: Beta only, averages with run-to-run variance, matched load
classes (idle vs model-active) or the exchange reads UNKNOWN — the
dispatch-sensor variance rule applies: a gain inside variance is a
stop, not a swing.

1. Cold vs warm page fault latency at page sizes 4K/8K/16K and
   `records_per_page` 16/64/256.
2. Prefetch hit rate and misprediction rate on recorded access
   patterns (sequential verify scan, dispatch-reading window, random
   page reads), predictor on vs off.
3. Overhead per observation appended (seal cost amortized: hash + ECC
   per page) vs the current sideband-only path.
4. Resident-set sizing: hit rate vs `resident_pages`, scan-resistance
   check with a hot set plus full scans.
5. Retention/space: bytes per observation, freelist behavior under
   retention churn.
6. Sensor overhead: counters on vs off, same load class, variance
   stated.

## Adversarial transformation review (prototype scale)

- **Flip:** flip a payload bit → syndrome locates it, hash disposes;
  flip two → detected, UNKNOWN. Flip an ECC byte → forged-ECC test,
  UNKNOWN.
- **Reverse:** read pages in reverse / replay old pages — manifest
  seq ranges make staleness visible; readings carry stale checks.
- **Invert:** treat absence as health — missing/retained-out/empty all
  read UNKNOWN by construction and test.
- **Inside-Out:** use the telemetry store as evidence — boundary is
  structural: separate file, weaker durability, no authority imports,
  corrected pages labelled corrected.
- **Darken:** drop observations silently — drop-rate counter forces
  UNKNOWN past 5%; page-verify failures surface in the reading.
- **Lighten:** skip verification for speed — fault-in always verifies
  the exact page hash; ECC runs whenever the hash fails, and a
  hash-exact skip is stated (`ecc_checked=False`) and counted, not
  hidden. There is no unverified read path for sealed pages.
- **Amplify:** flood appends / scans to flush the cache or grow
  without bound — resident set and retention are both bounded;
  scan-resistant admission protects hot pages.
- **Negate:** predictor as authority — prediction moves data only;
  misprediction is a counted wasted read, never an act.

## Beta measurement and the three fixes (2026-12-15 night)

Beta run at `7187658` (idle class): common-calls coverage 0.988,
transition table 5 states / 7 entries, scan-after-hot 3/3,
real dispatch 129/129 RECORDED -- and three concerns, fixed in
this layer at Mike's direction ("Fix all three"):

1. **PRML OOM at 512 records** -> bounded decoder above.
2. **Sequential recall 0.226 at resident=8** -- every demanded
   page became protected forever, prefetch admission bypassed
   once the set filled. -> segmented protection (cap half,
   demotion), protection only on resident hit, unused prefetches
   never evicted by scan/prefetch admission. Same resident bound;
   memory bound stated in the reading (capacity pages x
   records_per_page records + pinned open page).
3. **Hamming verify dominated cold fault** (16.03 ms cold vs
   0.017 resident; 57 ms at 64 KiB) -> hash-first fast path above.

Before/after Beta numbers are recorded in the goal workspace
results notes; performance claims are Verified only for Beta at
the stated commit and load class.

## Port status and next steps (separate approvals)

This document is the port plus the live-wiring update: library
modules + tests + change record
(`docs/CHANGE_RECORD_2026-12-15_PAGED_SENSOR_STORE.md`), draft
PR #240 left unmerged as the workbench by Mike's decision, merge
is Mike's. Attaching the subscriber is an explicit caller act;
default-on wiring into service/Control Center construction, and
any application of paging/prefetch discipline to canonical read
paths, remain separately approved steps. Canonical Pulpo1.0 is
untouched by any of this.

## Cylinder model + moon clip (2026-12-16)

Mike's picture: paging cards in a revolver cylinder, alternating
write, read, write, read -- "it gives time for a proper flush."
Built as sketched (`cylinder-model-sketch-2026-12-16` in the goal
workspace):

- **Chambers.** Read chambers keep the resident capacity the
  predictor was measured at; write chambers match them, alternating
  in the ring. Strict parity at the same total bound would halve
  read chambers and tax recall, so the parity cost is memory --
  total bound (chambers x records_per_page) is stated in the
  reading, not hidden.
- **Seal = index.** The append that fills a page publishes its
  chamber FLUSHING and indexes the writer to the next write
  chamber in one generation swap. Hash, Hamming ECC, manifest
  update, and WAL checkpoint run in the flush dwell on a
  maintenance thread. Chamber states are explicit in the reading:
  open / flushing / ready / prefetched / evictable / failed.
  A flushing chamber serves its immutable snapshot stated
  FLUSH_PENDING -- never claimed verified. Flush failure and
  crash-mid-flush read UNKNOWN; a complete flushing page found on
  reopen is reconciled, a torn one is not sealed over its gap.
- **Readers pin generations.** A reading captures its window
  atomically and reads immutable snapshots; appends never wait on
  a reading beyond brief SQL/generation locks. A chamber empties
  only after flush completes and no reader epoch holds it.
- **Backpressure.** If the writer comes all the way around and
  every write chamber is still flushing, appends refuse with
  `CylinderBackpressureError`, counted, seq unconsumed, reading
  UNKNOWN. An unflushed chamber is never overwritten.
- **ECC encode fast path.** Hamming parity is linear; encode is
  table-driven from the reference construction (byte-identical,
  test-pinned). The bit-by-bit walk taxed append throughput
  through GIL contention even from the dwell thread.
- **Moon clip + moon clip purge.** Mike: "all we need is
  something called moon clip to finish the analogy" -- then
  "Moon clip the cylinder purge!" A moon clip binds member pages
  under a clip hash over member page hashes for atomic group
  load (prefetch/recovery) and eject. `purge_clip` ejects the
  whole clip in one transaction, never page-by-page partial;
  it refuses whole-clip (counted, deferred in the reading) if a
  member is the open/write chamber, flushing, or reader-held;
  purging a purged/missing clip reads UNKNOWN, not success; the
  purged range thereafter reads UNKNOWN/retained-out, never as
  nothing happened. Purges are counted with clip hash and member
  ids in the reading (`last_moon_clip_purge`).

Invariants unchanged: observation-only, separate deletable
telemetry DB, no authority imports, correction proposes/hash
disposes, eviction is not amnesia, drop/stale/empty UNKNOWN.
