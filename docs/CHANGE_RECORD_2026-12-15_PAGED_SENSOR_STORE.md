# Change record — Paged sensor store (paging + predictive cache + Hamming + PRML)

Base: Preview `main` at `91f5b6b` (PR #239 merged).
Branch: `feat/paged-sensor-store-2026-12-15`.
Authority: Mike directed the prototype 2026-12-15 evening, chose
"Port it to Preview as a draft PR", and explicitly approved proceeding
through the execution-risk check the first attempt stopped at.
**Draft PR; the merge is Mike's.** Beta was not touched and no bench
was run (bench is Beta-only; this is a mechanism port, not a
performance claim).

Design: `docs/PAGED_SENSOR_STORE.md`.

## 1. Invariant or failure addressed

Sensor observations had no paged, bounded, integrity-checked home:
dispatch observations live in memory and on the sideband, so history
is unbounded-or-gone, a damaged record is indistinguishable from a
clean one, and there is no mechanism — only doctrine — for the
hardware disciplines Mike directed: paging with a bounded resident
set, predictive caching trained by main-traffic locality, Hamming
error correction with redundancy written at seal time, and PRML
reconstruction of a damaged sequence with a stated margin.

Invariant: **telemetry may be paged, predicted, corrected, and
reconstructed, but it never becomes authority or evidence** — sensors
price decisions, the gate makes them, the chain proves them.

## 2. Authority gained, narrowed, or left unchanged

Unchanged. No module imports kernel/permit/policy/state/service code
(AST-enforced by test). Nothing is wired into the kernel, service,
CLI, Control Center, or sideband publish path in this PR; it lands as
a library surface with tests, like `dispatch_sensors` did. Prediction
moves data only; a misprediction costs one counted wasted read.

## 3. Canonical state mutations introduced or exposed

None. The store is a separate, deletable SQLite telemetry database —
not canonical Pulpo state, not a second ledger, not an audit source,
not a memory system. Deleting the file loses sensor history and
nothing else. Telemetry durability is `synchronous=NORMAL` under WAL,
deliberately weaker than canonical evidence at `synchronous=FULL`,
and the two are never conflated: a crash may lose recent
observations, and the reading then goes UNKNOWN, never green.

## 4. Exact success and adversarial evidence

- `tests.test_paged_sensor_store`: **19 tests OK** — seal/fault/
  evict/retention, missing-page UNKNOWN, SQLite paging settings read
  back (page_size 8192, WAL, bounded cache_size, synchronous=NORMAL),
  sequential prefetch hit, misprediction counted, scan does not flush
  hot pages, Hamming single-bit correction accepted only on exact
  page-hash verification (including a bit flipped in a stored row
  through the store), double-bit detection fail-closed, forged-ECC
  fail-closed, PRML drop/duplicate/reorder recovery at wide margin,
  thin-margin and illegal-transition UNKNOWN, never-PASS and
  determinism, dispatch observations through pages to a reading with
  drop/stale/empty UNKNOWN, no-authority AST import check.
- `tests.test_dispatch_sensors`: **14 tests OK**.
- `tests.test_sideband`: **17 tests OK**.
- Combined targeted run: **50 tests OK**. Package imports verified
  (`pulpo.paged_sensor_store`, `pulpo.hamming_secded`,
  `pulpo.prml_reconstruct`, `pulpo.sensor_page_adapter`); modules sit
  in the existing `pulpo` package already listed in
  `[tool.setuptools] packages`, no new subpackage.
- Adversarial review (Flip/Reverse/Invert/Inside-Out/Darken/Lighten/
  Amplify/Negate) is in `docs/PAGED_SENSOR_STORE.md`; the test suite
  carries the Flip/Invert/Negate cases as executable checks.

## 5. Boundary the evidence does not prove

Performance on real hardware, behavior at production chain sizes,
overhead per observation, and prefetch hit rate on real access
patterns are all **Unknown** — the Beta-only measurement plan in the
design doc is the instrument, and it has not run. The Dec 10 Beta
profile bounds the idea honestly: commit/fsync was 98.1% of a durable
append, so a predictive cache caps durable-append gain at ~1.9%; it
earns its keep on read/verify paths. Group commit stays design-first
and out of scope. Not production readiness, not evidence integrity
for canonical state, not a replacement for exact verification.

## 6. Claim classification

- **Proposed:** the design as adopted architecture; wiring and any
  canonical-path application remain separate decisions.
- **Verified:** only what the 50 targeted tests ran, above.
- **Recorded:** Dec 10 Beta numbers; Dec 11 PRML sketch; Dec 12
  Hamming prototype (0 miscorrections in 3,000 fault trials) and
  dispatch-sensor doctrine.
- **Unknown:** performance, scale, real hit rates (see §5).

## 7. Legacy behavior source

The 2026-12-15 prototype (19 tests) ported with package-relative
imports; the adapter now uses the real `dispatch_observations()`
shape and imports the drop-rate calibration from
`pulpo/dispatch_sensors.py`. PRML costs/margin shape from the Dec 11
sketch (missing 4 / duplicate 1 / reorder 2 / corrupt 8 / extra 5,
margin threshold 3) — policy numbers set in the open, not measured
channel constants. No control path was copied from any legacy system.

## 8. Temporal-transfer evidence

No relevant historical checkpoint exists for this surface: paged
telemetry storage, page ECC, and sequence reconstruction are new to
Preview, so there is no earlier Git state to replay the lesson
against. The reusable lessons carried in (correction proposes / hash
disposes; reconstruction never manufactures PASS; eviction is not
amnesia) are stated as invariants and enforced by tests at this
commit rather than claimed as temporally transferred.

## Update — live dispatch wiring (Mike: "#1 and #4 it is")

Mike chose wiring the store to live dispatch observations, then the
Beta measurement run, with PR #240 left unmerged/draft as the
workbench; updates push to the same branch, merge/mark-ready remain
his alone. Concerns found in testing are fixed in this layer.

What changed: `DispatchPageSubscriber` +
`attach_dispatch_subscriber(store, bus)` in
`pulpo/sensor_page_adapter.py` subscribe to the sideband
`audit.dispatch` topic and append each observation into the paged
store, preserving the full published field shape plus source and
timestamp_ns. The callback never raises into the bus; append errors
are counted and force UNKNOWN. Readings price bus published/dropped
(including rate-limit drops) and staleness from the last appended
timestamp; drop/stale/empty still read UNKNOWN. `detach()` stops
ingestion (bus has no unsubscribe; inert callback reclaimed at bus
close). No kernel/service/CLI/Control Center construction wiring:
attaching is an explicit caller act, and the no-authority AST test
still covers every sensor module.

Concern found and fixed in-layer: the store's SQLite connection was
thread-affine while sideband callbacks run on the dispatcher thread
and readings on caller threads. The store now uses one connection
with `check_same_thread=False`, serialized by an RLock across
append/read/scan/settings/manifest/reading/close; a dispatch
reading holds the lock across scan + open page so a seal mid-reading
cannot double-count or drop a page from the window.

Evidence: `tests.test_paged_sensor_store` **26 tests OK** (19 prior
+ 7 live-wiring/recall: prefetch recall/precision/coverage/waste
and transition-table size reported (sequential pattern recall 1.0),
live publish -> pages -> reading with full shape,
blocked-dispatcher flood drop counters forcing UNKNOWN, stale live
UNKNOWN, append-error isolation with publisher/other subscribers
unaffected, detach, real AuditVerificationEngine publishing into
pages with pool/bus shutdown); combined targeted run with
`tests.test_dispatch_sensors` (14) and `tests.test_sideband` (17):
**57 tests OK**. Authority unchanged, canonical mutations none,
claim classification unchanged: design Proposed, tests Verified for
what ran, performance Unknown pending the Beta stage.

## Update — Beta measurement and "Fix all three" (Mike, 2026-12-15 23:32)

Beta run at `7187658` (Public Beta, idle class, repeats 5,
Hamming/PRML n=20; full note + JSON in the goal workspace):
common-calls coverage 0.988 (79/80), precision 0.80, zero
mispredict waste, transition table 5 states / 7 entries;
scan-after-hot 3/3; real dispatch 129 published / 129 appended /
0 errors, RECORDED. Three concerns found; Mike directed fixing
all three in this layer. PR #240 stays draft/unmerged.

1. **PRML OOM at 512 records** (5.0 GB RSS, exit 137; cubic
   trellis). Fix: reachable-states-only settling, last-emitted
   canonicalization, backpointer completions; stated bounds --
   span/observation cap 256 and 250,000-state trellis budget,
   both UNKNOWN. Also closes the huge-seq outlier hole
   (billion-entry positions list). Evidence: 1,200-case fuzz
   equivalence vs the original build, 0 mismatches (re-run
   locally after applying); regression tests pin 512-record
   UNKNOWN bounded, huge-seq UNKNOWN, page-scale semantics.
2. **Sequential recall 0.226 at resident=8** (prediction fine;
   every demanded page became protected forever and prefetch
   admission was bypassed once the set filled). Fix: segmented
   resident set -- protected segment capped at half capacity
   with LRU demotion, protection earned only by a resident
   demand hit, scan/prefetch admission never evicts an unused
   prefetch. Same resident bound; memory bound stated in the
   reading (capacity pages x records_per_page + pinned open
   page). Tests pin sequential recall >= 0.9 at resident=8,
   hot-set coverage unchanged, scan resistance unchanged.
3. **Hamming verify dominated cold fault** (16.03 ms cold vs
   0.017 ms resident; 57.33 ms at 64 KiB pure Python). Fix:
   hash-first page read. Hash-exact -> VERIFIED_CLEAN with
   `ecc_checked=False` / `ecc_status=not_checked_hash_exact`
   stated and counted (`ecc_checks` vs
   `ecc_skipped_hash_exact`); ECC runs only when the hash
   fails, correction proposes and hash disposes as before.
   Semantics pinned by test: corrupt/forged ECC beside a
   hash-exact payload does not impeach the payload and is
   never claimed clean; forged ECC beside damaged payload and
   double-bit damage still fail closed UNKNOWN.

Evidence: `tests.test_paged_sensor_store` **33 tests OK**;
combined with dispatch sensors (14) and sideband (17):
**64 tests OK**. Authority unchanged, canonical mutations
none, no-authority AST test green. Beta re-measurement of the
affected numbers follows in the goal workspace results note
(Verified only for Beta at the stated commit/load class).

## Update -- verb-grammar seeding (Mike, 2026-12-15 23:41)

Mike chose seeding the predictor from the verb grammar: Pulpo's
limited scope makes the verb/state space enumerable, so recall
should not wait for traffic to learn the main road. PR #240 stays
draft/unmerged workbench; merge is Mike's.

Grammar enumerated from Preview code: 21 service verbs
(`pulpo/service.py` KernelService._verbs, callable), 29 audit
events (`pulpo/kernel.py`/`state.py`/`accountability.py`,
audit-only appended), 2 sideband topics (`audit.dispatch`,
`net.hello`) -- 52 topics, 47 seeded transitions with prior
pseudo-count weights. "issue"/"expire" are not Preview verbs and
are pinned absent by test. Sensor modules import none of the
source files; names copied as data.

Mechanism: default-on `seed_grammar=True` (disable = prior
behavior, test-pinned). Mapping stated: demanded page's topic =
its last record's topic; predicted next topic -> earliest sealed
page after it containing that topic, prefetched into probation.
Blending: score = prior pseudo-count + learned demand-transition
count; appends do not train; five contrary learned transitions
outweigh a prior of 4. Off-grammar topics/transitions counted in
the reading with bounded examples, never silently absorbed, and
never forcing UNKNOWN by themselves -- anomaly signal, not a
verdict. Priors move pages only; authority unchanged, canonical
mutations none.

Evidence: `tests.test_paged_sensor_store` **38 tests OK** (33
prior + 5 grammar: cold-start grammar prefetch with sequential
prediction unable to masquerade, seeding disabled, learned
outweighs prior, off-grammar counted, grammar enumerated);
combined with dispatch sensors (14) and sideband (17): **69
tests OK**. Beta cold-start seeded-vs-unseeded measurement
recorded in the goal workspace (Verified only for Beta at the
stated commit/load class; production recall Unknown). No
relevant historical checkpoint exists for grammar seeding;
temporal-transfer boundary as in section 8.
