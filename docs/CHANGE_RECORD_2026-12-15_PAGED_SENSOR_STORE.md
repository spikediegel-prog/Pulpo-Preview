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
