# Change record — Cylinder paging + moon clip purge

Base: Preview `main` at `e3f28fd` (PR #240 merged by Mike).
Branch: `feat/cylinder-paging-2026-12-16`.
Authority: Mike directed "Build the cylinder into PR #240", then
explicitly "Go ahead with the cylinder build despite the
execution-risk check" (2026-12-16 01:28 MST); moon clip and
"moon clip the cylinder purge" at his direction the same night.
**Draft PR; the merge is Mike's.** PR #241 untouched.

Design: `docs/PAGED_SENSOR_STORE.md` (cylinder section).

## 1. Invariant or failure addressed

Sealing taxed the append path (~41 ms Beta seal spike) and one
RLock serialized appends against readings. Mike's cylinder model:
paging cards alternating write/read in a revolver cylinder; seal
indexes, flush completes in the dwell -- "it gives time for a
proper flush." Invariant unchanged: telemetry never becomes
authority or evidence; unflushed/failed/refused data reads
UNKNOWN, never green, never silently lost.

## 2. Authority gained, narrowed, or left unchanged

Unchanged. No kernel/permit/policy/state/service imports
(AST-enforced). Library surface only; attaching the subscriber
remains an explicit caller act. Prediction moves data only.

## 3. Canonical state mutations introduced or exposed

None. Separate deletable SQLite telemetry DB, synchronous=NORMAL
under WAL, never conflated with canonical FULL. Moon clip purge
deletes telemetry pages only, whole-clip atomically.

## 4. Exact success and adversarial evidence

- Targeted suite: paged store + dispatch sensors + sideband
  (counts in PR body at the exact commit).
- Cylinder adversarial tests: seal indexes off the append path
  with ECC blocked in the dwell (structural, timing-insensitive);
  full-ring backpressure refuses counted, seq unconsumed, resumes
  contiguous; flush failure UNKNOWN then retry; crash-mid-flush
  reconcile complete page / torn page UNKNOWN; reader-held
  chamber survives scan eviction; concurrent append+reading no
  double-count; moon clip load/eject/purge atomicity, refusal
  cases (open/flushing/reader-held/purged clip), post-purge
  UNKNOWN, clip hash binds members; ECC table encode
  byte-identical to reference construction.
- Beta measurement at the exact commit (results in goal
  workspace, summarized in PR body): append p50/p95/max under
  concurrent readings vs the ~41 ms seal spike; sequential
  recall / common coverage / cold-start vs 1.0 / 0.9875 / 0.714;
  burst backpressure stated, silent loss zero; real dispatch.

## 5. Boundary the evidence does not prove

Production-traffic recall and queueing, flush dwell under
sustained production burst beyond the measured shapes, ECC scrub
cadence for hash-exact pages, and behavior at chamber counts
beyond those measured remain **Unknown**. Parity cost is memory:
total resident bound doubles at the same read capacity, stated
in the reading. Not production readiness, not evidence
integrity for canonical state.

## 6. Claim classification

Mechanism and tests: **Verified** at the exact commit.
Beta numbers: **Recorded** for Beta at the stated commit/load
class. Production behavior: **Unknown**. Cylinder/moon-clip
design: **Proposed** by Mike, built as sketched.

## 7. Legacy behavior source

PR #240 paged sensor store (merged `e3f28fd`) and the cylinder
sketch note; classic-computing mechanisms (revolver cylinder
indexing, double-buffering, raster-gap maintenance) as design
analogy, no legacy control path copied.

## 8. Temporal-transfer evidence

Historical checkpoint is PR #240 at `e3f28fd`: the full prior
targeted suite (69 tests) passes against the cylinder build with
only deliberate semantics updates (filled-store tests wait for
flush dwell; resident bound restated for chambers). No other
historical checkpoint applies.
