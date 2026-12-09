# Change record — Verify-path learning loop (auto-select workers/batch from observed timings)

Build authorized by Mike, 2026-12-09 ("yes lets do that next", after the
2-vs-4 worker bench numbers landed). Base: Preview main `901695d`.
Branch: `feature/verify-learning-loop-2026-12-09`. Local only until the
draft PR — Mike merges himself. A 2-vs-4 worker comparison bench was
running on Beta in another chat during this build; Beta was not used
and not touched. The bench numbers landed mid-build and were folded
into the design before the PR (§4, §5).

Design authority: `pulpo/performance_tuning.py` as it stood on
`901695d` — `AuditPerformanceTuner` (auto-selects workers / batch
size / parallel threshold by workload size from calibrated profiles;
bounded: workers ≤ cpu_count, batch sizes from a fixed allowed set,
profiles machine-fingerprinted, `authority_effect` none; calibration
opt-in, never automatic in a governance decision),
`AdaptiveAuditVerificationEngine` (reuses warm engines per workload
size), and `AuditPerformanceTuner.from_benchmark_document` (rebuilds
a tuner from a `pulpo.memory-scaling-benchmark.v2` document). The
Beta bench runs Nov 30 / Dec 3 / Dec 8 (synthetic + LLM-shaped hash
and records benches, same build `dac5522`) and the 2-vs-4 worker
comparison Dec 9 (bench-2026-12-08c) are the empirical basis for
the re-selection rule and its noise floor (§4, §5).

## 1. Invariant or failure addressed

Profiles were static after calibration. Nothing fed real verify
timings back in: a machine whose best worker count for 100k records
is 4 (measured on Beta) kept whatever the one-time calibration
picked, and a machine whose 10k answer is a tie kept paying for a
configuration that is no faster. This step closes that gap with a
learning loop inside the existing module shape: the adaptive engine
records each verify call that does digest work as one observation
in a bounded in-memory ring, and between calls re-selects the
(workers, batch) for a size bucket from the medians of its
observations — only when a challenger beats the current
configuration's median throughput by more than the existing 5%
min-improvement rule. So the loop has something to compare against,
it explores: once a bucket has enough observations of its current
configuration, every 8th call tries one adjacent candidate (one
worker step or one batch step, inside the tuner bounds).

## 2. Authority gained, narrowed, or left unchanged

- **Gained:** nothing. No new authority plane, no new capability,
  no new governed transition. Learning adjusts compute settings
  (workers, batch size) only, between calls, never during a
  governance decision, and never changes a verify result.
- **Narrowed:** nothing.
- **Unchanged:** the kernel, policy, permits, evidence acceptance,
  replay semantics, reconciliation, the verification semantics
  themselves (`verify_rows` still checks every stored hash and
  every chain link on every pass; tampered rows still fail), the
  tuner's calibrated profiles (never mutated — learned choices live
  only in the engine instance as overrides), parallel_threshold,
  the machine-fingerprint rule, and `authority_effect: none`.

## 3. Canonical state mutations introduced or exposed, and the governed capability boundary

- None. The observation ring is in-memory telemetry on one engine
  instance (cap 512 observations, stated in code), not canonical
  state, not a ledger, not a second memory system, not an audit
  source. It is never written to disk automatically and never
  enters any evidence bundle. Export is an explicit opt-in method
  call producing a benchmark document; nothing exports by itself.
- No interface in this change can append, replace, reserve,
  revoke, lock, reconcile, or otherwise alter canonical Pulpo
  state. `record_observation` is a compute-settings input only;
  a poisoned observation can at worst pick a slower compute
  configuration — inputs are bounded at the boundary (workers
  must fit the tuner, batch sizes must come from its allowed set,
  elapsed must be positive and finite) and medians over at least
  3 samples bound single-sample poisoning.
- No second router, executor, ledger, memory system, audit source,
  or authority plane.

## 4. Success and adversarial evidence

New tests: `tests/test_verify_learning_loop.py`, 13 tests, all
passing. Each was written first and failed pre-fix
(`AttributeError` — the API did not exist), then passed post-fix.

- No observations → behavior is exactly the static profile
  selection; a single observation never re-selects; failed
  verifications record nothing.
- Observations are recorded for calls that do digest work and not
  for pure cache-hit calls (same rows twice: 1 observation, not
  2); new rows record again. The ring is capped (12 observations
  into a cap-8 ring retain exactly 8).
- Re-selection switches to a faster observed configuration (100k
  rec/s → 200k rec/s switches to workers=2); a challenger only
  ~4% faster does not switch, ~6% faster does (the 5% rule);
  a single slow outlier in the challenger does not fool the
  median (median 0.09 s vs mean 0.23 s — the switch still
  happens, proving the median, not the mean, is used).
- Bounds: workers above cpu_count, batch sizes outside the
  allowed set, non-positive elapsed, and non-positive record
  counts are all rejected; a learned override never exceeds
  cpu_count and never changes parallel_threshold.
- Export round-trips: observations export as a
  `pulpo.memory-scaling-benchmark.v2` document, and
  `from_benchmark_document` rebuilds a tuner selecting the
  learned configuration; export with no observations raises.
- Exploration tries an adjacent configuration (workers=2 observed
  on a workers=1 profile within 12 calls) and verification stays
  correct throughout.
- Tampered rows still fail after learning has switched the
  configuration; valid rows still pass.

Beta 2-vs-4 evidence folded in (bench-2026-12-08c, same build
`dac5522`, median of 7, all verifications True), pinned as a test
(`test_bench_2026_12_08c_two_vs_four_workers`, using the bench's
own median times as fixtures): 100k synthetic verify — serial
0.9518 s, 2 workers 0.8359 s, 4 workers 0.6685 s — the loop picks
4 workers; 10k cached — serial 0.0785 s, 2 workers 0.0810 s,
4 workers 0.0819 s — a tie within noise, slower than serial, so
the loop stays put. The same numbers are what make the 5% rule
the noise floor: the cached-10k tie sits at 0.97–0.99x (below
5%, correctly refused), the 10k uncached gap at ~9–15% (above
5%, a real but small switch), the 100k gap at ~20–30%.
Re-selection compares medians collected by one engine instance in
one window, so a whole-box shift (the same run measured 6–12%
faster than the prior run on a quieter box) lifts every
configuration's median together and cancels in the ratio.

Full suite on the branch (this shell,
`python3 -W error -m unittest discover -s tests`): **2613 tests, 2344
passed, 2 failures, 6 errors, 260 skipped, 1 xfailed**. The 2
failures + 6 errors are identical to clean main `901695d` on the same
ground (2600 tests: same 2 failures + 6 errors) — the known
pre-existing environment failures (disk-installer / installation
observation as root, missing `cryptography` in this shell, one
regulation-packs Ed25519 signer-load error). One clean-main run
showed a 7th error,
`test_disk_service_recovery.test_saved_state_survives_two_fresh_processes_with_exact_audit_prefix`,
but only because that worktree sat on `/tmp` (tmpfs) — the test
requires a disk-backed fixture directory, and it passes on clean
main on real disk (verified: same test, clean main, btrfs worktree,
OK). The branch adds exactly the 13 new tests, all passing.

## 5. Boundary the evidence does not prove

- **The 2-vs-4 numbers are calibration/validation data, still to
  land as a profile.** The loop's re-selection rule is validated
  against the bench numbers as fixtures, but no tuner profile has
  been rebuilt from them yet — that is a separate offline step
  (`export_benchmark_document` → `from_benchmark_document`),
  and the numbers themselves are for `dac5522`, not current main
  `901695d`.
- **Cache size is not learned.** The bench shows the digest cache
  matters more than workers at 10k and hurts at 100k (cached
  slower than uncached), so cache size stays a construction-time
  setting and observations are blended production behavior, not a
  clean cached/uncached split. A future loop could learn cache
  size; this change does not.
- **The #192 verify cost cannot be removed by any worker count.**
  The per-row shape validation runs in the coordinator pass
  before any dispatch, so it is serial work (Amdahl serial
  fraction ~0.6–0.8 measured); workers only shrink the
  parallelizable hashing portion. The loop picks the best worker
  count; it never claims to remove that cost.
- **Exploration costs one call in eight.** At most one call in
  `explore_every` (default 8) runs a possibly slower adjacent
  configuration — on the measured 2-vs-4 gap (~25% at 100k) that
  is roughly 3% average overhead at the default cadence.
- **The cache-growth guard is exact only for single-threaded
  use.** Under concurrent use a racing call may grow the cache
  between the two reads, causing an observation to be recorded
  for a call that was itself a cache hit. That only adds a fast
  sample, and medians over at least 3 samples bound its effect.
- **Learning is per engine instance and does not persist.**
  Closing the engine drops the learned overrides; a new engine
  starts again from the calibrated profiles. Nothing here proves
  learned state transfers across processes or machines — by
  design it does not.
- **Observation inputs are trusted local inputs.** `record_observation`
  is an opt-in local method, not a network surface; a caller
  feeding it fabricated timings can steer the configuration
  choice (bounded: compute settings only, inside tuner bounds).
  No remote or untrusted party can feed it through this change.

## 6. Claim classification

- Learning-loop behavior as tested (13 new tests + full-suite
  run on the branch, with the pre-existing failures reproduced
  on clean main): **Verified**.
- "The 5% rule is the right noise floor": **Verified** against
  the Beta bench numbers as fixtures (§4) — the cached-10k tie
  sits below it, the 10k uncached gap above it, the 100k gap
  well above it.
- "The loop learns the best worker count on a live machine":
  **Proposed** — the mechanism is tested with injected and
  observed timings, but no live-machine learning run has happened
  yet; the 2-vs-4 bench is offline calibration data, not a live
  learning run.
- "No worker count removes the #192 verify cost": **Verified**
  by the bench's Amdahl analysis (§5), scoped to the measured
  serial fraction ~0.6–0.8 on Beta.
- "Learning never changes a verify result": **Verified** by the
  tampered-rows tests (§4) — verdicts are computed first, timing
  and learning happen only after, and failed verifications record
  nothing.

## 7. Legacy behavior source used without copying its control path

`AuditPerformanceTuner.calibrate()` and
`from_benchmark_document()` supplied the shape: bounded candidate
sets, the 5% min-improvement rule, the
`pulpo.memory-scaling-benchmark.v2` document, and the
machine-fingerprint rule. The learning loop reuses those exact
rules and that document shape; it does not re-implement them and
does not copy any directive, kernel, or approval control path.
The bench harnesses (`pulpo-hash-bench.py`,
`pulpo-llm-bench.py`, bench-2026-12-08c variant) supplied the
2-vs-4 numbers as fixtures; no bench code was copied into the
change.

## 8. Adversarial transformation review (SOP, 2026-12-09)

Purpose: the adaptive verification engine learns worker/batch
selection from its own observed timings. Exact requested outcome:
faster verification where the observations support it, identical
verdicts always.

- **Flip:** if the observations were hostile (inverted timings,
  fabricated fast samples): medians over at least 3 samples and
  the 5% rule bound the damage, and inputs are bounded at the
  `record_observation` boundary (workers ≤ cpu_count, batches
  from the allowed set). Worst case is a slower compute
  configuration — never a wrong verdict, never a setting outside
  the tuner bounds.
- **Reverse:** for a learned choice to leak into another bucket
  or another machine, the override key or the fingerprint would
  have to be wrong. Overrides are keyed by the bucket's
  `max_records` and never apply to another bucket (tested: the
  100k switch does not move the 10k bucket); profiles stay
  machine-fingerprinted, and learned state does not persist, so
  it cannot travel to another machine at all.
- **Invert:** a learned configuration that disables parallelism
  (workers=1) is a valid outcome, not a failure — it is the
  conservative fallback, still correct, and the 10k cached tie
  shows the loop refusing to leave it. A bypass that skips
  learning entirely is just today's static profile selection.
- **Inside-Out:** can the component choosing the configuration
  also originate the evidence it learns from? The engine records
  its own timings, but the timings are of the verification it
  just performed — the verdict is computed before the timing is
  recorded, and a fabricated timing can only move compute
  settings. `record_observation` is opt-in and local; no network
  surface feeds it. No self-authorization path was found.
- **Darken:** worst credible bounded case: a loaded box, a
  poisoned observation, a cold pool, a cache-hit-only workload.
  A loaded box lifts all medians together (ratio cancels); a
  poisoned observation is bounded by the median and the 5% rule
  and by input validation; a cold pool makes the first sample of
  a new configuration slow, which the median absorbs; a
  cache-hit-only workload records nothing (cache-growth guard),
  so the loop stays on the calibrated profile. The ring is capped
  at 512, the engine count is bounded by the configuration
  space, and no unbounded growth exists.
- **Lighten:** least severe reading: the loop behaves as tested;
  the suite failures are pre-existing environment failures, not
  regressions; no verdict changed.
- **Amplify:** across many calls, buckets, and deployments:
  observations are capped at 512 total across all buckets, and the
  ring is global — a hot bucket can evict a cold bucket's older
  observations. That only delays the cold bucket's re-selection
  (it falls back to the calibrated profile); it cannot corrupt
  it, because re-selection only ever reads the observations in
  its own bucket. Exploration is at most 1 call in 8
  per bucket. Learned overrides are per engine instance, so
  fleet-wide divergence is bounded to one instance's lifetime.
- **Negate:** the smallest clean path without the risky
  capability: with no observations, behavior is exactly today's
  static profile selection (tested). Removing learning removes
  nothing else.
- **Stop/continue:** no stop condition fired. No alternate
  provider route, no credential-bearing state copied or exposed,
  no execution mechanism changed after approval, no unverified
  cleanup. Continue to review.
- **Smallest next proof:** the offline step — export a benchmark
  document from a Beta bench run and rebuild profiles via
  `from_benchmark_document` — plus a live-machine learning run
  once a Beta re-stage to current main is decided.
- **Remaining unknowns:** §5 boundaries (cache size unlearned,
  per-instance non-persistence, concurrent-use guard
  approximation, observation inputs trusted-local).

## 9. Temporal-transfer evidence

The applicable historical checkpoints are the Beta bench runs
(Nov 30, Dec 3, Dec 8, Dec 8b, and the 2-vs-4 comparison Dec 9),
all on the same build `dac5522` on the same box. The lesson
transferred is narrow and stated: re-select from medians with a
5% improvement rule, and treat the cached-10k tie as noise. It
was re-proved here with the bench's own numbers as fixtures
(§4), not assumed from the bench summaries. Where the lesson
does not transfer, that is stated: the numbers are for `dac5522`,
not current main `901695d`, and no profile has been rebuilt from
them yet (§5). The learning loop's `authority_effect` is none,
so the governed-learning rule to reject any lesson whose
`authority_effect` is not none is satisfied trivially. No
governance lesson is transferred here — only a compute-settings
selection rule.

## Files

- `pulpo/performance_tuning.py`: `VerificationObservation`
  (new, frozen); `AdaptiveAuditVerificationEngine` extended with
  the bounded observation ring, `record_observation`,
  `export_benchmark_document`, `observations` /
  `learned_profiles`, median-based re-selection with the 5%
  rule, and bounded adjacent-candidate exploration. No new
  module; no changes to the tuner, the engine, or the kernel.
- `tests/test_verify_learning_loop.py` (new): 13 tests.
- This change record.
