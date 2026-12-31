# Lab Lessons — Scheduler and Sandbox (2026-12-31)

Two standalone learning labs were built beside Pulpo, not in it:
a synthetic VLIW-style scheduler lab and a process-isolation sandbox
lab. This note records what they measured, classified per house rules.
No lab code is added to this repository; harvest into Pulpo requires
a separate reviewed change. Authority gained: none. Canonical state
mutation: none. This is a documentation-only record.

## Scheduler lab

Synthetic packing problems shaped like a VLIW machine
(alu12/valu6/load2/store2/flow1 slot limits, valu-heavy op mix,
layered dependency DAGs with tunable width).

- **Verified (lab):** forward-backward justification is the workhorse.
  Naive list scheduling 255–265 cycles → justified 226–235 at width 24,
  4,000 ops. At width 32+ justification reaches the resource floor
  exactly; at width 16 the gap is ~70 cycles and dependency chains,
  not slots, bind. Width is the phase-contention dial.
- **Verified (lab, negative):** greedy large-neighborhood repair
  (destroy a window, repair greedily) scored 0 wins, falsified three
  ways: dependent-closure destroy, deadline window, suffix destroy.
  Repair must be smarter than the scheduler that built the incumbent.
- **Verified (lab):** optimal window repair works. CP-SAT suffix
  re-packing with prefix pinned reached the resource floor
  justification could not (49 → 46, proven optimal, 800 ops), and
  improved a chain-bound instance 111 → 110 (optimal suffix).
- **Verified (lab):** window placement threshold. Sliding the repair
  window start earlier: starts in the later three-quarters of the
  makespan gain nothing (suffix provably optimal given the prefix —
  the prefix is the wall); gain begins when the window starts in
  roughly the first quarter. Late windows are provably useless,
  not merely unhelpful.
- **Verified (lab):** Fibonacci-spaced window starts found first gain
  in 2 solver runs vs 5 for linear spacing, floor in 4 vs 7.
  Efficient probe placement when each probe is expensive; not a
  magic threshold. Golden-ratio priority jitter was falsified
  (0 gain, 30 trials × 6 instances).
- **Inferred:** Pulpo dispatch re-packing, if ever needed, should
  re-pack from early with optimal repair, or not at all. Greedy
  local repair of a justified schedule is a measured dead end.

## Sandbox lab

Process isolation against the standing hard limits: no network out,
no credentials, no shell, no write outside the box, no memory past
the job; only exit is a proposal.

- **Verified (lab):** network namespace (kernel-enforced, no route),
  clean environment, rlimits (CPU/memory/file/fd/process), audit-hook
  refusal of outside-box read/write, socket, shell, and native-code
  import, box dropped at close. Escape battery 9/9: propose-only
  exit works; network/read/write/shell/subprocess/native escapes
  refused; CPU and memory bombs contained.
- **Verified (lab, negative):** first battery, a ctypes bypass
  succeeded. Audit hooks are Python-level: a sensor, not a wall.
  Native-code agents require kernel layers.
- **Verified (lab, negative):** bubblewrap mount isolation failed in
  the lab VM (proc mount not permitted, loopback setup error).
- **Proposed:** production sandbox shape is mount namespace +
  seccomp + dropped privileges + read-only root on a real host.
  Hooks remain as observation, never as the boundary.
- **Unknown:** sandbox behavior under a hostile native binary,
  kernel-exploit class escapes, and side channels. Unprobed classes
  read UNKNOWN, never PASS.

## Doctrine carried forward

- Sensors price, gate decides, chain proves. Hooks and probes are
  sensors; namespaces, permits, and the kernel are walls.
- Falsified routes are recorded beside gains. A negative result with
  a receipt is progress; a hidden one is debt.
- Lab first, harvest through review. Nothing learned beside Pulpo
  becomes Pulpo by osmosis.

## Change record

1. Invariant/failure addressed: none changed; records measured lab
   lessons and falsified routes so they are not re-derived or
   silently generalized.
2. Authority: unchanged. `authority_effect=none`.
3. Canonical state mutations: none introduced or exposed.
4. Evidence: scheduler lab tests 6/6, CP-SAT optimal/feasible
   statuses as stated; sandbox escape battery 9/9. Lab bundles
   retained outside this repository.
5. Boundary not proved: synthetic DAGs do not prove production
   dispatch behavior; sandbox lab does not prove hostile-native or
   kernel-exploit resistance.
6. Claim classification: per-section Verified / Inferred / Proposed /
   Unknown above.
7. Legacy source: none copied; labs are standalone.
8. Temporal transfer: no relevant historical checkpoint exists for
   these lab lessons; no temporal proof is manufactured. Lessons
   transfer only through a future reviewed harvest change.

## Sensors hash bench (Beta, 2026-12-31)

Record hashing at 1k-500k scales with sensors recording exchange
rate, shape regret, variance, and throughput. Beta host, repeats=3,
median wall-clock; counts exact.

- **Verified (Beta):** enrolled-schema binary canonical hashing
  1.57-1.75x canonical JSON across 1k-500k records (500k:
  1,193.236ms JSON vs 743.682ms binary, 1.60x).
- **Verified (Beta):** fast-tier sealed-byte verify 96.6-104.6x
  naive rehash (500k: 11.56ms, 103.2x; hash ops 500,000 -> 7,813).
  Fast tier proves sealed bytes unchanged and chained; it does not
  prove records decode. Audit tier 5.37-5.94x.
- **Sensor readings:** exchange rate ~0.84-1.02 ms saved per 1k
  records (binary vs JSON), stable across 500x scale; shape regret
  36-43% (priced cost of JSON canonicalization); binary throughput
  ~672-733k records/s; run variance under 2.1%.
- **Inferred:** sensors price the shape choice before the gate
  commits to it; a stable exchange rate across scale is the signal
  the win is structural, not a small-input artifact.
- **Unknown:** behavior on real LLM record shapes beyond the
  two-field observation record benched; larger schemas unprobed.
