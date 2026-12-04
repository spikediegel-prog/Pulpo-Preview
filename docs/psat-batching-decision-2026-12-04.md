# PSAT over P3 — batching decision: stays unwired

**Date:** 2026-12-04. **Branch:** `psat/p3-transport`.
**Verdict: `pulpo/p3/batching.py` stays unwired.** No change to
`pulpo/p3/tcp.py`, `pulpo/psat/p3_transport.py`, PSAT wire v1.1, or P3
framing semantics. `BatchHandoff` remains what its module docstring
says it is: opt-in host grouping that `TCPReceiver` does not enable.
No host has opted in, and the PSAT host has no reason to.

## The question

`pulpo/p3/batching.py` (`BatchHandoff`, ported from Pulpo-P3) groups
frames arriving in a `BoundedIngress` into batches by size, elapsed
time, or idle gap. It is tested in isolation (`tests/test_p3.py`)
but no transport path uses it. The question was whether it belongs
in the P3 transport path, and if so where.

## Candidate wiring points considered

1. **Receive side, between the receiver handoff and the consumer:**
   `TCPReceiver` offers frames into a `BatchHandoff` instead of (or
   in addition to) its `BoundedIngress`, and `deliver_over_p3`
   drains batches instead of single frames. This is the only place
   a grouping construct could sit — it is a receive-side grouping
   construct (`offer` / `drain_if_due` on ingress).
2. **Send side, in `send_frames` / `send_bundle`:** rejected — one
   bundle's frames are already written back-to-back over one
   connection, and TCP coalescing already batches at the kernel
   level. There is nothing to group.
3. **An opt-in `TCPSettings` flag:** rejected — it would add a
   background pump task, a polling drain loop, and a second bounded
   queue to the receiver for no consumer (see below).

## Evidence

Measured 2026-12-04 on pulpdev (loopback, test-directory code only;
throwaway harness `batching_experiment.py`, kept in
`~/psat-mtls-test/` on pulpdev, not committed). A bundle is a burst
of 1 frame (211 B / 4 KiB body), 2 frames (64 KiB body), or 6 frames
(256 KiB body). The batched path used a shim that pumps frames from
the receiver into a `BatchHandoff` and polls `drain_if_due` — the
only honest wiring, since `BatchHandoff` has no async API, no
thread, and no clock of its own.

### 1. Fake clock: a bundle is never released early (default `Settings`)

| mode | burst of 1 / 2 / 6 | release delay after last arrival |
|---|---|---|
| `immediate` | 0 ns, 1 frame at a time | 0 |
| `idle` | 2,000,000 ns (`idle_gap`), whole burst | 2 ms |
| `fixed` | 20,000,000 ns (`max_wait`), whole burst | 20 ms |

A PSAT bundle is 1–6 frames, far below the default `batch_size` of
16, so `fixed` mode always waits out the full `max_wait` and `idle`
mode always waits out the full `idle_gap`. Pinned by
`test_batching_fixed_holds_small_burst_until_max_wait` and
`test_batching_idle_releases_burst_after_idle_gap`
(`tests/test_p3.py`, fake clock, no wall-time flakiness).

### 2. Loopback: batching only ever adds latency, never throughput

Per-bundle send-start → deliver-return, 25 sequential bundles each
(mean ms; bundles/s):

| body | baseline (direct) | `immediate` | `idle` | `fixed` |
|---|---|---|---|---|
| 211 B | 0.409 / 2446 | 1.514 / 660 | 2.653 / 377 | 21.243 / 47 |
| 4 KiB | 0.756 / 1323 | 1.811 / 552 | 2.973 / 336 | 21.360 / 47 |
| 64 KiB | 6.553 / 153 | 6.703 / 149 | 8.919 / 112 | 27.089 / 37 |
| 256 KiB | 29.105 / 34 | 29.100 / 34 | 30.888 / 32 | 48.331 / 21 |

Medians tracked the means within ~0.3 ms in every cell. No cell
shows any improvement: `immediate` releases one frame at a time,
which is exactly what the direct path already does, and still costs
~1.1 ms per small bundle in pump + poll overhead; `idle` adds its
2 ms gap to every bundle; `fixed` adds its 20 ms wait to every
bundle (a 52x throughput loss at 211 B).

Why there is nothing to gain: the only consumer of the P3 receiver
handoff in Preview is `deliver_over_p3`, which consumes one bundle
at a time, in frame order, and stops as soon as the bundle
completes. Unpacking already happens once per bundle, not once per
frame, and the per-frame cost is a list append. Batching amortises
per-item processing cost over many small items; this path has no
such cost to amortise — the only thing batching changes is *when*
the consumer sees frames, and the answer is always *later*.

### 3. Default budget breaks delivery of larger bundles

`BatchHandoff`'s default `max_bytes` is 65,536. A 65,536-byte body
packs to an 87,523-byte container in two frames (65,536 + 21,987),
so the second `offer` raises `BackpressureError`. In the experiment
shim the pump died on that raise and the bundle timed out after
10 s — the frames were counted `received: 2` by the receiver but
never reached the consumer. A real wiring would have to re-size
the budget to the receiver's (1 MiB), and no static budget is
right for unbounded bundle sizes. It would also need a
backpressure protocol the module does not provide: in the real
receiver a `BackpressureError` closes the connection and counts
`capacity_rejected`; in a pump architecture the error kills the
pump and the stream stalls. Pinned by
`test_batching_default_budget_rejects_second_large_frame`.

## Why it stays unwired

- **No benefit:** §2 — every mode is slower or identical, in
  latency and in throughput, at every size.
- **New failure mode:** §3 — the default budget breaks bundles
  over ~48 KiB of body, and a pump has no backpressure path.
- **New mechanism for no consumer:** wiring needs a pump task, a
  polling drain loop, and a second bounded queue with its own
  capacity accounting, next to the receiver's one volatile FIFO
  handoff — for a consumer (`deliver_over_p3`) that wants frames
  one at a time, in order, as fast as they arrive.
- **Design already says so:** the module docstring — "Opt-in host
  grouping; TCPReceiver does not enable it." Nothing in the PSAT
  path opts in.

## What would change this

A consumer that processes many small frames from many streams and
wants group amortisation — a multi-stream router — would be a real
place for `BatchHandoff`. No such consumer exists in Preview
today. If one appears, re-open this with its own measurement: the
wiring must size the budget to the largest bundle, define the pump
backpressure behaviour, and show a measured throughput gain.

## Claim classification

- **Verified (loopback measurement + fake-clock tests):** the
  release delays (§1), the latency/throughput table (§2), the
  default-budget breakage (§3).
- **Not proven by this:** anything about batching under a real
  multi-stream router load — no such consumer exists to measure
  against, so the "no benefit" claim is scoped to the
  one-bundle-at-a-time PSAT path.
- **Boundary:** loopback numbers only; the live Dev → Beta path
  was not re-measured with batching, because there is nothing to
  measure — the batched path is strictly slower on loopback, and
  the LAN adds the same transfer time to both paths.
