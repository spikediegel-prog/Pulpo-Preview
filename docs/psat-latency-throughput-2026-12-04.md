# PSAT over P3 — LAN latency / throughput, Dev → Beta, real mTLS

**Result: PASS, 56/56 delivered+executed across two runs (28+28).**
A pilot run first failed 66/70 on a product finding (the
validation-buffer cap, §4) — the two measured runs below are the
per-cell redesign that works within it. No product code changed
for this measurement.

- **Task issued:** 2026-12-04 11:15 MST.
  **Run 1:** 2026-12-04 18:32–18:39 UTC (pilot 18:32, then 7
  per-cell destination launches 18:34–18:39).
  **Run 2 (repeat/baseline):** 2026-12-04 18:39–18:43 UTC
  (7 per-cell launches, fresh CA/certs/keys).
- **Branch:** `psat/p3-transport`, commit `04e10fb` (item 2).
  The deployed code is that commit's `pulpo/` tree — md5-verified
  identical on Dev and Beta (`mtls.py`, `p3_transport.py`,
  `batching.py`, `live_latency_run.py` all match).
- **Origin (Dev):** pulpdev, LAN 172.19.150.54, Tailscale
  100.107.104.92, Python 3.12.3, cryptography 50.0.2 (venv-pulpo).
- **Destination (Beta):** clean build #41, LAN 172.19.158.252,
  Tailscale 100.73.132.13, Preview.58
  (`pulpo-control-center 0.1.0~ubuntu.preview.58+e3.dd7e502`),
  Python 3.12.3, cryptography 41.0.7 (system).
- **Harness:** `live_latency_run.py` (test-directory only,
  `~/psat-latency-test/` on both machines).

## Headline numbers (pooled, 8 bundles per cell unless noted)

| cell | handshake | send | delivery | execute | end-to-end* | delivery thr. | governed thr. |
|---|---|---|---|---|---|---|---|
| size-211 (real hello-agent) | 3.79 | 4.46 | 1.18 | 10.68 | ~4.9 | 2.40 MB/s | 239 KB/s, 84/s |
| size-4096 | 3.98 | 4.45† | 1.15 | 10.30‡ | ~5.1 | 2.46 MB/s | 246 KB/s, 87/s |
| size-65536 | 4.18 | 5.00 | 1.43 | 11.69 | ~5.6 | 1.99 MB/s | 216 KB/s, 76/s |
| size-262144 | 3.70 | 4.89 | 1.66 | 11.21 | ~5.4 | 1.71 MB/s | 220 KB/s, 78/s |
| size-524288 | 3.72 | 4.56 | 2.04 | 13.84 | ~5.8 | 1.39 MB/s | 179 KB/s, 63/s |
| chunk-256 (211 B, 12 frames) | 3.75 | 4.69 | 1.31 | 10.62 | ~5.1 | 2.16 MB/s | 238 KB/s, 84/s |
| chunk-4096 (211 B, 1 frame) | 3.77 | 4.52 | 1.14 | 10.46 | ~4.9 | 2.50 MB/s | 245 KB/s, 86/s |

All times in ms, means. *End-to-end ≈ handshake + delivery (see
§2); it understates the true end-to-end by the client/server
handshake-completion skew, ~0.1–0.15 ms at LAN RTT ~0.2–0.3 ms.
†size-4096 send mean is 7.29 with the one 26.95 ms outlier
included; median 4.45. ‡size-4096 execute pooled mean is 30.05
because run 1's cell ran 40.94–72.75 ms and run 2's ran
9.88–10.50 ms — see §5; the table shows run 2's typical 10.30.

What the numbers say, in one paragraph: the TLS handshake
(~3.8 ms) dominates the wire time; the delivery itself is
~1.2 ms; the governed execute (~10.5 ms, kernel spend + SQLite
replay spend + anchor fsync + evidence append) dominates the
whole path — roughly 10× the delivery. One bundle per
connection, delivered and executed, costs ~15 ms end to end
and sustains ~84 governed bundles/s. The wire carries a fixed
2,836-byte container whatever the artifact size (§3), so the
only size effects are the artifact re-hash on delivery (§3)
and the execute fsync variance (§5).

## 1. Data plane — Scope A LAN only, real mTLS, fresh keys

One direct path, no relay. Data plane is LAN only: Dev
172.19.150.54 → Beta 172.19.158.252 (same /20), port 18444.
SSH was operator access only (Tailscale) and carried no PSAT
data. The mTLS layer is the in-repo transport
(`pulpo/psat/mtls.py`): Beta's `MTLSTCPReceiver` listens
directly on its LAN address — TLSv1.3 only, client certificate
required, peer fingerprint checked against a roster. Both runs
used fresh run CAs (RSA-2048, 1-day certs, generated on Dev;
the CA private key never left Dev) and fresh origin/destination
keys; run 2 re-generated everything. Every attempt recorded
`tls_version: TLSv1.3` on the destination side, 0 fingerprint
rejections, 0 invalid/truncated frames in every cell.
Receiver snapshots at cell end: `received` exactly the bundle
frames (4, or 48 for chunk-256), `pending_frames` 0.

## 2. Method — what was timed, and on which clock

Each cell is 4 bundles, each with its own fresh permit, sent
one per mTLS connection, paced 50 ms apart so the destination
has finished executing the previous bundle before the next
connects (otherwise the next bundle's frames queue in the
handoff and the server-side window would include the previous
execute). 10 handshake probes precede each cell's bundles.
One fresh destination world per cell (see §4).

- **Handshake** (Dev clock): `open_connection` + roster verify,
  no frames. 10 probes per cell per run (20 pooled).
- **Send** (Dev clock): `send_bundle_mtls` call — handshake +
  frame writes + drain + close.
- **Delivery** (Beta clock): server-side handshake completion
  (connection callback, via a harness-only receiver subclass
  that stamps it; product code untouched) → `deliver_over_p3`
  returns. Covers frame transfer + unpack + full PSAT deliver
  (CRC, hash, signature, permit auth, artifact verify).
- **Execute** (Beta clock): `DestinationNode.execute()` —
  kernel second check + spend + replay spend + evidence append.
- **End-to-end** ≈ handshake + delivery. The two clocks are
  never mixed: the client/server handshake-completion skew is
  ~0.5 LAN RTT (~0.1–0.15 ms), folded in as a bound, not a
  measurement. No cross-clock end-to-end is claimed: both
  machines are NTP-synchronized, but the SSH-measured wall
  offset between this operator machine and Beta (~+1.45 s,
  ±30 ms jitter over a ~1.2 s SSH RTT) has uncertainty larger
  than the end-to-end itself.
- **Throughput, delivery:** container bytes / Σ delivery time.
  **Throughput, governed:** container bytes / Σ (delivery +
  execute). Both are per-bundle service times summed, pacing
  excluded — a back-to-back rate, not a wall-clock batch rate.

Loopback reference (same harness, both ends on pulpdev, 4
bundles): handshake 3.18 ms mean, send ~3.3 ms, delivery
0.95–1.26 ms, execute 13.42–17.83 ms. The LAN adds ~0.6 ms to
the handshake and ~1.2 ms to the send over loopback; delivery
and execute are CPU/disk, not network, and match.

## 3. The size sweep — the wire does not vary with artifact size

Before the run, a loopback check packed real bundles for
artifact sizes 211 B → 512 KiB: `body_bytes` is 836 bytes and
the container 2,690 bytes (2,836 with a real permit) for every
size — 1 P3 frame at default `max_payload`. The envelope
carries hashes, not artifact bytes (`wrap_envelope` seals only
`core`/`authority`/`routing`; the artifact itself lives in the
destination's store). The live sends confirm it:
`container_bytes` 2833–2836 in every send, all 56 bundles.

So the sweep has two halves, and the run measured both:

- **Artifact sweep** (default `max_payload`, 1 frame each):
  delivery rises with artifact size — pooled means 1.18 ms
  (211 B) → 1.15 (4 KiB) → 1.43 (64 KiB) → 1.66 (256 KiB) →
  2.04 (512 KiB). The rise is the destination re-reading +
  SHA-256ing the artifact file twice per delivery
  (`ArtifactStore.get` + `verify_at_load` in `deliver()`),
  twice more in `execute()`. It is an artifact-verify cost,
  not a wire cost: the bytes on the wire are identical.
- **Chunking sweep** (211 B artifact): `max_payload` 256 → 12
  frames vs default → 1 frame. Delivery 1.31 ms pooled (12
  frames) vs 1.18 ms (1 frame): ~0.15 ms for 11 extra frames.
  Sender-side send is unchanged (4.69 vs 4.46 ms). Frame count
  is nearly free at this size.

## 4. Pilot failure — the validation-buffer cap (product finding)

The first attempt at this run used ONE destination world for
all 70 bundles (7 cells × 10). It delivered 4 and refused 66
with `buffer_full`. Cause, verified in code
(`pulpo/psat/buffer.py`): `ValidationBuffer` defaults to
`max_envelopes=4`, and `deliver()` never removes a completed
record — `reassemble()` leaves it in `self.records`, and only
`tombstone`/`expire_incomplete` touch records (and keep the
entry). So a destination process accepts at most 4 distinct
envelopes in its lifetime; the 5th is refused, forever, until
the process restarts. Item 1's 7-attempt run passed only
because it used exactly 4 distinct envelope IDs (happy,
tamper, expired, drop). The pilot's 4 delivered bundles are
consistent with the per-cell runs (delivery 0.92–1.20 ms,
execute 9.93–13.55 ms); the 66 refusals spent no permits
(refusal happens before authorization) and the kernel audit
and evidence still verified.

Redesign (harness only, no product change): one fresh
destination world per cell (fresh buffer, replay store,
kernel, permits), 4 bundles per cell. That is what runs 1 and
2 below are. The cap itself is reported as a finding, not
worked around silently — whether completed records should be
evicted is a product decision, not a measurement decision.

## 5. Per-run tables (means, ms; n=4 per cell)

**Run 1** — handshake / send / delivery / execute:

| cell | hs | send | c2d | exec | e2e~ |
|---|---|---|---|---|---|
| size-211 | 3.72 | 4.43 | 1.13 | 10.41 | 4.86 |
| size-4096 | 3.78 | 10.20† | 1.11 | 49.81‡ | 4.89 |
| size-65536 | 4.35 | 5.27 | 1.61 | 11.64 | 5.97 |
| size-262144 | 3.70 | 4.49 | 1.63 | 11.12 | 5.33 |
| size-524288 | 3.77 | 4.60 | 2.01 | 14.44 | 5.78 |
| chunk-256 | 3.75 | 4.51 | 1.30 | 10.69 | 5.05 |
| chunk-4096 | 3.71 | 4.44 | 1.11 | 10.54 | 4.82 |

**Run 2** — handshake / send / delivery / execute:

| cell | hs | send | c2d | exec | e2e~ |
|---|---|---|---|---|---|
| size-211 | 3.86 | 4.50 | 1.23 | 10.94 | 5.10 |
| size-4096 | 4.18 | 4.38 | 1.20 | 10.30 | 5.38 |
| size-65536 | 4.02 | 4.72 | 1.24 | 11.75 | 5.26 |
| size-262144 | 3.71 | 5.29 | 1.69 | 11.30 | 5.39 |
| size-524288 | 3.67 | 4.52 | 2.07 | 13.23 | 5.74 |
| chunk-256 | 3.74 | 4.88 | 1.33 | 10.56 | 5.07 |
| chunk-4096 | 3.82 | 4.60 | 1.16 | 10.37 | 4.99 |

†Run 1 size-4096 send mean is driven by one 26.95 ms send
(bundle 1); the other three were 4.42–4.76 ms, and run 2's
cell sent 4.28–4.48 ms. ‡Run 1 size-4096 execute ran
40.94–72.75 ms for all 4 bundles; run 2's identical cell ran
9.88–10.50 ms. Beta's load average was 0.04 at the time, so
this is transient host/disk variance (execute is fsync-bound:
SQLite replay spend + anchor write + evidence append), not
artifact-size-related. It is reported per-run, not pooled or
averaged away. The 512 KiB cells' slightly higher execute
(13–14 ms pooled) is the extra artifact hashing in execute,
and it reproduced in both runs.

The two runs agree within ~0.5 ms per cell on every metric
except the flagged run-1 size-4096 execute outlier. The
artifact-size delivery rise (1.18 → 2.04 ms pooled) and the
chunking near-equivalence (1.31 vs 1.18 ms pooled) both
reproduce.

## 6. What the run does not prove

- **Concurrency:** one bundle at a time, one connection per
  bundle, 50 ms pacing. No second concurrent sender, no
  pipelining, no persistent-connection reuse — a different
  product shape, not measured here.
- **Larger envelopes:** the PSAT envelope is fixed-size on
  this wire; a bigger artifact does not make a bigger envelope.
  Multi-megabyte artifacts were not run (the body cap is
  1 MiB and the artifact is not on the wire anyway).
- **Other paths:** relay, Scope B, interop with any P3 peer
  other than this code — same Unknowns as item 1.
- **Long-run stability:** 56 bundles over ~10 minutes. The
  execute fsync variance (§5) means a longer run would show a
  wider execute distribution; the typical ~10.5 ms is not a
  guarantee.
- **N=4 per cell:** the per-cell means rest on 4 bundles (8
  pooled). The distributions are tight (delivery ranges
  ~0.3 ms within a cell), but a rare slow bundle — like the
  26.95 ms send — moves a mean; medians are in the summary
  JSON alongside the means.

## 7. Cleanup — verified

- No `live_latency_run.py` process on either machine; Beta
  port 18444 closed, Dev listening on no test port.
- Private key material removed from both test directories
  (`origin_key.json`, `dest_key.json`, `kernel_secret.json`,
  all `*.key` / `*.csr` / `*.srl` — 0 remain). Public material
  kept: certs, manifests, logs, `dest_state/` (replay DB +
  artifact store), per-cell `dest_summary.json` /
  `dest_serve.jsonl` / `origin_send.json`.
- Test directories left in place (`~/psat-latency-test/` on Dev
  and Beta) with code + harness + logs; nothing running.
- Installed Preview untouched: Beta still Preview.58, Dev
  still Preview.59.

## Claim classification

- **Verified (live, two runs):** the per-cell handshake /
  send / delivery / execute numbers in §5 (56/56 delivered
  and executed, kernel audit + evidence verified in every
  cell); the fixed wire size (§3); the 12-frames ≈ 1-frame
  delivery cost; the artifact-verify delivery rise
  1.18 → 2.04 ms.
- **Verified (live, pilot):** the validation-buffer cap — a
  destination process refuses its 5th distinct envelope with
  `buffer_full` (66/70 refused, 0 permits spent by refusals).
- **Inferred, not proven:** the execute fsync-variance
  explanation for the run-1 size-4096 cell (§5) — the
  mechanism (SQLite commit + anchor fsync per execute) is in
  the code, the load was idle, and the repeat run was normal,
  but no disk-latency trace was taken during that cell.
- **Not proven by this run:** concurrency, persistent
  connections, larger envelopes, relay, Scope B, long-run
  stability, or any cross-clock end-to-end (see §2).
- **Boundary:** N=4 per cell per run; one bundle per
  connection; the end-to-end is an estimate (handshake +
  delivery) with a ~0.1–0.15 ms skew bound, not a
  single-clock measurement.
