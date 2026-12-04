# PSAT + P3 cold reproduction — from the branch alone, no prior state

**Branch:** `psat/p3-transport` (local only, never pushed).
**Code tip at writing:** `d1fc33c` (item 9, Scope B blocked). This note
and the live-run harnesses in `tests/psat_live/` are the item 10
commit on the same branch — the only code in this branch is the 17
commits listed in §1; the item 10 commit adds docs and test-only
harness files, no product code.
**Date:** 2026-12-04.

A third party with only this branch, two machines, and a fresh
Python environment can reproduce every headline result below.
No prior state is needed: no installed Preview, no keys, no certs,
no test directories, no VM access. Everything the runs need is
either in the branch or generated fresh by the run itself.

## 1. Exact source — branch and commits

- **Base:** `origin/main` at `ae54e6d` (PR #177 merged).
  The branch is rebased onto it (commit `69ac96b`).
- **Branch:** `psat/p3-transport`, 17 commits ahead of `origin/main`
  at writing time (18 after the item 10 commit):

| # | commit | subject |
|---|---|---|
| 1 | `4ade526` | PSAT over P3: port Pulpo-P3 transport, wire PSAT envelope inside P3 frames |
| 2 | `698a9c8` | PSAT over P3: apply independent review changes |
| 3 | `b22f333` | PSAT over P3: live Dev -> Beta run log (PASS 7/7) |
| 4 | `69ac96b` | PSAT over P3: rebase onto merged PR #177 (ae54e6d), note KERNEL_COMMIT unchanged |
| 5 | `13a0b50` | PSAT over P3: close flood writer in backpressure test (unraisable StreamWriter warning under -W error) |
| 6 | `2102577` | PSAT over P3: real mTLS transport (TLSv1.3, fingerprint roster) |
| 7 | `cc5425d` | PSAT over P3: live Dev -> Beta run log, real mTLS transport (PASS 7/7) |
| 8 | `04e10fb` | PSAT over P3: batching stays unwired — decision record with evidence |
| 9 | `cdebead` | PSAT over P3: LAN latency/throughput Dev->Beta over real mTLS (PASS 56/56) |
| 10 | `7ce88b4` | PSAT over P3: deployment-isolation proof — branch code from test dir only, installed Preview untouched (4/4 live run) |
| 11 | `06c3c52` | PSAT relay (courier): verify outer integrity, forward unchanged, receipt only |
| 12 | `8693956` | PSAT relay: live Dev -> Beta run log (single relay, 4/4 steps) + design record |
| 13 | `a730f55` | PSAT two-store crash window: close the anchor-write sub-window, bound the rest |
| 14 | `84e23fd` | PSAT clocks (G1): monotonic freshness closes the wall-clock step-back |
| 15 | `4848749` | PSAT custody ceremony (Q3): on-node keys, two-signature trust changes, local immediate revocation |
| 16 | `7fae200` | PSAT router enforcement: gated delivery is the governed path |
| 17 | `d1fc33c` | PSAT Scope B (inter-site): BLOCKED — no genuine inter-site path exists |

- **Verify the checkout:** `git status` clean,
  `git rev-list --count origin/main..HEAD` = 17 (18 after item 10),
  `git log --oneline origin/main..HEAD` matches the table above.
- **Pin:** `pulpo/psat/policy.py` carries `KERNEL_COMMIT`
  (`83fc1fbb`) — the kernel commit the port was built against.
  The live runs deployed that commit's `pulpo/` tree, md5-verified
  identical on both machines.

## 2. Environment

- **Python 3.12.3** (`requires-python = ">=3.11"`). Two machines
  for live runs; one machine suffices for the unit suite.
- **Dependencies:** `cryptography==50.0.2` and `pytest`
  (`pyproject.toml`: `[authority]` and `[test]` extras).
  Fresh venv:
  ```sh
  python3 -m venv .venv
  .venv/bin/pip install -e ".[authority,test]"
  ```
  This installs pytest **9.1.1** (pinned). The runs on 2026-12-04
  used the PSAT prototype venv
  (`~/workspace/projects/pulpo-secure-agent-transport/.venv`,
  pytest **9.2.0**, cryptography 50.0.2) — one minor version newer
  than the pin; both give the same counts below. If you use the
  prototype venv, run from the repo root so `pulpo` resolves to
  this branch's tree.
- **Live runs only:** `openssl` CLI for the run CA/certificates
  (relay harness generates its own in-process instead), SSH
  operator access to both machines. No Preview install is needed
  or touched on either machine — the harness runs branch code
  from a test directory only (see
  `docs/psat-deployment-isolation-2026-12-04.md`).

## 3. Unit suite — expected counts

From the repo root:

```sh
python -m pytest tests/test_psat_direct_path.py tests/test_psat_over_p3.py \
  tests/test_psat_mtls.py tests/test_psat_relay.py tests/test_psat_crash_window.py \
  tests/test_psat_clock.py tests/test_psat_custody.py tests/test_psat_router.py \
  tests/test_p3.py -q
```

Expected: **139 passed, 0 failed** (verified 2026-12-04 after the
item 9 commit, 10.15 s), broken down as:

| suite | passed | what it proves |
|---|---|---|
| `tests/test_psat_direct_path.py` | 22 | direct path: deliver+execute once, tamper/replay/expiry refusals |
| `tests/test_psat_over_p3.py` | 12 | PSAT inside P3 frames, TCP loopback deliver+execute, replay/digest refusals, drain, backpressure |
| `tests/test_psat_mtls.py` | 15 | mTLS loopback: TLSv1.3, roster, 5 wrong-certificate negatives, plain-TCP refusal |
| `tests/test_psat_relay.py` | 15 | courier: outer integrity, forward-unchanged, receipt only |
| `tests/test_psat_crash_window.py` | 6 | two-store crash window: anchor-write sub-window closed, rest bounded |
| `tests/test_psat_clock.py` | 8 | monotonic freshness, wall-clock step-back closed |
| `tests/test_psat_custody.py` | 31 | on-node keys, two-signature trust changes, local immediate revocation |
| `tests/test_psat_router.py` | 16 | RouterGate at the handoff, gated delivery, drop records |
| `tests/test_p3.py` | 14 | P3 framing/flow/TCP/batching (the transport the port rides on) |
| **PSAT total (first 8)** | **125** | |
| **Grand total** | **139** | |

No skips, no xfails. `cryptography` must be present or the
cryptography-gated tests skip — the counts above assume it is
installed (the `[authority]` extra).

## 4. Live runs — expected results and how to re-run them

All live runs are **Scope A, LAN only** (see §6). Each uses fresh
keys, a fresh run CA, and fresh 1-day certificates generated for
that run; the CA private key never leaves the origin machine.
Harnesses are in `tests/psat_live/` (md5-verified against the
Dev copies — see `tests/psat_live/README.md`). Each harness
inserts its own directory into `sys.path` and imports `pulpo`
from a `pulpo/` tree placed beside it: copy this branch's
`pulpo/` tree into the test directory and md5-verify it against
the branch before running.

**Caveat, stated plainly:** the verbatim shell invocations of the
original runs were not recorded. The reconstruction source is
each harness's docstring (subcommands and flags) plus the
parameters in the run logs below. A reproducer following the
docstrings with the logged parameters should get the same
results; if a step is ambiguous, the log is the authority, not
memory.

### 4a. mTLS direct path — PASS 7/7

- **Log:** `docs/psat-mtls-live-run-log-beta-2026-12-04.md`;
  summary `docs/psat-mtls-live-run-beta-2026-12-04.summary.json`,
  serve log `docs/psat-mtls-live-run-beta-2026-12-04.serve.jsonl`.
- **Original:** 2026-12-04 11:11:59–11:13:28 MST, Dev → Beta LAN,
  Beta listens on 18443, TLSv1.3, client cert required, peer
  fingerprint roster both ways.
- **Harness:** `tests/psat_live/live_mtls_run.py`
  (`origin-init` → `dest-run --attempts 7` → `origin-send`).
  Send plan, in order: happy, replay, PSAT-tamper, expired,
  P3-digest-tamper, drop-half, retransmit-full.
- **Expected:** 7/7 attempts with the logged verdicts
  (deliver+execute once; replay / PSAT-tamper / expired refused;
  digest-tamper never reaches PSAT; drop spends nothing,
  retransmit succeeds once). `tls_fingerprint_rejected: 0`,
  every attempt `tls_version: TLSv1.3`.
- **Run notes that matter:** attempt timeout 30 s (15 s was too
  short — the manifest fetch plus sender launch took ~18 s);
  launch destination and sender with `ssh -f` (a foreground
  `ssh` can hang after the remote command finishes); delete all
  run private material afterwards (`*.key`,
  `origin_key.json`, `dest_key.json`, `kernel_secret.json`).

### 4b. Latency / throughput — PASS 56/56

- **Log:** `docs/psat-latency-throughput-2026-12-04.md`;
  summary `docs/psat-latency-throughput-2026-12-04.summary.json`.
- **Original:** two runs, 2026-12-04 18:32–18:43 UTC, 7 cells ×
  8 bundles (4 per run × 2 runs), fresh CA/certs/keys per run,
  port 18444, paced 50 ms apart.
- **Harness:** `tests/psat_live/live_latency_run.py` with the
  plans in `tests/psat_live/plans/` (7 cells: size-211 real
  hello-agent, 4096, 65536, 262144, 524288, chunk-256, chunk-4096).
- **Expected headline numbers (pooled means):** handshake
  ~3.8 ms, delivery ~1.2 ms, governed execute ~10.5 ms,
  end-to-end ~15 ms per bundle, ~84 governed bundles/s. A
  reproducer should land within run-to-run noise of these on a
  LAN; exact ms values will differ with hardware. The invariant
  is the shape (handshake ~4 ms, execute ~10× delivery), not
  the third decimal.
- **Known variance:** run 1's size-4096 execute cell ran
  40–73 ms vs run 2's ~10 ms (see log §5) — fsync variance,
  not a product change.

### 4c. Relay (courier) — 4/4 steps

- **Log:** `docs/psat-relay-live-run-log-beta-2026-12-04.md`;
  summaries `docs/psat-relay-live-run-beta-2026-12-04.relay-summary.json`,
  `docs/psat-relay-live-run-beta-2026-12-04.summary.json`;
  jsonl `docs/psat-relay-live-run-beta-2026-12-04.relay.jsonl`,
  `docs/psat-relay-live-run-beta-2026-12-04.serve.jsonl`.
- **Original:** 2026-12-04, single relay (node-r1) on Dev
  172.19.150.54:18444 forwarding to Beta 18443, 4 attempts.
- **Harness:** `tests/psat_live/live_relay_run.py` (relay +
  origin on one machine, destination on the other).
  The relay harness generates its CA/certs in-process
  (`cryptography.x509`) — no `openssl` step needed.
- **Expected:** 4/4 steps — outer integrity verified at the
  relay, bundle forwarded unchanged, receipt only (no execution
  at the relay), delivery+execution once at Beta.

### 4d. Deployment isolation — 4/4

- **Log:** `docs/psat-deployment-isolation-2026-12-04.md`.
- **Original:** same harness family, run from a test directory
  only; the installed Preview (Preview.58 on Beta) untouched.
- **Expected:** branch code runs, installed Preview unchanged
  (version, files, and behaviour verified before/after).
  This is a property of how the harnesses are built (test-dir
  only, no install), not a separate script.

## 5. What is NOT reproduced from the branch alone

- **Live wrong-certificate negatives.** The five mTLS negatives
  (wrong CA, wrong fingerprint, expired cert, no client cert,
  tampered cert) are proven by loopback unit tests
  (`tests/test_psat_mtls.py`, 15 tests), not live: the live
  mTLS run used correct certificates throughout
  (`tls_fingerprint_rejected: 0`). A live wrong-certificate
  attempt was never sent at Beta.
- **Multi-relay live.** Only a single relay (Dev → Beta) ran
  live. Multi-hop relaying is unit-tested, not live-proven.
- **Host-clock step-back drill.** The clock discipline is proven
  by unit tests (`tests/test_psat_clock.py`, 8 tests) with a
  fake clock. No live run ever stepped a host clock back.
- **Second concurrent sender / interop.** No live run used two
  senders at once, and "P3" here remains the reconstructed
  candidate wire format — interop with the lost October 8
  implementation is still Unknown.
- **Scope B (inter-site).** Blocked, no path exists — see
  `docs/psat-scope-b-inter-site-2026-12-04.md`. The LAN numbers
  in §4 are Scope A only and must not be cited as inter-site.
- **The original verbatim shell invocations** (§4 caveat) and
  **the original run private keys** (deleted by design after
  each run). Both are absent on purpose; the first is a record
  gap, the second is a security property.

## 6. Scope and boundaries (claim classification)

- **Verified (live, LAN):** §4a–4d as logged.
- **Verified (loopback tests, not live):** mTLS negatives,
  multi-relay, clock step-back (unit suites above).
- **Recorded, not verified live:** the exact ms values in §4b
  (hardware-dependent; the shape is the claim).
- **Unknown:** interop with any P3 peer other than this code;
  Scope B behaviour.
- **Decisions still open (recorded, not re-decided here):**
  durable permit registry (two-store crash window remainder),
  NTS trust decision, custody signer identities + revocation
  interpretation, router permit-check location / non-PSAT
  traffic / segmentation expression / ungated-deliver removal /
  router clock source, ValidationBuffer 4-envelope lifetime cap.
  See the individual `docs/psat-*.md` records.
