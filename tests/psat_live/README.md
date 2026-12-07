# PSAT live-run harnesses — test-directory only, never installed

These are the exact harness scripts that produced the live Dev → Beta
runs on 2026-12-03/04 (mTLS 7/7, latency/throughput 56/56, relay 4/4).
They lived until now only in `~/psat-*-test/` on Dev and Beta; they are
committed here so a third party can reproduce the live runs from this
branch alone. See `docs/psat-cold-reproduction-2026-12-04.md`.

## Provenance (md5, verified against Dev on 2026-12-04)

| file | md5 | source |
|---|---|---|
| `live_mtls_run.py` | 6611769a7125f46931b23abd1bf3db5d | Dev `~/psat-mtls-test/` — also identical on Beta (`~/psat-mtls-test/`, `~/psat-relay-test/`) |
| `live_latency_run.py` | eb668750875e8602f9760244deaeb819 | Dev `~/psat-latency-test/` — also identical on Beta |
| `live_relay_run.py` | f6c385c0b23636da9e92eb6d4fffdbeb | Dev `~/psat-relay-test/` (relay ran on Dev; Beta ran only the destination side) |
| `mtls_ext.cnf` | 267a78f1161755a03ebb5f59bd6f9ea8 | Dev `~/psat-mtls-test/certs/` — SAN template for the run certs |
| `plans/*.json` | see cold-reproduction note | Dev `~/psat-latency-test/` (8 plans, md5-verified) |

Files are byte-identical to the Dev copies. No run keys, certs, or
private material are included: every run generates fresh keys, a
fresh run CA, and fresh 1-day certificates. The only private
material these scripts ever touch is generated at run time under
`--run-dir` and must be deleted after the run (the original runs
removed all `*.key`, `origin_key.json`, `dest_key.json`, and
`kernel_secret.json` files; public material was kept).

## How to use

Each script inserts its own directory into `sys.path` and imports
`pulpo` from a `pulpo/` tree placed beside it. To run from this
branch:

1. Create a test directory on each machine, e.g. `~/psat-repro/`.
2. Copy the harness you need into it, plus a copy of this branch's
   `pulpo/` tree beside it (the deployed code is that tree,
   byte for byte — md5-verify `mtls.py`, `p3_transport.py`,
   `batching.py` and the rest against the branch before running).
3. Python 3.12.3, `cryptography` 50.0.2 on both machines.
4. Generate a fresh run CA + server/client certs (RSA-2048, 1-day)
   with SANs for both machines' addresses — `mtls_ext.cnf` is the
   template used for the original runs (edit the IPs to yours).
   The relay harness generates its CA/certs in-process instead.
5. Follow the subcommand usage in each script's docstring
   (`origin-init` → `dest-run` → `origin-send`) and the run logs
   in `docs/psat-*-live-run-log-beta-2026-12-*.md`. The verbatim
   shell invocations of the original runs were not recorded; the
   docstrings plus the logs' parameters (ports 18443/18444,
   addresses, attempts, timeouts) are the reconstruction source.

## What is NOT here

- `batching_experiment.py` and `wire_size_check.py` (one-off
  experiment scripts from `~/psat-mtls-test/` on Dev) — evidence
  for the batching decision and the fixed-container finding, not
  run harnesses. Named here so a reader does not wonder where
  they went; they were not needed to reproduce the headline runs.
- Any run state (certs, keys, manifests, replay DBs, logs) — the
  committed run logs and summaries live in `docs/` alongside this
  branch, not here.
