# PSAT deployment isolation — proof the branch code cannot affect the installed Preview

Date: 2026-12-04. Branch `psat/p3-transport` (HEAD `cdebead` at the time of the run).
Machines: pulpdev (Dev, Preview.59) and Beta (clean #41, Preview.58).
Test directory only: `~/psat-latency-test/` on both machines. No push, no PR, no merge.

## Claim

The Preview PSAT branch code was run only from a test directory. The installed
Preview on both machines is unchanged in version, files, behaviour, running
processes, and listening ports.

## Verdict: PASS

Every leg below was checked before and after one live test run. Nothing
installed changed.

## The test activity (the thing being isolated)

A 1-cell live PSAT run, Dev → Beta over LAN, real mTLS (same harness and
procedure as the item-3 latency runs, `live_latency_run.py`
md5 `eb668750875e8602f9760244deaeb819` on both machines):

- Fresh run CA + RSA-2048 1-day certs (`certs-iso`, CA CN
  `psat-isolation-test-ca-2026-12-04`), fresh origin key (`run-iso`,
  fingerprint `6585f631248a5668…`).
- Destination world `run-iso-size-211` on Beta, port 18444, TLSv1.3.
- Plan: size-211 cell, 4 bundles, 10 handshake probes, 50 ms pacing.
- Run window: 2026-12-04 18:47:48–18:48:14 UTC (origin-init → origin-send done).
- Result: **4/4 delivered+executed**, kernel audit True, evidence True.
  Handshake probes 10/10, mean 3.75 ms (min 3.28, max 6.10).
  Sends 4.22–4.97 ms (2,836 B container, 1 frame each).
  Delivery (Beta clock) 1.00–1.17 ms; execute 10.05–11.21 ms.
  Peer TLS version recorded by the destination: TLSv1.3.
  Raw results: `run-iso-size-211/origin_send.json` (Dev),
  `run-iso-size-211/dest_summary.json` + `run-iso-size-211-dest.log` (Beta).

## Leg 1 — the run loaded branch code, not installed code

Import-resolution proof, run as part of the activity (test dir first on
`sys.path`, exactly as the harness sets it up):

| machine | without test dir | with test dir first |
|---|---|---|
| Dev (venv python) | `/home/spikediegel/pulpo-workspace/pulpo/__init__.py` (stale clone) | `/home/spikediegel/psat-latency-test/pulpo/__init__.py`, `mtls.py` md5 `3b50443fc58f3abd8d1005b67cda5a6f` |
| Beta (system python3) | `/usr/local/lib/python3.12/dist-packages/pulpo/__init__.py` (installed) | `/home/spikediegel/psat-latency-test/pulpo/__init__.py`, same md5 |

The md5 matches the branch commit `cdebead` on both machines, and matches the
BEFORE and AFTER test-dir tree checks (see Leg 4). The run provably executed
branch code from the test directory on both ends.

## Leg 2 — installed version and files unchanged

Captured with `iso_capture.sh` (in the test dir on both machines),
BEFORE 18:47:33–36 UTC and AFTER 18:54:13–17 UTC.

| check | Dev BEFORE → AFTER | Beta BEFORE → AFTER |
|---|---|---|
| `dpkg -l pulpo-control-center` | `0.1.0~ubuntu.preview.59+e3.79cf9b3` → same | `0.1.0~ubuntu.preview.58+e3.dd7e502` → same |
| `dpkg -V pulpo-control-center` | clean (no output) → clean | clean → clean |
| `_deb_version.json` | `{"version": "0.1.0~ubuntu.preview.59+e3.79cf9b3"}` → same | `{"version": "0.1.0~ubuntu.preview.58+e3.dd7e502"}` → same |
| test-dir tree md5 (`mtls.py`, `p3_transport.py`, `batching.py`, `live_latency_run.py`) | identical | identical |

`dpkg -V` verifies every packaged file's size, mode, and md5 against the
package manifest; a clean result on both machines after the run means no
installed file was modified.

## Leg 3 — installed behaviour unchanged

| check | Dev BEFORE → AFTER | Beta BEFORE → AFTER |
|---|---|---|
| Control Center process | not running → not running | PID **5949**, started Fri Dec 4 04:40:26 2026, CPU 00:01:49 → **same PID, same start**, CPU 00:01:50 (+1 s idle work in ~7 min) |
| `pulpo` CLI on PATH | none → none | `/usr/local/bin/pulpo` → same |
| `pulpo --help` output (Beta) | n/a | identical (usage + `verify/setup/tune/incidents`) |
| installed `pulpo` import path (Beta) | n/a | `/usr/local/lib/python3.12/dist-packages/pulpo/__init__.py` → same; `pulpo/kernel.py` → same |
| venv `pulpo` import path (Dev) | `/home/spikediegel/pulpo-workspace/pulpo/__init__.py` → same | n/a |
| listening ports (`ss -ltn`) | identical 11 listeners (22, 53, 631, 3389, 3350, 11434, Tailscale 33187/58502) | identical 8 listeners (53, 631, 3389, 3350, Tailscale 52911/55336) |
| port 18444 after the run | closed | closed |
| `live_latency_run.py` processes after | 0 | 0 |

The Beta Control Center was running throughout (started 04:40, long before
this work) and was not restarted, not disturbed, and kept the same PID and
start time. No service was started by the test run on either machine; the
destination listener existed only for the run window and was closed when the
destination process exited (verified: no listener on 18444 after, 0 harness
processes).

Note on the kernel smoke check: the task asked for one "if available".
On Beta it is available as the installed `pulpo` CLI (`--help`, read-only,
exercises the installed kernel package import) — output identical before/after.
On Dev there is no installed `pulpo` CLI and no installed `pulpo` package for
system python3 (`ModuleNotFoundError`), so no kernel smoke check exists there;
the Dev legs are the package, process, and port checks above. The Beta
`pulpo` CLI is pip-installed (`/usr/local/lib/python3.12/dist-packages/`), not
owned by the Preview .deb — recorded as-is, not presented as part of the .deb.

## Leg 4 — no files written outside the test directory

Method: a marker file (`~/psat-latency-test/iso-marker`) was created at the end
of the BEFORE capture; after the run, `find -newer marker` swept the home
directory (maxdepth 3), `/tmp`, `/var/tmp`, `/etc`, `/opt`, `/usr/local`.
Packaged files under `/usr` are covered by `dpkg -V` (Leg 2), not by the find.

Find results (both machines, identical shape):

- Home (maxdepth 3, outside the test dir): **nothing**.
- `/etc`, `/opt`, `/usr/local`: **nothing**.
- `/tmp`: two entries, both capture-script artifacts, not test-run writes:
  - `/tmp` itself — its mtime moved when the capture scripts created their
    own output files in it.
  - `/tmp/iso_BEFORE_<host>.txt` — its mtime is ~1 ms after the marker
    (Dev: marker 18:47:34.178924851, file 18:47:34.179924895; Beta:
    marker 18:47:36.975307239, file 18:47:36.977307321), because the BEFORE
    script appends its final "marker:" line to that file after touching the
    marker. Verified by `stat` on both machines.
- Completeness check (the other direction): every file newer than the marker
  inside the test dir was listed — all of them are run artifacts:
  Dev: `certs-iso/*`, `run-iso/*`, `run-iso-size-211/*` (incl.
  `origin_send.json`); Beta: `certs-iso/*`, `run-iso/*`,
  `run-iso-size-211/*` (incl. `dest_summary.json`, `dest_serve.jsonl`,
  `dest_state/` with `replay.db` + anchor, `dest_key.json`,
  `kernel_secret.json`), `run-iso-size-211-dest.log`. No run output exists
  anywhere else.

Boundary (stated, not hidden): the home sweep prunes a fixed list of large,
unrelated trees (`snap`, `go`, `.cache`, `thinclient_drives`, `node-v22`,
`pip-debs`, `dl`, `bench`, `ollama-*`, `Pulpo-*`, `pulpo-*`, `venv-pulpo`,
`iso-*`) and is maxdepth 3 — it does not traverse those subtrees. The harness
has no code path that writes there (it only opens paths under `--run-dir` and
the certs dir). As a spot check, the top level (maxdepth 1) of each pruned
tree was also swept for anything newer than the marker: nothing on either
machine.

Method note: the first AFTER attempt used an unbounded whole-filesystem find
(`find $HOME /tmp /var/tmp` + `find /usr /etc /opt /usr/local`) and stalled —
the capture processes were still running after ~5 min and the SSH session
broke (the known ~5 min session limit). Both stuck capture processes were
killed, the find was bounded (maxdepth 3 + prunes + `timeout 60`, `/usr`
dropped in favour of `dpkg -V`), and the AFTER capture re-ran cleanly in
seconds. The partial first attempt wrote only a 73-byte header into the AFTER
capture files, which the successful re-run overwrote.

## Cleanup

All private keys created by the iso run were removed after the run and
verified gone: Dev `certs-iso/*.key`/`*.csr`/`*.srl`, `run-iso/origin_key.json`,
`run-iso-size-211/origin_key.json`; Beta `certs-iso/server.key`,
`run-iso-size-211/dest_key.json`, `kernel_secret.json`. A final sweep of both
test dirs (`*.key`, `*.csr`, `*.srl`, `origin_key.json`, `dest_key.json`,
`kernel_secret.json`) returns **0 files** on both machines. That sweep also
caught three leftovers from the item-1 run on Dev
(`~/psat-mtls-test/certs/{ca.srl,server.csr,client.csr}` — public-material
CSRs/serial, no private keys) and removed them. Public evidence kept:
certificates, `origin_pub.json`, manifests, summaries, serve log, replay db +
anchor, capture files (in `/tmp` on each machine; copies in the operator's
local `/tmp/iso_before_*` / `/tmp/iso_after_*`).

## What this does not prove

- It does not prove the branch code is correct — only that running it from a
  test directory leaves the installed Preview untouched.
- It does not cover the pruned home subtrees (see boundary above) or files
  the running Beta Control Center might write for its own reasons — none
  appeared in the sweep, and its process identity (PID/start) is unchanged.
- The Dev kernel smoke check does not exist (no installed pulpo there); the
  Beta one is the pip-installed CLI, not the .deb.

## Files

- This log: `docs/psat-deployment-isolation-2026-12-04.md`
- Capture script: `~/psat-latency-test/iso_capture.sh` on Dev and Beta
  (operator script, not committed).
- Capture outputs: `/tmp/iso_BEFORE_pulpdev.txt`,
  `/tmp/iso_AFTER_pulpdev.txt`,
  `/tmp/iso_BEFORE_spikediegel-virtualmachine.txt`,
  `/tmp/iso_AFTER_spikediegel-virtualmachine.txt`.
- Run artifacts: `~/psat-latency-test/certs-iso/` (public certs only),
  `~/psat-latency-test/run-iso/`, `~/psat-latency-test/run-iso-size-211/`
  on both machines.
