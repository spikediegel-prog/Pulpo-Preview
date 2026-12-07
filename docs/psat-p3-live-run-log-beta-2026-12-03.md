# PSAT over P3 — live Dev → Beta run log

**Result: PASS, 7/7 attempts** (final run; see "Two aborted runs" for
the orchestration faults on the way there).

- **Task issued:** 2026-12-03 23:53 MST. **Final run:** 2026-12-04
  00:15:13–00:15:57 MST (07:15:13–07:15:57 UTC).
- **Branch:** `psat/p3-transport`, commit `92366bd` (review changes:
  CI wiring, `DEFAULT_MAX_PAYLOAD` 65_536, drain-on-failure).
  The deployed code is that commit's `pulpo/` tree, byte for byte
  as committed — no live-run change to shipped code.
- **Origin (Dev):** pulpdev, LAN 172.19.150.54, Tailscale
  100.107.104.92, Python 3.12.3, cryptography 41.0.7.
- **Destination (Beta):** clean build #41, LAN 172.19.158.252,
  Tailscale 100.73.132.13, Preview.58
  (`pulpo-control-center 0.1.0~ubuntu.preview.58+e3.dd7e502`),
  Python 3.12.3, cryptography 41.0.7.
- **Harness:** `live_p3_run.py` (test-directory only, never
  installed; copies remain in `~/psat-p3-test/` on both machines).
  Dry-run first on loopback on this machine: 7/7, same plan.

## Data plane — Scope A LAN only, mTLS, fresh keys

- One direct path, no relay. Data plane is LAN only:
  Dev 172.19.150.54 → Beta 172.19.158.252 (same /20). SSH used for
  operator access only (Tailscale) and carried no PSAT data.
- P3 has no TLS by design (review §4d), so mTLS is a harness
  proxy, not TLS inside P3: Beta's `TCPReceiver` listens on
  127.0.0.1:18765 only, fronted by a stdlib-`ssl` TLS terminator
  on 172.19.158.252:18443 that **requires a client certificate**;
  Dev's sender talks to a loopback TLS-client proxy on
  127.0.0.1:18766 that opens the mTLS connection. Both ends
  verify against one fresh run CA (RSA-2048, 1-day certs,
  generated on Dev for this run; server cert SANs cover the LAN
  and Tailscale IPs). Every accepted TLS connection logged
  `peer cert subject: commonName node-a`, and all 7 sends flowed
  through it — a failed handshake would have failed the send.
  P3 bytes are plain only on loopback inside each machine.
- Fresh keys, all generated for this run: origin Ed25519 key on
  Dev only, destination Ed25519 key + kernel secret on Beta
  only, fresh run CA + server/client certs. The destination
  issued 5 run permits (happy / tamper / drop / spare / expired)
  and published them in a public manifest; the origin only ever
  held permit *references*. Hello-agent data only
  (`hello-agent-v1.json`, 211 bytes executed).
- Test directory only: `~/psat-p3-test/` on both machines. The
  installed Preview was never touched (still Preview.58 after
  the run), nothing was installed over it, no system files
  changed. Ports used: Beta 18765 (loopback P3) + 18443 (LAN
  mTLS), Dev 18766 (loopback proxy).

## Final run — 7/7

Sender (Dev) plan, in order; destination (Beta) verdict per
attempt. Receipts: 2. Kernel audit chain verifies, destination
evidence verifies.

| # | Sent from Dev | Beta verdict | Permit spent |
|---|---|---|---|
| 1 | happy bundle | delivered + executed, RECEIPT, `artifact_bytes` 211 | happy: yes |
| 2 | same bundle again | refusal `replay` | — (already spent once) |
| 3 | PSAT seal hash zeroed, valid P3 frame | refusal `hash` | tamper: no |
| 4 | expired permit (issued 61 s ago, 60 s TTL) | refusal `permit_expired` | expired: no |
| 5 | one P3 frame, digest byte flipped | transport error (timeout; frame counted `invalid: 1`, nothing delivered) | spare: no |
| 6 | drop: first 6 of 12 frames, then close | transport error (timeout; nothing delivered) | drop: no (yet) |
| 7 | retransmit the same drop bundle in full | delivered + executed, RECEIPT, `artifact_bytes` 211 | drop: yes, once |

Receiver snapshot at end: `received` 22, `invalid` 1,
`pending_frames` 0, `truncated` 0, `capacity_rejected` 0,
`discarded_on_close` 0. Replay spend map: happy true, drop
true, tamper / expired / spare false. Raw receipts:
`docs/psat-p3-live-run-beta-2026-12-03.summary.json` and
`docs/psat-p3-live-run-beta-2026-12-03.serve.jsonl`
(copies of Beta's `run/dest_summary.json` /
`run/dest_serve.jsonl`).

What this proves live: the PSAT envelope rides inside P3 frames
across a real LAN under mTLS, the destination's real
`GovernanceKernel` spends the permit exactly once on execute,
replay / tamper / expiry are refused and spend nothing, a
P3-digest failure never reaches PSAT, and a dropped bundle
spends nothing and then succeeds exactly once on retransmit.

## Two aborted runs (orchestration faults, not code faults)

- **Run 1:** the destination server burned all 7 attempts on
  6 s timeouts before the sender started — the SSH call that
  launched it in the background never returned (the local ssh
  client holds the channel open while the remote background
  process exists), which ate ~2 minutes. Run 1 proved nothing;
  the retransmit never got a server to talk to
  (`connection refused` on the dead TLS port).
- **Run 2:** all 7 sends landed but shifted one attempt
  (attempt 1 timed out on a 15 s window before the first send
  arrived, so the retransmit arrived after attempt 7 ended),
  and the retransmit was refused `permit_expired`: the run
  permits carry the shipped 60 s TTL, and the stretched
  timeline (30 s attempt windows + 33 s sender sleeps) put the
  retransmit 81 s after issuance. Harness fix, not a product
  change: run permits and the kernel policy take a
  `--permit-ttl-ns` (600 s for live runs; shipped default
  stays 60 s), attempt timeout back to 15 s, sender sleeps
  18 s. The expired-permit case keeps its own explicit 60 s
  TTL and still refused correctly in the final run.
- The aborted runs' records are preserved on Beta in
  `~/psat-p3-test/run/attempt1/` and `attempt2/`.

## Cleanup — verified

- No `live_p3_run.py` process on either machine; Beta ports
  18765/18443 closed, Dev port 18766 closed.
- Private key material removed from both test directories
  (`origin_key.json`, `dest_key.json`, `kernel_secret.json`,
  all `*.key` files — 0 remain). Public material kept:
  certs, manifests, logs, `dest_state/` (replay DB + artifact
  store), `attempt1/` + `attempt2/` archives.
- Test directories left in place (`~/psat-p3-test/` on Dev
  and Beta) with code + harness + logs; nothing running.
- Installed Preview untouched: Beta still Preview.58.

## Claim classification

- **Verified (live):** PSAT-over-P3 direct path Dev → Beta
  over LAN mTLS as run above — deliver + execute spends
  once; replay / PSAT-tamper / expired refusals; P3 digest
  tamper never reaches PSAT; drop spends nothing, retransmit
  succeeds once.
- **Not proven by this run:** relay (no relay exists in the
  path), Scope B, latency / throughput, behaviour under a
  second concurrent sender, or interop with any P3 peer other
  than this code — "P3" here remains the reconstructed
  candidate wire format (review §2), interop with the lost
  October 8 implementation is still Unknown.
- **Boundary:** mTLS was provided by the harness proxy around
  the P3 receiver, not by P3 itself; the P3 receiver never
  listened on an external interface.
