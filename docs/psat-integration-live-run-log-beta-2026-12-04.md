# PSAT integration — live Dev → Beta run log, full wired path

**Result: PASS, 7/7 attempts** (first run; no aborted attempts).

- **Task issued:** 2026-12-04 13:12 MST. **Run:** 2026-12-04
  13:14:20–13:16:00 MST (20:14:20–20:16:00 UTC). Destination
  served 13:14:20–13:15:58 MST; origin sent 13:14:46–13:16:00 MST.
- **Branch:** `psat/p3-transport`, commit `08c7053` (integration
  summary: full governed path). The deployed code is that
  commit's `pulpo/` tree, byte for byte as committed — md5-verified
  identical on both machines before running — no live-run change
  to shipped code.
- **Origin (Dev):** pulpdev, LAN 172.19.150.54, Tailscale
  100.107.104.92, Python 3.12.3, cryptography 41.0.7, Preview.59
  (`pulpo-control-center 0.1.0~ubuntu.preview.59+e3.79cf9b3`).
- **Destination (Beta):** clean build #41, LAN 172.19.158.252,
  Tailscale 100.73.132.13, Preview.58
  (`pulpo-control-center 0.1.0~ubuntu.preview.58+e3.dd7e502`),
  Python 3.12.3, cryptography 41.0.7.
- **Harness:** `live_mtls_run.py` as committed at `08c7053`
  (`tests/psat_live/`), run from `~/psat-integration-test/` on
  both machines (test-directory only, never installed). This is
  the same harness as the mTLS run, now framing every bundle
  with `take_over` (`pulpo.psat.handoff`) and serving every
  attempt through `gated_deliver_over_p3` with a `RouterGate`
  built from the destination policy. A loopback smoke of this
  exact harness passed 7/7 earlier the same day (2026-12-04,
  in `/tmp/psat-smoke`, since removed).

## Data plane — Scope A LAN only, real mTLS, fresh keys

- One direct path, no relay. Data plane is LAN only:
  Dev 172.19.150.54 → Beta 172.19.158.252 (same /20). SSH used for
  operator access only (Tailscale) and carried no PSAT data.
- No proxy. The mTLS layer is the in-repo transport
  (`pulpo/psat/mtls.py`): Beta's `MTLSTCPReceiver` listens
  directly on 172.19.158.252:18443 — TLSv1.3 only, client
  certificate required, peer fingerprint checked against a
  roster holding exactly the Dev client certificate's SHA-256
  fingerprint (`f0ab816e57a9b9b0...`); Dev's sender uses
  `send_bundle_mtls` straight to that address, with the roster
  holding exactly the Beta server certificate's fingerprint
  (`6134321a7a8857a7...`). Both ends verify against one fresh
  run CA (RSA-2048, 1-day certs, generated on Dev for this run;
  the CA private key never left Dev). P3 frames ride inside
  the TLS session end to end — there is no plain-P3 socket
  anywhere in the path, loopback or otherwise. Every attempt
  recorded `tls_version: TLSv1.3` on the destination side.
- Fresh keys, all generated for this run: origin Ed25519 key on
  Dev only (node-a fingerprint `b74e15731db0cbb3...`),
  destination Ed25519 key + kernel secret on Beta only (node-b
  fingerprint `487e003a044251e0...`), fresh run CA + server/client
  certs. The destination issued 5 run permits (happy / tamper /
  drop / spare / expired) and published them in a public
  manifest; the origin only ever held permit *references*.
  Hello-agent data only (`hello-agent-v1.json`, 211 bytes
  executed).
- Test directory only: `~/psat-integration-test/` on both
  machines. The installed Preview was never touched (still
  Preview.59 on Dev, Preview.58 on Beta after the run), nothing
  was installed over it, no system files changed. Ports used:
  Beta 18443 (mTLS P3 receiver), Dev none listening.

## Run — 7/7

Sender (Dev) plan, in order; destination (Beta) verdict per
attempt. Receipts: 2. Kernel audit chain verifies, destination
evidence verifies, router gate evidence verifies.

| # | Sent from Dev | Beta verdict | Permit spent |
|---|---|---|---|
| 1 | happy bundle (via `take_over`) | delivered + executed, RECEIPT, `artifact_bytes` 211, TLSv1.3 | happy: yes |
| 2 | same bundle again | refusal `replay` | — (already spent once) |
| 3 | PSAT seal hash zeroed, valid P3 frame | refusal `hash` | tamper: no |
| 4 | expired permit (issued 61 s ago, 60 s TTL) | router drop `router_permit_expired` (gate pre-filters expired permits; the destination would refuse `permit_expired`) | expired: no |
| 5 | one P3 frame, digest byte flipped | transport error (timeout; frame counted `invalid: 1`, nothing delivered) | spare: no |
| 6 | drop: first 6 of 12 frames, then close | transport error (timeout; nothing delivered) | drop: no (yet) |
| 7 | retransmit the same drop bundle in full | delivered + executed, RECEIPT, `artifact_bytes` 211, TLSv1.3 | drop: yes, once |

Receiver snapshot at end: `received` 22, `invalid` 1,
`tls_fingerprint_rejected` 0, `pending_frames` 0,
`truncated` 0, `capacity_rejected` 0,
`discarded_on_close` 0. Replay spend map: happy true, drop
true, tamper / expired / spare false. Router gate counts:
`pass` 4 (attempts 1, 2, 3, 7), `drop_router_permit_expired`
1 (attempt 4); attempts 5 and 6 never reached the gate.
Raw receipts:
`docs/psat-integration-live-run-beta-2026-12-04.summary.json`,
`docs/psat-integration-live-run-beta-2026-12-04.serve.jsonl`,
and `docs/psat-integration-live-run-beta-2026-12-04.origin-send.json`
(copies of Beta's `run/dest_summary.json` /
`run/dest_serve.jsonl` and Dev's `run/origin_send.json`).

What this proves live: the full wired path — `take_over`
framing at the application layer, P3 frames inside a real
mTLS session over LAN, `gated_deliver_over_p3` with a
`RouterGate` built from the destination policy, then the
destination's real `GovernanceKernel` — spends the permit
exactly once on execute, replay / PSAT-tamper refusals spend
nothing, an expired permit is dropped by the router gate
before delivery, a P3-digest failure never reaches PSAT, and
a dropped bundle spends nothing and then succeeds exactly
once on retransmit.

## Run notes

- **No aborted attempts.** The 600 s permit TTL and 30 s
  attempt timeouts held throughout: destination up at
  13:14:20, first send at 13:14:46, last delivery at
  13:15:58, sender done 13:16:00. The two timeout attempts
  (5 and 6) each took their full 30 s window, as designed.
- **SSH note:** `~/workspace/ssh_beta.sh` hardcodes the stale
  Beta Tailscale IP 100.78.139.41 and fails to connect; the
  live Beta node (`spikediegel-virtualmachine`) is at
  100.73.132.13, confirmed via `tailscale status`. This run
  used the live IP directly with the same proxy/key options.
  The script needs its IP updated (not done in this run —
  out of scope for the branch).
- **SSH launch pattern:** as in the mTLS run, both the
  destination and the sender were launched with `ssh -f` /
  `nohup ... &` so the launching call returns at once; a
  foreground `ssh` call can hang after the remote command
  has finished (the local client holds the channel open
  while the remote background process exists). The sender
  launch call did hang that way locally; the sender itself
  ran correctly (all 7 sends logged).

## Cleanup — verified

- No `live_mtls_run.py` process on either machine; Beta port
  18443 closed, Dev listening on no test port.
- Private key material removed from both test directories
  (`origin_key.json`, `dest_key.json`, `kernel_secret.json`,
  all `*.key` files — 0 remain). Public material kept:
  certs, manifests, logs, `dest_state/` (replay DB + artifact
  store).
- Test directories left in place (`~/psat-integration-test/`
  on Dev and Beta) with code + harness + logs; nothing running.
- Installed Preview untouched: Dev still Preview.59, Beta
  still Preview.58. Beta's `pulpo-control-center` process
  (PID 5949) is running; no before-run PID was recorded, so
  PID sameness was not verified — version unchanged is the
  check. No Control Center process was running on Dev at
  check time.

## Claim classification

- **Verified (live):** the full wired path Dev → Beta over LAN
  inside the in-repo mTLS transport as run above — `take_over`
  framing, gated delivery through the `RouterGate`, TLSv1.3
  every attempt, fingerprint roster enforced both ways,
  deliver + execute spends once; replay / PSAT-tamper
  refusals; expired permit dropped by the router gate;
  P3 digest tamper never reaches PSAT; drop spends nothing,
  retransmit succeeds once.
- **Verified (loopback tests, not live):** the five mTLS
  negatives — wrong CA, wrong fingerprint, expired cert, no
  client cert, tampered cert — plus the client-side roster
  refusal and plain TCP to the mTLS receiver delivering
  nothing (`tests/test_psat_mtls.py`, 15 tests). These were
  not re-proven live: the live run used the correct
  certificates throughout (`tls_fingerprint_rejected: 0`).
- **Not proven by this run:** relay (no relay exists in the
  path), Scope B, latency / throughput, behaviour under a
  second concurrent sender, or interop with any P3 peer other
  than this code — "P3" here remains the reconstructed
  candidate wire format (review §2), interop with the lost
  October 8 implementation is still Unknown. Whether
  `take_over` becomes the *only* sealing entry is still
  Mike's call (a caller can still call `OriginNode.wrap`
  directly today).
- **Boundary:** the mTLS negatives are loopback-tested only;
  a live wrong-certificate attempt was not sent at Beta.
