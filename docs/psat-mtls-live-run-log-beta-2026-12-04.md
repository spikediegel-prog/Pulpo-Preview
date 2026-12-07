# PSAT over P3 — live Dev → Beta run log, real mTLS transport

**Result: PASS, 7/7 attempts** (final run; see "Two aborted runs" for
the orchestration faults on the way there).

- **Task issued:** 2026-12-04 10:50 MST. **Final run:** 2026-12-04
  11:11:59–11:13:28 MST (18:11:59–18:13:28 UTC).
- **Branch:** `psat/p3-transport`, commit `2102577` (real mTLS
  transport: `pulpo/psat/mtls.py` + `tests/test_psat_mtls.py`, 15
  tests). The deployed code is that commit's `pulpo/` tree, byte
  for byte as committed — no live-run change to shipped code.
- **Origin (Dev):** pulpdev, LAN 172.19.150.54, Tailscale
  100.107.104.92, Python 3.12.3, cryptography 41.0.7.
- **Destination (Beta):** clean build #41, LAN 172.19.158.252,
  Tailscale 100.73.132.13, Preview.58
  (`pulpo-control-center 0.1.0~ubuntu.preview.58+e3.dd7e502`),
  Python 3.12.3, cryptography 41.0.7.
- **Harness:** `live_mtls_run.py` (test-directory only, never
  installed; copies remain in `~/psat-mtls-test/` on both machines).

## Data plane — Scope A LAN only, real mTLS, fresh keys

- One direct path, no relay. Data plane is LAN only:
  Dev 172.19.150.54 → Beta 172.19.158.252 (same /20). SSH used for
  operator access only (Tailscale) and carried no PSAT data.
- No proxy this time. The mTLS layer is the in-repo transport
  (`pulpo/psat/mtls.py`): Beta's `MTLSTCPReceiver` listens
  directly on 172.19.158.252:18443 — TLSv1.3 only, client
  certificate required, peer fingerprint checked against a
  roster holding exactly the Dev client certificate's SHA-256
  fingerprint (`43e7cc65bd5ec481...`); Dev's sender uses
  `send_bundle_mtls` straight to that address, with the roster
  holding exactly the Beta server certificate's fingerprint
  (`68280283c1cc557b...`). Both ends verify against one fresh
  run CA (RSA-2048, 1-day certs, generated on Dev for this run;
  the CA private key never left Dev). P3 frames ride inside
  the TLS session end to end — there is no plain-P3 socket
  anywhere in the path, loopback or otherwise. Every attempt
  recorded `tls_version: TLSv1.3` on the destination side.
- Fresh keys, all generated for this run: origin Ed25519 key on
  Dev only, destination Ed25519 key + kernel secret on Beta
  only, fresh run CA + server/client certs. The destination
  issued 5 run permits (happy / tamper / drop / spare / expired)
  and published them in a public manifest; the origin only ever
  held permit *references*. Hello-agent data only
  (`hello-agent-v1.json`, 211 bytes executed).
- Test directory only: `~/psat-mtls-test/` on both machines. The
  installed Preview was never touched (still Preview.58 after
  the run), nothing was installed over it, no system files
  changed. Ports used: Beta 18443 (mTLS P3 receiver), Dev none
  listening.

## Final run — 7/7

Sender (Dev) plan, in order; destination (Beta) verdict per
attempt. Receipts: 2. Kernel audit chain verifies, destination
evidence verifies.

| # | Sent from Dev | Beta verdict | Permit spent |
|---|---|---|---|
| 1 | happy bundle | delivered + executed, RECEIPT, `artifact_bytes` 211, TLSv1.3 | happy: yes |
| 2 | same bundle again | refusal `replay` | — (already spent once) |
| 3 | PSAT seal hash zeroed, valid P3 frame | refusal `hash` | tamper: no |
| 4 | expired permit (issued 61 s ago, 60 s TTL) | refusal `permit_expired` | expired: no |
| 5 | one P3 frame, digest byte flipped | transport error (timeout; frame counted `invalid: 1`, nothing delivered) | spare: no |
| 6 | drop: first 6 of 12 frames, then close | transport error (timeout; nothing delivered) | drop: no (yet) |
| 7 | retransmit the same drop bundle in full | delivered + executed, RECEIPT, `artifact_bytes` 211, TLSv1.3 | drop: yes, once |

Receiver snapshot at end: `received` 22, `invalid` 1,
`tls_fingerprint_rejected` 0, `pending_frames` 0,
`truncated` 0, `capacity_rejected` 0,
`discarded_on_close` 0. Replay spend map: happy true, drop
true, tamper / expired / spare false. Raw receipts:
`docs/psat-mtls-live-run-beta-2026-12-04.summary.json` and
`docs/psat-mtls-live-run-beta-2026-12-04.serve.jsonl`
(copies of Beta's `run/dest_summary.json` /
`run/dest_serve.jsonl`).

What this proves live: the PSAT envelope rides inside P3 frames
across a real LAN inside a real mTLS session provided by the
in-repo transport (not a harness proxy), the destination's real
`GovernanceKernel` spends the permit exactly once on execute,
replay / tamper / expiry are refused and spend nothing, a
P3-digest failure never reaches PSAT, and a dropped bundle
spends nothing and then succeeds exactly once on retransmit.

## Two aborted runs (orchestration faults, not code faults)

- **Run 1:** the destination server burned all 7 attempts on
  15 s timeouts before the sender started — the SSH call that
  launched it in the background never returned (the local ssh
  client holds the channel open while the remote background
  process exists, even with all remote fds redirected), which
  ate ~2 minutes. Run 1 proved nothing; the retransmit never
  got a server to talk to. Records preserved on Beta in
  `~/psat-mtls-test/run/attempt1/`.
- **Run 2:** all 7 sends landed but shifted one attempt
  (attempt 1 timed out on a 15 s window before the first send
  arrived, so the retransmit arrived after attempt 7 ended),
  and the retransmit was refused with `connection refused`:
  the manifest fetch across two SSH hops plus the sender
  launch took ~18 s, longer than the 15 s attempt window.
  Attempts 2–6 still proved their cases (deliver+execute,
  replay, hash, expiry, digest-tamper timeout, drop timeout),
  but the drop retransmit never got a server. Harness fix,
  not a product change: attempt timeout 15 s → 30 s, sender
  sleeps after the two timeout attempts 18 s → 33 s, and both
  the destination and the sender are launched with `ssh -f`
  so the launching call returns at once. The expired-permit
  case keeps its own explicit 60 s TTL and still refused
  correctly in the final run. Records preserved on Beta in
  `~/psat-mtls-test/run/attempt2/`.
- **SSH note for the next run:** a foreground `ssh` call to
  either machine can hang after the remote command has
  finished (the local client does not return even though the
  remote process is gone). `ssh -f` for launches and short
  probes for status are the working pattern; never wait on a
  foreground launch call.

## Cleanup — verified

- No `live_mtls_run.py` process on either machine; Beta port
  18443 closed, Dev listening on no test port.
- Private key material removed from both test directories
  (`origin_key.json`, `dest_key.json`, `kernel_secret.json`,
  all `*.key` files — 0 remain). Public material kept:
  certs, manifests, logs, `dest_state/` (replay DB + artifact
  store), `attempt1/` + `attempt2/` archives.
- Test directories left in place (`~/psat-mtls-test/` on Dev
  and Beta) with code + harness + logs; nothing running.
- Installed Preview untouched: Beta still Preview.58.

## Claim classification

- **Verified (live):** PSAT-over-P3 direct path Dev → Beta
  over LAN inside the in-repo mTLS transport as run above —
  TLSv1.3 every attempt, fingerprint roster enforced both
  ways, deliver + execute spends once; replay / PSAT-tamper /
  expired refusals; P3 digest tamper never reaches PSAT; drop
  spends nothing, retransmit succeeds once.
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
  October 8 implementation is still Unknown.
- **Boundary:** the mTLS negatives are loopback-tested only;
  a live wrong-certificate attempt was not sent at Beta.
  The TLS 1.3 timing is documented in `pulpo/psat/mtls.py`:
  a client-certificate rejection is enforced server-side,
  since the client handshake completes before the server
  verifies the client certificate.
