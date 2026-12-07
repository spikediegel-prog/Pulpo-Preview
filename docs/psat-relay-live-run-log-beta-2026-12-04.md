# PSAT relay (courier) — design, tests, live run

**Result: PASS.** Single relay live Dev → Beta, 4/4 sender steps
accounted for; multi-relay proven in loopback tests only (see
"Not proven live").

- **Task issued:** 2026-12-04 11:58 MST. **Live run:**
  2026-12-04 19:16:42–19:17:20 MST (02:16:42–02:17:20 UTC).
- **Branch:** `psat/p3-transport`, commit `06c3c52` (relay:
  `pulpo/psat/relay.py` + `tests/test_psat_relay.py`, 15 tests).
  The deployed code is that commit's `pulpo/` tree, byte for byte
  as committed — no live-run change to shipped code.
- **Origin (Dev):** pulpdev, LAN 172.19.150.54, Tailscale
  100.107.104.92, Python 3.12.3, cryptography 41.0.7.
- **Relay (Dev):** same host, separate process, LAN
  172.19.150.54:18444, node-r1.
- **Destination (Beta):** clean build #41, LAN 172.19.158.252,
  Tailscale 100.73.132.13, Preview.58
  (`pulpo-control-center 0.1.0~ubuntu.preview.58+e3.dd7e502`),
  Python 3.12.3, cryptography 41.0.7.
- **Harness:** `live_relay_run.py` (test-directory only, never
  installed; copies remain in `~/psat-relay-test/` on both
  machines). Destination side reuses `live_mtls_run.py` dest-run.

## The ruled model (Iron Q6, settled 2026-11-29)

Relay is a **courier, never a node**: verifies outer integrity,
forwards unchanged, receipts receipt only. This supersedes the
v0 "full relay" whose re-seal was real — the relay never
re-seals, never edits routing, never touches the authority
layer, and holds no kernel, no permit policy, no replay store,
and no artifact store. It cannot spend a permit and holds no
kernel state, by construction (there is no such attribute to
spend from).

Two layers stay separate at every hop. The mTLS session
authenticates the *courier hop* (the TLS peer's certificate
fingerprint against the hop roster); the PSAT transit seal
authenticates the *origin* (the seal signer is still the origin
after any number of couriers, because the bytes are unchanged).
Beta's mTLS roster therefore held the relay's certificate
fingerprint (`89a2ddfb6433c5de...`), while its PSAT roster still
named the origin. The relay's own mTLS roster held the origin's
client fingerprint; its PSAT roster held origin + destination
for seal verification.

A COURIER_RECEIPT proves the courier received and forwarded
these exact bytes — nothing else. It carries no `permit_id`,
no `delivered_to`, and no execution claim, and is a different
`kind` from a delivery RECEIPT, so one cannot be mistaken for
the other. All 3 live courier receipts verify against the
relay's roster (checked offline after the run, 3/3).

## What the relay does NOT do (proven live)

- **Replay:** the relay forwarded the replayed happy bundle a
  second time (hop_index 2) — a courier has no replay store
  and must not refuse on replay grounds. The destination
  refused it (`replay`). The enforcement point is the
  destination, as designed.
- **Permits:** the relay forwarded the expired-permit bundle
  (hop_index 1) — a courier never checks permits. The
  destination refused it (`permit_expired`).
- **Tamper:** the relay refused the PSAT-tampered bundle
  (`hash`) *before* forwarding it. Beta never saw that
  envelope at all (Beta received 3 bundles, not 4). The
  courier is the enforcement point for outer integrity.
- **State:** the relay held 0 buffer records at the end of
  the run (`buffer_records_held: 0`). Five distinct envelopes
  forward in sequence through one relay in the unit tests —
  the relay releases its validation buffer after every
  terminal outcome — where a destination caps at 4 for its
  lifetime (known product finding, unchanged).

## Live run — 4 sender steps, all accounted for

Sender (Dev) plan, in order; relay (Dev) verdict, then
destination (Beta) verdict per step. Receipts: 3 courier
receipts, 1 delivery RECEIPT. Kernel audit chain verifies,
destination evidence verifies.

| # | Sent from Dev | Relay verdict | Beta verdict | Permit spent |
|---|---|---|---|---|
| 1 | happy bundle | forwarded, COURIER_RECEIPT, hop_index 1, TLSv1.3 | transport timeout on attempt 1 (see note), then delivered + executed on attempt 2, RECEIPT, `artifact_bytes` 211, TLSv1.3 | happy: yes |
| 2 | same bundle again | forwarded, COURIER_RECEIPT, hop_index 2, TLSv1.3 | refusal `replay` | — (already spent once) |
| 3 | PSAT seal hash zeroed, valid P3 frame | refusal `hash` — never forwarded | never saw it | tamper: no |
| 4 | expired permit (issued 61 s ago, 60 s TTL) | forwarded, COURIER_RECEIPT, hop_index 1, TLSv1.3 | refusal `permit_expired` | expired: no |

Relay summary: `receipts` 3, `forward_counts`
`{happy: 2, expired: 1}`, `buffer_records_held` 0, receiver
`received` 4, `tls_fingerprint_rejected` 0,
`last_peer_tls_version` TLSv1.3. Destination summary:
`receipts` 1, replay spent happy true only,
`kernel_audit_ok` true, `evidence_ok` true, receiver
`received` 3, `tls_fingerprint_rejected` 0,
`roster_client_fp` `89a2ddfb...` (the relay cert). Raw
records: `docs/psat-relay-live-run-beta-2026-12-04.relay.jsonl`
+ `.relay-summary.json` (relay side) and
`docs/psat-relay-live-run-beta-2026-12-04.serve.jsonl` +
`.summary.json` (destination side).

What this proves live: the PSAT envelope rides unchanged
through a courier inside real mTLS sessions on both hops,
the courier verifies outer integrity and refuses tamper
before forwarding, the courier forwards replay and expired
bundles it must not judge, the destination still spends the
permit exactly once and refuses replay / expiry itself, and
the courier keeps no per-envelope state. The happy envelope
(`b1a9a9588d464f12a7230619c2c518b9`) is the same envelope_id
in the relay's courier receipts and in Beta's delivery
receipt — one envelope, two hops, one execution.

## Two aborted runs (orchestration faults, not code faults)

- **Run 1:** the destination server burned all 4 attempts on
  30 s timeouts before the sender started — the SSH call that
  launched it in the background never returned (the local ssh
  client holds the channel open while the remote background
  process exists, even with all remote fds redirected), which
  ate ~2 minutes. Run 1 proved nothing. Records discarded
  with the stale run state (no bundle ever arrived; permits
  unspent).
- **Run 2 (this run's destination attempt 1):** the first
  bundle arrived at the exact 30 s boundary of the
  destination's attempt-1 window (dest started 19:16:42,
  first send 19:17:12), so attempt 1 timed out with
  `received: 0` and the happy bundle was consumed by attempt
  2 instead. Every step is still accounted for — the shift
  is visible in the attempt numbering, not in any verdict.
  Harness note for the next run: start the destination's
  attempt clock when the sender starts, not when the server
  starts, or raise the first-attempt timeout; a 30 s window
  from server start is too tight once a relay launch and a
  manifest fetch sit between server start and first send.
- **SSH note, again:** a foreground `ssh` launch call to
  either machine can hang after the remote command has
  finished. `ssh -f` for launches and short probes for status
  are the working pattern; never wait on a foreground launch
  call.

## Tests (loopback, not live)

`tests/test_psat_relay.py`, 15 tests, all passing with the
PSAT suite (64/64):

- unit: unchanged forward + destination executes once; relay
  holds no kernel state (no `kernel`/`policy`/`replay`/
  `artifacts`/`store`/`execute`/`deliver` attributes);
  buffer released after forward and after refusal; 5 distinct
  envelopes forward in sequence; tampered seal (`hash`),
  tampered fragment (`fragment_rejected`, logged
  `fragment_crc`), unknown signer (`fingerprint`), routing /
  seal source mismatch, envelope addressed to the relay,
  exhausted hop limit, forward cap (3 forwards, then
  `relay_forward_limit`); courier receipt verification
  (good / tampered signature / wrong courier / delivery
  RECEIPT is not a courier receipt / malformed input);
  two-relay chain executes once, second delivery refused
  `replay`.
- mTLS loopback: single relay, two relays, wrong-fingerprint
  client refused by the relay (`tls_fingerprint_rejected: 1`,
  no frames, no receipts).

## Known boundary — hop limit does not count courier hops

Because the bytes are forwarded unchanged, neither
`routing.hop_limit` nor the seal's `remaining_hops`
decrements at a courier. The loop protection is per-relay
and per-envelope: at most 3 forwards of the same envelope
by one relay (a genuine retransmit still works; a courier
ring stalls at the first relay it revisits past the cap),
then `relay_forward_limit`. The wire hop limit still binds
at the destination, which refuses `hop_limit` on an envelope
whose limit is already exhausted; it simply does not count
courier hops. A ring of *distinct* couriers could still pass
one envelope around until each hits its own cap — the caps
are per relay, not global. Closing that would need a hop
counter the courier is allowed to change without breaking
the seal (a new seal field or a courier-counted side
channel), which is a wire change, not a courier change.
Recorded here; not claimed as closed.

## Cleanup — verified

- No `live_relay_run.py` / `live_mtls_run.py` process on
  either machine; Beta port 18443 closed, Dev port 18444
  closed.
- Private key material removed from both test directories
  (origin/relay/dest keys, kernel secret, all `*.key` files
  — 0 remain). Public material kept: certs, manifests, logs,
  `dest_state/` (replay DB + artifact store).
- Test directories left in place (`~/psat-relay-test/` on Dev
  and Beta) with code + harness + logs; nothing running.
- Installed Preview untouched: Beta still Preview.58.

## Claim classification

- **Verified (live):** single relay Dev → Beta over LAN
  inside the in-repo mTLS transport — TLSv1.3 on both hops,
  fingerprint rosters enforced both ways (TLS peer = relay
  at Beta, PSAT signer = origin throughout), courier
  verifies + forwards unchanged, refuses tamper before
  forwarding, forwards replay/expired without judging them;
  destination delivers + executes once, refuses replay and
  expiry; courier receipts verify 3/3; courier holds no
  per-envelope state.
- **Verified (loopback tests, not live):** two-relay chain
  over mTLS, relay buffer release over 5 distinct envelopes,
  forward cap, receipt verification negatives, wrong-
  fingerprint client refused by the relay.
- **Not proven by this run:** multi-relay live (loopback
  only), a live wrong-certificate attempt at the relay, or
  Scope B — "Scope B" is not claimed from this build, per
  Iron's Decision 1.
- **Boundary:** hop limit does not count courier hops (see
  above); destination attempt 1 timed out on the 30 s
  boundary race (orchestration, not product).
