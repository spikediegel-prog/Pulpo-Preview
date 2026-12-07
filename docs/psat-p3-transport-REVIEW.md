# Independent review — PSAT over P3 (`psat/p3-transport`)

Reviewer: independent subagent review, local only. No push, no PR, no
modification of the branch, no deploy, no contact with anyone.
Branch: `psat/p3-transport`, base `origin/main` `83fc1fb`, head
`a8612c0`. Scope as built: port `pulpo_p3` verbatim into `pulpo/p3/`,
wire PSAT over P3 with the PSAT envelope as payload inside P3 frames,
keep the two buffers and the two digests separate, no PSAT wire change,
no kernel change.

## Verdict: APPROVE WITH CHANGES

The wiring is as claimed, the tests pass as claimed, and nothing in
the diff creates a second authority plane or spends a permit on a
transport failure. Three minor changes are required before a PR
(listed in §5); none is a security hole, and all fail closed today.
A live **loopback** run is fine once change 1–3 are addressed; a LAN
run remains out of scope (no mTLS, unauthenticated wire — a
documented boundary, not a surprise).

## 1. Byte-identity of the P3 port — VERIFIED (with a provenance limit)

All five files in `pulpo/p3/` are SHA-256-identical to the
`/tmp/p3-source/` snapshot, whose `local.sha` and `remote.sha` agree
with each other:

| file | SHA-256 (first 12) | match |
|---|---|---|
| `pulpo/p3/__init__.py` | `366f9abde820` | yes |
| `pulpo/p3/batching.py` | `0bb60822afc9` | yes |
| `pulpo/p3/flow.py` | `dcf804d1ef7e` | yes |
| `pulpo/p3/framing.py` | `6aa9ffa4bbe1` | yes |
| `pulpo/p3/tcp.py` | `abcc0c8998cf` | yes |

Provenance limit: the snapshot directory carries no `.git`, and this
review was local-only (no network fetch), so the snapshot's
correspondence to Pulpo-P3 main `06f07e90` could not be re-verified
here — only that the port matches the snapshot, and that the
snapshot is internally consistent (`local.sha` == `remote.sha`).
That is a limit on the evidence, not a finding of a mismatch.

## 2. What "reconstructed candidate wire format" means for the port's claims

`pulpo/p3/framing.py:1-5` keeps upstream's own docstring: the wire
format is a "reconstructed P3 candidate wire format; not the lost
October 8 implementation". Upstream's `RECONSTRUCTION.md` (in the
snapshot) says the same in full: PR #2 introduced a reconstructed
framing/handoff candidate before local Windows source access was
working, later extended with real TCP transport; it "is not recovery
of an original October 8 P[...] implementation and does not replace
custody integrations."

Consequence, stated plainly:

* "Byte-identical to Pulpo-P3 `06f07e90`" is verified. "Compatible
  with P3" means compatible with **this reconstructed candidate**,
  not with the lost October 8 implementation. Interop with any peer
  speaking the original format is **Unknown** — the SENTRY-router
  integration test was deliberately not ported, and no such peer
  exists in this repo to test against.
* For Preview's own use this does not matter yet: both ends of the
  tested path run this code, the format is self-consistent, and the
  21 new tests exercise it. The branch doc
  (`docs/psat-p3-transport.md`, claim classification) already records
  this honestly as **Inferred**, not Verified. No correction needed
  there — but the claim must stay worded that way in any PR
  description; "P3" must not be presented as the recovered original.

## 3. PSAT-over-P3 wiring — as claimed

Read in full: `pulpo/psat/p3_transport.py` (221 lines),
`pulpo/p3/*.py`, `tests/test_p3.py`, `tests/test_psat_over_p3.py`.

* **Envelope inside frames, never the reverse.** `pack_bundle`
  (`p3_transport.py:83`) packs exactly `envelope` + `body_bytes`
  into one length-prefixed container (`{"version": 1, "body_b64":
  ..., "envelope": ...}`), chunked across frames at `max_payload`,
  one stream, contiguous sequences. `unpack_frames`
  (`p3_transport.py:117`) validates one stream, contiguous
  sequences from the first frame, the length prefix, container
  version, base64 body, and a routing `envelope_id`, then rebuilds
  fragments with `fragment_envelope(body_bytes, envelope_id)`.
  The test asserts the rebuilt fragments equal the original
  bundle's fragments (`test_psat_over_p3.py:67`).
* **Incomplete bundle never calls deliver.** `deliver_over_p3`
  (`p3_transport.py:177`) raises `P3TransportError` on timeout,
  closed receiver, or non-contiguous frames *before*
  `destination.deliver` is called. The drop test
  (`test_psat_over_p3.py:192`) confirms: half a bundle sent,
  `P3TransportError` raised, `dest.receipts == []`, replay store
  shows the permit unspent, and the kernel token is still
  consumable. Retransmit then succeeds once.
* **No permit spent on a P3 drop; replay still refused.**
  `test_p3_digest_tamper_never_reaches_psat`,
  `test_psat_tamper_inside_valid_p3_frame_refuses_psat`,
  `test_replay_over_p3_refuses`, and
  `test_expired_permit_over_p3_refuses_and_spends_nothing` all
  assert receipts empty + permit unspent (or, after a successful
  execute, unspendable twice) — see §6 for the re-run.
* **Two buffers separate.** P3 frames wait in the receiver's
  `BoundedIngress`; PSAT fragments wait in the destination's
  `ValidationBuffer`. The backpressure test
  (`test_psat_over_p3.py:218`) floods 20 frames into a 4-frame /
  1024-byte handoff, asserts `capacity_rejected == 1` and zero
  PSAT delivery/spend.
* **Two digests separate.** The P3 frame digest (SHA-256 over
  frame payload) is an accident check only. A frame with a bad P3
  digest is counted `invalid` and never reaches PSAT; a tampered
  PSAT seal inside a correctly re-encoded P3 frame is refused by
  PSAT with check `"hash"`, not by P3. Both cases are tested.
* **No PSAT wire change, no kernel change.** `git diff c545f1c
  a8612c0 -- pulpo/psat tests/test_psat_direct_path.py
  tests/test_kernel.py tests/test_service_boundary.py` shows
  exactly one file: the new `pulpo/psat/p3_transport.py`. The
  PSAT code is content-identical to PR #177 head `c545f1c`
  (`git diff c545f1c fcf84b6 -- pulpo/psat
  tests/test_psat_direct_path.py` is empty). No change to
  `pulpo/kernel.py`, `pulpo/service.py`, or any PSAT module.
* **No second router / executor / ledger / authority plane.**
  `pulpo/p3/*.py` import only the standard library plus their own
  modules; there is no kernel, executor, state backend, signing
  material, credential, dispatch, or callback anywhere in them.
  `take_for_existing_router` is a FIFO handoff name, not a router.
  `p3_transport.py` is imported by nothing except its own tests
  (grep over `pulpo/`, `tests/`, `scripts/` finds no other
  importer) — the bridge is dormant until a host calls it.
* **P3 digest never trusted as authority.** No code path in
  `pulpo/psat/` or the kernel consults a P3 digest, receipt, or
  counter. `DeliveryReceipt` is returned by `BoundedIngress.offer`
  only and is documented (in `flow.py` and the branch doc) as not
  a permit, not an execution ACK, not evidence.
* **No private authority material, no secret committed.** Grep
  over the branch diff for key/secret/password/token material
  finds only prose and test-fixture generation
  (`secrets.token_bytes(32)` fresh per test world in
  `fixture.py:71`; `secrets.token_hex(16)` nonces). No `BEGIN ...
  PRIVATE KEY` or hardcoded credential anywhere in the new files.

## 4. Gaps found (verified, not invented)

### 4a. `tests/test_psat_over_p3.py` runs nowhere in CI — CONFIRMED

The `psat` job in `.github/workflows/ci.yml` (added in `fcf84b6`)
runs only:

```
python -W error -m unittest tests.test_psat_direct_path -v
python -m compileall -q pulpo/psat tests/test_psat_direct_path.py
```

`tests/test_psat_over_p3.py` is not named. The `unit-tests` job
discovers `tests/test*.py` via `scripts/run_unit_tests.py`, so the
module *is* imported there — but without `cryptography` installed
it hits the `skipUnless` guard and **skips all 10 tests**. The
`compileall -q pulpo tests` step in that job does compile it, which
only proves it parses. Net effect: the 10 over-P3 tests execute in
no CI job. The branch doc already flags this as a follow-up
("Wiring the new module into that job is a follow-up") — it is
correct, and it is the one change that matters most before a PR,
because CI would otherwise merge this path untested.
`tests/test_p3.py` is fine: stdlib-only, discovered and executed
by the `unit-tests` job.

### 4b. `max_payload` defaults mismatch: default send vs default receiver — VERIFIED BY EXPERIMENT

`pack_bundle` / `send_bundle` default `max_payload` to
`framing.MAX_PAYLOAD` (1 MiB), while `TCPSettings` defaults
`max_payload` to 65_536. `TCPReceiver._read_frame` (`tcp.py:74`)
rejects any frame header with `length > settings.max_payload`
as a `FrameError` and closes the connection. Verified live: a
single 100 KiB frame sent with `send_frames` to a default
receiver yields `received: 0, invalid: 1`, nothing delivered.
Fails closed — but any bundle whose container exceeds 64 KiB
silently fails at a default receiver even though both sides used
defaults. The fixture bundle is ~1–2 KiB, so no test hits this.
The first larger artifact will. Fix by lowering the bridge
default to 65_536 or by documenting/pinning the constraint
(sender `max_payload` must be ≤ receiver `max_payload`).

### 4c. Stale frames after a failed `deliver_over_p3` poison the next delivery — VERIFIED BY EXPERIMENT

`deliver_over_p3` pops frames from the shared `BoundedIngress`
via `wait_for_frame` *before* validating stream/sequence, and on
`P3TransportError` it returns without draining the handoff.
Leftover frames of the failed bundle stay queued, and the next
`deliver_over_p3` reads them first. Verified live (fake
destination, real TCP loopback): a bundle whose frames 2..n were
on the wrong stream fails as expected, leaving **10 frames**
pending; a subsequent fresh, valid bundle then fails with
"bundle frames are not contiguous on one stream", leaving **11**
frames pending. The fake destination's `deliver` was never
called — fails closed, no permit spent — but the receiver is
wedged until the host drains it or recreates it, and a hostile
or buggy peer can wedge it this way. (The existing drop test
does not catch this because in it all sent frames were already
consumed by the failed attempt.) Fix by draining the handoff on
the error path, or by documenting that the host must close /
recreate the receiver after a transport failure.

### 4d. Not wired / not proven (documented boundaries, no action beyond keeping them documented)

* `batching.py` is ported verbatim but not wired into the PSAT
  path and not enabled by `TCPReceiver` — upstream's own
  boundary, stated in the branch doc. No code uses it.
* No mTLS, no authentication or encryption on the wire. P3 has
  none by design; header fields, stream/sequence IDs, and the
  frame digest are unauthenticated. The PSAT signature is the
  only authentication, and it authenticates origin only.
  Loopback only — no LAN run, no latency/throughput measurement,
  no deployment-isolation proof.
* One stream carries one bundle at a time. Interleaved bundles
  on one stream are refused, not multiplexed (verified: §4c).
  There is no per-stream filtering in `wait_for_frame`; a second
  sender's frames are consumed into the first bundle's read and
  fail it.
* Per-connection / per-handoff limits are not an OS-wide
  memory/socket resource proof.

## 5. Required changes before a PR

1. **Wire `tests/test_psat_over_p3.py` into the `psat` CI job**
   (`.github/workflows/ci.yml`, ~line 90–93): add
   `tests.test_psat_over_p3` to the unittest run and to the
   `compileall` line, so the 10 over-P3 tests execute in CI
   instead of nowhere.
2. **Reconcile the `max_payload` defaults mismatch** (§4b):
   lower `send_bundle`/`pack_bundle`'s default to 65_536, or pin
   and document the sender-≤-receiver constraint. A one-line
   default change is enough.
3. **Drain or document after a failed bundle** (§4c): either
   drain the receiver handoff when `deliver_over_p3` raises
   `P3TransportError`, or document that the host must close /
   recreate the receiver after a transport failure, with a test
   covering the poisoned-next-delivery case.

Minor, not required: keep the "reconstructed candidate" wording
in any PR description (§2); no code change needed.

## 6. Tests re-run by this reviewer

Environment: PSAT venv
`~/workspace/projects/pulpo-secure-agent-transport/.venv`,
Python 3.12.3, pytest 9.2.0. Command:

```
python -m pytest tests/test_p3.py tests/test_psat_over_p3.py \
  tests/test_psat_direct_path.py tests/test_kernel.py \
  tests/test_service_boundary.py -q
```

Result: **71 passed, 0 failed** (2.73 s), matching the commit
message exactly:

| suite | passed |
|---|---|
| `tests/test_p3.py` | 11 |
| `tests/test_psat_over_p3.py` | 10 |
| `tests/test_psat_direct_path.py` | 22 |
| `tests/test_kernel.py` | 12 |
| `tests/test_service_boundary.py` | 16 |

No failures, no skips in this environment (cryptography present).
The two experiments in §4b/§4c were run separately against the
branch code and are described there.

## 7. Adversarial notes (analytical only, per AGENTS.md)

* **Flip:** a hostile peer controls bytes and IDs. It can fill
  the bounded handoff, wedge the queue with stale frames (§4c),
  or send oversized/truncated/corrupt frames (rejected, counted).
  It cannot mint a permit, a signature, or a kernel token, and
  every failure mode observed spends nothing.
* **Reverse / Invert:** a governed effect still requires the
  destination's independent PSAT validation and
  `GovernanceKernel.consume` at `execute` time. Transport
  arrival, buffering, and `DeliveryReceipt` are never permits.
* **Amplify:** a second delivery of the same envelope is refused
  as replay (tested); a second `execute` finds no delivery.
  Retransmission before any delivery is safe because delivery
  itself spends nothing.
* **Negate:** no alternate authority path was added. P3 adds a
  carrier, not a gate. The one availability wedge found (§4c)
  denies service, it does not grant authority.

This review grants no authority. No alternate route, capability
duplication, credential-state export, or unverified cleanup of a
privileged surface was found.
