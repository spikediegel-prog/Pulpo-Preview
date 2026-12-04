# PSAT over P3 — P3 transport ported into Preview

P3 is how Pulpo moves data between its own parts. It is plumbing,
not permission — moving data can never grant it.

## Source

* P3 source: private repo `spikediegel-prog/Pulpo-P3`, main head
  `06f07e9002489ee544d07399ba2f2d83955cc26a` ("P3 is how Pulpo
  moves data between its own parts. It's plumbing, not permission
  — moving data can never grant it.").
* Base: Preview `origin/main` `ae54e6d` (PR #177 merge, PSAT first
  real path). Rebased 2026-12-04: the three PSAT cherry-pick
  commits dropped as already applied in main; the P3 commits
  (`a8612c0`, `92366bd`, `61b45ce`) rebased cleanly with no
  conflicts, tree byte-identical to the pre-rebase branch.
  `KERNEL_COMMIT` (`83fc1fbb`, in `pulpo/psat/policy.py`) was
  NOT re-pinned: it pins the `GovernanceKernel` code, and
  `pulpo/kernel.py` is byte-identical between `83fc1fb` and
  `ae54e6d` (the merge only adds PSAT files plus an empty
  trigger commit), so the pinned handler is unchanged.
* PSAT code: now in main via merged PR #177 (merge commit
  `ae54e6d`); this branch adds only the P3 port and wiring.
* Branch: `psat/p3-transport`. Live Dev -> Beta run PASS 7/7
  (see `docs/psat-p3-live-run-log-beta-2026-12-03.md`).
  Local only — not pushed, no PR (Mike: "No, leave it local",
  2026-12-04 10:48 MST). An earlier version of this line claimed
  the branch was pushed and a PR opened; that was wrong
  (corrected 2026-12-04 — `git ls-remote origin
  psat/p3-transport` returns no remote branch). Mike merges
  himself, when he says so.
* mTLS (2026-12-04, commit `2102577`, local only): the named
  gap is closed in-repo — `pulpo/psat/mtls.py`
  (`MTLSTCPReceiver`, `mtls_send_frames`, `send_bundle_mtls`):
  TLSv1.3 only, client certificate required, roster of
  SHA-256 fingerprints only, no P3 or PSAT wire change. Live
  Dev -> Beta run PASS 7/7 over the real transport, no proxy
  (see `docs/psat-mtls-live-run-log-beta-2026-12-04.md`).
  Tests: `tests/test_psat_mtls.py`, 15 tests (unit +
  loopback, all five PoC negatives).

## Boundary (Mike, 2026-12-04 — DECISION)

P3 is internal to Pulpo's data flow. PSAT takes over at the
application layer, when the agent is built. Full record:
`docs/psat-p3-boundary-decision-2026-12-04.md`.

* **Handoff point, named:** internal P3 flow ends → application
  layer builds the agent → PSAT seals and transports. Nothing
  before that point is PSAT; nothing after that point is raw P3.
* **The handoff is a function, not a buffer:**
  `pulpo.psat.handoff.take_over` receives the built agent
  (artifact, intent, state, scope, destination, permit reference)
  and puts it into a PSAT frame — sealed bundle + handoff receipt
  (hashes only), or a named refusal (`handoff_invalid`,
  `handoff_seal_failed`) with evidence. An unframed agent can
  never leave the function: the unsealed agent exists only as the
  function's own locals during the one call. The function spends
  nothing and checks no permit; the destination kernel's permit
  check at execution is unchanged.
* **P3 may not** seal, sign, permit, authorize, execute, or carry
  authority. **PSAT may not** reach inside the internal P3 flow.
  The bridge (`pulpo/psat/p3_transport.py`) is the single place
  PSAT touches P3 framing: it owns all frame encoding
  (`encode_frames`, `pack_bundle_bytes`); `pulpo/psat/mtls.py`
  writes only bytes the bridge encoded. `MTLSTCPReceiver` is a
  declared exception — a TLS terminator subclassing P3's
  `TCPReceiver`, adding only the TLS socket and the roster check,
  with all framing/ingress inherited from P3 untouched.
* **What does not change:** the P3 wire format (reconstructed P3
  candidate wire format; not the lost October 8 implementation —
  interop Unknown), PSAT wire v1.1, the kernel permit check at the
  destination.

## What was ported, and where

`pulpo/p3/` — the whole `pulpo_p3` package, byte-identical to the
P3 source at the commit above (verified by SHA-256 per file):

* `framing.py` — `Frame`, `FrameDecoder`, `FrameError`,
  `HEADER`, `MAGIC`, `VERSION`, `MAX_PAYLOAD`, `encode_frame`,
  plus `decode_frame`.
* `flow.py` — `BoundedIngress`, `BackpressureError`, plus
  `DeliveryReceipt`.
* `tcp.py` — `TCPReceiver`, `TCPSettings`, plus `send_frames`.
* `batching.py` — `BatchHandoff`, `Settings`, `Batch`
  (ported verbatim, not wired: the PSAT path does not batch,
  and upstream states TCPReceiver does not enable it).
* `__init__.py` — upstream exports verbatim.

Why `pulpo/p3/` and not `pulpo/psat/p3.py`: P3 is a general
transport, not PSAT-specific — it carries opaque bytes for any
Pulpo part, imports only the standard library, and must stay
usable without PSAT or the kernel. The PSAT-specific wiring
lives separately in `pulpo/psat/p3_transport.py`, which imports
`pulpo.p3` and nothing else new: `pack_bundle`,
`unpack_frames`, `send_bundle`, `deliver_over_p3`.

## Probe vs repo differences

The guardian probe
(`docs/evidence/guardian-security-2026-10-12/p3_probe.py`)
specifies `framing`, `flow`, and `tcp` exactly as the repo
implements them — every probe case passes against the port
unmodified in shape. Differences, repo as authority:

1. `framing.py` adds `decode_frame` (single-shot decode) and
   `FrameError.completed` (validated frames before a feed
   error). The probe does not use either.
2. `flow.py` adds `DeliveryReceipt` (returned by `offer`).
   The probe ignores the return value.
3. `tcp.py` adds `send_frames`, `wait_for_frame`, and the
   async-context-manager protocol. The probe does not use them.
4. `batching.py` (idle-aware batching over the one FIFO
   handoff) exists in the repo and is not in the probe at all.
5. The repo's framing docstring states the wire format is a
   "reconstructed P3 candidate wire format; not the lost
   October 8 implementation" — the format is a reconstruction,
   not the original. The port keeps that provenance.
6. The repo also contains benchmarks, examples, an
   integration test against a SENTRY router, and its own test
   files. Those were not ported: benchmarks/examples are not
   product code, the SENTRY integration test targets a router
   Preview does not have, and the repo's unit tests were
   adapted into `tests/test_p3.py` instead of copied.

No probe case contradicts the repo. No repo behaviour in the
ported modules contradicts the probe.

## How PSAT rides on P3

The PSAT envelope is the payload inside P3 frames, never the
other way round. One bundle travels as one length-prefixed
container (`{"version": 1, "body_b64": ..., "envelope": ...}`)
chunked across P3 frames at `max_payload`, one stream, one
bundle at a time, contiguous sequences. The container carries
the sealed canonical body bytes — from which the destination
rebuilds the exact PSAT fragments with `fragment_envelope` —
plus the envelope dict that arrived alongside them (transit
seal, `_intent`, `_artifact_name`).

* The two buffers stay separate: P3 frames wait in the
  receiver's `BoundedIngress` handoff; PSAT fragments wait in
  the destination's `ValidationBuffer`. P3 backpressure can
  never spill into, or be mistaken for, PSAT validation.
* The two digests stay separate: the P3 frame digest
  (SHA-256 over the frame payload) is an accident check only.
  A frame whose P3 digest fails never reaches the PSAT buffer;
  a frame whose P3 digest passes is still fully re-validated
  by PSAT (CRC, then hash, then signature). A tampered PSAT
  body inside a correctly re-encoded P3 frame is refused by
  PSAT, not by P3 (tested).
* Delivery and execution stay separate, as in the direct
  path: `deliver_over_p3` delivers (RECEIPT, spends nothing);
  `execute` is a separate call that spends the kernel permit
  once via `GovernanceKernel.consume`.
* A bundle that never completes (dropped frame, closed
  connection, timeout) is never delivered:
  `deliver_over_p3` raises `P3TransportError` and the
  destination's `deliver` is never called, so no permit is
  spent. Retransmission is the host's explicit decision — P3
  sends no retry — and retransmitting the same frames for the
  same envelope/permit is safe: the first successful delivery
  + execute spends once, a second delivery refuses as replay.
* `deliver_over_p3`'s timeout bounds the whole bundle, not
  each frame, so a slow-drip peer cannot hold the loop open
  one frame at a time.

## Required change record (AGENTS.md)

1. **Invariant / failure addressed.** Pulpo's parts had no
   bounded way to move a PSAT envelope between nodes: the
   direct path used an in-process `LocalChannel`. This adds
   a bounded, transport-only carrier (P3) and wires PSAT over
   it without changing PSAT wire v1.1, the kernel
   integration, or any permit semantics.
2. **Authority gained, narrowed, or left unchanged.**
   Unchanged. P3 grants no authority: it transports opaque
   bytes, holds no kernel, executor, state backend, signing
   material, or credential, and exposes no dispatch
   operation. A P3 `DeliveryReceipt` is not a permit, not an
   execution ACK, and not evidence of a governed effect. The
   destination's second permit check is still the real
   `GovernanceKernel.consume` at `execute` time only.
3. **Canonical state mutations introduced or exposed.**
   None. P3's retained state is volatile bounded frames,
   diagnostic counters, and TCP readers/writers/tasks. The
   only canonical mutation in the path is the one that
   already existed: the kernel permit spent once by
   `execute`, governed by `GovernanceKernel.consume` and the
   PSAT replay store (dedup only). No new canonical writer,
   router, executor, ledger, memory system, audit source, or
   authority plane was added.
4. **Exact success and adversarial evidence.** See
   "Evidence" below: 23 new tests pass (11 P3, 12 PSAT-over-
   P3), and the pre-existing suites re-run green
   (22 PSAT direct-path + 12 kernel + 16 service-boundary =
   50). Adversarial cases covered: oversized/truncated/bad-
   digest frames, fragmented maximum frame, 10,000-frame
   coalescing, handoff count/byte exhaustion, TCP oversized
   header, slow partial headers + connection limit, flood
   queue exhaustion, P3 digest tamper, PSAT seal tamper
   inside a valid P3 frame, replay over P3, expired permit
   over P3, dropped bundle + retransmit, failed-bundle drain
   so the next delivery succeeds, P3 backpressure.
5. **Boundary the evidence does not prove.** Loopback only
   for the mTLS negatives (wrong CA, wrong fingerprint,
   expired cert, no client cert, tampered cert — all
   loopback-tested in `tests/test_psat_mtls.py`; not re-proven
   live). The live LAN run proves the happy-path mTLS
   transport (TLSv1.3 every attempt, fingerprint roster both
   ways — see `docs/psat-mtls-live-run-log-beta-2026-12-04.md`),
   but no authentication/encryption claim beyond that run:
   P3 itself still has none by design (header fields and the
   frame digest are unauthenticated; the PSAT signature is
   the only authentication, and it authenticates origin
   only). Per-connection/handoff limits are not an OS-wide
   memory/socket resource proof. One stream carries one
   bundle at a time; interleaved bundles on one stream are
   refused, not multiplexed. No deployment/permission
   isolation proof (same deferred item as upstream).
6. **Claim classification.**
   * **Verified:** the ported modules are byte-identical to
     Pulpo-P3 `06f07e90` (SHA-256 per file); the 21 new tests
     and 50 re-run tests pass on this branch (see Evidence).
   * **Recorded:** the P3 source commit, the cherry-picked
     PSAT commits, and the probe-vs-repo differences above.
   * **Inferred:** that the reconstructed wire format is
     adequate for Preview's use — it is a reconstruction,
     not the lost October 8 implementation (upstream's own
     statement).
   * **Proposed:** using P3 as the PSAT carrier on a LAN
     (this branch is the proposal; no live run yet).
   * **Unknown:** behaviour on a real LAN under loss/delay,
     and any OS-level resource behaviour beyond the tested
     bounds.
7. **Legacy behaviour source used without copying its
   control path.** Pulpo-P3 (`06f07e90`) supplied the
   transport modules, ported verbatim; PSAT wire v1.1
   (`cff1e1ca` via the cherry-picked Preview commits)
   supplied the envelope. Neither control path was copied
   into the other: P3 never calls PSAT or the kernel, and
   PSAT never calls P3 except through the bridge's explicit
   `pack` / `send` / `deliver` calls, which the host owns.
8. **Temporal-transfer evidence.** No relevant historical
   checkpoint exists for this lesson: P3 was never installed
   in Preview before, and the reconstructed format has no
   earlier Preview state to replay against. No temporal proof
   is manufactured.

## Adversarial transformation review (analytical only)

* **Flip:** a hostile peer controls bytes and IDs. It can
  fill the bounded handoff (closed connection, counted),
  send oversized/truncated/corrupt frames (rejected before
  payload read / before buffering), or send a validly framed
  PSAT tamper (refused by PSAT's own checks). It cannot mint
  a permit, a signature, or a kernel token.
* **Reverse:** a governed effect requires the destination's
  independent validation and the kernel's `consume` at
  `execute`. Transport arrival, buffering, and receipts are
  never permits.
* **Invert:** delivered bytes and `DeliveryReceipt` never
  authorize or prove execution. A RECEIPT alone spends
  nothing (tested in the direct-path suite; unchanged here).
* **Inside-Out:** the transport owns no validator, signing
  key, or canonical write capability. It imports only the
  standard library plus its own modules.
* **Darken:** malformed, partial, oversized, and slow peers
  face bounded rejection (tested: oversized header, slow
  partial header, flood, connection limit, frame timeout).
* **Lighten:** the payload digest and stream/sequence IDs
  are not authentication. The PSAT origin signature is
  verified by PSAT, and destination authority is the
  destination-local permit + kernel token, never the
  signature.
* **Amplify:** duplicates remain transport data. A second
  delivery of the same envelope is refused as replay; a
  second `execute` finds no delivery. Retransmission before
  any delivery is safe because delivery itself spends
  nothing.
* **Negate:** no alternate authority path was added. The
  existing destination validation and kernel gate are the
  only path to execution; P3 adds a carrier, not a gate.

This review grants no authority. No alternate route,
capability duplication, credential-state export, or
unverified cleanup was found.

## Evidence

Run locally on this branch with the PSAT venv
(Python 3.12.3 / pytest 9.2.0), from the repo root:

* `tests/test_p3.py` — 11 passed (7 parser/flow/batching,
  4 live loopback incl. `send_frames` round-trip).
* `tests/test_psat_over_p3.py` — 12 passed (pack/unpack
  round-trip + execute-once, noncontiguous-sequence refusal,
  bad `max_payload` refusal, default frame size fits a
  default receiver, TCP loopback deliver+execute,
  replay refusal, P3 digest tamper, PSAT tamper inside a
  valid P3 frame, expired permit, drop-then-retransmit,
  failed-bundle drain so the next delivery succeeds,
  backpressure-never-delivers).
* Re-run, unchanged: `tests/test_psat_direct_path.py`
  (22) + `tests/test_kernel.py` (12) +
  `tests/test_service_boundary.py` (16) — 50 passed.

Total on this branch for the touched area: 73 passed,
0 failed.

## Independent review changes (docs/psat-p3-transport-REVIEW.md)

Verdict APPROVE WITH CHANGES; all three required changes
applied on this branch, no other behaviour changed:

1. CI: `tests/test_psat_over_p3` added to the `psat` job in
   `.github/workflows/ci.yml` (unittest run + compileall),
   so the over-P3 tests execute in CI instead of nowhere.
2. `max_payload` defaults reconciled by lowering the bridge
   default: `send_bundle` / `pack_bundle` now default to
   `DEFAULT_MAX_PAYLOAD` = 65_536, the same as a default
   `TCPReceiver` (`TCPSettings.max_payload`) — a sender using
   defaults fits a receiver using defaults. The 1 MiB
   `MAX_PAYLOAD` stays the absolute protocol ceiling for an
   explicitly configured larger receiver; an explicit sender
   value must still be ≤ the receiver's own `max_payload`.
3. Stale frames drained on failure: `deliver_over_p3` now
   drains the receiver handoff whenever it raises
   `P3TransportError`, so a failed bundle's leftover frames
   cannot poison the next delivery. A refusal from
   `destination.deliver` itself drains nothing (its frames
   were already consumed). Covered by
   `test_failed_bundle_does_not_poison_next_delivery`.

## Deliberately left out / not verified

* No push, no PR, no merge, no deploy, no live (LAN/VM)
  run — local build + tests only, per the authorisation.
* `batching.py` ported verbatim but not wired into the PSAT
  path and not enabled by `TCPReceiver` (upstream's own
  boundary).
* Upstream benchmarks, examples, and the SENTRY integration
  test were not ported (see "Probe vs repo differences").
* No LAN behaviour, latency, or throughput measurement; no
  deployment isolation proof. mTLS is now in-repo and live-run
  (see the note in "Source" and
  `docs/psat-mtls-live-run-log-beta-2026-12-04.md`); the mTLS
  negatives remain loopback-tested only.
