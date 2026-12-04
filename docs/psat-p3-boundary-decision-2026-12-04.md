# PSAT / P3 boundary decision — P3 internal, PSAT takes over at the application layer

## Mike's decision, verbatim

2026-12-04 13:02 MST:

> "for PSAT and P3, Lets have P3 internal to the pulpo data flow and
> then when it reaches the end to the application layer to build the
> agent thats when PSAT takes over when the agent is built."

2026-12-04 13:03 MST (the gap):

> "I suppose there could be a hand off or some measure to mitigate
> that gap"

2026-12-04 13:04 MST (the handoff, refined):

> "PSAT could have a function like P3 take over and at the end when
> the agent is built it puts it into a PSAT frame."

## Interpretation

* **P3 is internal to Pulpo's data flow.** Plumbing only, inside
  Pulpo, moving data between its own parts. It never grants
  permission, never seals, never authorizes, never executes.
* **PSAT takes over at the application layer, at the point the agent
  is built.** The built agent — intent + handler + destination +
  permit reference, already governed — is sealed by PSAT into its
  envelope, and PSAT carries it to its destination. PSAT is the
  boundary at the app layer, not inside the internal flow.
* **The handoff point is named:** internal P3 flow ends → application
  layer builds the agent → PSAT seals and transports. Nothing before
  that point is PSAT; nothing after that point is raw P3.

## The handoff: a named PSAT function, not a buffer

The handoff is `pulpo.psat.handoff.take_over` — a single, stateless,
atomic function. It is the handoff, not an extra layer around it.

* **Inputs (the built agent):** artifact bytes + name, intent, state,
  scope, destination node id, and a reference to a destination-local
  permit (`permit_id` with issue/expiry times), plus handler id/version.
* **Outputs:** exactly `{"bundle", "receipt"}` — the sealed PSAT bundle
  (wire v1.1 unchanged) and a handoff receipt carrying hashes only
  (`built_hash` of the built agent, `sealed_hash` of the sealed body
  bytes, envelope id, destination, permit reference, seal time).
* **Or a named refusal with evidence:** bad shape → `handoff_invalid`;
  sealing failure → `handoff_seal_failed`. A failed call returns
  nothing: no partial bundle, no half-built agent, nothing
  transportable. The refusal is recorded (same hash-chained
  `EvidenceLog` the destination already uses — no second ledger)
  when a log is passed.
* **The guarantee:** an unframed agent can never leave the take-over
  function. The unsealed agent exists only as the function's own
  arguments and locals during the one call — the quarantine is the
  call frame, not a persistent holding. There is no slot, no queue,
  no store, so there is nothing to leak, nothing to drop silently,
  and nothing for a later step to pick up unframed. The function
  spends nothing and checks no permit.

The earlier handoff-buffer design (a quarantined single-use buffer
with slots) was considered and set aside by Mike's refinement: the
receipt and named-refusal ideas survive inside the function; the
buffer does not. Two other designs were considered and not chosen:

* **Seal-at-build** (the builder seals inline, no standalone unsealed
  agent object): couples the app-layer builder to PSAT and moves the
  gap into the builder's own locals instead of closing it, with no
  receipt and no named refusal at the crossing.
* **Signed build attestation** (the builder signs the built agent,
  the seal verifies it): adds a build key and a new trust surface the
  model does not need — origin Ed25519 already authenticates origin —
  and still leaves the unsealed agent in the clear before the check.

## What P3 may and may not do

* May: frame bytes, bound ingress, apply backpressure, move bytes
  over TCP, count frames, drop oversized or malformed frames.
* May not: seal, sign, permit, authorize, execute, hold a kernel,
  keep a ledger, decide a destination, or carry authority of any
  kind. A P3 `DeliveryReceipt` is not a permit, not an execution
  ACK, and not evidence of anything governed. Moving data can never
  grant permission.

## What PSAT may and may not do

* May: seal a built agent into its envelope at the take-over
  function, carry the sealed envelope, verify it at the destination,
  refuse with a named check, and record evidence downstream.
* May not: reach inside the internal P3 flow, grant authority
  (authority stays destination-local, checked by the destination
  kernel at execution), execute, or create a second router, executor,
  ledger, memory system, audit source, or authority plane
  (`AGENTS.md`).

## Boundary check (2026-12-04, branch `psat/p3-transport` HEAD `8b1af63` + this work)

Checked by grep over the branch, before and after the fix below:

* **`pulpo/p3/` — clean.** No permit/kernel/ledger/signing/replay/
  authority logic. Every matching term is an explicit denial in a
  docstring ("No governance authority is granted", "This is NOT a
  governance permit", "no dispatch or governed capability").
* **`pulpo/psat/relay.py` — compliant.** Uses only the bridge
  (`pack_bundle`, `read_bundle` from `p3_transport.py`); it does no
  framing itself.
* **`pulpo/psat/mtls.py` — one violation, fixed.** `mtls_send_frames`
  called P3's `encode_frame` directly (a second framing site outside
  the bridge) and `mtls.py` imported it. Fixed: the bridge now owns
  all frame encoding (`encode_frames` / `pack_bundle_bytes` in
  `p3_transport.py`); `mtls.py` only writes bytes the bridge encoded,
  over the verified TLS session. No behavior change; mTLS tests
  re-run green.
* **`pulpo/psat/mtls.py`, `MTLSTCPReceiver` — declared exception, not
  a violation.** It subclasses P3's `TCPReceiver`, but it adds only
  the TLS server socket and the fingerprint-roster check in the
  connection callback; all frame parsing, ingress, backpressure, and
  handoff behavior is inherited from P3 untouched. Moving it into
  `pulpo/p3/` would violate "P3 has no TLS by design", and
  reimplementing the receiver in PSAT would duplicate P3. Recorded
  here so the exception is explicit, not silent.
* **Tests using `encode_frame` directly** (`tests/test_psat_over_p3.py`,
  `tests/psat_live/live_latency_run.py`) are test scaffolding
  simulating raw P3 peers, not production logic. Not changed.

## What this does NOT change

* P3 wire format — the reconstructed P3 candidate wire format, not
  the lost October 8 implementation; interop with the lost
  implementation is Unknown. That caveat stays.
* PSAT wire v1.1 — unchanged. `take_over` calls the existing
  `OriginNode.wrap`; it adds a governed entry to it, not a new seal.
* The kernel permit check at the destination — unchanged. A sealed
  envelope with no destination-local permit is still refused there,
  and execution still spends through `GovernanceKernel.consume`.
* No authority gained, narrowed, or moved. The take-over spends
  nothing and decides nothing about permits.

## Change record (per `AGENTS.md`)

1. Invariant addressed: the P3 → application layer → PSAT crossing
   must not leak authority, drop a built agent silently, or let an
   unsealed agent be transportable.
2. Authority: unchanged. No new authority plane; the permit check
   stays at the destination kernel.
3. Canonical state mutations: none introduced. The take-over holds
   no canonical state; evidence appends go to the caller's existing
   `EvidenceLog`.
4. Evidence: `tests/test_psat_handoff.py`, 11 tests (happy path,
   receipt hash match, end-to-end deliver + execute, hashes-only
   receipt, statelessness, four named-refusal cases, evidence-log
   success and failure, no-log case). Full PSAT + P3 suite
   150/150 after this work (was 139/139); with kernel +
   service-boundary, 178 passed.
5. Boundary the evidence does not prove: the live harnesses still
   call `OriginNode.wrap` directly — `take_over` is proven in tests,
   not yet wired into a live Dev → Beta run. A caller can still
   bypass `take_over` and hand a hand-built bundle to `send_bundle`;
   the function guarantees only its own outputs, not every path a
   caller might take.
6. Claim classification: **Verified** for the boundary check, the
   function, and the test counts above; **Proposed** for wiring
   `take_over` into the live path (see "Remains").
7. Legacy behavior source used without copying its control path:
   P3 source is the private repo `spikediegel-prog/Pulpo-P3`, main
   `06f07e90`.
8. Temporal transfer: no relevant historical checkpoint exists for
   this boundary; the take-over is new, not a reused lesson.

## Correction recorded while writing this

`docs/psat-p3-transport.md` claimed the branch was "Pushed and PR
opened 2026-12-04" (added in commit `69ac96b`). That is wrong:
`git ls-remote origin psat/p3-transport` returns no remote branch,
and the branch is local only (18 commits ahead of `origin/main`),
per Mike's "No, leave it local" (2026-12-04 10:48 MST). The line
was corrected to local-only with this work.

## Remains

* Wire `take_over` into the live harness / application-layer build
  path and prove it with a live Dev → Beta run (tests prove the
  function; the live path still calls `wrap` directly).
* The CI `psat` job now runs all PSAT test modules (this work
  extended it from direct-path + over-P3 only); verify it stays
  green on the next push — the branch is local only until Mike
  says otherwise.
* Open decisions from the 2026-12-04 finish-up still stand
  (durable permit registry, NTS, custody signer identities, router
  (a)–(e), ValidationBuffer 4-envelope cap, PSAT repo push). None
  are changed by this decision.
