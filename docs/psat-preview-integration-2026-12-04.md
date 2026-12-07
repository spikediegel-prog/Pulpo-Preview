# PSAT integration to Preview — the full governed path

Branch `psat/p3-transport`, pushed 2026-12-04 to
`spikediegel-prog/Pulpo-Preview-Private` (Mike: "lets fix both
problems and push", 2026-12-04 15:32 MST — this supersedes "No,
leave it local", 2026-12-04 10:48 MST). No PR, no merge. Base:
Preview `origin/main` `ae54e6d` (PR #177 merged — PSAT first real
path is in main; this branch adds the P3 port, the transport
pieces, and the wiring below). The pushed head SHA is recorded
in the push report; Iron records the pinned SHA at intake.

## Where this goes (Mike, 2026-12-04 13:11 MST)

The private repo `spikediegel-prog/Pulpo-Preview-Private`
(https://github.com/spikediegel-prog/Pulpo-Preview-Private,
created 2026-12-04, empty) is the final Beta build for Austin to
pull the diff off of to put it into the production model of Pulpo:
**Austin runs the diff from that repo into Pulpo 1.0, never direct
to canonical Pulpo1.0.** Nothing here goes straight into the
production model; Austin takes the diff, reviews it, and applies
it to Pulpo 1.0 himself. That is the only route in. The repo
README at the private repo's root is the draft that was at
`~/workspace/pulpo-preview-private-README.md`, with only its
DRAFT-status header removed (it said "not yet pushed", which
stopped being true at push time); all substantive content is
identical to the draft Iron read.

## The path, in order

1. **P3 internal flow** — Pulpo's data flow, inside Pulpo.
   `pulpo/p3/` (framing, bounded ingress/backpressure, TCP) moves
   bytes between Pulpo's own parts. Plumbing only: it never seals,
   signs, permits, authorizes, or executes. A P3 `DeliveryReceipt`
   is not a permit, not an execution ACK, not evidence of anything
   governed. P3 source: private repo `spikediegel-prog/Pulpo-P3`,
   main `06f07e90`; its wire format is a reconstructed P3 candidate
   wire format, not the lost October 8 implementation — interop
   with the lost implementation is Unknown.
2. **Application layer builds the agent** — intent + handler +
   destination + permit reference, already governed.
3. **PSAT take-over** — `pulpo.psat.handoff.take_over` (Mike,
   2026-12-04 13:04 MST: "PSAT could have a function like P3 take
   over and at the end when the agent is built it puts it into a
   PSAT frame"). The built agent in, a sealed PSAT frame out
   (bundle + handoff receipt, hashes only), or a named refusal
   (`handoff_invalid`, `handoff_seal_failed`) with evidence and
   nothing returned. An unframed agent can never leave the
   function. It spends nothing and checks no permit. Full record:
   `docs/psat-p3-boundary-decision-2026-12-04.md`.
4. **mTLS transport** — `pulpo/psat/mtls.py`: TLSv1.3 only, client
   certificate required, roster of SHA-256 fingerprints only.
   P3 frames ride inside the TLS session end to end; no plain-P3
   socket anywhere in the path.
5. **Relay (where present)** — `pulpo/psat/relay.py`: courier only.
   Verifies outer integrity, forwards the same bytes unchanged,
   issues a `COURIER_RECEIPT` with no permit/execution claim.
   Never a node, never executes, holds no kernel/policy/replay/
   artifact store.
6. **Router gate** — `pulpo/psat/router.py`: `RouterGate` built
   from the destination policy, one pinned destination per gate.
   `gated_deliver_over_p3` is the governed delivery path and
   requires a gate; an ungated `deliver_over_p3` is test-only.
   The gate inspects the unpacked envelope first (destination
   pinned, source rostered, key not revoked, live permit
   covering exactly the tuple, read-only) and drops with a named
   check and a hash-chained drop record. It spends nothing.
7. **Destination kernel permit check** — `DestinationNode.deliver`
   re-verifies the seal and the destination-local permit, then
   `execute` spends through Preview's real `GovernanceKernel`
   (`consume`), exactly once. A sealed envelope with no
   destination-local permit is refused here.
8. **Evidence / receipt** — handoff receipt, delivery receipt,
   courier receipt (if relayed), kernel audit chain, destination
   evidence log, router drop records. All hash-chained and
   verified. A receipt proves delivery, never execution.

No second router, executor, ledger, memory system, audit source,
or authority plane (`AGENTS.md`). PSAT wire v1.1 unchanged;
P3 wire format unchanged; no new authority gained, narrowed,
or moved.

## What was wired in this integration (2026-12-04)

* `take_over` was built and tested but used nowhere: the live
  harness called `OriginNode.wrap` directly, and the destination
  served bundles through ungated `deliver_over_p3`. Both are
  now wired: `tests/psat_live/live_mtls_run.py` frames every
  bundle with `take_over` (origin-send) and serves every attempt
  through `gated_deliver_over_p3` with a `RouterGate` built from
  the destination policy (dest-run), recording router drops as
  `refusal:router_<check>` and gate counts in the summary.
* `take_over` is exported from `pulpo.psat`.
* The CI `psat` job (`.github/workflows/ci.yml`) now runs all
  eleven PSAT test modules (it ran two before the boundary work,
  nine after it, ten after the integration module was added);
  the buffer-lifetime module was added here, closing the gap
  found by Iron's F3 (see the group→file map below).
* `tests/test_psat_integration.py` (4 tests) proves the wired
  path in-process over loopback: take-over → mTLS → gate →
  kernel, plus a gate drop (misaddressed, spends nothing), a
  PSAT tamper after take-over (gate passes, destination refuses
  `hash`), and a relay hop in the middle (same bytes, one
  execution, courier receipt verifies).

## Evidence (tests, local)

Python 3.12.3 / pytest 9.2.0, from the repo root, and the CI
path (`python -W error -m unittest`, all eleven PSAT modules):

* PSAT suite: 146 tests, all passing (22 direct-path, 12 over-P3,
  15 mTLS, 15 relay, 6 crash-window, 8 clock, 31 custody,
  16 router, 11 handoff, 4 integration, 6 buffer-lifetime).
* Group→file map (Iron F3 — verified 2026-12-04 by
  `pytest --collect-only`, counts per file, not from memory):
  the eleven groups map 1:1 to eleven test files; no two
  groups share a file. The record previously said the CI `psat`
  job ran "all ten" modules — that was wrong: there are eleven
  PSAT test modules, and the CI job ran only ten of them,
  omitting `test_psat_buffer_lifetime`. The CI job now runs
  all eleven (buffer-lifetime added 2026-12-04).

  | Group | File | Tests |
  |---|---|---:|
  | direct-path | `tests/test_psat_direct_path.py` | 22 |
  | over-P3 | `tests/test_psat_over_p3.py` | 12 |
  | mTLS | `tests/test_psat_mtls.py` | 15 |
  | relay | `tests/test_psat_relay.py` | 15 |
  | crash-window | `tests/test_psat_crash_window.py` | 6 |
  | clock | `tests/test_psat_clock.py` | 8 |
  | custody | `tests/test_psat_custody.py` | 31 |
  | router | `tests/test_psat_router.py` | 16 |
  | handoff | `tests/test_psat_handoff.py` | 11 |
  | integration | `tests/test_psat_integration.py` | 4 |
  | buffer-lifetime | `tests/test_psat_buffer_lifetime.py` | 6 |
  | **PSAT total** | | **146** |

* P3 suite: 14 tests, all passing (`tests/test_p3.py`, 14).
  PSAT + P3: 160.
* With kernel (12) + service-boundary (16): 188 passed.
* ValidationBuffer cap fix (2026-12-04): the latency run found a
  destination capped at 4 distinct envelopes in its lifetime.
  Root cause was `ValidationBuffer.accept()` counting every record
  ever buffered, including completed ones, while
  `DestinationNode.deliver()` never released a completed record.
  Fixed: the cap now counts only live (incomplete, untombstoned)
  envelopes, and the destination releases a completed record
  after reassembly. Replay defence never lived in the buffer — it
  lives in the replay store and the kernel spend, consulted after
  reassembly — so releasing a completed record cannot let a replay
  execute. Proven by `tests/test_psat_buffer_lifetime.py` (6
  tests: 6 sequential deliveries on one destination, concurrent
  cap still refuses a 5th unprocessed envelope, replay of a spent
  envelope still refused, buffer store stays bounded over 12
  deliveries). Residual: tombstoned records are retained forever
  by design (payload-free, one small entry per refused
  envelope_id) — bounding that needs a decision, recorded in the
  fix's report, not guessed here.
* Full suite carries the same pre-existing failures throughout
  (disk installer / installation observation, plus one
  accountability-context test — all verified on the clean tree,
  unrelated to PSAT).

## Live run (Dev → Beta, full path)

Pre-check (2026-12-04, loopback, this branch's harness):
the wired harness ran 7/7 locally on 127.0.0.1 — happy delivered
+ executed, replay refused, PSAT tamper refused `hash`, expired
permit dropped by the router gate (`router_permit_expired` —
the gate pre-filters expired permits; the destination would
refuse `permit_expired`), P3-digest tamper and drop-half as
transport errors, retransmit delivered + executed. Receipts 2,
kernel audit and destination evidence verify, gate counts
pass 4 / drop 1, TLSv1.3 throughout. That proves the harness
wiring; it does not prove the two-VM path.

Full Dev → Beta run: **PASS 7/7, 2026-12-04 13:14:20–13:16:00
MST** — log `docs/psat-integration-live-run-log-beta-2026-12-04.md`,
summary `docs/psat-integration-live-run-beta-2026-12-04.summary.json`,
serve log `docs/psat-integration-live-run-beta-2026-12-04.serve.jsonl`,
sender log `docs/psat-integration-live-run-beta-2026-12-04.origin-send.json`.
Same 7-step plan as the mTLS run, through the full wired path
(`take_over` framing → mTLS P3 → `gated_deliver_over_p3` with a
`RouterGate`): happy delivered + executed, replay refused,
PSAT tamper refused `hash`, expired permit dropped by the router
gate (`router_permit_expired`), P3-digest tamper and drop-half as
transport errors, retransmit delivered + executed. Receipts 2,
kernel audit and destination evidence verify, gate counts pass 4
/ drop 1, TLSv1.3 throughout, receiver snapshot `received` 22 /
`invalid` 1 / `pending_frames` 0. First run, no aborted attempts.
The integration is proven live, not just in tests.

## What remains (decisions, not code)

* **Mike:** durable permit registry (two-store crash window);
  NTS trust decision + vetted client; custody signer identities
  + revocation interpretation; router decisions (a)–(e);
  tombstone-retention bound; whether `take_over` becomes the
  *only* sealing entry (a caller can still call `OriginNode.wrap`
  directly today — the function guarantees only its own outputs);
  PSAT repo push go-ahead + import rewrite + P3/kernel decisions.
  Push of this branch to the private repo
  (`spikediegel-prog/Pulpo-Preview-Private`) is DONE (2026-12-04,
  Mike: "lets fix both problems and push"); Iron's read access
  to the private repo is still an open step for Mike/Austin
  (Iron could not resolve the repo under his credentials).
* **Scope B (inter-site):** blocked — Dev and Beta share one
  LAN; no genuine second site exists. Tailscale was assessed and
  rejected (LAN-in-a-tunnel, not inter-site). Needs a real second
  site with its own WAN egress.
* **Tombstone retention:** refused-envelope tombstones are kept
  forever (payload-free); bounding that retention needs a
  decision — see the buffer fix note above.
* **Cold reproduction / third-party check:** the cold-reproduction
  note exists (`docs/psat-cold-reproduction-2026-12-04.md`); no
  third party has reproduced it, and no independent check of this
  Preview port exists (the v1.1 checks were of the PoC harness).
* **Austin's diff** into Pulpo 1.0 is his step, not started:
  he pulls the diff from the private repo
  (`spikediegel-prog/Pulpo-Preview-Private`, the final Beta
  build) into the production model of Pulpo — never direct to
  canonical Pulpo1.0.

## Claim classification

**Correction (2026-12-04, Iron F1):** the previous version of
this block contradicted the body of this document. The body
reported the full-path live run as PASS 7/7, 2026-12-04
13:14:20–13:16:00 MST, with four named artifacts, and concluded
"the integration is proven live" — while this block said the
full-path live run was "pending at the time of writing" and
graded the wired path "Verified … per their own suites and
live logs". Both cannot be current. The run DID happen (see
"Live run" above); the block was stale. It is corrected below.
Nothing in this record is graded "Verified" by its author:
only the builder has checked this tree so far, and under
canonical `AGENTS.md` the independent checker's grades are
the checker's to give. Iron re-grades every claim in his
review; this block states only what the builder can state.

**Recorded:** the wired path in tests (integration suite, 4/4);
the take-over function (11 tests); mTLS, relay, gate, custody,
clock, crash-window behavior per their own suites; the live-run
results cited above, including the full-path Dev → Beta run
PASS 7/7, 2026-12-04 13:14:20–13:16:00 MST, with its four
artifacts (log, summary JSON, serve JSONL, origin-send JSON).
**Verified:** nothing in this record — no claim here has been
independently checked yet.
**Unknown:** interop with the lost October 8 P3 implementation;
Scope B behavior; third-party reproduction.
