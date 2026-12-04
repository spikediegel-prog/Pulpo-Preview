# PSAT first real path — direct origin → destination, real kernel

Status: **Proposed** (local branch `psat/first-real-direct-path`,
not pushed, no PR). First real PSAT code in Preview; Austin runs
the diff into Pulpo 1.0 later.

## Base and pin

- Base Preview commit: `83fc1fbb3efdaf75818fe4f51e9f7d6ea84517cd`
  (origin/main, merge of PR #176). The branch was first built on
  `6323338` (PR #175 merge) and rebased onto live main on
  2026-12-03 with no conflicts; the pin was re-pinned to the new
  base at the same time (review change 1).
- Pinned handler: `pulpo.kernel.GovernanceKernel`
  (`pulpo/kernel.py`), version `1`, pinned at the base commit above.
  Recorded in code as `pulpo.psat.policy.KERNEL_COMMIT`. The PoC's
  simulated handler (`psat-poc-simulated-kernel-v1`) does not exist
  anywhere in this branch.
- Wire: PSAT wire v1.1, ported from the private PSAT repo
  (spikediegel-prog/PSAT, commit `cff1e1ca`). No wire change: same
  canonical JSON, CRC-in-hash, Ed25519 origin auth only,
  destination-local permits, fragment record, validation buffer,
  replay store with recovery-checkpoint anchor, F4 one-line fix.

## What it is

One direct path, origin → destination, no relay, LAN Scope A only.
The harmless target is just a node — the Dev and/or Beta VM as the
destination node. No consequential action: the hello-agent artifact
is data-only, never `exec()`'d, no file write, no money, no network
effect. The only real effects are the destination kernel checking
the permit, spending it once, and writing evidence.

Layout: `pulpo/psat/` — a separated package. The wire primitives
(`canonical`, `crc32c`, `keys`, `flags`, `envelope`, `buffer`,
`store`, `drift`, `artifact_store`) are ported verbatim from wire
v1.1 with only import paths changed. Two modules are adapted, and
those are the whole of the real integration:

- `pulpo/psat/policy.py` — the destination-local permit registry,
  now backed by the real kernel. Issuing a PSAT permit also mints
  a real kernel permit (`GovernanceKernel.evaluate` on the pinned
  kernel intent); if the kernel denies, no PSAT permit is issued.
- `pulpo/psat/node.py` — `DestinationNode` requires a
  `GovernanceKernel` (TypeError without one). `execute()` spends
  the kernel token through `GovernanceKernel.consume` — that is the
  second permit check. The PSAT replay spend after it is transport
  dedup only and never authorizes anything. The relay is removed;
  `LocalChannel` is direct-only.

The pinned intent is one act in two spellings: the PSAT wire intent
`{actor: psat, action: record, resource: node:<destination>,
cost_ceiling: 10}` (what the envelope hashes) and the real kernel
`Intent("psat", "record", "node:<destination>", cost=0)` (what the
kernel evaluates). Both are recomputed from the pinned handler
table at the destination, never trusted from the wire.

## What it proves (Verified, by test)

- `tests/test_psat_direct_path.py`: **22 passed** (19 original + 3
  for the review changes: kernel/policy identity, pin enforcement,
  named replay-spend refusal). Direct-path
  deliver + execute spends the kernel permit exactly once (a second
  `consume` returns False), the kernel audit chain verifies, the
  PSAT replay store records the spend, PSAT evidence verifies.
- CI: the tests need `cryptography` (`pulpo[authority]`), so they
  skip in the zero-dependency `unit-tests` job (repo convention,
  as in `tests/test_authority_crypto.py`) and run in the dedicated
  `psat` job in `.github/workflows/ci.yml`, which installs
  `.[authority]` and is part of the `test` admission gate.
- Replay after execute refuses (`replay`); tamper refuses with the
  named check (`crc`, `hash`, `signature`, `fragment_rejected`);
  missing fragment never executes; no registry permit refuses
  (`permit_not_found`); expired permit refuses (`permit_expired`);
  wrong destination refuses (`routing_destination`); missing
  `_intent` / `_artifact_name` refuses `body_parse` (F4 fix holds
  on the wire path); tampered transcription refuses
  (`intent_transcription`); state changed between deliver and
  execute refuses (`core_state`) without spending the kernel
  permit; consistent snapshot restore refuses
  (`replay_store_unproven`); drift `UNKNOWN` never blocks execution;
  a RECEIPT alone spends nothing.
- Existing tests re-run: `tests/test_kernel.py` +
  `tests/test_service_boundary.py`: **28 passed**, no regressions.
  No existing test was edited.

## What it does NOT prove

- No mTLS yet: the channel in this branch is in-memory. The wire
  seal is real Ed25519, but transport over a real LAN still needs
  the mTLS layer from the PoC's two-VM harness.
- No relay (courier role deferred), no Scope B / inter-site, no
  key custody ceremony (Q3), no NTS / clock discipline (G1
  step-back limitation stands), no Pulpo router enforcement.
- No Beta install: nothing in this branch runs on a VM yet.
- Execution is simulated and data-only.
- The kernel spend and the PSAT replay spend are two separate
  stores and cannot be atomic: a crash between
  `GovernanceKernel.consume` and `ReplayStore.spend` leaves the
  kernel permit spent with no PSAT execution record (fail-closed
  direction: the permit is burned, nothing executes). Since the
  review, a replay-spend failure after a successful consume is
  recorded as a named `replay_spend_failed` refusal instead of a
  raw exception — the window itself cannot be closed without a
  shared transaction, which the two stores do not have.
- No cold reproduction by a third party; no independent check of
  this Preview port (the v1.1 checks were of the PoC harness).

## PSAT take-over (Mike, 2026-12-04 — DECISION)

P3 is internal to Pulpo's data flow; PSAT takes over at the
application layer, when the agent is built. The PSAT side of the
handoff is `pulpo.psat.handoff.take_over`: it receives the built
agent (artifact, intent, state, scope, destination, permit
reference) and puts it into a PSAT frame — sealed bundle +
handoff receipt (hashes only), or a named refusal
(`handoff_invalid`, `handoff_seal_failed`) with evidence. The
unsealed agent exists only as the function's own locals during
the one call, so an unframed agent can never leave it. The
function spends nothing and checks no permit; it is the governed
entry to `OriginNode.wrap`, which stays as the sealing mechanism.
Full record: `docs/psat-p3-boundary-decision-2026-12-04.md`.
Tests: `tests/test_psat_handoff.py`, 11 tests.

## Independent review — changes applied (2026-12-03)

Review `docs/psat-first-real-path-REVIEW.md` (verdict: APPROVE
WITH CHANGES, minor). All four §4 items applied on this branch:

1. **Rebase + re-pin:** rebased onto live origin/main
   `83fc1fbb` (PR #176, GPU audit-verification wiring into
   `pulpo/kernel.py`) with no conflicts; `KERNEL_COMMIT`
   re-pinned to `83fc1fbb`. PR #176 only adds an optional
   `gpu_audit_verifier` to the kernel constructor and a GPU
   audit-verification path — `evaluate`/`consume` signatures
   are unchanged.
2. **Kernel/policy identity:** `DestinationNode.__init__`
   refuses (`TypeError`) if `policy.kernel is not kernel`.
3. **Pin enforced:** `DestinationPolicy` no longer takes
   `handler_id` / `handler_version` / `kernel_commit`
   overrides, and `issue_permit` takes none either — the
   pinned constants are the only values a policy can hold.
   The reviewer's probe (`evil.Handler` / `99` / `deadbeef`)
   can no longer be constructed.
4. **Named refusal for the crash window:** a `ReplayStore.spend`
   failure after a successful `kernel.consume` raises a named
   `replay_spend_failed` refusal (recorded in evidence)
   instead of a raw exception. The window stays fail-closed.

## Authority, capability, and state — change record

Per `AGENTS.md` (required change record):

1. **Invariant / failure addressed:** PSAT wire v1.1 had no real
   kernel behind it — the PoC's second permit check was simulated.
   This branch makes the destination kernel real.
2. **Authority gained / narrowed / unchanged:** No authority is
   gained. The only new capability is a transport path that can
   *present* a permit to the kernel; the kernel still decides.
   Authority is narrowed in one respect: a destination without a
   `GovernanceKernel` cannot exist (`TypeError`), and a PSAT
   permit cannot exist without a live kernel permit behind it.
3. **Canonical state mutations:** the kernel's own state
   (permit issuance/consumption, audit chain) — governed by the
   kernel, unchanged. The PSAT replay store (SQLite WAL + anchor)
   is transport dedup state, not canonical Pulpo state; it can
   only refuse replays. The PSAT evidence log is downstream-only,
   never permission. No second router, executor, ledger, memory
   system, audit source, or authority plane is added: the kernel
   audit chain remains the one canonical evidence source.
4. **Success and adversarial evidence:** 22 new tests pass (listed
   above); 28 existing kernel/service tests pass. Adversarial
   review below.
5. **Boundary the evidence does not prove:** everything under
   "What it does NOT prove", above — in particular no live network
   proof and no third-party check of this port.
6. **Claim classification:** the test counts and the base/pin
   facts are **Verified** (run locally, counts recorded). That the
   port is safe to deploy is **Unknown** — no Beta install has
   happened. The threat cases in the review below are **Proposed**,
   not history.
7. **Legacy behavior used without copying its control path:** the
   wire primitives are ported from the PSAT PoC (commit cff1e1ca);
   the kernel control path is Preview's own `GovernanceKernel`
   and is not copied or reimplemented.
8. **Temporal transfer:** no relevant historical checkpoint exists
   for this exact integration (the PoC was a standalone harness,
   never in Preview); no temporal replay was run. The lesson
   carried forward is the v1.1 wire itself, already independently
   checked twice in the PoC (25/25, then 53/53 after the F4 fix).

## Adversarial transformation review (SOP)

Analytical only; grants no authority. Purpose: one direct PSAT
path presenting a permit to the real kernel on a test node.
Authority boundary: only `GovernanceKernel.consume` spends; the
PSAT code can refuse, never authorize.

- **Flip:** if the origin were hostile, it can present any
  envelope — but every path through the destination still ends at
  the registry lookup, the recompute, and the kernel consume. No
  control depends on the origin cooperating: the seal, the
  registry, and the kernel token are all checked at the
  destination from local state.
- **Reverse:** for an unauthorized execution to occur, an attacker
  would need a live kernel permit token *and* a matching PSAT
  registry permit *and* a sealed envelope for the pinned intent.
  The earliest boundary making that unreachable is issuance: both
  permits are minted only by the destination, for a pinned intent.
- **Invert:** a correct-looking execution through a forged token
  would not be success — `consume` verifies the token against the
  kernel secret, so a forged token fails closed and is recorded
  as a kernel refusal.
- **Inside-Out:** the component enforcing the rule (the
  destination node) holds the kernel reference — but it cannot
  mint authority: issuance goes through `kernel.evaluate` under
  the pinned policy, and the node cannot issue for an intent the
  pinned handler does not compute. The node cannot ratify its own
  envelope: the seal is verified against the roster, the intent
  against the pinned table, the permit against the registry.
- **Darken:** worst credible bounded case: a stolen origin key
  lets an attacker wrap envelopes — all still refused without a
  destination-issued permit. A stolen kernel secret would let an
  attacker mint kernel tokens — but the kernel secret here is
  generated fresh per test world and never committed; production
  custody of that secret is still open (Q3) and this branch does
  not claim to solve it.
- **Lighten:** least severe reading: this is a test-only transport
  to a test node, execution simulated, no real effect beyond a
  spent test permit and evidence records.
- **Amplify:** repeated replays are the aggregation risk — the
  replay store + kernel one-use spend both refuse them, and the
  anchor refuses a consistent-restore replay. Fleet scale is out
  of scope: one path, one handler, one target.
- **Negate:** the legitimate purpose (prove a governed agent can
  travel to a node and be checked by the real kernel) cannot be
  shown without the transport path itself, but the risky parts
  are already cut: no relay, no network, no exec, no persistent
  permits, no committed secrets.

**Stop/continue decision:** continue to review. No stop condition
fired: no alternate route appeared, no credential-bearing state
was copied or committed, no workaround changed the execution
mechanism, the consequence object (record on node:node-b) matches
the pinned intent exactly.

**Smallest next proof:** a live two-VM run of this branch's code
over mTLS, Dev → Beta, with fresh keys — the same battery the PoC
ran (39/39), against the real kernel. Not done in this branch.

**Remaining unknowns:** mTLS transport, Q3 custody, NTS, router
enforcement, the two-store crash window above, third-party check
of this port.
