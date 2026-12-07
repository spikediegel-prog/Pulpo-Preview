# PSAT router enforcement (item 11) — 2026-12-04

**Branch:** `psat/p3-transport`, local only. **Status: built, tested.**

The Pulpo router is the enforcement point for the governed path:
no alternate path, default-deny segmentation, the router is
where a PSAT envelope either passes (permit checked,
destination pinned) or is dropped.

## What router code already existed

None — no router implementation exists in Preview. What exists
is the handoff to the one router that lives outside this code:

* `pulpo/p3/flow.py` — `BoundedIngress.take_for_existing_router()`,
  "Transport-only bounded handoff to an existing router, never
  a second router";
* `pulpo/p3/tcp.py`, `pulpo/p3/batching.py` — the same handoff;
* `docs/psat-p3-transport.md` — "the SENTRY integration test
  targets a router Preview does not have".

AGENTS.md forbids a second router, and the task forbids
duplicating the Pulpo Router. So this branch does not build a
router. It builds the enforcement point AT the one router.

## What was built

`pulpo/psat/router.py` (new) + an optional `gate=` on
`deliver_over_p3` (`pulpo/psat/p3_transport.py`).

- **`RouterGate`** — built from the destination's policy: the
  pinned destination is the policy's node id, the pinned
  origins are the policy's pinned keys, the revocation
  tombstones are the policy's, and the permit check is the
  policy's read-only `authorize` (it spends nothing).
  `inspect(envelope)` passes or drops, in this order:
  1. `router_envelope` — core / authority / routing present;
  2. `router_destination` — routing destination is the pinned
     destination, permit reference names the same destination
     (segmentation: one gate serves one destination segment);
  3. `router_key_revoked` — transit seal's claimed fingerprint
     not tombstoned (before the source check, so a revocation
     is named as a revocation);
  4. `router_source` — routing source is a pinned origin;
  5. `router_<permit check>` — the policy's check name with a
     `router_` prefix (permit exists, not revoked, handler /
     destination / intent / scope match, unexpired, kernel
     token present, reference expiry agrees with the registry).
  Every drop appends a hash-chained bundle-format record
  (kind `router_drop`: envelope, failed check, reason — no
  permit field, no destination-outcome claim, per Iron's Q7
  discipline) and increments a per-check count. A gate without
  a policy cannot exist (`TypeError`): a gate with no permit
  registry passes nothing.
- **`gated_deliver_over_p3`** — the governed entry point:
  reads one bundle from the receiver, runs the gate, calls
  `destination.deliver` only on a pass. The gate is required
  (`TypeError` without one). A gate drop delivers nothing —
  no receipt, no permit spent — and drains nothing (the bundle
  was fully read; the handoff holds only later bundles'
  frames). A transport failure still raises
  `P3TransportError` exactly as before.
- **`deliver_over_p3(..., gate=None)`** — the ungated call
  remains for destination-isolation tests only; the governed
  deployment always passes a gate.

What the gate does NOT do (the destination still does it;
the gate is a pre-filter, never a substitute): it does not
verify the transit seal (a forged seal passes the gate and is
refused at the destination — tested); it does not spend
anything; it does not recompute the canonical intent.

## Assumptions stated, not hidden

- **Co-location.** The gate holds the destination's policy
  object, so the router and the destination policy are
  co-located on the appliance — the Pulpo appliance IS the
  router and the governance node. A split router/destination
  would need a permit-check protocol that does not exist yet.
- **No alternate path is a deployment property.** In-process
  code cannot prevent a local caller from invoking
  `destination.deliver` directly. The guarantee is that the
  destination does not listen on the network; only the
  router-facing receiver does, and its delivery path is the
  gated one. This module is the code half of that.
- **The gate's clock is a pre-filter.** The gate reads the
  expiry with its own clock (the destination's clock
  discipline in the tests); the destination's clock is
  authoritative at deliver, and the destination re-checks.
- **Non-PSAT frames never reach the gate.** A frame that does
  not unpack as a PSAT container is refused as
  `P3TransportError` at the transport layer, before the gate.

## What it does NOT prove / boundaries

- No live run. The gate is exercised over real TCP loopback
  through the P3 receiver by the tests, on the same code path
  the live mTLS run already proved; no VM run was needed.
- The gate inspects the envelope dict as unpacked. A
  tampered body inside a correctly re-encoded container is
  refused by the destination's seal checks, not by the gate.
- One gate serves one destination. Multi-destination routing
  is a decision for Mike (below).
- The ungated `deliver_over_p3` still exists for tests. If
  Mike wants the ungated path removed from production builds,
  that is a deployment decision (below).

## Decisions needed from Mike

1. **Where does the permit check live, in the real
   deployment?** Built here: the gate holds the destination
   policy in-process (co-located appliance router +
   destination). Options: (a) keep co-location — the Pulpo
   appliance is the router and the governance node, one box;
   (b) split router/destination, with the router querying the
   destination's permit registry over a governed channel
   (new protocol, not designed); (c) the destination pushes
   permit references to the router (replication, new trust
   surface, not designed). This build assumes (a).
2. **What happens to non-PSAT traffic on a governed segment?**
   Options: (a) governed segments carry PSAT only — the
   router drops everything else (strict default-deny);
   (b) non-PSAT traffic follows the router's existing rules
   and the PSAT gate applies only to the P3/PSAT path;
   (c) governed segments are separate from management
   traffic by interface/VLAN, decided per deployment.
3. **How is segmentation expressed?** Built here: one gate
   per destination, the pinned destination is the segment.
   Options: (a) keep one-gate-per-destination;
   (b) a multi-destination gate holding several destination
   policies (needs a routing table — not built);
   (c) segmentation by interface/segment id rather than by
   destination node id.
4. **Should the ungated `deliver_over_p3` be removed from
   production builds?** Options: (a) keep it (test-only,
   documented); (b) remove the ungated path so the only
   network delivery is the gated one. Note the in-process
   boundary above: removing it still does not stop a local
   caller from invoking `destination.deliver` directly.
5. **Router clock source.** Built here: the gate takes a
   `now_ns` callable (the destination's disciplined clock in
   tests). Options: (a) the router shares the destination's
   clock discipline (co-located); (b) the router runs its own
   clock discipline with its own high-water mark; (c) the
   gate does no expiry pre-filter at all and leaves expiry
   entirely to the destination (drops only on permit
   existence/pin, not on expiry).

## Evidence

- New tests: `tests/test_psat_router.py` — **16 passed**.
- PSAT suite: **125 passed** (78 + 31 custody + 16 router),
  no regressions.
- Full suite: run after this commit; counts in the commit
  message / report (baseline 2200 passed, 6 pre-existing
  failures, 98 skipped, 1 xfailed; after item 8: 2231 passed,
  same 6 failures).

## Adversarial transformation review (AGENTS.md)

- **Flip:** a hostile peer that reaches the receiver still
  faces the gate before the destination: an unrostered source,
  a revoked key, or a missing/expired permit is dropped
  before any receipt or spend. A compromised gate process
  could pass anything — but the destination re-verifies
  everything (seal, intent, permit, spend), so a lying gate
  cannot cause an execution the destination would refuse.
  The gate's own evidence log is downstream-only.
- **Reverse:** for an unpermitted envelope to execute, it must
  pass the gate AND the destination's full checks. The
  earliest boundary is the gate's permit check; the second
  is the destination's identical check plus seal and intent
  recomputation. Removing the gate leaves the destination
  checks intact — the gate is defense in depth, not the sole
  check.
- **Invert:** a delivery that reached the destination through
  an ungated call is outcome-correct but transition-illegitimate
  for the governed path. The ungated call is kept only for
  destination-isolation tests and is named as such; decision
  4 is whether to remove it from production builds.
- **Inside-Out:** the gate reads the permit registry but
  cannot issue, revoke, or spend permits — it holds a
  reference to the policy, not a writer. It cannot enlarge
  trust (pinning is the custody ceremony's job) and cannot
  ratify its own passes (the destination's receipt and the
  kernel's audit chain are the execution evidence).
- **Darken:** the router and the destination policy are
  co-located, so a compromised appliance compromises both —
  the gate adds no new trust domain beyond the appliance
  itself. A split router/destination (decision 1b/1c) would
  create a new one and needs its own design.
- **Lighten:** a dropped envelope spends nothing (proven by
  the same-permit re-delivery test) and leaves a named,
  hash-chained drop record.
- **Amplify:** a flood of bad envelopes is dropped at the
  gate before the destination does any seal/intent work — but
  the gate does a policy lookup per envelope, so a flood
  still costs the gate CPU. No rate limiting is built; the
  P3 receiver's bounded ingress is the backpressure.
- **Negate:** if the gate is not wired in (ungated call in a
  deployment), the destination still enforces everything —
  the governed path degrades to destination-only enforcement,
  not to no enforcement. The loss is early dropping and
  segmentation, not authority.

## Required change record (AGENTS.md)

1. **Invariant / failure addressed:** the governed path had
   no enforcement point at the router — any bundle reaching
   the P3 receiver went straight to the destination, with no
   segmentation and no permit check before delivery.
2. **Authority gained / narrowed / unchanged:** No authority
   gained. Narrowed: only a permitted, pinned envelope
   reaches the destination over the network path; everything
   else is dropped at the router. The gate gains no issuing,
   spending, or trust-changing capability.
3. **Canonical state mutations:** none. The gate reads the
   destination policy and appends downstream-only drop
   records to its own evidence log. No second router,
   executor, ledger, memory system, audit source, or
   authority plane is added: the kernel audit chain remains
   the one canonical evidence source.
4. **Success and adversarial evidence:** 16 new tests pass
   (listed above); PSAT suite 125/125; adversarial review
   above.
5. **Boundary the evidence does not prove:** everything under
   "What it does NOT prove / boundaries", above.
6. **Claim classification:** Verified (tests listed);
   the five decisions above are Unknown pending Mike.
7. **Legacy behavior source used without copying its control
   path:** the P3 handoff (`take_for_existing_router`) is the
   integration point; its control path is untouched, and the
   gate sits after the read, before delivery.
8. **Temporal-transfer evidence:** no relevant historical
   checkpoint exists for this gate; none manufactured.
