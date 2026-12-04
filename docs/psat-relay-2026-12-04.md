# PSAT relay (courier) — design record

**Status: Verified (live single relay, 2026-12-04; multi-relay
loopback only).** Implements Iron's Q6 answer (settled
2026-11-29): relay is a courier, never a node. Supersedes the
v0 "full relay" whose re-seal was real. Code:
`pulpo/psat/relay.py`; tests: `tests/test_psat_relay.py`
(15 tests); live run:
`docs/psat-relay-live-run-log-beta-2026-12-04.md`.

## The rule

A relay verifies outer integrity, forwards unchanged, and
receipts receipt only:

1. **Verify.** PSAT fragments (CRC, then hash, then offset)
   and the transit seal (CRC, then hash, then signature, then
   fingerprint/roster) over the exact bytes received, in the
   same check order the destination uses. Routing must agree
   with the seal (source == seal signer); `hop_limit` must
   not already be exhausted; the envelope must not be
   addressed to the relay itself. Any failure drops the
   envelope with a named check — nothing is forwarded, no
   receipt is issued, and no per-envelope state is kept
   (partial buffer records are tombstoned + released).
2. **Forward unchanged.** The same sealed body bytes and the
   same envelope dict go on to the next hop — the same bundle
   object. No re-seal, no routing edit, no authority-layer
   touch. The destination re-verifies everything from the
   unchanged bytes; the relay's verification is a filter, not
   a substitute.
3. **Receipt only.** A `COURIER_RECEIPT` proves this courier
   received and forwarded these exact bytes (`body_hash`,
   `hop_index`, signed). It carries no `permit_id`, no
   `delivered_to`, and no execution claim, and is a different
   `kind` from a delivery RECEIPT. `verify_courier_receipt`
   checks it against a roster (kind, courier on roster,
   fingerprint match, signature); anything else returns
   False — it proves nothing.

## What the relay is not

- **Not a node.** It holds an Ed25519 key and a roster only.
  No kernel, no permit policy, no replay store, no artifact
  store — by construction there is no attribute that could
  spend a permit or hold kernel state, and no `execute` or
  `deliver` method. Tests assert the absence.
- **Not a replay filter.** It forwards a replayed envelope
  again (up to the forward cap). Replay is the destination's
  job — the destination holds the spend record, the courier
  does not. Proven live: the replayed happy bundle was
  forwarded (hop_index 2) and refused `replay` at Beta.
- **Not a permit gate.** It forwards an expired-permit
  bundle without checking the permit. Proven live: forwarded,
  refused `permit_expired` at Beta.
- **Not a second authority plane.** Time, permits, and
  execution stay where they were: the destination kernel's
  permit check still decides. The relay adds no ledger, no
  router, no executor, and no audit source of its own — its
  receipts are downstream evidence, never permission.
- **Not a state holder.** Its validation buffer is released
  after every terminal outcome (forwarded or refused), so a
  courier cannot accumulate envelopes for the life of the
  process. Five distinct envelopes forward in sequence
  through one relay in the unit tests.

## Two layers stay separate

The mTLS session authenticates the *courier hop* (the TLS
peer's certificate fingerprint against the hop roster); the
PSAT transit seal authenticates the *origin* (the seal signer
is still the origin after any number of couriers). A
destination's mTLS roster therefore allows the relay's
certificate, while its PSAT roster still names the origin.
`relay_once` is the P3/mTLS bridge: read one bundle
(`read_bundle`, no delivery), verify + forward
(`RelayNode.forward`), re-pack, send on via a caller-supplied
sender (e.g. a partial of `mtls_send_frames`). The re-packed
frames carry the same sealed body bytes and the same envelope
dict; only P3 chunking may differ if the next hop uses a
different `max_payload`.

## Loop protection and its boundary

Because the bytes are forwarded unchanged, neither
`routing.hop_limit` nor the seal's `remaining_hops`
decrements at a courier — a courier ring could otherwise
forward one envelope forever. The protection is per-relay
and per-envelope: at most `max_forwards_per_envelope`
forwards of the same envelope by one relay (default 3 — a
genuine retransmit after a dropped second hop still works;
a ring stalls at the first relay it revisits past the cap),
then `relay_forward_limit`. The wire hop limit still binds
at the destination. **Boundary, not closed:** a ring of
*distinct* couriers could still pass one envelope around
until each hits its own cap — the caps are per relay, not
global. Closing that needs a hop counter the courier may
change without breaking the seal (a new seal field or a
courier-counted side channel), which is a wire change, not a
courier change. Recorded; not claimed as closed.

## Scope

Scope A with couriers. This proves nothing about Scope B,
which stays a separate, deferred design — per Iron's
Decision 1, Scope B is never claimed from an A build.

## Change record (repo AGENTS.md)

1. **Invariant / failure addressed:** Iron Q6 — v0's full
   relay (real re-seal) was not the ruled model; the relay
   role needed to be courier-only before any Beta build used
   one.
2. **Authority:** unchanged. The relay gains no authority
   and narrows nothing at the destination; it can only
   refuse to forward (fail-closed) or forward exactly what
   it received.
3. **Canonical state mutations:** none. The relay writes no
   canonical state: no kernel, no replay store, no permit
   registry. Its only durable-ish state is its own receipt
   list (downstream evidence) and a forward-count map (a
   transport loop guard, not governed state). Its validation
   buffer is transient and released.
4. **Evidence:** unit + mTLS loopback tests 15/15; live
   single-relay run 4/4 sender steps accounted for (see the
   run log). Courier receipts verify 3/3 offline.
5. **Boundary the evidence does not prove:** multi-relay
   live (loopback only); hop limit does not count courier
   hops (above); live wrong-certificate attempt at the relay
   (loopback only); Scope B.
6. **Claim classification:** Verified (live single relay;
   loopback multi-relay); the hop-limit boundary is a
   Recorded limitation.
7. **Legacy behavior source:** none — the v0 full relay was
   never built in this repo; the courier replaces a deferred
   role, not a shipped one.
8. **Temporal transfer:** no relevant historical checkpoint
   exists for a courier relay in this repo (the role was
   deferred in v0 and never implemented); no temporal replay
   was run.
