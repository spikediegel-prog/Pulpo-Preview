# Pulpo Preview (Private)

## What this repo is

Pulpo Preview, private — the final Beta build, with P3 and PSAT built
in. This is the build Austin pulls the diff off of to put into the
production model of Pulpo.

## How it gets into production

**Austin runs the diff from this repo into Pulpo 1.0. Never direct
to canonical Pulpo1.0.** Nothing in this repo goes straight into
the production model; Austin takes the diff, reviews it, and applies
it to Pulpo 1.0 himself. That is the only route in.

## What is built in

* **P3** — how Pulpo moves data between its own parts. Plumbing,
  not permission: moving data can never grant it. P3 is internal
  to Pulpo's data flow. (Wire format: reconstructed P3 candidate
  wire format, not the lost October 8 implementation; interop with
  the lost implementation is Unknown.)
* **PSAT** (Pulpo Secure Agent Transport) — takes over at the
  application layer, when the agent is built: the take-over
  function (`pulpo.psat.handoff.take_over`) puts the built agent
  into a sealed PSAT frame, and PSAT carries it to its
  destination. Real mTLS transport (TLSv1.3, fingerprint roster),
  courier relay, router gate at the one external-router handoff,
  destination kernel permit check at execution. LAN Scope A only.

See `docs/psat-preview-integration-2026-12-04.md` for the full
integration record — what is integrated, what was proven (tests
and live Dev → Beta runs), and what remains (open decisions and
Scope B, which needs a real second site).
