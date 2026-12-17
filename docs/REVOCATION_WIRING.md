# Canonical revocation wiring

Austin's sequence #1 (2026-12-16): revocation counter canonical
ownership/wire first. `pulpo/revocation_wiring.py` is the wire.

- One owner: `CanonicalRevocationAuthority` owns the durable counter
  (SQLite store from #244 or in-memory for tests).
- Atomic bump: barrier-flush -> durable bump -> shootdown all
  registered consumers (pins/workspace/signer/bank). Failure at any
  step reads UNKNOWN and refuses evaluations until `reconcile()`
  re-shoots all consumers at the durable generation.
- Stale generation REFUSED, future/unreadable UNKNOWN, never grant.
- Consumer providers end caller-supplied generation:
  `workspace_source()` (gap flag false when readable),
  `signer_current_generation()`, `bank_bump_callable()`.
- Hash-chained evidence for bump/shootdown/refusal/reconcile.
- Permit consume untouched, never group-commit.

Boundary: library wiring surface; kernel/service adoption of the
authority as generation source is the canonical step. Readings state
wired=False until then. Beta latency UNKNOWN unless measured there.
