# Pulpo Anvil — Anvil-class governed agent (Ideal Agent 0.4 fastpath reference package)

Claim classification: **Verified** for tests/bench below on Beta
2026-12-30; **Proposed** as design standard; **Unknown** for sandbox
isolation, signer ceremony, production readiness.

Built 2026-12-30 evening at Mike Diegel's direction; Austin Irvan
directed build/deploy (via Iron). Revision
ideal-agent-0.4+fastpath-2026-12-30, bundle SHA256
11da392b3ada6d3d5e8bc5b775754ca3d754ab7151e014ddb3b5811795f57dcc.

## Shape
Agent surface only: dry_run, propose_act, request_permission,
execute_with_permit, list_pending, verify_receipt, tarpit_chunk.
Approve/enroll/revoke/change-policy/sign/read-credentials/widen-scope
are absent, not guarded. Make intelligence general; keep authority
specific. Includes pi tarpit containment, general chassis, 6502 fixed
vectors/cycle discipline, old-school logic (workspace blocks, bank
switching, GROM packs, paged evidence, revolver, group commit,
Hamming/parity, pinned hot set, watchdog, mode flags), two-tier
evidence verify, operator-enrolled binary canonical schemas.

## Authority boundary (repo invariants)
This package is a subordinate reference/yardstick. It is NOT a second
router, executor, ledger, memory system, audit source, or authority
plane, and it is not wired to canonical Pulpo state or any real
effector. No canonical state mutation is introduced or exposed.
Authority gained: none. Fast tier proves sealed bytes unchanged and
chained; it does not prove records decode. Legacy page without sealed
bytes: fast tier UNKNOWN, never PASS.

## Evidence
Standalone suites 60/60 PASS local and Beta (18+9+7+11+15).
Beta bench repeats=3: fast-tier verify vs naive 102x/99x/110x/103.5x
at 1k/10k/100k/500k records (500k: 11.605ms vs 1,200.898ms); audit
tier ~6x; binary canonical batch 1.6-1.7x vs canonical JSON.
Bench: `python3 -m pulpo.ideal_agent.bench --records 100000 --repeats 3`
(quotable only from Beta, averages/variance).
