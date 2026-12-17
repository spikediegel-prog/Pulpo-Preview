# Kernel/service wiring adoption — 2026-12-17

Austin sequence complete (#250 revocation, #251 workspace canonical,
#252 GROM/bank canonical, #253 bytecode merged); this adopts those
libraries into the kernel decide path and service status surface.

1. Invariant/failure: merged libraries were unwired; adoption must
   not widen authority or change legacy behavior by default.
2. Authority: narrowed only. `WiringConfig` flags all default False;
   `GovernanceKernel(wiring=None)` is exact legacy behavior. Enabled
   lanes can only DENY or REQUIRE_APPROVAL before permit issuance
   (evaluate and approval paths); no allow/permit path in the gate.
3. Canonical mutation: decision records only, through the existing
   kernel `_decide` audit append. No second ledger/router/executor.
   Service gains read-only `wiring_status` verb/client; no wiring
   mutation verb. Permit consume untouched, never group-commit.
   Providers are deployment callables returning artifacts; no
   signing credential is created, held, or derived.
4. Evidence: 11 new adversarial tests; 109 combined (kernel wiring +
   bytecode + revocation + workspace canonical + signer adapters +
   GROM/bank canonical + service boundary) OK via exact CI runner
   `python3 -W error -m unittest`; `git diff --check` clean.
   Default-off permit, enabled-missing UNKNOWN deny, bytecode
   deny/require/malformed, revocation UNKNOWN, workspace
   current-then-stale, signer valid/mismatch/revoked, GROM
   current-then-revoked, provider exception UNKNOWN, service status.
5. Boundary not proved: Beta latency UNKNOWN (not measured this
   run); CLI/Control Center wiring not built; durable component
   storage and deployment provider construction remain deployment
   work; approval-path providers receive presenter=None (presenter
   is bound in the issuance funnel, not the approval verifier).
6. Claim classification: Verified (tests at this commit);
   Proposed (deployment enablement); Unknown (Beta latency).
7. Legacy source: none; mechanism composition of #250–#253 only.
8. Temporal transfer: no relevant historical checkpoint; explicit
   boundary, no manufactured temporal proof.
