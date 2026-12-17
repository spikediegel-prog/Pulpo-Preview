# Workspace canonical schema/evidence/permit binding — 2026-12-16

Austin sequence #2 (revocation #250 first, workspace canonical second).

1. Invariant/failure: caller-supplied generation and unbound permit
   reference could stale-bind or replay; malformed workspace envelopes
   must fail closed UNKNOWN, never repaired.
2. Authority: unchanged, none granted. Permit slot reference-only;
   consume canonical atomic elsewhere, never group-commit.
3. Canonical mutation: none wired. Library surface wired=False;
   kernel/service adoption is the canonical step. Nonce registry and
   evidence chain are in-memory library state, not a second ledger.
4. Evidence: 18 new adversarial tests; 47 combined
   (canonical+blocks+revocation) OK via `python3 -W error -m unittest`.
   Roundtrip, tamper/extra-field/wrong-schema/malformed UNKNOWN,
   bump stales REFUSED, future generation UNKNOWN, presenter/nonce
   replay/expiry refusal, binding dies at bump, JobView read-only,
   evidence tamper detected, UNKNOWN authority allocate fails closed.
5. Boundary not proved: Beta latency UNKNOWN (Beta unreachable,
   proxy closed); no kernel/service/CLI/CC wiring; durable nonce/
   evidence storage not built.
6. Claim classification: Verified (tests at this commit); Proposed
   (canonical adoption); Unknown (Beta latency).
7. Legacy source: TMS9900 BLWP workspace picture (PR #243), mechanism
   only, no control path copied.
8. Temporal transfer: no relevant historical checkpoint; explicit
   boundary, no manufactured temporal proof.
