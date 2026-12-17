# GPL policy bytecode — 2026-12-17

Austin sequence last (revocation #250, workspace canonical #251,
GROM/bank canonical #252 merged; bytecode last).

1. Invariant/failure: policy evaluation needed a compact
   deterministic form that cannot widen authority; malformed or
   looping programs must fail closed UNKNOWN.
2. Authority: narrowed only. No ALLOW opcode/grant path; verdicts
   DENY / REQUIRE_APPROVAL / NO_OPINION / UNKNOWN.
3. Canonical mutation: none wired. Library wired=False; no IO,
   network, or authority imports (AST-pinned); permit consume
   untouched, never group-commit.
4. Evidence: 15 new adversarial tests; 60 combined (bytecode +
   GROM/bank canonical + workspace canonical + revocation wiring)
   OK via `python3 -W error -m unittest`; `git diff --check`
   clean. Forward-only jumps, fuel/stack/code caps, tamper and
   bad-context UNKNOWN, compiler refuses allow/unknown keys.
5. Boundary not proved: Beta latency UNKNOWN (Beta unreachable);
   no kernel/service/CLI/CC wiring; compiler subset only
   (verb_in/target_prefix/amount bounds), full policy language
   not compiled.
6. Claim classification: Verified (tests at this commit);
   Proposed (canonical adoption); Unknown (Beta latency).
7. Legacy source: TI-99 GPL mechanism only, no control path copied.
8. Temporal transfer: no relevant historical checkpoint; explicit
   boundary, no manufactured temporal proof.
