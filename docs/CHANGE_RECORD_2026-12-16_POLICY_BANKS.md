# Change record — bank-switching policy epochs library (2026-12-16)

1. **Invariant/failure addressed.** No live policy-swap verb exists;
   policy frozen at kernel construction, outright replacement
   ungoverned; pack composition flips as separate acts so
   half-applied combinations are representable (torn policy).
   Failure addressed: one mapped bank, atomic flip ceremony,
   staging unreadable as live, permits die at flip.
2. **Authority.** Unchanged. Library only, unwired from
   kernel/service/CLI/Control Center; no evaluate path accepts a
   slot; shadow pricing authority_effect none; packs narrow only,
   widening rejected at load.
3. **Canonical state mutation.** None introduced or claimed.
   Registry over caller-owned barrier/bump/shootdown callables;
   manifest/flip records not canonical surface; counter
   caller-owned, Austin's ownership call, gap in every reading.
   Commit atomicity ordering discipline + UNKNOWN detection.
4. **Evidence.** tests/test_policy_banks.py 20 adversarial tests
   (exact CI runner exit 0): CAS race one winner, permit dies at
   flip, staging no-slot API, widening quarantine, jurisdiction,
   chain, rollback raw refused/re-issue OK, veto, flip-time
   re-verify expiry, barrier abort, incomplete shootdown UNKNOWN
   + reconcile, bump lost UNKNOWN, dedupe, rate bound, TTL, caps,
   shadow cap, gap flag, AST no-authority imports. Adversarial
   review: Flip — staging read as live, no slot API; Reverse —
   rollback chain rewrite, re-issue only; Invert — pack widening
   smuggled, load rejection; Inside-Out — shootdown incomplete
   reported success, UNKNOWN; Darken — bump lost silent coherence,
   UNKNOWN; Lighten — grandfather permits, die at flip; Amplify —
   flip-flapping, rate bound counted; Negate — CAS race double
   flip, one winner + dedupe.
5. **Boundary not proven.** Beta flip measurement in PR body;
   production queueing, operator CAS error rate, shadow
   predictiveness Unknown. Defaults used for Mike's §12 calls
   (defaults sheet 2026-12-16): caps, 60-min TTL, 1000 shadow
   cap, 60 s flip interval rollback-exempt, stop rules unchanged,
   library-first — flagged for Mike's ratification.
6. **Claim classification.** Verified: semantics/tests at head;
   Beta numbers at stated conditions. Proposed: defaults above.
   Unknown: §5; canonical surface/counter/pack-only/GROM (Austin).
7. **Legacy source.** C64 $01 banking/ROM overlay; pins/workspace
   structural patterns. No control path copied.
8. **Temporal transfer.** No historical checkpoint for policy
   banks exists; design note is recorded baseline, not replay.
