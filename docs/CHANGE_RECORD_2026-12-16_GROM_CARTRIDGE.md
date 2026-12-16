# Change record — GROM cartridge policy packs library (2026-12-16)

1. **Invariant/failure addressed:** no distribution channel for policy
   updates exists (packs ship in the wheel, envelopes by operator
   handling); appliance/air-gap shape needs immutable media whose
   only verb is stream-and-verify, staging all-or-nothing or
   UNKNOWN with LIVE untouched.
2. **Authority:** unchanged. Library only, unwired; cartridge never
   maps policy, flips a bank, or executes; staging sink is
   caller-owned protocol, no bank-code dependency.
3. **Canonical state mutation:** none introduced or exposed. Evidence
   records returned as data for a future governed append.
4. **Evidence:** 13 adversarial tests OK via exact CI runner
   (`python3 -W error scripts/run_unit_tests.py -p
   'test_grom_cartridge.py'`): happy stage-once, no-seek port shape,
   chunk bit-flip, truncated/trailing, forged attestation,
   widening-pack whole-cartridge refusal with no partial stage,
   self-required pack, expired/stale-epoch/CAS, replay/revoked,
   envelope chain + stale revocation, duplicate/entry-cap header
   refusal, prepare refusal, no-authority-import AST. Beta numbers
   in PR body.
5. **Boundary not proved:** canonical load records, attestation key
   custody, revocation format/freshness in real air-gap use,
   operator error rate on binding refusals — Austin/Mike calls,
   gap-flagged in every reading.
6. **Claim classification:** Recorded (tests + Beta scratch
   measurement); design Proposed until Austin ratifies canonical
   surface.
7. **Legacy source:** TI-99 GROM port mechanism as design analogy;
   no legacy control path copied.
8. **Temporal transfer:** no historical checkpoint applies (new
   surface); bank/pins library-first pattern reused as process, not
   as proof.
