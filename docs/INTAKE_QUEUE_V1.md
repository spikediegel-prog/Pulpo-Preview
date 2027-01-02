# Pulpo intake queue v1 — change record

Port of Enigma queue v1 (multiplexor + moon-clip) into Pulpo
Preview at Mike's direction, 2027-01-01. Additive module
`pulpo/intake_queue.py`; no existing behavior changed.

## Required change record

1. **Invariant/failure addressed:** intake batches need bounded,
   accountable scheduling — every item addressed (clip, slot)
   before work, sealed manifest hash binding what was loaded,
   explicit backpressure instead of silent drops, accounting
   that reconciles, deterministic eject order while completion
   interleaves. Parallelize work, never proof.
2. **Authority:** unchanged. The queue schedules and accounts;
   it never decides authority, issues no permits, and verdicts
   from the injectable processor pass through unchanged
   (PASS / PASS_WITH_BOUNDARIES / FAIL / UNKNOWN, held =
   FAIL/UNKNOWN hands nothing downstream).
3. **Canonical state mutations:** none introduced or exposed.
   Receipts are returned to the caller; nothing is stored. Not
   a second router, executor, ledger, memory, audit source, or
   authority plane.
4. **Evidence:** 21 tests (`tests/test_intake_queue.py`, adapted
   from Enigma queue tests plus authority-boundary tests:
   no permit surface, invalid verdict fails closed to
   UNKNOWN/held). Covers clip lifecycle/manifest validation,
   duplicate refusal, backpressure refusal-whole, failure
   isolation/requeue, stale-epoch drop-not-return, eject order
   and hash, accounting reconciliation.
5. **Boundary not proved:** multi-machine distribution,
   custody/chain integration, production intake shapes,
   processor timeout behaviour (belongs to the processor),
   scaling beyond the hard pool cap of 32.
6. **Claim classification:** Verified (tests at this commit);
   production readiness Unknown.
7. **Legacy source:** Enigma `adapters/enigma_queue.py`
   (enigma-queue-v1), adapted naming to Pulpo intake
   (IntakeJob/IntakeResult/processor); control path is the
   ported scheduler itself, no authority path copied.
8. **Temporal transfer:** no historical Pulpo checkpoint
   applies; the lesson source is Enigma's measured queue
   acceptance (identical eject hash at pool sizes 1/2/4/8,
   zero lost/duplicated on an 80-item synthetic batch).
   Recorded, not re-measured in Pulpo.

Drop-not-return: a clip sealed under an older policy epoch is
dropped at dispatch, terminal UNKNOWN/held, counted, never
returned for rescue or grandfathered.
