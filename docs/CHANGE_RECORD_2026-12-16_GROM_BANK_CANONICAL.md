# GROM/bank canonical records — 2026-12-16

Austin sequence #3 (revocation #250, workspace canonical #251,
GROM/bank canonical third; bytecode last).

1. Invariant/failure: bank manifest/flip records and GROM load/
   attestation records were library-shaped with caller-supplied
   generation and open custody/distribution questions; malformed or
   replayed records must fail closed UNKNOWN, never repaired.
2. Authority: unchanged, none granted. Custody resolution (Mike):
   Pulpo integrates customer key infrastructure and does not decide
   who owns the key; attestation names the customer's signer and
   carries a signature hash, never key material.
3. Canonical mutation: none wired. Library surface wired=False;
   kernel/service adoption is the canonical step. Records/chain are
   in-memory library state, not a second ledger. No fetch verb, no
   network imports; media-only default, network refused unless
   inside signed bounds with attestation and current generation.
4. Evidence: 18 new adversarial tests; 78 combined (canonical +
   policy banks + GROM cartridge + revocation wiring + workspace
   canonical) OK via `python3 -W error -m unittest`. Roundtrip,
   tamper/extra-field/wrong-schema/malformed/non-canonical UNKNOWN,
   media-only/network-refused/signed-bounds admission, attestation
   custody/expiry/subject mismatch, staging requires manifest,
   flip epoch/generation/manifest/duplicate refusal, revocation
   bumps generation and refuses subject, chain tamper detected,
   UNKNOWN authority fails closed, no network/authority imports.
5. Boundary not proved: Beta latency UNKNOWN (Beta unreachable,
   proxy closed); no kernel/service/CLI/CC wiring; durable record
   storage not built; signed-bounds signature verification stays
   with signer adapters (bounds hash is integrity, not signature).
6. Claim classification: Verified (tests at this commit); Proposed
   (canonical adoption); Unknown (Beta latency).
7. Legacy source: C64 bank-switching (#245) and TI-99 GROM (#246)
   mechanisms only, no control path copied.
8. Temporal transfer: no relevant historical checkpoint; explicit
   boundary, no manufactured temporal proof.
