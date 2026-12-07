# Authority — subject map

**Checked:** 2026-12-06, on branch `docs/cleanup-index-2026-12-06`. **Finding:** the 6 authority files are distinct records, not duplicates. None was superseded and none was moved. This page is the one entry point per subject; the files below remain the records.

## Summary

Authority in Pulpo means pinned external approval authority: an external human-approval service signs an exact approval envelope, and the kernel verifies it against policy-pinned trust before issuing a one-use permit.

**Current position.** Implemented envelope semantics in code (envelope v2, pinned `AuthorityTrust`, optional ceremony gate) are **Verified** by repository tests. The deployment architecture is **Recorded** owner authorization (Austin, 2026-08-27), not deployed. Production independent human authority is **Blocked** until the mandatory acceptance proof passes against an exact deployed environment. There is no production signer or private authority material in this repository.

## The files

| File | Date / status | What it covers |
|---|---|---|
| `AUTHORITY.md` | Implemented contract | The kernel-side contract: `AuthorityTrust`, approval envelope v2, `ApprovalVerifier` routing, optional ceremony-evidence gate, what the tests prove, and the boundary still open. The core design doc. |
| `AUTHORITY_BOUNDARY_DECISION.md` | 2026-08-27, Recorded — owner authorized, not deployed | The selected deployment architecture: single founder hardware WebAuthn credential, separate offline recovery credential, external service, `https://authority.pulpo.ai`, RP ID `authority.pulpo.ai`. Machine-readable decision in `docs/governance/authority-boundary-v1.json`. |
| `AUTHORITY_SERVICE_CONTRACT.md` | Boundary contract | The worker-visible interface: request approval, poll approval, human ceremony steps, prohibited operations, failure semantics. A contract, not a signer implementation. |
| `AUTHORITY_SERVICE_PROOF.md` | 2026-08-29, reference proof; production Blocked | The separately packaged reference service: what it verifies, exact successful proof, adversarial proof, deployment discipline, production acceptance gate (8 items). |
| `INDEPENDENT_AUTHORITY_PROOF.md` | 2026-08-26, proof gate | What is Verified in code and tests, what is Recorded, what is Blocked, and the mandatory deployment acceptance proof (5 adversarial tests from the governed worker identity). |
| `PROOF_ZERO_AUTHORITY_WITHOUT_CAPABILITY.md` | 2026-08-26, case study | A real GitHub event: human authority existed and authorized branch protection, the connected integration lacked the capability (HTTP 403), and the failure was preserved, not rewritten as success. Evidence for authority ≠ capability. Not about the Pulpo authority service itself. |

## Overlaps and conflicts

- `AUTHORITY.md` and `INDEPENDENT_AUTHORITY_PROOF.md` both state pinned trust and envelope v2. Different purposes (implementation vs acceptance gate), no contradiction.
- `AUTHORITY_BOUNDARY_DECISION.md` (Aug 27) and `INDEPENDENT_AUTHORITY_PROOF.md` (Aug 26) both record Austin's authorization of the same architecture. Dates differ by one day because the proof gate predates the decision record; the architecture described is the same.
- No factual disagreement was found between the 6 files on the authority position.
- **UNKNOWN, not re-checked in this pass:** whether canonical `main` branch protection (the graduation condition in `PROOF_ZERO_AUTHORITY_WITHOUT_CAPABILITY.md`) has since been enabled. That case stays open until independent repository inspection verifies it.

## Links

Inbound links to these files come from `docs/ARCHITECTURE.md`, `docs/LESSONS_LEARNED_REGISTER.md` (links all 6), `docs/AI_ASSISTANT_INTEGRATION.md`, and `authority-service/README.md`. The files also link to each other (`AUTHORITY.md` points to `INDEPENDENT_AUTHORITY_PROOF.md` and `AUTHORITY_BOUNDARY_DECISION.md`). Moving any of them would break those links; that is why they were not moved.
