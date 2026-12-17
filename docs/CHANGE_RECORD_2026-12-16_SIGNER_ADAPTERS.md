# Change record — signer adapters library (2026-12-16)

1. **Invariant/failure addressed:** key custody as adoption blocker —
   users copying keys, service-account hiccups stopping automation,
   custody arguments instead of integration. Pulpo verifies valid
   signature + inside signed bounds + not expired + generation not
   revoked, whoever holds the key.
2. **Authority:** unchanged. Library only, unwired; verify-only
   registry; no permit, policy, or canonical state touched. Signing
   clients are caller-owned interfaces outside the agent boundary.
3. **Canonical mutation:** none introduced or exposed. Evidence
   verdicts are record shapes; nothing appends.
4. **Evidence:** 22 adversarial tests OK via exact CI runner
   (`python3 -W error scripts/run_unit_tests.py -p
   'test_signer_adapters.py'`, exit 0): four checks, revoked/future
   generation, expiry, bounds, unknown signer, adapter outage
   UNKNOWN, RFC 8032 Ed25519 vector + tamper, WebAuthn envelope
   challenge/origin/rp/flags, AWS/Azure/GCP/PKCS#11 mock-transport
   API shapes, mock flagging, no-private-key-API AST boundary.
5. **Boundary not proven:** no live provider call (no credentials
   configured, none asked/stored); WebAuthn crypto needs cryptography
   extra; Beta latency UNKNOWN (Beta unreachable this run);
   generation caller-supplied until canonical revocation wiring
   (Austin sequence: revocation first).
6. **Claim classification:** Verified — tests above at this commit.
   Recorded — Mike's direction and Austin's sequence. Proposed —
   adapter integration shape. Unknown — live provider behavior,
   Beta latency, production key workflow.
7. **Legacy source:** existing Ed25519 verifier shape in
   `pulpo/authority.py` informed the pinned-public-key adapter; no
   control path copied.
8. **Temporal transfer:** no relevant historical checkpoint for
   signer adapters; boundary recorded, no temporal proof claimed.
