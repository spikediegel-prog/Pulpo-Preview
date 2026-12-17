# Signer adapters — integrate the key options, custody is the customer's

Library only, unwired. Mike, 2026-12-16: users won't copy/paste keys
all day; service accounts can't hiccup; "the infrastructure is there
with the APIs so lets add them to pulpo"; Pulpo won't care as long as
it has a valid key; integrate instead of asking who owns the key.

## The four checks

Pulpo verifies exactly: (1) signature valid over the exact canonical
act payload, (2) act inside signed bounds (verbs, target prefixes,
amount cap), (3) inside its validity window, (4) generation current —
a revocation bump kills older-generation acts, no grandfathering.
Invalid/out-of-bounds/expired/revoked → REFUSED. Unknown signer,
adapter unavailable, future generation, malformed act → UNKNOWN.

## Adapters: real API shape vs interface-only (honest split)

Real API shapes, optional lazy SDK imports, injected clients,
mock-transport tested, **no live provider call made**:

- **AWS KMS** `verify/sign` (KeyId, Message, MessageType=RAW,
  SigningAlgorithm); InvalidSignature → False, outage → UNKNOWN.
- **Azure Key Vault** `CryptographyClient.verify/sign(algorithm,
  sha256 digest, signature)`.
- **GCP KMS** `asymmetric_verify/asymmetric_sign` with sha256 digest.
- **WebAuthn/passkey** assertion envelope: type, challenge =
  sha256(payload), pinned origin, rpIdHash, UP/UV flags, signature
  over authData‖sha256(clientData) (ES256/EdDSA via cryptography
  extra; absent extra → UNKNOWN).
- **PKCS#11** hardware key: session key `verify/sign`, factory opens
  a real token only when the caller asks with their PIN.
- **Local Ed25519** sealed-key reference: locator + pinned public
  key, verify-only (cryptography extra or pure-Python RFC 8032).

Interface-only (callback verifier, ceremony/network is caller's):
generic WebAuthn/hardware/KMS factories and workload identity
(issuer/subject/audience). Mock KMS adapter is labelled `mock=true`
in evidence.

## Custody

No function accepts, returns, derives, or exports private key
material. Signing clients are caller-owned, outside the agent
boundary; the registry only verifies. Humans unlock once (passkey /
Hello / Touch ID / hardware tap), the signed envelope does daily
work, one tap signs the consequential edge. Services sign inside
scoped bounds via KMS/HSM/workload identity; rotation overlap and
degrade-by-lane are policy shapes this library's bounds/generation
checks serve, not yet wired ceremonies.

## Gaps

Generation is caller-supplied until the canonical revocation counter
is wired — Austin's sequence (2026-12-16): revocation wiring first,
workspace second, GROM/bank third, bytecode last, permit consume
never group-commit. Evidence records are shapes for the canonical
chain to project; this library appends nothing and grants nothing.
Beta verify latency: UNKNOWN this run (Beta unreachable); local
timing is not a bench claim.
