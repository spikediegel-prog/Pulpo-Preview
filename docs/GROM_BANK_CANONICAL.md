# GROM/bank canonical records (Austin sequence #3)

Library surface `pulpo/grom_bank_canonical.py`, wired=False until
kernel/service adopts. Grants no authority, maps no policy, flips no
bank, stages nothing itself.

Canonical v1 record shapes, one hash-chained evidence chain, strict
serialize/deserialize (tamper/extra-field/wrong-schema/non-canonical
= UNKNOWN, never repaired):

- `pulpo.grom-bank.manifest.v1` — bank manifest + bank/policy/pack-set
  hashes, source kind, cartridge hash, attestation reference.
- `pulpo.grom-bank.flip.v1` — flip/rollback: before/after bank, epoch
  advances exactly one, generation advanced via the revocation
  authority, duplicate flip_id refused, target manifest must exist.
- `pulpo.grom-bank.attestation.v1` — signer named, custody recorded
  (default `customer_it`: "Who owns the cert/authority?" "Your IT
  department"), signature hash only, never key material. Signature
  verification stays with signer adapters / existing trusts; pack,
  envelope, and attestation trusts stay separate.
- `pulpo.grom-bank.revocation.v1` — subject kind
  (cartridge/bank/attestation) + hash; recording revocation bumps the
  canonical generation, permits bound to the old generation die.
- `pulpo.grom-bank.staging.v1` — cartridge → staging bank hand-off;
  staging bank must have a canonical manifest; revoked cartridge
  refused.

Generation only via `CanonicalRevocationAuthority` (sequence #1);
caller-supplied generation ends. UNKNOWN authority fails closed.

Distribution default is media-only (cartridge/local file). Network
source is refused unless inside signed bounds (named hosts, byte cap
<= 1 MiB, expiry, current generation, attestation present). This
module has no fetch verb and no network imports: admission records
intent, transport is a separately governed surface.

Boundary: in-memory records/chain are library state, not a second
ledger; durable canonical append is the kernel/service adoption step.
Beta latency UNKNOWN (Beta unreachable 2026-12-16, proxy closed).
