# PSAT custody ceremony (Q3) — 2026-12-04

**Branch:** `psat/p3-transport`, local only. **Status: built, tested.**

Iron's Q3 answers (2026-11-29) set the direction: keypair generated
on-node, private key never leaves, publics pinned in destination
policy, trust changes are policy changes under the two-signature
design, revocation is local and immediate. This branch builds the
minimum sound version of that ceremony in Preview.

## What was built

`pulpo/psat/custody.py` (new), plus the roster moving under the
destination policy (`pulpo/psat/policy.py`, `pulpo/psat/node.py`,
`pulpo/psat/fixture.py`).

- **On-node keypair generation — `NodeKeyStore`.** `generate()`
  creates a fresh Ed25519 keypair on the node: private key PEM
  written with `O_EXCL` at mode 0600 in a 0700 directory, public
  key PEM beside it (0644, public material). `load()` refuses a
  private file that is a symlink, missing, or whose mode is not
  exactly 0600, and a public file that disagrees with the private
  key. There is **no export API**: no method returns private key
  bytes. `read_public()` hands over a public file without touching
  any private key — that is the handoff the destination operator
  pins from. Re-keying is not a re-generate: `generate()` refuses
  when a key already exists; re-keying is a rotation ceremony.
- **Publics pinned in destination policy.** The single source of
  truth is `DestinationPolicy.pinned_keys` (node_id ->
  (public_hex, fingerprint)), plus `revoked_key_fingerprints`
  (fingerprint -> reason, permanent tombstones) and the
  append-only `trust_changes` record. `DestinationNode.roster`
  is now a read-only mapping-proxy view of the policy's pinned
  keys: a roster edit raises `TypeError` instead of silently
  forking trust. Initial trust is seeded at setup from local
  pinned data (like the pinned handler table); every later
  mutation goes through this module.
- **Trust change = policy change under two signatures.**
  `propose_trust_change(kind="pin"|"rotate", ...)` builds the
  canonical record (`pulpo.psat-trust-change.v1`; the fingerprint
  is derived from the public, never caller-supplied).
  `apply_trust_change(policy, change, signatures, anchor)`
  verifies exactly two distinct enrolled signatures
  (`TrustAnchor`: exactly two distinct signer keys, fingerprints
  only) over the canonical bytes, then checks the pin against
  existing trust and the revocation tombstones, and only then
  applies. One signature, the same key twice, an unenrolled
  signer, a tampered record, or a fingerprint/public mismatch
  all refuse with nothing changed.
- **Rotation is one atomic trust change.** `kind="rotate"` pins
  the new public and tombstones the old fingerprint in the same
  record, under the same two signatures. There is no window in
  which the old key still works after the rotation lands.
- **Revocation is local and immediate — `revoke_key`.**
  Single-actor, no signatures, mirroring the existing permit
  revocation (`DestinationPolicy.revoke`). Revocation only
  narrows trust: it removes the pin and tombstones the
  fingerprint at once, so the next envelope sealed with that
  key is refused at the destination with the named
  `key_revoked` check, and a key revoked between deliver and
  execute is refused again at execute time (before the kernel
  permit is consumed). A tombstone is kept even for a
  fingerprint that was never pinned, so a compromised key
  cannot be pinned later.

## Interpretation recorded (needs Mike's confirmation, not a blocker)

Revocation is single-actor while pinning needs two signatures.
That follows the repo's own logic: dual control exists to stop
one actor *granting* authority alone; revocation only removes
trust and fails closed, like permit revocation. If Mike rules
that key revocation must also need two signatures, `revoke_key`
becomes a signed change record instead — the tombstone and
refusal mechanics stay the same.

## What it does NOT prove / boundaries

- **In-process bypass, not memory protection.** The ceremony is
  enforced at the API layer. A caller that already holds the
  `DestinationPolicy` object can still mutate `pinned_keys`
  directly in-process — the same as it could call
  `policy.revoke` or `issue_permit`. The protection is against
  accidental/operator error and for auditability, not against a
  compromised process. No reconciliation check exists that
  verifies `pinned_keys == fold(trust_changes)`; that is a
  possible follow-up.
- **Live permits are not revoked by key revocation.** Permits
  are bearer references not bound to an origin node, so a key
  revocation stops new envelopes but does not itself revoke
  already-issued permits. The bound is the permit TTL: a PSAT
  permit lives at most 60 s (`DEFAULT_PERMIT_TTL_NS`), so the
  exposure window after a key revocation is bounded by permit
  expiry even if no permit is revoked individually.
- **mTLS certificates are a separate credential domain.**
  Revoking a PSAT node key does not revoke the node's TLS
  certificate: the TLS session still opens, but no envelope
  from that node can deliver. TLS-certificate revocation stays
  an operator act (rotate the roster / CA).
- **A relay's roster is courier-local.** A revoked key's
  envelopes are still forwarded by a relay that has not updated
  its roster; the destination is the enforcement point and
  drops them.
- **No live run.** Keystore behaviour is exercised on disk in
  temp dirs by the tests; no VM run was needed (no network
  behaviour changed).
- **Test-double signers only.** Every signer key in the tests
  is generated fresh per test. No production or human key was
  generated, chosen, or implied. Production enrollment of the
  real signer keys is a genesis step this build prepares but
  does not perform.

## Decisions needed from Mike

1. **Who holds the two signer keys (and the veto?) for PSAT
   trust changes in production?** The mechanism is built and
   takes an enrolled anchor; the identities are not decided.
   Options: (a) the two signer keys from the existing
   signer-custody design, with Alexandria's veto applying to
   PSAT trust changes as well; (b) two PSAT-specific operator
   keys, veto not applying; (c) destination operator +
   Austin/Iron as second signer. The production enrollment
   itself is a genesis step, not code.
2. **Confirm the revocation interpretation above** (single-actor
   local/immediate) — or rule that key revocation also needs
   two signatures.
3. **(Not asked here, recorded for the router item.)** Whether
   the signer-custody veto applies to PSAT trust changes at
   all — see decision 1(a).

## Evidence

- New tests: `tests/test_psat_custody.py` — **31 passed**.
- PSAT suite: **109 passed** (78 + 31), no regressions.
- Full suite: run after this commit; counts in the commit
  message / report (baseline 2200 passed, 6 pre-existing
  failures, 98 skipped, 1 xfailed).

## Adversarial transformation review (AGENTS.md)

- **Flip:** a hostile destination operator can revoke keys
  (narrowing, fail-closed) but cannot pin one alone — pinning
  needs the second signer. A compromised signer key alone
  cannot pin — it needs the other signer. A KeyStore directory
  writable by another user is re-secured at generation (dir
  chmod 0700, file O_EXCL 0600); load refuses loose modes.
- **Reverse:** for an attacker's key to be pinned, two enrolled
  signer keys must both sign a record whose fingerprint matches
  its public and is not tombstoned. The earliest boundary is
  anchor enrollment (genesis) — if the wrong keys are enrolled,
  the ceremony is void. Enrollment is a production step, not
  performed here.
- **Invert:** a delivery through a ceremony-pinned key is
  success only if the pin went through two signatures. A pin
  applied by direct dict edit would be an unauthorized path
  that still delivers — mitigated at the API layer (read-only
  roster view, single source in the policy) but not by memory
  protection; see boundaries.
- **Inside-Out:** the custody module verifies signatures but
  holds no signer key and enrolls none — signers sign with
  their own keys, outside the module. The operator can narrow
  (revoke) but not enlarge (pin) trust unilaterally.
- **Darken:** both signer keys compromised ⇒ attacker can pin
  arbitrary keys. That is the signer-custody problem, out of
  scope here; the veto question is decision 1 above.
- **Lighten:** rotation is atomic, revocation immediate, the
  audit record (`trust_changes`) names signers and reasons.
  Remaining gap is the mTLS cert domain (stated above).
- **Amplify:** concurrent rotations from two operators: each
  apply is atomic per call; the second fails closed on the
  supersedes mismatch (its record no longer matches the
  pinned fingerprint). No locking is implemented; in-process
  single-threaded use is the tested shape.
- **Negate:** a deployment that skips the ceremony and seeds
  pins directly at setup is legitimate for *initial* trust
  only. Later direct edits bypass the audit trail and are not
  detected (no reconciliation check — see boundaries).

## Required change record (AGENTS.md)

1. **Invariant / failure addressed:** Q3 custody — no key
   custody ceremony existed; the roster was a loose dict any
   holder could edit, with no revocation or rotation path.
2. **Authority gained / narrowed / unchanged:** No authority
   gained. Narrowed: the roster can no longer be edited
   directly (read-only view); pinning now needs two enrolled
   signatures; a revoked key can never be pinned again.
3. **Canonical state mutations:** `DestinationPolicy`
   `pinned_keys` / `revoked_key_fingerprints` /
   `trust_changes` — governed by the custody ceremony; the
   kernel's own state is untouched. No second router,
   executor, ledger, memory system, audit source, or
   authority plane is added.
4. **Success and adversarial evidence:** 31 new tests pass
   (listed above); PSAT suite 109/109; adversarial review
   above.
5. **Boundary the evidence does not prove:** everything under
   "What it does NOT prove / boundaries", above.
6. **Claim classification:** Verified (tests listed);
   the production signer identities and the veto question are
   Unknown pending Mike's decisions.
7. **Legacy behavior source used without copying its control
   path:** the signer-custody dual-control design
   (`pulpo/authority.py`, `DualControlTrust`) is the model
   for the two-signature rule; its control path (policy
   envelopes, veto registry) was not copied or invoked.
8. **Temporal-transfer evidence:** no relevant historical
   checkpoint exists for this ceremony; none manufactured.
