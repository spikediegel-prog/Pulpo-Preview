# Pulpo deployment — configure now or later

One config file, read once by the sysadmin who owns the box:
`/etc/pulpo/deployment.toml` (example:
`installer/deployment.toml.example`, or `pulpo deploy example`).
Every lane defaults **off**. Turning a lane on is a deliberate,
named choice. Unknown keys refuse with the field named — a typo
must not silently change what the box enforces.

Doctrine in one line: authentication establishes identity; it never
independently authorizes. Step-up is necessary-not-sufficient. The
permit remains the authority boundary.

## Check before you start

```
pulpo deploy check        # per-section PASS / PASS_WITH_BOUNDARIES / FAIL / UNKNOWN
pulpo deploy status       # assembled health: lanes, stores, portal, generation
pulpo signers conformance # refusal battery, re-runnable evidence
```

`UNKNOWN` means the box cannot prove that piece — a missing store,
an unwired lane component, an unsupported config version. UNKNOWN
denies. It never silently passes.

## First boot (ISO install)

The ISO ships the deployment assembled: units, example config at
`/etc/pulpo/deployment.toml`, state shape under `/var/lib/pulpo`,
pinned cryptography, and a provenance stamp — and no secrets.
On the installed system's first boot, `pulpo-firstboot.service`
runs `pulpo deploy firstboot` before kernel and Control Center:
it generates the service/kernel secrets on that box only (0600,
distinct, never printed), writes the stated default policy
(`allowed_actions = ["read", "plan"]`, `max_cost = 1` — no write
action until the operator edits `/etc/pulpo/policy.json`, which
is their authority act), and prepares state directories. It is
idempotent; a partial provisioned set refuses UNKNOWN and writes
nothing. The portal is never enabled by firstboot. System units
are inert in the live session (`!boot=casper`); the installed
system runs the system Control Center only, state under
`/var/lib/pulpo`.

## First boot (manual install)

1. Install units + example config:
   `installer/systemd/install-deployment.sh` (operator-run on the
   target; never overwrites an existing config).
2. Edit `/etc/pulpo/deployment.toml`: name the box, turn on the
   lanes you mean to run (`revocation`, `signer`, `stepup` are the
   usual first three), leave `portal` off until the setup network
   exists.
3. `pulpo deploy check` until no FAIL/UNKNOWN you don't understand.
4. Start kernel + Control Center:
   `systemctl enable --now pulpo-kernel pulpo-control-center`
5. Enroll the first operator authenticator in Control Center
   (Signers page). That is first-operator bootstrap: installation
   token + physical access are the boundary, stated in the result.
   After that, consequential acts require step-up from an enrolled
   operator — nobody can name an arbitrary human and skip MFA.
6. Enroll signers (certificate from your CA, passkey, or service
   identity) with bounds narrower than or equal to what your
   template/policy allows. Enrollment grants nothing by itself;
   the conformance gate blocks enrollment for any class reading
   FAIL/UNKNOWN.
7. Captive portal, when the dedicated setup network exists: set
   `[lanes] portal = true` and `[portal] bind` to the setup
   interface address (wildcard refuses), write
   `/etc/pulpo/portal.env` (`PORTAL_BIND=…`, `PORTAL_PORT=8080`),
   touch `/etc/pulpo/portal-enabled`, enable `pulpo-portal`.
   Issue a one-time code in Control Center; the person enrolling
   connects like hotel WiFi, enters the code, finishes on the
   trusted Control Center origin. Portal turns itself off after
   handoff or TTL. Never put the portal on a production LAN.

## Signed acts: present, don't sign here

The signer lane's provider is constructed by the deployment from
config + enrollment. It is **verify-only intake**: Pulpo never
signs and holds no private key material. Signing happens outside
(the operator's key, smart card, KMS, or HSM); the finished signed
act is presented to the provider, verified against the enrolled
registry, and consumed exactly once by the kernel gate. Subject,
purpose, and nonce are inside the signed payload — a caller cannot
name a different human after signing. `[signed_act]
require_stepup = true` also consumes an authenticator token bound
to the exact act hash at presentation; with no enrolled operator
that reads UNKNOWN, never a silent skip. No presented act for an
intent denies UNKNOWN. An act burned at the gate stays burned even
if another lane denies — present a fresh act.


## CRL refresh: revocation reaches enrolled signers

Enrolling a certificate pins the CRLs presented that day. Without
refresh, a CA revocation published later does not reach the enrolled
signer until the pinned CRL expires — that fail-open window was
demonstrated live in the Lane 2a independent-CA proof (2026-12-23)
and is what this wiring closes.

Configure one distribution point per issuing CA in the pinned chain
(root and intermediate are separate issuers with separate CRLs):

```toml
[identity]
crl_refresh_seconds = 3600
crl_distribution_points = [
  "http://ca.example.local/crl/issuing.crl",
  "http://ca.example.local/crl/root.crl",
]
```

Points are http(s) CDP URLs or local paths a sync job drops CRL
files at. Plain HTTP is acceptable for a CDP because transport trust
is not revocation trust: every fetched CRL is verified against the
pinned issuer (issuer match, signature, KeyUsage, freshness) and
must strictly advance the pinned CRL for that issuer — CRL number
monotonic, `thisUpdate` never backward. Replaying an older CRL to
un-revoke refuses. A substituted or wrong-issuer CRL refuses. The
refresh runs in the deployment layer on the
`crl_refresh_seconds` interval (first cycle at startup when the
signer lane is on), or on demand:

```
pulpo deploy refresh-crl            # one cycle over configured points
pulpo signers refresh-crl svc-1 --crl issuing.crl --refreshed-by alice
```

Each accepted refresh is an append-only, hash-chained entry in the
enrollment ledger. Refresh is narrow-only: it can add revocations
and shorten freshness; it never widens bounds, never changes the
revocation mode, and a serial a verified CRL once listed **latches**
— a later CRL dropping that serial (the usual case is expiry
pruning) does not resurrect the signer. Only operator rotate /
re-enroll with a fresh certificate clears it. A refresh that newly
revokes a chain certificate bumps the signer generation, drops
queued signed acts without return, and bumps the revocation
authority generation so pending acts/permits bound to the old
generation drop. The registry refusal names it exactly:
`certificate_revoked`, never `invalid_signature`. Long-lived kernel
wiring registries are snapshots — rebuild wiring after a revoking
refresh; the generation bump refuses old-generation acts at a stale
registry and provider intake verifies against a fresh one.

Failure behaviour: fetch failure, unparseable CRL, stale CRL, or a
missing distribution point for an issuer retains the previous pin
and reads UNKNOWN — freshness is never extended by a failed
refresh, and after the pinned CRL `nextUpdate` revocation state is
UNKNOWN and denies. **Revocation latency bound:** with distribution
points configured it is `crl_refresh_seconds` plus fetch time; with
none configured it is the pinned CRL `nextUpdate`, stated in
`pulpo deploy check` and health. Set the interval deliberately.
Durable OCSP enrollment remains refused UNKNOWN; CRL is the durable
revocation path until OCSP refresh wiring exists.

## Configure later

Lanes are independent choices. AD identity, IdP MFA, workspace,
GROM/bank, and bytecode lanes can stay off until their components
are supplied; enabling one without its component reads UNKNOWN in
`pulpo deploy status` and denies at the gate — it does not crash
the separable lanes and never silently allows. Service accounts
sign inside human-signed bounds unattended; renewal is rotate
(same-or-narrower), so automation does not hiccup for routine
renewal and widening still needs a human.

## Upgrade and rollback

State lives under `state_dir` (enrollment + step-up ledgers,
revocation counter) outside the config file and survives config
changes and package upgrades. `config_version` is explicit: an
unsupported version reads UNKNOWN and refuses, state untouched.
Rollback is: restore the previous package and the config version
it understands, keep the state directory. There is no silent
downgrade of ledger formats; if a future format migration exists
it will be named in its change record with its own rollback
boundary.

## Recovery and break-glass pointers

- Lost authenticator: another enrolled operator revokes it with
  step-up, or use a single-use recovery code (subject-bound,
  hashed at rest). Revoking every operator to re-bootstrap is
  refused by design.
- Signer compromise: revoke in Control Center (step-up bound),
  bump revocation generation; live portal sessions and old acts
  die at the bump.
- Store reads UNKNOWN: do not edit ledgers by hand. Restore state
  from backup or re-enroll; tamper/truncation is refused, never
  repaired silently.

## UNKNOWN at 2 a.m.

Read `pulpo deploy status` top to bottom. Each lane names its
state: `off` (your choice), `wired` (enabled, narrows only), or
`UNKNOWN` with the reason in plain words — missing component,
unreadable store, unsupported version. Fix the named thing or
turn the lane off deliberately in config. Never widen a bound,
disable the conformance gate, or delete state to make a verdict
turn green; that trades the evidence for the colour.

## Boundaries

This deployment shape assembles tested library surfaces. It is not
an ISO rebuild, not live enterprise proof (no live CA/AD/IdP/phone
ceremony is claimed by config or health), and not canonical
adoption. Beta evidence is not production evidence.
