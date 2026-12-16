# GROM Cartridge Policy Packs (library)

TI-99 GROM behind a port: sequential, auto-increment, non-executable.
A cartridge is an immutable signed bundle — policy envelope and/or
regulation packs — whose only verb is stream-and-verify, ending in
one all-or-nothing hand-off to a caller-owned staging sink (bank
STAGING `prepare()` shape, PR #245; no dependency on bank code), or
UNKNOWN/quarantine with LIVE untouched. Never mapped, never flips,
never executes. Library only, unwired from kernel/service/CLI/CC.

Format `pulpo.grom-cartridge.v0`: canonical header line (≤64 KiB),
then content bundles in manifest order in fixed 6 KiB chunks, every
chunk hash in the signed chunk table verified before content is
trusted. Caps: ≤1 MiB total, ≤17 entries (1 envelope + ≤16 packs),
no compression in v0. Identity is `cartridge_hash`; names are
addressing, never identity.

Three trusts, separate: pack signatures via the existing loader
unchanged; envelope era verification caller-injected; cartridge
attestation proves assembly provenance only and substitutes for
neither. Valid attestation over invalid pack stages nothing, and
vice versa.

Reader port: `open_cartridge` (header verify), `next_chunk()`
(sequential, hash checked as it lands, first mismatch aborts),
`finish(binding, sink, ...)` (verify contents + binding, one
`prepare()` or discard). No seek/rewind/random-access/partial API
exists; absence is test-pinned. Binding: envelope chains to LIVE,
`min_bank_epoch` and expected-LIVE CAS refuse stale media, replay
and revoked hashes refuse, envelope aboard with stale revocation
state reads UNKNOWN, jurisdictions narrow-only with widening
rejecting the whole cartridge, earliest expiry governs. Crash or
abort mid-load: buffer discarded, re-presentation required —
resume-from-chunk does not exist by port design.

Evidence records are returned as data (`cartridge_load_started`,
`cartridge_verified`, `cartridge_staged`, `cartridge_quarantined`);
canonical load records and attestation key custody are Austin's
calls, gap-flagged in every reading. No auto-load, no auto-flip:
media presence is not intent.
