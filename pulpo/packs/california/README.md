# California Regulation Pack v1 — reference bundle (unsigned)

This directory is the California pack as a bundle: `manifest.json`,
`rules.json` (CA1–CA6, 21 pack rules), `prohibited.json` (SB 947 /
CCPA ADMT prohibitions), `notices.json` (CCPA ADMT pre-use, SB 947
post-use, SB 1001 bot disclosure, SB 942 provenance wording).

**It is unsigned.** The manifest carries the correct content hash
and a placeholder signature, so the loader refuses it
(`pack_signature_invalid`) — an unsigned pack never loads, by
design. Iron & Ember sign the bundle before it is distributed; the
signed bundle is what a deployment downloads or imports.

**Source of truth:** `pulpo/packs/california.py`. This directory is
generated from it by `write_california_pack_bundle` — do not edit these
files by hand; regenerate them. A test asserts they match the
module data exactly.

**Status:** Shadow only. The pack logs what it *would* have held,
denied, or escalated, and changes no permit outcome. Enforcing is
a separate step. SB 53 (frontier developers) is out of v1. Legal
content (the 15-day opt-out clock, 4-year employment records,
notice wording, and above all the SB 947 effective date — disputed,
1 Jul 2027 vs 1 Jan 2027) is index-based survey values, to be
re-checked against primary law (leginfo / CPPA text) before
enforcing. California is its own pack: US states cannot be one US
pack.
