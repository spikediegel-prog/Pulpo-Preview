# EU Regulation Pack v1 — reference bundle (unsigned)

This directory is the EU pack as a bundle: `manifest.json`,
`rules.json` (R1–R11, 30 pack rules), `prohibited.json` (Art. 5),
`notices.json` (Art. 50 / Art. 26 notice wording).

**It is unsigned.** The manifest carries the correct content hash
and a placeholder signature, so the loader refuses it
(`pack_signature_invalid`) — an unsigned pack never loads, by
design. Iron & Ember sign the bundle before it is distributed; the
signed bundle is what a deployment downloads or imports.

**Source of truth:** `pulpo/packs/eu_ai_act.py`. This directory is
generated from it by `write_eu_pack_bundle` — do not edit these
files by hand; regenerate them. A test asserts they match the
module data exactly.

**Status:** Shadow only. The pack logs what it *would* have held,
denied, or escalated, and changes no permit outcome. Enforcing is
a separate step. Provider conformity duties (Arts. 9–17, 43, 49,
CE marking, EU database) and GPAI duties are out of v1 — Pulpo's
classification is unresolved and needs counsel. Legal content
(retention, clocks, notice wording) is index-based survey values,
to be re-checked against primary law before enforcing.
