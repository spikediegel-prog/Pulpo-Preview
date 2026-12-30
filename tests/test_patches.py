"""Tests for the queryable patch-ledger store (`pulpo patches`).

The shipped store (`pulpo/patches.json`) is generated from the living
ledger by `scripts/build_patch_store.py`. These tests pin the store's
contents (the reconciliation the generator itself asserts) and the
query/render behavior. The generator's table parsing is tested against a
small fixture, since the ledger itself is not in the repo.
"""

import importlib.util
import json
import unittest
from pathlib import Path

from pulpo import patches as patches_mod

REPO_ROOT = Path(__file__).resolve().parent.parent
STORE_PATH = REPO_ROOT / "pulpo" / "patches.json"
GENERATOR_PATH = REPO_ROOT / "scripts" / "build_patch_store.py"

FIXTURE_LEDGER = """# Pulpo Patch Ledger — living ledger

**Repo:** Ironnember/Pulpo1.0 (canonical). **Baseline main:** `aaa1ee8b` (2026-12-04). **Ledger started:** 2026-12-06 (evening).

## Counts — current (2026-12-29)

| Bucket | Current |
|---|---|
| (a) Security fixes to Pulpo itself | **69 (64 merged + 5 open)** |
| (b) Incident replays | **109 (42 merged + 67 open)** |
| (c) Zero-days / CVEs (cross-cut, not additive) | **19 entries** |
| **Grand total, distinct items** | **178** |

## Open watchlist — bucket (a): security fixes to Pulpo itself (17 open)

| Opened | PR | Title (verbatim) | Note |
|---|---|---|---|
| 2026-09-16 | #228 | Proof: bind remote effect authority and rolling consequence custody v0 | Added by C3 (security proof) |
| 2026-11-27 | #418 | Port signed policy envelope from Pulpo-Preview (door-two ◆2) | In baseline |

### Verification pass (2026-12-07, ~14:44 MST) — no changes

### Update pass (2026-12-14, ~19:29 MST) — #454 arrived, open total 101

### Update pass (2026-12-16, ~20:01 MST) — canonical house-cleaning, open total 54

### Update pass (2026-12-18, ~19:59 MST) — #455 arrived, open total 55

### Update pass (2026-12-23, ~18:59 MST) — five arrivals, open total 60

### Update pass (2026-12-24, ~22:03 MST) — seven arrivals, open total 67

### Update pass (2026-12-26, ~20:21 MST) — three arrivals, open total 70

### Update pass (2026-12-27, ~21:01 MST) — one arrival, open total 71

### Update pass (2026-12-29, ~19:14 MST) — nine batch arrivals, open total 80

## Reconciliation — all 80 open PRs (2026-12-29)

| Opened | PR | Title (verbatim) |
|---|---|---|
| 2026-08-27 | #35 | Research: reconcile emerging agent authorization standards with Pulpo |
| 2026-09-24 | #267 | feat: add portable GPU audit integrity acceleration |
| 2026-12-18 | #455 | Stage Grok production-access incident replay (preparation fixture) |
| 2026-12-23 | #456 | Incident replays: Dec 18-22 staged candidates — exact act once, changed act refused (42 synthetic seams) |
| 2026-12-23 | #460 | Add no-TLDR form gate checker |
"""


def load_generator():
    spec = importlib.util.spec_from_file_location(
        "build_patch_store", GENERATOR_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestPatchStore(unittest.TestCase):
    def setUp(self):
        self.store = patches_mod.load_store(STORE_PATH)

    def test_counts_reconcile(self):
        counts = self.store["counts"]
        self.assertEqual(counts["bucket_a"], {"total": 69, "merged": 64, "open": 5})
        self.assertEqual(counts["bucket_b"], {"total": 109, "merged": 42, "open": 67})
        self.assertEqual(counts["bucket_c"], {"entries": 19, "merged_side": 6, "open": 13})
        self.assertEqual(counts["grand_total"], 178)
        self.assertEqual(counts["open_prs_total"], 80)
        self.assertEqual(
            len(self.store["watchlist_a"]) + len(self.store["watchlist_b"])
            + 1 + len(self.store["other_open"]), 80)
        self.assertEqual(
            counts["bucket_a"]["total"] + counts["bucket_b"]["total"], 178)

    def test_blocked_replays(self):
        blocked = self.store["blocked"]
        self.assertEqual(blocked["prs"], [436, 437, 443, 450])
        self.assertEqual(blocked["blocker"], "Commits must have verified signatures")
        b_prs = {row["pr"] for row in self.store["watchlist_b"]}
        for pr in blocked["prs"]:
            self.assertIn(pr, b_prs)

    def test_open_cves(self):
        cves = [entry["cve"] for entry in self.store["cves_open"]]
        self.assertEqual(cves, [
            "CVE-2026-76466", "CVE-2026-19868", "CVE-2026-129514",
            "CVE-2026-133469", "CVE-2023-38646", "CVE-2026-126983",
            "CVE-2026-146670", "CVE-2026-123903", "CVE-2026-142119",
            "CVE-2026-142383", "CVE-2026-151754", "CVE-2026-154269",
            "CVE-2026-159194",
        ])
        self.assertEqual(
            [a["id"] for a in self.store["advisories_open"]],
            ["VSA-2026-062", "VSA-2026-063"])

    def test_show_lookups(self):
        row = patches_mod.show_data(self.store, 436)
        self.assertEqual(row["bucket"], "b")
        self.assertIn("PolinRider", row["title"])
        self.assertEqual(patches_mod.show_data(self.store, 418)["bucket"], "a")
        self.assertEqual(patches_mod.show_data(self.store, 35)["bucket"], "other")
        self.assertEqual(patches_mod.show_data(self.store, 429)["bucket"], "experiment")
        self.assertIsNone(patches_mod.show_data(self.store, 9999))

    def test_show_unknown_raises(self):
        with self.assertRaises(ValueError):
            patches_mod.show_text(self.store, 9999)

    def test_summary_text_states_snapshot(self):
        text = patches_mod.summary_text(self.store)
        self.assertIn("178 distinct items", text)
        self.assertIn("80", text)
        self.assertIn("Snapshot as of 2026-12-29", text)
        self.assertIn("Not live GitHub data", text)

    def test_tampered_store_fails_verification(self):
        generator = load_generator()
        tampered = json.loads(json.dumps(self.store))
        tampered["watchlist_a"].pop()
        with self.assertRaises(ValueError):
            generator.verify_store(tampered)


class TestPatchStoreGenerator(unittest.TestCase):
    def test_parse_counts_table(self):
        generator = load_generator()
        counts = generator.parse_counts_table(FIXTURE_LEDGER)
        self.assertEqual(counts["bucket_a_total"], 69)
        self.assertEqual(counts["bucket_a_merged"], 64)
        self.assertEqual(counts["bucket_a_open"], 5)
        self.assertEqual(counts["bucket_b_total"], 109)
        self.assertEqual(counts["grand_total"], 178)

    def test_parse_table_rows(self):
        generator = load_generator()
        rows = generator.parse_table(
            FIXTURE_LEDGER, "Open watchlist — bucket (a)")
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0][1], "#228")
        self.assertEqual(generator.pr_number("#418"), 418)
        with self.assertRaises(ValueError):
            generator.pr_number("418")

    def test_parse_reconciliation(self):
        generator = load_generator()
        stated, rows = generator.parse_reconciliation(FIXTURE_LEDGER)
        self.assertEqual(stated, 80)
        self.assertEqual([row["pr"] for row in rows], [35, 267, 455, 456, 460])

    def test_parse_last_pass_takes_latest(self):
        generator = load_generator()
        date, note = generator.parse_last_pass(FIXTURE_LEDGER)
        self.assertEqual(date, "2026-12-29")
        self.assertEqual(
            note,
            "Update pass 2026-12-29, ~19:14 MST — nine batch arrivals, open total 80")


if __name__ == "__main__":
    unittest.main()
