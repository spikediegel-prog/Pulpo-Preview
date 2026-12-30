"""Build the queryable Pulpo Patch Ledger store from the living ledger.

Reads the living ledger markdown (default: the goal-workspace file) and
writes the structured store the `pulpo patches` command queries:
`pulpo/patches.json` in this repo.

Single source of truth is the ledger markdown. This script transcribes
nothing by hand: every row comes from a ledger table, and the counts are
computed from the parsed rows and asserted against the totals the ledger
itself states. If the ledger's format changes, the script fails loudly
instead of writing a wrong store.

Usage:
    python scripts/build_patch_store.py --ledger PATH --out pulpo/patches.json

Run it after every ledger update (see the ledger's update rules, step 7)
and commit the regenerated JSON with the ledger change.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

# Verified totals the ledger states. The script computes the same numbers
# from the parsed rows and refuses to write the store unless they agree.
EXPECTED = {
    "bucket_a_open": 5,
    "bucket_b_open": 67,
    "bucket_c_open": 13,
    "other_open": 7,
    "open_prs_total": 80,
    "bucket_a_total": 69,
    "bucket_b_total": 109,
    "grand_total": 178,
    "blocked_count": 4,
}


def parse_table(text: str, heading: str) -> list[list[str]]:
    """Return the data rows of the first pipe table under a heading."""
    lines = text.splitlines()
    start = None
    for i, line in enumerate(lines):
        if heading in line and line.lstrip().startswith("#"):
            start = i
            break
    if start is None:
        raise ValueError(f"heading not found: {heading!r}")
    rows: list[list[str]] = []
    for line in lines[start + 1:]:
        stripped = line.strip()
        if not stripped.startswith("|"):
            if rows:
                break
            continue
        cells = [c.strip() for c in stripped.strip("|").split("|")]
        if all(set(c) <= set("-: ") and c for c in cells):
            continue  # separator row
        rows.append(cells)
    if not rows:
        raise ValueError(f"no table under heading: {heading!r}")
    return rows[1:]  # drop the header row


def pr_number(cell: str) -> int:
    match = re.fullmatch(r"#(\d+)", cell.strip())
    if not match:
        raise ValueError(f"not a PR number: {cell!r}")
    return int(match.group(1))


def parse_counts_table(text: str) -> dict[str, int]:
    """Read the living counts table (``## Counts — current (date)``).

    The Dec 6 baseline-vs-revised table stands as the audit record and
    is not parsed; totals count merged + open, and closed-unmerged
    items leave the totals (named in the ledger's update log).
    """
    rows = parse_table(text, "Counts — current")
    out: dict[str, int] = {}
    for row in rows:
        bucket, current = row
        numbers = re.findall(r"\d+", current.replace("*", ""))
        if "Security fixes" in bucket:
            out["bucket_a_total"], out["bucket_a_merged"], out["bucket_a_open"] = (
                int(numbers[0]), int(numbers[1]), int(numbers[2]))
        elif "Incident replays" in bucket:
            out["bucket_b_total"], out["bucket_b_merged"], out["bucket_b_open"] = (
                int(numbers[0]), int(numbers[1]), int(numbers[2]))
        elif "Zero-days" in bucket:
            out["bucket_c_entries"] = int(numbers[0])
        elif "Grand total" in bucket:
            out["grand_total"] = int(numbers[0])
    return out


def parse_reconciliation(text: str) -> tuple[int, list[dict]]:
    """Return (stated open-PR total, other-bucket rows).

    The reconciliation heading carries the living open-PR total
    (``## Reconciliation — all N open PRs (date)``). The Counts table is
    the Dec 6 audit record and is not rewritten as the queue moves, so
    the current total is read here, not there.
    """
    match = re.search(r"^## Reconciliation — all (\d+) open PRs", text, re.M)
    if not match:
        raise ValueError("reconciliation heading not found")
    rows = [
        {"opened": row[0], "pr": pr_number(row[1]), "title": row[2]}
        for row in parse_table(text, "Reconciliation — all")
    ]
    return int(match.group(1)), rows


def parse_last_pass(text: str) -> tuple[str, str]:
    """Return (date, note) for the ledger's most recent pass section.

    Pass sections are appended chronologically
    (``### Verification pass (date, time) — summary`` or
    ``### Update pass (date, time) — summary``), so the last match is
    the latest verification of the ledger's state.
    """
    matches = list(re.finditer(
        r"### (Verification|Update) pass \(([^)]*)\) — (.+)", text))
    if not matches:
        raise ValueError("no verification/update pass section found")
    last = matches[-1]
    return last.group(2)[:10], f"{last.group(1)} pass {last.group(2)} — {last.group(3)}"


def parse_ledger(text: str) -> dict:
    counts = parse_counts_table(text)

    watchlist_a = [
        {
            "opened": row[0],
            "pr": pr_number(row[1]),
            "title": row[2],
            "note": row[3],
        }
        for row in parse_table(text, "Open watchlist — bucket (a)")
    ]
    watchlist_b = [
        {
            "opened": row[0],
            "pr": pr_number(row[1]),
            "title": row[2],
            "cve": row[3] if re.search(r"(CVE|VSA)-\d+-\d+", row[3]) else "",
        }
        for row in parse_table(text, "Open watchlist — bucket (b)")
    ]
    cves_open = []
    advisories_open = []
    for row in parse_table(text, "Open watchlist — bucket (c)"):
        ids, where, _status, note = row
        if ids.startswith("VSA-"):
            for advisory_id in re.findall(r"VSA-\d+-\d+", ids):
                advisories_open.append(
                    {"id": advisory_id, "where": where, "note": note})
        else:
            name = re.sub(r"^CVE-\d+-\d+ \((.*)\)$", r"\1", ids)
            cves_open.append(
                {"cve": ids.split(" (")[0], "name": name, "where": where,
                 "note": note})
    stated_open_total, other_open = parse_reconciliation(text)

    blocked_matches = list(re.finditer(r"BLOCKED replays \(#([\d, #]+)\)", text))
    if not blocked_matches:
        raise ValueError("blocked replay list not found")
    # Pass sections append chronologically; the last statement wins.
    blocked = [int(n) for n in re.findall(r"\d+", blocked_matches[-1].group(1))]
    blocker_match = re.search(
        r'"Commits must have verified signatures\.?"', text)
    blocker = ("Commits must have verified signatures"
               if blocker_match else "UNKNOWN")

    merged_c_match = re.search(
        r"Merged-side bucket \(c\)[^:]*: (.+)", text)
    if not merged_c_match:
        raise ValueError("merged-side bucket (c) line not found")
    merged_c_line = merged_c_match.group(1)
    cves_merged = [
        {"cve": m.group(1), "name": m.group(2), "pr": int(m.group(3))}
        for m in re.finditer(r"(CVE-\d+-\d+) \(([^,]+), #(\d+)\)", merged_c_line)
    ]
    campaigns_merged = [
        {"name": m.group(1), "pr": int(m.group(2))}
        for m in re.finditer(
            r"(Cairn zero-day campaign|Mitel MiCollab zero-days) \(#(\d+)", merged_c_line)
    ]

    experiment_match = re.search(
        r"Note: #429 \((\d{4}-\d{2}-\d{2}), '([^']+)'\)", text)
    if not experiment_match:
        raise ValueError("experiment #429 note not found")
    experiment = {
        "pr": 429,
        "opened": experiment_match.group(1),
        "title": experiment_match.group(2),
        "status": "open",
    }

    baseline_match = re.search(
        r"\*\*Baseline main:\*\* `([0-9a-f]+)` \((\d{4}-\d{2}-\d{2})\)", text)
    started_match = re.search(r"\*\*Ledger started:\*\* (\d{4}-\d{2}-\d{2})", text)
    if not (baseline_match and started_match):
        raise ValueError("ledger header dates not found")
    last_verified, last_verified_note = parse_last_pass(text)

    store = {
        "repo": "Ironnember/Pulpo1.0",
        "baseline_main": baseline_match.group(1),
        "baseline_main_date": baseline_match.group(2),
        "ledger_started": started_match.group(1),
        "last_verified": last_verified,
        "last_verified_note": last_verified_note,
        "counts": {
            "bucket_a": {
                "total": counts["bucket_a_total"],
                "merged": counts["bucket_a_merged"],
                "open": counts["bucket_a_open"],
            },
            "bucket_b": {
                "total": counts["bucket_b_total"],
                "merged": counts["bucket_b_merged"],
                "open": counts["bucket_b_open"],
            },
            "bucket_c": {
                "entries": counts["bucket_c_entries"],
                "merged_side": len(cves_merged) + len(campaigns_merged),
                "open": len(cves_open),
            },
            "grand_total": counts["grand_total"],
            "open_prs_total": stated_open_total,
        },
        "blocked": {
            "blocker": blocker,
            "prs": blocked,
            "fix": "Re-sign the head commit on each PR with a key registered on GitHub (Austin's side).",
        },
        "watchlist_a": watchlist_a,
        "watchlist_b": watchlist_b,
        "cves_open": cves_open,
        "advisories_open": advisories_open,
        "cves_merged": cves_merged,
        "campaigns_merged": campaigns_merged,
        "experiment": experiment,
        "other_open": other_open,
    }
    verify_store(store)
    return store


def verify_store(store: dict) -> None:
    """Assert the parsed rows reconcile with the ledger's stated totals."""
    counts = store["counts"]
    checks = {
        "bucket_a_open": len(store["watchlist_a"]),
        "bucket_b_open": len(store["watchlist_b"]),
        "bucket_c_open": len(store["cves_open"]),
        "other_open": len(store["other_open"]),
        "open_prs_total": (
            len(store["watchlist_a"]) + len(store["watchlist_b"])
            + 1 + len(store["other_open"])),
        "bucket_a_total": counts["bucket_a"]["merged"] + len(store["watchlist_a"]),
        "bucket_b_total": counts["bucket_b"]["merged"] + len(store["watchlist_b"]),
        "grand_total": counts["bucket_a"]["total"] + counts["bucket_b"]["total"],
        "blocked_count": len(store["blocked"]["prs"]),
    }
    for key, expected in EXPECTED.items():
        if checks[key] != expected:
            raise ValueError(
                f"store does not reconcile: {key} parsed as {checks[key]}, "
                f"ledger states {expected}")
    if counts["open_prs_total"] != checks["open_prs_total"]:
        raise ValueError(
            f"store does not reconcile: reconciliation states "
            f"{counts['open_prs_total']} open PRs, parsed rows total "
            f"{checks['open_prs_total']}")
    b_prs = {row["pr"] for row in store["watchlist_b"]}
    for pr in store["blocked"]["prs"]:
        if pr not in b_prs:
            raise ValueError(f"blocked PR #{pr} is not in watchlist (b)")
    for entry in store["cves_open"]:
        where_prs = [int(n) for n in re.findall(r"#(\d+)", entry["where"])]
        if where_prs and where_prs[0] not in b_prs:
            raise ValueError(
                f"open CVE {entry['cve']} names #{where_prs[0]}, "
                "which is not in watchlist (b)")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Build the queryable patch-ledger store from the ledger.")
    parser.add_argument("--ledger", required=True, help="living ledger markdown path")
    parser.add_argument("--out", required=True, help="store JSON path to write")
    args = parser.parse_args(argv)
    text = Path(args.ledger).read_text(encoding="utf-8")
    store = parse_ledger(text)
    out = Path(args.out)
    out.write_text(json.dumps(store, indent=2) + "\n", encoding="utf-8")
    print(
        f"wrote {out}: {store['counts']['grand_total']} items, "
        f"{store['counts']['open_prs_total']} open PRs, "
        f"{len(store['blocked']['prs'])} blocked, "
        f"{len(store['cves_open'])} open CVEs "
        f"(last verified {store['last_verified']})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
