"""Query the Pulpo Patch Ledger store.

The store is a snapshot of the living ledger
(`goals/pulpo-ai-governance-layer/files/pulpo-patch-ledger.md`), built by
`scripts/build_patch_store.py` and shipped as package data. It answers
from the last verification pass, not from live GitHub data — every output
states the snapshot date, and anything the store does not cover is said
to be uncovered, never guessed.
"""

from __future__ import annotations

import json
from importlib import resources
from pathlib import Path


def default_store_path() -> Path:
    return Path(str(resources.files("pulpo") / "patches.json"))


def load_store(path: str | Path | None = None) -> dict:
    store_path = Path(path) if path is not None else default_store_path()
    try:
        return json.loads(store_path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ValueError(f"patch store not found: {store_path}") from exc
    except json.JSONDecodeError as exc:
        raise ValueError(f"patch store is not valid JSON: {store_path}") from exc


def snapshot_line(store: dict) -> str:
    return (
        f"Snapshot as of {store['last_verified']} "
        f"(baseline main {store['baseline_main']}, "
        f"{store['baseline_main_date']}). Not live GitHub data."
    )


def summary_data(store: dict) -> dict:
    counts = store["counts"]
    return {
        "repo": store["repo"],
        "baseline_main": store["baseline_main"],
        "baseline_main_date": store["baseline_main_date"],
        "last_verified": store["last_verified"],
        "fixes": counts["bucket_a"],
        "replays": counts["bucket_b"],
        "cves": counts["bucket_c"],
        "grand_total": counts["grand_total"],
        "open_prs_total": counts["open_prs_total"],
        "blocked": len(store["blocked"]["prs"]),
        "open_cves": len(store["cves_open"]),
    }


def summary_text(store: dict) -> str:
    data = summary_data(store)
    lines = [
        f"Pulpo Patch Ledger — {data['repo']}",
        snapshot_line(store),
        f"Fixes to Pulpo itself: {data['fixes']['total']} "
        f"({data['fixes']['merged']} merged + {data['fixes']['open']} open)",
        f"Incident replays:      {data['replays']['total']} "
        f"({data['replays']['merged']} merged + {data['replays']['open']} open)",
        f"Zero-days / CVEs:      {data['cves']['entries']} entries "
        f"({data['cves']['merged_side']} merged-side + "
        f"{data['cves']['open']} open)",
        f"Grand total:           {data['grand_total']} distinct items",
        f"Open PRs in canonical: {data['open_prs_total']}",
        f"Blocked replays:       {data['blocked']} — "
        f"{store['blocked']['blocker']}",
        f"Open CVEs (unpatched): {data['open_cves']}",
    ]
    return "\n".join(lines)


def open_data(store: dict, bucket: str | None = None) -> list[dict]:
    rows: list[dict] = []
    if bucket in (None, "a"):
        rows += [{**row, "bucket": "a"} for row in store["watchlist_a"]]
    if bucket in (None, "b"):
        rows += [{**row, "bucket": "b"} for row in store["watchlist_b"]]
    return sorted(rows, key=lambda row: row["pr"])


def open_text(store: dict, bucket: str | None = None) -> str:
    lines = [snapshot_line(store)]
    current: str | None = None
    for row in open_data(store, bucket):
        if row["bucket"] != current:
            current = row["bucket"]
            label = ("Fixes to Pulpo itself" if current == "a"
                     else "Incident replays")
            lines.append(f"--- {label} (open) ---")
        extra = f" | {row['cve']}" if row.get("cve") else ""
        lines.append(f"#{row['pr']}  {row['opened']}  {row['title']}{extra}")
    return "\n".join(lines)


def blocked_data(store: dict) -> dict:
    by_pr = {row["pr"]: row for row in store["watchlist_b"]}
    return {
        "blocker": store["blocked"]["blocker"],
        "fix": store["blocked"]["fix"],
        "prs": [by_pr[pr] for pr in store["blocked"]["prs"]],
    }


def blocked_text(store: dict) -> str:
    data = blocked_data(store)
    lines = [
        snapshot_line(store),
        f"Blocked: {data['blocker']}",
        f"Fix: {data['fix']}",
    ]
    for row in data["prs"]:
        lines.append(f"#{row['pr']}  {row['opened']}  {row['title']}")
    return "\n".join(lines)


def cves_data(store: dict) -> dict:
    return {
        "open": store["cves_open"],
        "advisories": store["advisories_open"],
        "merged": store["cves_merged"],
        "campaigns": store["campaigns_merged"],
    }


def cves_text(store: dict) -> str:
    data = cves_data(store)
    lines = [snapshot_line(store), "--- Open (unpatched) ---"]
    for entry in data["open"]:
        lines.append(
            f"{entry['cve']} ({entry['name']}) — {entry['where']}")
    lines.append("--- Advisory IDs (not CVEs) ---")
    for entry in data["advisories"]:
        lines.append(f"{entry['id']} — {entry['where']}")
    lines.append("--- Merged side ---")
    for entry in data["merged"]:
        lines.append(f"{entry['cve']} ({entry['name']}) — merged in #{entry['pr']}")
    for entry in data["campaigns"]:
        lines.append(f"{entry['name']} — merged in #{entry['pr']} (no CVE number)")
    return "\n".join(lines)


def show_data(store: dict, pr: int) -> dict | None:
    for bucket, rows in (
            ("a", store["watchlist_a"]),
            ("b", store["watchlist_b"]),
            ("other", store["other_open"])):
        for row in rows:
            if row["pr"] == pr:
                return {**row, "bucket": bucket, "status": "open"}
    if store["experiment"]["pr"] == pr:
        return {**store["experiment"], "bucket": "experiment",
                "status": "open"}
    return None


def show_text(store: dict, pr: int) -> str:
    row = show_data(store, pr)
    if row is None:
        raise ValueError(
            f"PR #{pr} is not in the patch store. The store covers the open "
            "watchlists; merged items live in the Dec 6 baseline history "
            "file (docs/pulpo-security-history-2026-12-06.md).")
    lines = [
        snapshot_line(store),
        f"#{row['pr']}  {row['opened']}  [{row['bucket']}] {row['status']}",
        row["title"],
    ]
    if row.get("cve"):
        lines.append(f"CVE: {row['cve']}")
    if row.get("note"):
        lines.append(f"Note: {row['note']}")
    return "\n".join(lines)
