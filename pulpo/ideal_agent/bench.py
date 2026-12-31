"""Efficiency test: old-school logic vs the naive shape.

Mike's bench discipline applies: deterministic counts first (hash ops,
seals, lookups -- these are exact and portable), wall-clock second
(median + variance, indicative only). A quotable number needs Beta,
averages with run-to-run variance, same harness both sides. This
script is that harness; run it on Beta for a claim, anywhere for a look.

Usage: python3 bench_oldschool.py [--records N] [--repeats R]
"""
from __future__ import annotations

import argparse
import hashlib
import statistics
import time

from .agent import canonical
from .fastpath import SchemaRegistry
from .oldschool import GroupCommit, PagedEvidence, PinnedHotSet, WorkspaceBlock


def timed(fn, repeats):
    samples = []
    for _ in range(repeats):
        t0 = time.perf_counter_ns()
        result = fn()
        samples.append(time.perf_counter_ns() - t0)
    return result, statistics.median(samples), statistics.pstdev(samples)


def bench(records=10_000, repeats=5):
    rows = []

    # 1. Evidence verify: naive rehash every record vs paged streaming.
    recs = [{"n": i, "kind": "observation"} for i in range(records)]
    def naive_verify():
        ops = 0
        for r in recs:
            hashlib.sha256(canonical(r)).hexdigest(); ops += 1
        return ops
    store = PagedEvidence(page_size=64)
    for r in recs:
        store.append(r)
    store.seal_page()
    naive_ops, naive_ns, naive_sd = timed(naive_verify, repeats)
    paged, paged_ns, paged_sd = timed(store.verify_streaming, repeats)
    rows.append(("evidence verify (audit tier)", f"{naive_ops} hash ops",
                 f"{paged['hash_ops']} hash ops ({paged['pages']} pages)",
                 naive_ns, naive_sd, paged_ns, paged_sd))
    fast, fast_ns, fast_sd = timed(store.verify_fast, repeats)
    rows.append(("evidence verify (fast tier)", f"{naive_ops} hash ops",
                 f"{fast['hash_ops']} sealed-byte hashes",
                 naive_ns, naive_sd, fast_ns, fast_sd))
    reg = SchemaRegistry()
    schema_hash = reg.enroll("observation",
                             [("n", "u64"), ("kind", "str")])["schema_hash"]
    def binary_hash():
        return reg.record_hashes(schema_hash, recs)["count"]
    _, bin_ns, bin_sd = timed(binary_hash, repeats)
    rows.append(("record hash (binary canonical)", "canonical JSON hash",
                 "enrolled-schema binary hash",
                 naive_ns, naive_sd, bin_ns, bin_sd))

    # 2. Evidence sealing: seal per record vs group commit one seal.
    def naive_seal():
        s = PagedEvidence(page_size=1)
        for r in recs[:1000]:
            s.append(r)
        return len(s.pages)
    def group_seal():
        s = PagedEvidence(page_size=10_000)
        gc = GroupCommit(s, max_batch=1000)
        for r in recs[:1000]:
            gc.enqueue(r)
        gc.flush()
        return gc.seals
    n_seals, n_ns, n_sd = timed(naive_seal, repeats)
    g_seals, g_ns, g_sd = timed(group_seal, repeats)
    rows.append(("evidence seal (1000 recs)", f"{n_seals} seals",
                 f"{g_seals} seal", n_ns, n_sd, g_ns, g_sd))

    # 3. Policy lookup: linear scan vs pinned hot set.
    policy = [(f"rule-{i}", i) for i in range(256)]
    pins = PinnedHotSet()
    for k, v in policy[:16]:
        pins.pin(k, v)
    def linear():
        return [v for k, v in policy if k == "rule-15"][0]
    def pinned():
        return pins.lookup("rule-15")
    _, l_ns, l_sd = timed(lambda: [linear() for _ in range(10_000)], repeats)
    _, p_ns, p_sd = timed(lambda: [pinned() for _ in range(10_000)], repeats)
    rows.append(("policy lookup x10k", "256-entry linear scan",
                 "pinned slot (epoch-keyed)", l_ns, l_sd, p_ns, p_sd))

    # 4. Context switch: deep-copy dict vs workspace pointer block.
    ctx = {f"slot-{i}": {"v": i} for i in range(16)}
    blocks = [WorkspaceBlock({"principal": "o", "job": f"j{i}",
                              "policy_epoch": 1}) for i in range(2)]
    import copy
    def pointer_switch():
        current = blocks[0]
        for i in range(10_000):
            current = blocks[i & 1]  # BLWP: move the pointer, block stays
        return current
    _, c_ns, c_sd = timed(lambda: [dict(ctx) for _ in range(10_000)], repeats)
    _, w_ns, w_sd = timed(pointer_switch, repeats)
    rows.append(("context switch x10k", "copy 16 slots",
                 "1 pointer move", c_ns, c_sd, w_ns, w_sd))

    print(f"records={records} repeats={repeats} "
          "(counts exact; wall-clock median±sd; quotable only from Beta)")
    for name, naive_desc, old_desc, n_ns, n_sd, o_ns, o_sd in rows:
        ratio = n_ns / o_ns if o_ns else float("inf")
        print(f"\n{name}")
        print(f"  naive    {naive_desc}: {n_ns/1e6:.3f}ms ±{n_sd/1e6:.3f}")
        print(f"  oldschool {old_desc}: {o_ns/1e6:.3f}ms ±{o_sd/1e6:.3f}")
        print(f"  wall ratio {ratio:.1f}x")
    return rows


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--records", type=int, default=10_000)
    ap.add_argument("--repeats", type=int, default=5)
    a = ap.parse_args()
    bench(a.records, a.repeats)
