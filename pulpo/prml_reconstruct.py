"""PRML/Viterbi reconstruction over a damaged observation sequence.

A hard drive refuses to demand a clean signal: it models the damage and
decodes the most likely original sequence, with a margin that says how
much the answer can be trusted. Same seat here, for telemetry only:
records dropped, duplicated by retries, reordered, or corrupt are
explained by the cheapest legal path through the trellis, and the
margin over the second-best path is the product.

Boundaries, from the Dec 11 sketch, unchanged:
- Exact verification runs first and is untouched; this only speaks
  after exactness has failed, and only to a human/reader.
- Wide margin -> RECONSTRUCTED_WITH_BOUNDARIES at most. Never PASS.
- Thin margin or no legal path -> UNKNOWN. No forced fit.
- Never at a permit gate, never transport repair. Pure function over
  record lists; imports nothing from any kernel/permit/policy code.
"""

from __future__ import annotations

from dataclasses import dataclass, field

# Branch-metric costs, in plain units an auditor can argue with.
# Shape from the sketch: missing > duplicate, corrupt >> missing,
# illegal transitions are not priced -- they are not legal paths at all.
DEFAULT_COSTS = {
    "missing": 4,     # a true record never arrived
    "duplicate": 1,   # same record seen again; retries are normal
    "reorder": 2,     # adjacent swap, clock-skew shaped
    "corrupt": 8,     # placed as corrupt, never silently repaired
    "extra": 5,       # an observation that belongs to no true position
}
DEFAULT_MARGIN_THRESHOLD = 3   # best must beat second-best by this much
# Stated input cap (Beta finding, 2026-12-15: 512 records OOM-killed at
# 5.0 GB RSS). A sealed page holds 64 records; 256 is four pages of
# headroom. Beyond the cap the answer is UNKNOWN, stated -- never an
# unbounded trellis, and never a guessed reconstruction.
MAX_RECONSTRUCT_SPAN = 256
# Reachable-state budget: adversarial observation shapes (random seqs)
# can still grow the trellis combinatorially inside the span cap.
# Exceeding the budget reads UNKNOWN, stated -- bounded work, never
# an unbounded decode and never a forced fit.
MAX_TRELLIS_STATES = 250_000


@dataclass
class Reconstruction:
    status: str    # RECONSTRUCTED_WITH_BOUNDARIES | UNKNOWN
    sequence: list | None = None     # emitted true seqs, when trusted
    edits: list = field(default_factory=list)   # plain-language edits
    best_cost: int | None = None
    second_cost: int | None = None
    margin: int | None = None
    detail: str = ""


def reconstruct(observations, *, expected_start=None, expected_end=None,
                legal_transitions=None, costs=None,
                margin_threshold=DEFAULT_MARGIN_THRESHOLD):
    """Decode the most likely true sequence from damaged observations.

    observations: list of dicts in received order, each with "seq"
    (int, or None if unreadable), optional "event" and "corrupt".
    legal_transitions: optional {event: {allowed next events}} grammar;
    a record that cannot legally follow its predecessor cannot be
    placed, and (unless it is a plain duplicate) cannot be skipped
    either -- if that leaves no legal path, the answer is UNKNOWN.
    Deterministic: same input, same output, on any machine.
    """
    costs = {**DEFAULT_COSTS, **(costs or {})}
    obs = list(observations)
    seqs = [o.get("seq") for o in obs if isinstance(o.get("seq"), int)]
    if expected_start is None:
        expected_start = min(seqs) if seqs else 0
    if expected_end is None:
        expected_end = max(seqs) if seqs else expected_start - 1
    span = expected_end - expected_start + 1
    if span > MAX_RECONSTRUCT_SPAN or len(obs) > MAX_RECONSTRUCT_SPAN:
        return Reconstruction(
            "UNKNOWN",
            detail=f"input beyond stated cap {MAX_RECONSTRUCT_SPAN} "
                   f"(span {span}, observations {len(obs)}); "
                   "reconstruct per sealed page, not unbounded")
    positions = list(range(expected_start, expected_end + 1))
    n, m = len(positions), len(obs)

    # Trellis state: (next true position index, next observation index,
    # last placed event, last emitted seq). Two changes from the first
    # build, both semantics-preserving:
    # 1. Only states reachable from the start are settled. The first
    #    build enumerated the full cross product, including the
    #    last-emitted dimension -- that is what OOM-killed on Beta.
    # 2. Completions are backpointer nodes (cost, emitted chunk node,
    #    edits chunk node), not copied tuples, so memory is O(states),
    #    not O(states x sequence length).
    # Every transition advances i, j, or both, so the trellis is a DAG:
    # settle reachable states from the end backwards, keeping the two
    # best distinct completions per state so the final margin is
    # best-vs-second-best complete explanations.
    # Canonicalize last-emitted: it is only ever compared against the
    # seq of a remaining observation (duplicate check), so two values
    # that no remaining observation can tell apart are the same state.
    # Replace it with the largest remaining seq it covers, or None.
    # In common traffic that collapses the dimension almost entirely;
    # semantics are unchanged (verified against the first build).
    from bisect import bisect_right
    suffix_seqs = [[] for _ in range(m + 1)]
    seen = set()
    for j in range(m - 1, -1, -1):
        seq = obs[j].get("seq")
        if isinstance(seq, int) and positions and seq >= positions[0]:
            seen.add(seq)
        suffix_seqs[j] = sorted(seen)

    def canonical(state):
        i, j, last_event, last_emitted = state
        if last_emitted is None:
            return state
        seqs = suffix_seqs[j] if j <= m else []
        k = bisect_right(seqs, last_emitted)
        return (i, j, last_event, seqs[k - 1] if k else None)

    start = (0, 0, None, None)
    reachable = {start}
    stack = [start]
    transitions_from = {}
    while stack:
        state = stack.pop()
        steps = [(canonical(nxt), step) for nxt, step in _transitions(
            state[0], state[1], state[2], state[3],
            0, (), (), positions, obs, legal_transitions, costs)]
        transitions_from[state] = steps
        for nxt, _step in steps:
            if nxt not in reachable:
                reachable.add(nxt)
                stack.append(nxt)
        if len(reachable) > MAX_TRELLIS_STATES:
            return Reconstruction(
                "UNKNOWN",
                detail=f"trellis budget {MAX_TRELLIS_STATES} states "
                       "exceeded; observation shape too damaged to "
                       "decode within bounds")

    def materialize(node):
        chunks = []
        while node is not None:
            chunk, node = node
            chunks.append(chunk)
        return tuple(item for chunk in chunks for item in chunk)

    def compare_nodes(a, b):
        # Lexicographic compare of two chunk chains without
        # materializing either sequence.
        while True:
            if a is b:
                return 0
            if a is None:
                return -1
            if b is None:
                return 1
            for x, y in zip(a[0], b[0]):
                if x != y:
                    return -1 if x < y else 1
            if len(a[0]) != len(b[0]):
                # Shorter chunk continues into its tail; compare the
                # remainder against the other chunk's remainder by
                # re-chunking -- rare, fall back to materialized.
                ma, mb = materialize(a), materialize(b)
                return (ma > mb) - (ma < mb)
            a, b = a[1], b[1]

    from functools import cmp_to_key

    def compare_candidates(a, b):
        if a[0] != b[0]:
            return -1 if a[0] < b[0] else 1
        order = compare_nodes(a[1], b[1])
        return order or compare_nodes(a[2], b[2])

    # Completion: (cost, emitted node, edits node, emitted hash,
    # edits hash). Hashes are structural and O(1) per candidate, so
    # dedupe never materializes a sequence; a hash match is verified
    # exactly before two completions are treated as one explanation.
    empty_hash = hash(())
    best_from: dict = {}
    for state in sorted(reachable, key=lambda st: -(st[0] + st[1])):
        i, j = state[0], state[1]
        if i >= n and j >= m:
            best_from[state] = [(0, None, None, empty_hash, empty_hash)]
            continue
        candidates = []
        for nxt, (step, emitted, edits) in transitions_from[state]:
            for tail in best_from.get(nxt, []):
                candidates.append((
                    step + tail[0],
                    (emitted, tail[1]) if emitted else tail[1],
                    (edits, tail[2]) if edits else tail[2],
                    hash((emitted, tail[3])) if emitted else tail[3],
                    hash((edits, tail[4])) if edits else tail[4]))
        distinct = []
        for cand in candidates:
            duplicate = False
            for kept in distinct:
                if (cand[0], cand[3], cand[4]) == (kept[0], kept[3], kept[4]) \
                        and materialize(cand[1]) == materialize(kept[1]) \
                        and materialize(cand[2]) == materialize(kept[2]):
                    duplicate = True
                    break
            if not duplicate:
                distinct.append(cand)
        distinct.sort(key=cmp_to_key(compare_candidates))
        best_from[state] = distinct[:2]

    finals = [(cost, materialize(emitted), materialize(edits))
              for cost, emitted, edits, _eh, _xh in best_from.get(start, [])]
    if not finals:
        return Reconstruction(
            "UNKNOWN", detail="no legal path explains the observations")
    finals.sort(key=lambda p: (p[0], p[1], p[2]))
    best = finals[0]
    second = finals[1] if len(finals) > 1 else None
    second_cost = second[0] if second else None
    margin = (second_cost - best[0]) if second_cost is not None else None
    if margin is not None and margin < margin_threshold:
        return Reconstruction(
            "UNKNOWN", best_cost=best[0], second_cost=second_cost,
            margin=margin,
            detail=f"margin {margin} below threshold {margin_threshold}; "
                   "two explanations are too close to call")
    return Reconstruction(
        "RECONSTRUCTED_WITH_BOUNDARIES",
        sequence=list(best[1]), edits=list(best[2]),
        best_cost=best[0], second_cost=second_cost, margin=margin,
        detail="most likely sequence; reconstruction is the boundary, "
               "exact verification remains the only PASS")


def _legal(legal_transitions, last_event, event):
    if legal_transitions is None or event is None:
        return True
    if last_event is None and None not in legal_transitions:
        return True
    return event in legal_transitions.get(last_event, set())


def _transitions(i, j, last_event, last_emitted, cost, emitted, edits,
                 positions, obs, legal_transitions, costs):
    out = []
    n, m = len(positions), len(obs)
    if i >= n and j >= m:
        return out
    here = positions[i] if i < n else None
    ob = obs[j] if j < m else None

    # Match: observation explains the next true position.
    if here is not None and ob is not None:
        seq = ob.get("seq")
        if (seq == here or seq is None) and _legal(
                legal_transitions, last_event, ob.get("event")):
            step = costs["corrupt"] if (ob.get("corrupt") or seq is None) else 0
            note = (f"record {here} placed as corrupt",) if step else ()
            out.append(((i + 1, j + 1, ob.get("event") or last_event, here),
                        (cost + step, emitted + (here,), edits + note)))
        # Adjacent reorder: next two observations swapped.
        if i + 1 < n and j + 1 < m:
            a, b = obs[j], obs[j + 1]
            if (a.get("seq") == positions[i + 1]
                    and b.get("seq") == here
                    and not a.get("corrupt") and not b.get("corrupt")
                    and _legal(legal_transitions, last_event, b.get("event"))
                    and _legal(legal_transitions, b.get("event"),
                               a.get("event"))):
                out.append(((i + 2, j + 2, a.get("event") or last_event,
                             positions[i + 1]),
                            (cost + costs["reorder"],
                             emitted + (here, positions[i + 1]),
                             edits + (f"records {here}/{positions[i + 1]} "
                                      "reordered",))))
    # Missing: true position never arrived.
    if here is not None:
        out.append(((i + 1, j, last_event, last_emitted),
                    (cost + costs["missing"], emitted,
                     edits + (f"record {here} missing",))))
    # Duplicate / extra: observation explains no true position.
    if ob is not None:
        seq = ob.get("seq")
        is_duplicate = (isinstance(seq, int) and last_emitted is not None
                        and positions and positions[0] <= seq <= last_emitted)
        if is_duplicate:
            out.append(((i, j + 1, last_event, last_emitted),
                        (cost + costs["duplicate"], emitted,
                         edits + (f"record {seq} duplicated",))))
        elif legal_transitions is None:
            # Without a grammar an unexplained observation is merely
            # extra. With a grammar it may be an illegal act, and
            # skipping it would launder it -- so it cannot be skipped.
            out.append(((i, j + 1, last_event, last_emitted),
                        (cost + costs["extra"], emitted,
                         edits + (f"observation seq={seq} extra",))))
    return out
