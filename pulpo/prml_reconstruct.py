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
    positions = list(range(expected_start, expected_end + 1))

    # Trellis state: (next true position index, next observation index,
    # last placed event). Every transition advances i, j, or both, so
    # the trellis is a DAG: settle states from the end backwards,
    # keeping the two best distinct completions per state so the final
    # margin is best-vs-second-best complete explanations.
    events = {None} | {o.get("event") for o in obs}
    emitted_marks = {None} | set(positions)
    n, m = len(positions), len(obs)
    states = [(i, j, e, last) for i in range(n + 1) for j in range(m + 1)
              for e in events for last in emitted_marks]
    states.sort(key=lambda st: -(st[0] + st[1]))
    best_from: dict = {}
    for i, j, last_event, last_emitted in states:
        if i >= n and j >= m:
            best_from[(i, j, last_event, last_emitted)] = [(0, (), ())]
            continue
        candidates = []
        for state, (step, emitted, edits) in _transitions(
                i, j, last_event, last_emitted, 0, (), (),
                positions, obs, legal_transitions, costs):
            for tail_cost, tail_emitted, tail_edits in best_from.get(state, []):
                candidates.append((step + tail_cost,
                                   emitted + tail_emitted,
                                   edits + tail_edits))
        candidates = sorted(set(candidates),
                            key=lambda p: (p[0], p[1], p[2]))
        best_from[(i, j, last_event, last_emitted)] = candidates[:2]
    frontier = {(0, 0, None, None): best_from.get((0, 0, None, None), [])}

    finals = list(frontier.get((0, 0, None, None), []))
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
