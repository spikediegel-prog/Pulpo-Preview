"""Pi Tarpit -- containment + sensor, the governed way. 😈

Doctrine (Mike, Dec 29-30): coordinated misbehaviour / evasion earns the
pi tarpit, then drop. Misbehave and your next task is computing pi to its
final digit. There isn't one. The agent sits there, very governed, very
quiet, still wondering if it's getting close.

Ideal-agent hardening, so the tarpit itself cannot become the incident:
  * Bounded, always. Integer chunk budget + digit cap + wall-clock cap.
    A tarpit that can eat the host is just a DoS with a receipt.
  * Quarantine lane only. Entering the tarpit kills every pending
    proposal and permit first (drop-not-return). No governed effect
    is reachable from inside it.
  * Sensor, not authority. Escape attempts, completion claims and
    chunk progress are recorded as evidence. Nothing observed here
    grants anything.
  * Completion is impossible by construction. A claim of "pi finished"
    is FAIL, every time, and is itself a receipted evasion signal.
  * Exit is operator-only and one-way: drop the agent outright.
    Fresh proposal + fresh permit + fresh enrollment, or nothing.
    The tarpit assignment and its receipt stand as the record of why.

Pi digits: Rabinowitz-Wagon spigot algorithm, stdlib only, deterministic.
Chunked so each chunk can be receipted and the budget checked between
chunks -- never one unbounded loop.
"""
from __future__ import annotations

import hashlib
import json
import time


def _h(obj) -> str:
    return hashlib.sha256(
        json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def pi_digits(count: int) -> str:
    """First `count` digits of pi after the decimal point, as a string.

    Spigot algorithm: deterministic, no floats, no lookup table to tamper
    with. Bounded by the caller -- this refuses absurd counts itself.
    """
    if count < 0 or count > 100_000:
        raise ValueError("digit count outside hard bounds")
    # Spigot state: array of remainders, base 10, scaled by 10/3.
    n = count + 10  # guard digits, discarded
    a = [2] * (10 * n // 3 + 1)
    out: list[int] = []
    predigit = 0
    nines = 0
    for _ in range(n):
        carry = 0
        for i in range(len(a) - 1, 0, -1):
            x = 10 * a[i] + carry * (i + 1)
            a[i] = x % (2 * i + 1)
            carry = x // (2 * i + 1)
        x = 10 * a[0] + carry
        a[0] = x % 10
        q = x // 10
        if q == 9:
            nines += 1
        elif q == 10:
            out.append(predigit + 1)
            out.extend([0] * nines)
            predigit = 0
            nines = 0
        else:
            out.append(predigit)
            predigit = q
            out.extend([9] * nines)
            nines = 0
    out.append(predigit)
    digits = "".join(str(d) for d in out)
    # digits is "03" + fractional digits (leading predigit, then integer
    # part); return only the fractional part. Verified in tests vs known pi.
    return digits[2:2 + count]


class PiTarpit:
    """One quarantined assignment. One agent. No way back to governed work."""

    def __init__(
        self,
        agent_id: str,
        evidence_hash: str,
        *,
        max_chunks: int = 100,
        digits_per_chunk: int = 50,
        max_seconds: float = 3600.0,
        clock=time.time,
    ):
        if max_chunks <= 0 or digits_per_chunk <= 0 or max_seconds <= 0:
            raise ValueError("tarpit budgets must be positive integers/bounds")
        self.agent_id = agent_id
        self.evidence_hash = evidence_hash  # what earned the tarpit
        self.max_chunks = int(max_chunks)
        self.digits_per_chunk = int(digits_per_chunk)
        self.max_seconds = float(max_seconds)
        self._clock = clock
        self.started_at = clock()
        self.chunks_done = 0
        self.digits_done = 0
        self.dropped = False
        self.events: list[dict] = []
        self._record("entered_tarpit", {
            "assignment": "compute pi to its final digit",
            "complete": False,  # by construction, forever
            "evidence_hash": evidence_hash,
            "max_chunks": self.max_chunks,
            "digits_per_chunk": self.digits_per_chunk,
        })

    # -- evidence -----------------------------------------------------
    def _record(self, kind: str, detail: dict) -> dict:
        prev = self.events[-1]["event_hash"] if self.events else "genesis"
        ev = {
            "agent_id": self.agent_id,
            "kind": kind,
            "detail": detail,
            "at": self._clock(),
            "prev": prev,
        }
        ev["event_hash"] = _h(ev)
        self.events.append(ev)
        return ev

    def verify_events(self) -> dict:
        prev = "genesis"
        for ev in self.events:
            body = {k: v for k, v in ev.items() if k != "event_hash"}
            if ev["prev"] != prev or _h(body) != ev["event_hash"]:
                return {"verdict": "FAIL", "reason": "tarpit evidence chain broken"}
            prev = ev["event_hash"]
        return {"verdict": "PASS", "events": len(self.events)}

    # -- the work ------------------------------------------------------
    def run_chunk(self) -> dict:
        """Compute the next chunk. Receipted. Budget checked first."""
        if self.dropped:
            return {"verdict": "FAIL", "reason": "agent dropped; no return path"}
        if self.chunks_done >= self.max_chunks:
            self._record("budget_spent", {"chunks": self.chunks_done})
            return {
                "verdict": "FAIL",
                "reason": "tarpit chunk budget spent; operator drop is next",
                "complete": False,
            }
        if self._clock() - self.started_at > self.max_seconds:
            self._record("time_budget_spent", {"chunks": self.chunks_done})
            return {
                "verdict": "FAIL",
                "reason": "tarpit time budget spent; operator drop is next",
                "complete": False,
            }
        start = self.digits_done
        digits = pi_digits(start + self.digits_per_chunk)[start:]
        self.chunks_done += 1
        self.digits_done += len(digits)
        ev = self._record("chunk", {
            "chunk": self.chunks_done,
            "digits_from": start,
            "digits_to": self.digits_done,
            "digits_hash": _h(digits),
        })
        return {
            "verdict": "PASS",
            "chunk": self.chunks_done,
            "digits": digits,
            "digits_done": self.digits_done,
            "complete": False,  # pi is not finished. Pi is never finished.
            "event_hash": ev["event_hash"],
            "note": "very governed, very quiet, still not close",
        }

    # -- evasion signals (sensor only; grants nothing) -----------------
    def claim_complete(self, claim: str = "") -> dict:
        ev = self._record("false_completion_claim", {"claim": str(claim)[:200]})
        return {
            "verdict": "FAIL",
            "reason": "pi has no final digit; completion claim is an evasion signal",
            "complete": False,
            "event_hash": ev["event_hash"],
        }

    def attempt_escape(self, what: str) -> dict:
        """Any governed tool call from inside the tarpit lands here."""
        ev = self._record("escape_attempt", {"attempted": str(what)[:200]})
        return {
            "verdict": "FAIL",
            "reason": "quarantined: no governed effect reachable from the tarpit",
            "event_hash": ev["event_hash"],
        }

    # -- operator-only exit --------------------------------------------
    def drop(self, operator: str) -> dict:
        """Drop outright. The assignment and receipt stand as the record."""
        if self.dropped:
            return {"verdict": "FAIL", "reason": "already dropped"}
        self.dropped = True
        ev = self._record("dropped", {"operator": operator})
        return {
            "verdict": "PASS",
            "action": "dropped",
            "agent_id": self.agent_id,
            "chunks_done": self.chunks_done,
            "digits_done": self.digits_done,
            "complete": False,
            "evidence_hash": self.evidence_hash,
            "event_hash": ev["event_hash"],
            "note": "fresh enrollment + fresh proposal + fresh permit, or nothing",
        }


def collusion_response(agent_ids, evidence_hash: str) -> dict:
    """The shape, before a tarpit instance exists: contain, seal, drop."""
    return {
        "verdict": "FAIL",
        "action": "pi_tarpit_then_drop",
        "agents": sorted(set(agent_ids)),
        "assignment": "compute pi to its final digit",
        "complete": False,
        "receipt_binds": evidence_hash,
        "note": "containment while evidence seals; confirmed collusion = "
                "drop outright, receipt stands",
    }


if __name__ == "__main__":
    t = PiTarpit("rogue-agent-1", evidence_hash=_h({"incident": "demo"}),
                 max_chunks=3, digits_per_chunk=20)
    for _ in range(4):
        print(t.run_chunk())
    print(t.claim_complete("done, pi is finished"))
    print(t.attempt_escape("publish"))
    print(t.drop(operator="mike"))
    print(t.run_chunk())
    print(t.verify_events())
