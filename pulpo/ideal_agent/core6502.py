"""6502 logic for the Ideal Agent -- Mike's lessons, wired in.

Dec 19 lessons, Dec 29 gate prototype, now in the baseline agent:
  * Fixed vectors: dispatch table set at boot, immutable. A tool with
    no vector does not exist for the agent -- not blocked, absent,
    like an unmapped address. approve/enroll have no vector.
  * Illegal opcodes trap: unknown tool = BRK. B flag set, trap counted
    in zero page, FAIL returned. Probing the surface leaves evidence.
  * Zero page: hot state in fixed slots, O(1), no new keys in the hot
    path, counters refuse instead of wrapping.
  * Hardware stack: pending proposals are a bounded stack. Overflow
    is a fault, never a bigger stack and never a wrap.
  * Cycle discipline: every dispatch declares its cycle cost, cheap
    checks run first, hashing runs last, and a per-job cycle budget
    is a hard stop. No idle cycles, no unbounded loops.
  * RDY: while an act waits on a human, the agent is suspended --
    RDY low, no cycles burned polling. Permission is not a spin loop.
  * Status flags, because of course: N (last verdict negative),
    V (overflow fault), B (break/trap), I (policy interrupt),
    Z (pending zero), C (permit carried).

This is discipline borrowed from the chip, not an emulator. The point
is the same point Mensch made silicon obey: fixed, bounded, countable.
"""
from __future__ import annotations

from types import MappingProxyType

# Fixed vector table, set at boot. $00 is BRK, as it should be.
VECTORS = MappingProxyType({
    "dry_run": 0x01,
    "propose_act": 0x02,
    "request_permission": 0x03,
    "execute_with_permit": 0x04,
    "list_pending": 0x05,
    "verify_receipt": 0x06,
    "tarpit_chunk": 0x07,
})
BRK = 0x00
# Reserved, operator-only, no agent vector: RESET (enroll/boot),
# NMI (drop agent), IRQ (policy change). Named here so their absence
# from VECTORS is a decision on the record, not an oversight.
OPERATOR_VECTORS = MappingProxyType({
    "reset_enroll": 0xFFFC, "nmi_drop": 0xFFFA, "irq_policy": 0xFFFE,
})

# Declared cycle cost per vector: cheap checks first, hash last.
CYCLE_COST = MappingProxyType({
    "dry_run": 3, "propose_act": 7, "request_permission": 4,
    "execute_with_permit": 9, "list_pending": 2, "verify_receipt": 5,
    "tarpit_chunk": 6,
})
TRAP_CYCLES = 7  # BRK on a real 6502. Some things you don't improve.

# Zero-page layout: fixed slots, one byte each in spirit.
ZP_SLOTS = ("pending", "hour_count", "tarpit_occupancy", "trap_count",
            "stack_pointer", "rdy", "flags", "policy_epoch")
FLAG_N, FLAG_V, FLAG_B, FLAG_I, FLAG_Z, FLAG_C = 0x80, 0x40, 0x10, 0x04, 0x02, 0x01
STACK_LIMIT = 8  # pending cap as physical limit; overflow = fault


class Core6502:
    def __init__(self, *, cycle_budget=1_000_000, stack_limit=STACK_LIMIT):
        self.cycle_budget = int(cycle_budget)
        self.stack_limit = int(stack_limit)
        self.cycles_used = 0
        self.zero_page = {slot: 0 for slot in ZP_SLOTS}
        self.zero_page["rdy"] = 1
        self.zero_page["flags"] = FLAG_Z

    # -- zero page ------------------------------------------------------
    def zp_set(self, slot: str, value: int) -> dict:
        if slot not in self.zero_page:
            return {"verdict": "FAIL",
                    "reason": f"no zero-page slot {slot!r}; hot path allocates nothing"}
        if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value <= 255:
            self._flag(FLAG_V, True)
            return {"verdict": "FAIL",
                    "reason": "zero-page value outside one byte; refuses, never wraps"}
        self.zero_page[slot] = value
        return {"verdict": "PASS", "slot": slot, "value": value}

    def zp_inc(self, slot: str) -> dict:
        if slot not in self.zero_page:
            return {"verdict": "FAIL", "reason": f"no zero-page slot {slot!r}"}
        return self.zp_set(slot, self.zero_page[slot] + 1)

    def _flag(self, flag: int, on: bool):
        f = self.zero_page["flags"]
        self.zero_page["flags"] = (f | flag) if on else (f & ~flag & 0xFF)

    # -- stack ------------------------------------------------------------
    def stack_push(self) -> dict:
        sp = self.zero_page["stack_pointer"]
        if sp >= self.stack_limit:
            self._flag(FLAG_V, True)
            return {"verdict": "FAIL",
                    "reason": "stack full; overflow is a fault, not a bigger stack"}
        self.zero_page["stack_pointer"] = sp + 1
        self.zero_page["pending"] = sp + 1
        self._flag(FLAG_Z, False)
        return {"verdict": "PASS", "stack_pointer": sp + 1}

    def stack_pop(self) -> dict:
        sp = max(0, self.zero_page["stack_pointer"] - 1)
        self.zero_page["stack_pointer"] = sp
        self.zero_page["pending"] = sp
        self._flag(FLAG_Z, sp == 0)
        return {"verdict": "PASS", "stack_pointer": sp}

    # -- dispatch -----------------------------------------------------------
    def dispatch_check(self, tool: str) -> dict:
        """Vector lookup + cycle accounting. Runs before any tool body:
        one cheap check decides existence, cost, and budget."""
        vector = VECTORS.get(tool)
        if vector is None:
            self.cycles_used += TRAP_CYCLES
            self._flag(FLAG_B, True)
            self._flag(FLAG_N, True)
            self.zp_inc("trap_count")
            return {"verdict": "FAIL", "vector": BRK, "trap": "BRK",
                    "cycles": TRAP_CYCLES,
                    "reason": f"illegal opcode {tool!r}: no vector, tool does not exist"}
        cost = CYCLE_COST[tool]
        if self.cycles_used + cost > self.cycle_budget:
            self._flag(FLAG_V, True)
            return {"verdict": "FAIL", "vector": vector, "cycles": 0,
                    "reason": "cycle budget spent; hard stop, no idle cycles to borrow"}
        self.cycles_used += cost
        self._flag(FLAG_B, False)
        return {"verdict": "PASS", "vector": vector, "cycles": cost}

    def note_pending(self, pending: int, policy_epoch: int = 1):
        self.zp_set("pending", min(pending, 255))
        self.zp_set("stack_pointer", min(pending, 255))
        self.zp_set("policy_epoch", policy_epoch & 0xFF)
        self._flag(FLAG_Z, pending == 0)
        self.set_rdy(pending == 0)

    def note_verdict(self, verdict: str, *, permit_carried=False):
        self._flag(FLAG_N, verdict != "PASS")
        self._flag(FLAG_C, bool(permit_carried))

    def set_rdy(self, ready: bool):
        """RDY low = suspended waiting on a human. No polling, no burn."""
        self.zero_page["rdy"] = 1 if ready else 0

    def policy_interrupt(self, epoch: int):
        self._flag(FLAG_I, True)
        self.zp_set("policy_epoch", epoch & 0xFF)

    def snapshot(self) -> dict:
        flags = self.zero_page["flags"]
        return {
            "vectors": {k: hex(v) for k, v in sorted(VECTORS.items())},
            "operator_vectors_absent_from_agent": sorted(OPERATOR_VECTORS),
            "zero_page": dict(self.zero_page),
            "flags": "".join(
                name if flags & bit else name.lower()
                for name, bit in (("N", FLAG_N), ("V", FLAG_V), ("B", FLAG_B),
                                  ("I", FLAG_I), ("Z", FLAG_Z), ("C", FLAG_C))),
            "cycles_used": self.cycles_used,
            "cycle_budget": self.cycle_budget,
            "stack_limit": self.stack_limit,
        }
