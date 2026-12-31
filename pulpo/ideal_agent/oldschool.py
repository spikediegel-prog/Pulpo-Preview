"""Old-school computer logic, applied where it honestly applies.

Mike, Dec 30: "Lets put the old school computer logic in the agent
that can apply if not all of it" + "I wonder how more efficient our
agent will be and if there is a way to test it".

Mined from Mike's classic stack (TI-99/TMS9900, C64/6502, Dec 15-19):
workspace-pointer blocks, bank switching, GROM cartridges, paged
store, revolver cylinder, group commit, Hamming/parity, pinned hot
set + shootdown, raster-gap maintenance, CIA watchdog timers, BCD
mode-flag discipline, tiny TCB. See OLD_SCHOOL.md for the full map,
including what does NOT apply and why (sprites, SID, blitter: sideband
at best, never authority).

Bounds carried from Dec 15-16, unchanged: observation/evidence layers
never gain permit/policy/verdict authority; eviction never becomes
amnesia for spent permits; prefetch data, never speculate authority;
ECC proposes a correction, hash verification disposes, else UNKNOWN.
"""
from __future__ import annotations

import hashlib
import json
import time

from .agent import canonical


def _h(obj) -> str:
    return hashlib.sha256(canonical(obj)).hexdigest()


def _fail(reason, **extra):
    return {"verdict": "FAIL", "reason": reason, **extra}


# ---------------------------------------------------------------- BLWP
class WorkspaceBlock:
    """TMS9900 BLWP: context is a fixed block in memory, switching is
    moving one pointer. 16 slots, hashed whole, sealed slots immutable.
    Spawn gets subset bounds; return revalidates the parent. A stale or
    forged block refuses UNKNOWN -- never silently refreshed."""

    SLOTS = ("principal", "job", "scope_hash", "policy_epoch", "pack_hash",
             "approver_set_hash", "permit_ref", "receipt_head", "mode",
             "cycle_budget", "trap_count", "rdy", "flags", "parent_hash",
             "revocation_gen", "sealed")
    SEALED = frozenset({"principal", "job", "scope_hash", "pack_hash", "sealed"})

    def __init__(self, values: dict):
        unknown = set(values) - set(self.SLOTS)
        if unknown:
            raise ValueError(f"unknown workspace slots: {sorted(unknown)}")
        self.slots = {s: values.get(s) for s in self.SLOTS}
        self.slots["sealed"] = True
        self.block_hash = _h(self.slots)

    def switch_cost(self) -> int:
        return 1  # one pointer move; the block does not travel

    def spawn(self, *, job: str, scope_hash: str) -> "WorkspaceBlock":
        child = dict(self.slots)
        child.update(job=job, scope_hash=scope_hash,
                     parent_hash=self.block_hash, permit_ref=None)
        return WorkspaceBlock(child)

    def revalidate(self, *, policy_epoch: int, revocation_gen: int) -> dict:
        if _h(self.slots) != self.block_hash:
            return {"verdict": "UNKNOWN", "reason": "workspace block tampered"}
        if self.slots["policy_epoch"] != policy_epoch:
            return {"verdict": "UNKNOWN", "reason": "stale policy epoch; refuse"}
        if self.slots["revocation_gen"] != revocation_gen:
            return {"verdict": "UNKNOWN", "reason": "revocation moved; refuse"}
        return {"verdict": "PASS"}


# ------------------------------------------------------- bank switching
class BankSwitch:
    """ROM overlay / bank switching: exactly one policy bank mapped.
    Shadow bank is drafted and hash-verified off-line; flip is atomic;
    the old bank is unmapped in the same act (drop-not-return)."""

    def __init__(self, bank: dict):
        self._mapped = dict(bank)
        self.epoch = 1
        self.mapped_hash = _h(self._mapped)

    def read(self, key):
        return self._mapped.get(key)

    def flip(self, shadow: dict, *, expected_hash: str) -> dict:
        if _h(shadow) != expected_hash:
            return _fail("shadow bank hash mismatch; flip refused, old bank stays")
        self._mapped = dict(shadow)  # atomic in this model; one assignment
        self.epoch += 1
        self.mapped_hash = expected_hash
        return {"verdict": "PASS", "epoch": self.epoch,
                "note": "old bank unmapped; waiting acts drop, never migrate"}


# --------------------------------------------------------- GROM cartridge
class GromCartridge:
    """GROM pack: immutable, stream-verified before it is mapped.
    A cartridge you can edit in place is just a file with confidence."""

    def __init__(self, name: str, version: str, payload: dict):
        self.name, self.version = name, version
        self._payload = json.loads(json.dumps(payload))  # deep copy in
        self.cartridge_hash = _h({"name": name, "version": version,
                                  "payload": self._payload})

    def verify_and_map(self, expected_hash: str) -> dict:
        if self.cartridge_hash != expected_hash:
            return _fail("cartridge hash mismatch; not mapped")
        return {"verdict": "PASS", "name": self.name,
                "version": self.version, "payload": json.loads(
                    json.dumps(self._payload))}  # copy out; ROM stays ROM


# ------------------------------------------------------------- paging
class PagedEvidence:
    """Paged store: fixed-size sealed pages + page table. Verify streams
    page by page instead of loading the whole chain. The replay-guard
    page (spent permits) is pinned: eviction must never become amnesia."""

    def __init__(self, page_size: int = 16):
        self.page_size = int(page_size)
        self.pages: list[dict] = []
        self._open: list[dict] = []
        self.spent_permits: set[str] = set()  # pinned, never evicted
        self.hash_ops = 0

    def append(self, record: dict) -> dict:
        self._open.append(record)
        if record.get("permit"):
            self.spent_permits.add(record["permit"])
        if len(self._open) >= self.page_size:
            return self.seal_page()
        return {"verdict": "PASS", "sealed": False}

    def seal_page(self) -> dict:
        if not self._open:
            return {"verdict": "PASS", "sealed": False}
        prev = self.pages[-1]["page_hash"] if self.pages else "genesis"
        page = {"records": self._open, "prev": prev}
        # 0.4: store exact sealed bytes so fast-tier verify hashes what
        # was sealed, never a re-serialization of it.
        page["sealed_bytes"] = canonical(
            {"records": page["records"], "prev": prev})
        page["page_hash"] = hashlib.sha256(page["sealed_bytes"]).hexdigest()
        self.hash_ops += 1
        self.pages.append(page)
        self._open = []
        return {"verdict": "PASS", "sealed": True, "page_hash": page["page_hash"]}

    def verify_streaming(self) -> dict:
        """One page resident at a time; hash ops == pages, not records."""
        prev, ops = "genesis", 0
        for page in self.pages:
            body = {"records": page["records"], "prev": page["prev"]}
            ops += 1
            if page["prev"] != prev or _h(body) != page["page_hash"]:
                return {"verdict": "FAIL", "hash_ops": ops}
            prev = page["page_hash"]
        return {"verdict": "PASS", "pages": len(self.pages), "hash_ops": ops}

    def verify_fast(self) -> dict:
        """0.4 tier 1: sealed bytes + chain, no re-canonicalization."""
        from .fastpath import verify_fast
        return verify_fast(self.pages)

    def verify_audit(self) -> dict:
        """0.4 tier 2: full re-canonicalization against sealed bytes."""
        from .fastpath import verify_audit
        return verify_audit(self.pages)

    def permit_spent(self, permit: str) -> bool:
        return permit in self.spent_permits  # pinned page, always resident


# --------------------------------------------------- revolver cylinder
class RevolverCylinder:
    """Mike's paging cards as a revolver: chambers alternate write/read,
    seal is index rotation, sealed chamber flushes off the writer path.
    Full ring still flushing = stated backpressure UNKNOWN, never
    overwritten. Moon-clip purge ejects a whole clip or refuses whole."""

    def __init__(self, chambers: int = 4, chamber_size: int = 16):
        self.chambers = [[] for _ in range(chambers)]
        self.chamber_size = int(chamber_size)
        self.write_idx = 0
        self.sealed: list[dict] = []
        self.flushing: set[int] = set()  # sealed, not yet flushed: occupied
        self.rotations = 0

    def flush(self, chamber_idx: int) -> dict:
        """Flush dwell ends: hash/ECC/fsync done off the writer path,
        chamber becomes writable again. Until then it is occupied."""
        if chamber_idx not in self.flushing:
            return _fail("chamber not flushing")
        self.flushing.discard(chamber_idx)
        self.chambers[chamber_idx] = []
        return {"verdict": "PASS", "flushed": chamber_idx}

    def append(self, record: dict) -> dict:
        chamber = self.chambers[self.write_idx]
        if len(chamber) >= self.chamber_size:
            nxt = (self.write_idx + 1) % len(self.chambers)
            if self.chambers[nxt] or nxt in self.flushing:
                return {"verdict": "UNKNOWN",
                        "reason": "ring full and still flushing; backpressure, "
                                  "never overwrite"}
            self.sealed.append({"chamber": self.write_idx,
                                "records": list(chamber), "hash": _h(chamber)})
            self.flushing.add(self.write_idx)
            self.write_idx = nxt
            self.rotations += 1
            chamber = self.chambers[self.write_idx]
        chamber.append(record)
        return {"verdict": "PASS", "chamber": self.write_idx,
                "rotations": self.rotations}


# --------------------------------------------------------- group commit
class GroupCommit:
    """Coalesce already-queued evidence appends into one seal. Never
    wait to fill a batch (that trades latency for throughput nobody
    asked for), never ack before the seal, authority-shaped records
    refused pre-enqueue -- permit consume never rides the bus."""

    AUTHORITY_KINDS = frozenset({"permit_issued", "permit_consumed",
                                 "policy_changed", "agent_dropped"})

    def __init__(self, store: PagedEvidence, max_batch: int = 64):
        self.store = store
        self.max_batch = int(max_batch)
        self.queue: list[dict] = []
        self.seals = 0

    def enqueue(self, record: dict) -> dict:
        if record.get("kind") in self.AUTHORITY_KINDS:
            return _fail("authority-shaped record refused pre-enqueue; "
                         "seal it on its own path")
        if len(self.queue) >= self.max_batch:
            return {"verdict": "UNKNOWN", "reason": "batch full; stated refusal"}
        self.queue.append(record)
        return {"verdict": "PASS", "queued": len(self.queue)}

    def flush(self) -> dict:
        """One seal for everything already queued. Zero queued = zero seals."""
        if not self.queue:
            return {"verdict": "PASS", "sealed_records": 0, "seals": self.seals}
        batch, self.queue = self.queue, []
        for record in batch:
            self.store.append(record)
        self.store.seal_page()
        self.seals += 1
        return {"verdict": "PASS", "sealed_records": len(batch),
                "seals": self.seals}


# ---------------------------------------------------- Hamming + parity
def hamming74_encode(nibble: int) -> int:
    """Hamming(7,4): 4 data bits, 3 parity bits. Old math, still right."""
    d = [(nibble >> i) & 1 for i in range(4)]  # d1..d4
    p1 = d[0] ^ d[1] ^ d[3]
    p2 = d[0] ^ d[2] ^ d[3]
    p3 = d[1] ^ d[2] ^ d[3]
    return (p1 | p2 << 1 | d[0] << 2 | p3 << 3 | d[1] << 4
            | d[2] << 5 | d[3] << 6)


def hamming74_decode(code: int) -> dict:
    """SECDED-lite: locate and propose a single-bit correction.
    Proposal only -- the page hash disposes (see verify_with_ecc)."""
    bits = [(code >> i) & 1 for i in range(7)]
    syndrome = ((bits[0] ^ bits[2] ^ bits[4] ^ bits[6])
                | (bits[1] ^ bits[2] ^ bits[5] ^ bits[6]) << 1
                | (bits[3] ^ bits[4] ^ bits[5] ^ bits[6]) << 2)
    corrected = code ^ (1 << (syndrome - 1)) if syndrome else code
    nibble = ((corrected >> 2) & 1 | ((corrected >> 4) & 1) << 1
              | ((corrected >> 5) & 1) << 2 | ((corrected >> 6) & 1) << 3)
    return {"nibble": nibble, "syndrome": syndrome,
            "corrected": bool(syndrome)}


def verify_with_ecc(data: bytes, expected_hash: str) -> dict:
    """Hash-first fast path; ECC only on hash failure, and even then the
    hash disposes. Uncorrectable or hash-still-wrong = UNKNOWN."""
    if hashlib.sha256(data).hexdigest() == expected_hash:
        return {"verdict": "PASS", "ecc_used": False}
    return {"verdict": "UNKNOWN", "ecc_used": True,
            "reason": "hash mismatch; ECC may propose, hash disposes, "
                      "quarantine until reconciled"}


# ---------------------------------------------- pinned hot set + shootdown
class PinnedHotSet:
    """TLB-style pinned policy lookups, epoch-keyed. A value pins only
    if stale use can at worst refuse or slow-recheck, never grant.
    Permit spent-state and directive status are banned from pinning.
    Shootdown = generation bump + clear, in the revocation act itself;
    incomplete shootdown is UNKNOWN and refuses new evaluations."""

    BANNED = frozenset({"permit_spent", "directive_status", "approval"})
    MAX_SLOTS = 16

    def __init__(self):
        self._pins: dict[str, tuple[int, object]] = {}
        self.generation = 1
        self.hits = self.misses = 0

    def pin(self, key: str, value) -> dict:
        if key in self.BANNED:
            return _fail(f"{key} banned from pinning; stale must never grant")
        if key not in self._pins and len(self._pins) >= self.MAX_SLOTS:
            return _fail("pinned set full; no dynamic admission")
        self._pins[key] = (self.generation, value)
        return {"verdict": "PASS"}

    def lookup(self, key: str):
        entry = self._pins.get(key)
        if entry is None or entry[0] != self.generation:
            self.misses += 1
            return None  # miss = slow path recheck, never a grant
        self.hits += 1
        return entry[1]

    def shootdown(self) -> dict:
        self.generation += 1
        self._pins.clear()
        return {"verdict": "PASS", "generation": self.generation,
                "note": "all lanes shot in the revocation act; no grandfathering"}


# ------------------------------------------- raster-gap maintenance
class RasterGapMaintenance:
    """VIC-II raster IRQ / Copper WAIT: seal, scrub, and checkpoint in
    bounded chunks during gate-queue gaps (RDY low), never on the
    decision path. Each chunk declares its budget; overrun stops."""

    def __init__(self, chunk_budget: int = 8):
        self.chunk_budget = int(chunk_budget)
        self.backlog: list[str] = []
        self.done: list[str] = []

    def enqueue(self, task: str):
        self.backlog.append(task)

    def run_in_gap(self, *, gate_idle: bool) -> dict:
        if not gate_idle:
            return {"verdict": "PASS", "ran": 0,
                    "reason": "gate busy; maintenance waits for the gap"}
        ran = 0
        while self.backlog and ran < self.chunk_budget:
            self.done.append(self.backlog.pop(0))
            ran += 1
        return {"verdict": "PASS", "ran": ran, "backlog": len(self.backlog)}


# ------------------------------------------------ CIA watchdog timers
class Watchdog:
    """CIA timer discipline: permits expire, approvers go silent,
    tarpit occupancy rises -- timers notice, sensors report, gate
    decides. A dead approver pool is a finding, not a shrug."""

    def __init__(self, *, permit_ttl=300, approver_silence=3600,
                 clock=time.time):
        self.permit_ttl = permit_ttl
        self.approver_silence = approver_silence
        self.clock = clock
        self.last_approver_seen: dict[str, float] = {}

    def approver_seen(self, approver: str):
        self.last_approver_seen[approver] = self.clock()

    def check(self, *, permits: dict, tarpit_occupancy: int) -> dict:
        now = self.clock()
        findings = []
        for pid, pm in permits.items():
            if not pm.get("spent") and now > pm.get("expires", now + 1):
                findings.append(f"permit {pid} expired unspent")
        for approver, seen in self.last_approver_seen.items():
            if now - seen > self.approver_silence:
                findings.append(f"approver {approver} silent "
                                f"{int(now - seen)}s; pool health UNKNOWN")
        if tarpit_occupancy > 0:
            findings.append(f"tarpit occupancy {tarpit_occupancy}: "
                            "incident with receipt, not background noise")
        return {"verdict": "PASS" if not findings else "UNKNOWN",
                "findings": findings}


# ------------------------------------------------ mode-flag discipline
class ModeFlag:
    """BCD-flag discipline: mode is explicit state, never inferred.
    OBSERVE cannot propose, PROPOSE cannot execute, EXECUTE requires
    a carried permit. Mode confusion traps like an illegal opcode."""

    MODES = ("OBSERVE", "PROPOSE", "EXECUTE")

    def __init__(self):
        self.mode = "OBSERVE"

    def set_mode(self, mode: str, *, permit_carried=False) -> dict:
        if mode not in self.MODES:
            return _fail(f"illegal mode {mode!r}; trap")
        if mode == "EXECUTE" and not permit_carried:
            return _fail("EXECUTE mode without a carried permit; trap")
        self.mode = mode
        return {"verdict": "PASS", "mode": mode}

    def allows(self, action_kind: str) -> bool:
        return {"observe": True,
                "propose": self.mode in ("PROPOSE", "EXECUTE"),
                "execute": self.mode == "EXECUTE"}.get(action_kind, False)
