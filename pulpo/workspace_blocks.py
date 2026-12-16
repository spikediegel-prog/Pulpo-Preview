"""Workspace-pointer blocks: TMS9900 BLWP translated to governed jobs.

A governed job's context is a fixed-size, hashable governance workspace
block (16 named slots, R0-R15 style). Switching jobs swaps one pointer
per lane; there is no shared register file to save, restore, or smear.

The block describes context; it grants nothing. The permit slot holds a
*reference* only -- spending it remains the canonical atomic consume
elsewhere. Sealed slots are immutable after allocation. Gate-written
slots change only through gate verbs, each write a new block version
hash-chained to the previous. The job never writes its own block: it
receives a read-only :class:`JobView`; allocation and gate writes live
on :class:`WorkspaceGate`, the trusted caller side.

Revocation generation: the counter library merged in PR #244
(pulpo/pinned_hot_set.py) is still library-level over caller-owned
storage, not canonical state. This library takes the generation from a
caller-supplied source and states that gap in every reading; it invents
no canonical state. Until a canonical counter is wired, a revocation
without a policy change may not stale a saved block -- policy_hash
mismatch is the only shootdown signal the library can see on its own.
Canonical counter ownership is an Austin-visible call.

Library surface only. Nothing here is wired into kernel, service, CLI,
or Control Center construction, and this module imports no kernel,
permit, policy, state, or service code.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import threading
import uuid
from typing import Any, Callable

SCHEMA = "pulpo.workspace.v0"
MAX_BLOCK_BYTES = 2048
MAX_PACK_EPOCHS = 16
DEFAULT_DEPTH_CAP = 8

SEALED_SLOTS = (
    "R0_schema", "R1_job", "R2_principal", "R3_intent_hash",
    "R4_policy", "R5_revocation_generation", "R6_pack_epochs",
    "R7_audit_head", "R8_bounds", "R11_sensor_pricing_hash",
    "R12_execution_context_hash", "R13_return_wp",
)
GATE_SLOTS = ("R9_permit_ref", "R10_evidence_cursor", "R14_return_pc", "R15_status")


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


class WorkspaceRefusal(Exception):
    """A stated refusal. ``reason`` is machine-readable; never silent."""

    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason
        self.detail = detail


@dataclass(frozen=True)
class Bounds:
    cost_budget: int
    max_commands: int
    deadline_ns: int | None = None

    def __post_init__(self) -> None:
        if self.cost_budget < 0 or self.max_commands < 0:
            raise WorkspaceRefusal("bounds_negative")
        if self.deadline_ns is not None and self.deadline_ns <= 0:
            raise WorkspaceRefusal("bounds_deadline")

    def is_subset_of(self, parent: "Bounds") -> bool:
        if self.cost_budget > parent.cost_budget:
            return False
        if self.max_commands > parent.max_commands:
            return False
        if parent.deadline_ns is not None:
            if self.deadline_ns is None or self.deadline_ns > parent.deadline_ns:
                return False
        return True

    def as_dict(self) -> dict[str, Any]:
        return {"cost_budget": self.cost_budget,
                "max_commands": self.max_commands,
                "deadline_ns": self.deadline_ns}


@dataclass(frozen=True)
class GenerationSnapshot:
    """Current policy/generation identity from a caller-supplied source.

    ``revocation_generation=None`` states the known gap: no canonical
    counter exists yet, so only policy identity can stale a block.
    """

    policy_hash: str
    policy_version: int
    revocation_generation: int | None
    source: str

    @property
    def generation_gap(self) -> bool:
        return self.revocation_generation is None


GenerationSource = Callable[[], GenerationSnapshot]


@dataclass(frozen=True)
class WorkspaceBlock:
    job_id: str
    parent_job_id: str | None
    principal: str
    session_id: str
    intent_hash: str
    policy_hash: str
    policy_version: int
    revocation_generation: int | None
    pack_epochs: tuple[tuple[str, str], ...]
    audit_head_hash: str
    audit_seq: int
    bounds: Bounds
    sensor_pricing_hash: str
    execution_context_hash: str
    return_wp: str | None
    # gate-written slots
    permit_ref: str | None = None
    evidence_cursor: int = 0
    return_pc: tuple[str, int] | None = None
    status: tuple[str, str] | None = None
    # version chain
    block_version: int = 0
    prev_block_hash: str | None = None
    block_hash: str = ""

    def slots(self) -> dict[str, Any]:
        return {
            "R0_schema": {"schema": SCHEMA, "block_version": self.block_version},
            "R1_job": {"job_id": self.job_id, "parent_job_id": self.parent_job_id},
            "R2_principal": {"principal": self.principal, "session_id": self.session_id},
            "R3_intent_hash": self.intent_hash,
            "R4_policy": {"policy_hash": self.policy_hash,
                          "policy_version": self.policy_version},
            "R5_revocation_generation": self.revocation_generation,
            "R6_pack_epochs": [list(p) for p in self.pack_epochs],
            "R7_audit_head": {"hash": self.audit_head_hash, "seq": self.audit_seq},
            "R8_bounds": self.bounds.as_dict(),
            "R9_permit_ref": self.permit_ref,
            "R10_evidence_cursor": self.evidence_cursor,
            "R11_sensor_pricing_hash": self.sensor_pricing_hash,
            "R12_execution_context_hash": self.execution_context_hash,
            "R13_return_wp": self.return_wp,
            "R14_return_pc": list(self.return_pc) if self.return_pc else None,
            "R15_status": list(self.status) if self.status else None,
            "prev_block_hash": self.prev_block_hash,
        }

    def canonical_bytes(self) -> bytes:
        return _canonical(self.slots())

    def computed_hash(self) -> str:
        return hashlib.sha256(self.canonical_bytes()).hexdigest()

    def verify(self) -> bool:
        return bool(self.block_hash) and self.block_hash == self.computed_hash()

    @property
    def size_bytes(self) -> int:
        return len(self.canonical_bytes())


@dataclass(frozen=True)
class JobView:
    """What the job sees: read-only. No write verbs exist on this type."""

    _block: WorkspaceBlock

    @property
    def job_id(self) -> str:
        return self._block.job_id

    @property
    def intent_hash(self) -> str:
        return self._block.intent_hash

    @property
    def bounds(self) -> Bounds:
        return self._block.bounds

    @property
    def block_hash(self) -> str:
        return self._block.block_hash

    def slots(self) -> dict[str, Any]:
        return self._block.slots()


@dataclass(frozen=True)
class SwitchResult:
    ok: bool
    outcome: str            # "switched" | "returned" | "refused"
    reason: str = ""
    verdict: str = ""       # "UNKNOWN" on stale/forged/double refusals
    block_hash: str = ""
    detail: str = ""


class WorkspaceRegistry:
    """One workspace, one lane. Tracks current and terminal job ids."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._current: dict[str, str] = {}   # job_id -> lane_id
        self._terminal: set[str] = set()

    def claim(self, job_id: str, lane_id: str) -> str | None:
        """Return refusal reason or None when claimed."""
        with self._lock:
            if job_id in self._terminal:
                return "double_resume_terminal"
            holder = self._current.get(job_id)
            if holder is not None and holder != lane_id:
                return "double_resume_other_lane"
            if holder == lane_id:
                return "double_resume_same_lane"
            self._current[job_id] = lane_id
            return None

    def release(self, job_id: str, *, terminal: bool = False) -> None:
        with self._lock:
            self._current.pop(job_id, None)
            if terminal:
                self._terminal.add(job_id)


class WorkspaceGate:
    """Trusted caller side: allocation and gate-slot writes.

    The gate is the only writer. Every gate write returns a new block
    version hash-chained to the previous; sealed slots never change.
    """

    def __init__(self, generation_source: GenerationSource,
                 evidence: Callable[[dict[str, Any]], None] | None = None) -> None:
        self._source = generation_source
        self._evidence = evidence
        self._counts: dict[str, int] = {}
        self._lock = threading.Lock()

    # -- internal -----------------------------------------------------
    def _count(self, key: str) -> None:
        with self._lock:
            self._counts[key] = self._counts.get(key, 0) + 1

    def _emit(self, event: dict[str, Any]) -> None:
        if self._evidence is not None:
            self._evidence(event)

    def snapshot(self) -> GenerationSnapshot:
        return self._source()

    def _seal(self, block: WorkspaceBlock) -> WorkspaceBlock:
        size = block.size_bytes
        if size > MAX_BLOCK_BYTES:
            self._count("refusal_over_cap")
            raise WorkspaceRefusal(
                "over_cap", f"canonical block {size}B exceeds {MAX_BLOCK_BYTES}B cap; "
                            "refused, never truncated")
        object.__setattr__(block, "block_hash", block.computed_hash())
        return block

    # -- allocation ---------------------------------------------------
    def allocate(self, *, principal: str, session_id: str, intent_hash: str,
                 bounds: Bounds, audit_head_hash: str = "", audit_seq: int = 0,
                 pack_epochs: tuple[tuple[str, str], ...] = (),
                 sensor_pricing_hash: str = "", execution_context_hash: str = "",
                 job_id: str | None = None, parent_job_id: str | None = None,
                 return_wp: str | None = None) -> WorkspaceBlock:
        if len(pack_epochs) > MAX_PACK_EPOCHS:
            self._count("refusal_pack_epochs_over_cap")
            raise WorkspaceRefusal("pack_epochs_over_cap",
                                   f"{len(pack_epochs)} > {MAX_PACK_EPOCHS}")
        snap = self.snapshot()
        block = WorkspaceBlock(
            job_id=job_id or uuid.uuid4().hex,
            parent_job_id=parent_job_id, principal=principal,
            session_id=session_id, intent_hash=intent_hash,
            policy_hash=snap.policy_hash, policy_version=snap.policy_version,
            revocation_generation=snap.revocation_generation,
            pack_epochs=tuple(pack_epochs), audit_head_hash=audit_head_hash,
            audit_seq=audit_seq, bounds=bounds,
            sensor_pricing_hash=sensor_pricing_hash,
            execution_context_hash=execution_context_hash, return_wp=return_wp)
        sealed = self._seal(block)
        self._count("allocations")
        self._emit({"event": "workspace_allocate", "job_id": sealed.job_id,
                    "block_hash": sealed.block_hash})
        return sealed

    # -- gate writes --------------------------------------------------
    def _gate_write(self, block: WorkspaceBlock, **changes: Any) -> WorkspaceBlock:
        if not block.verify():
            self._count("refusal_forged_gate_write")
            raise WorkspaceRefusal("forged_block", "gate write on unverified block refused")
        sealed_fields = {"job_id", "parent_job_id", "principal", "session_id",
                         "intent_hash", "policy_hash", "policy_version",
                         "revocation_generation", "pack_epochs", "audit_head_hash",
                         "audit_seq", "bounds", "sensor_pricing_hash",
                         "execution_context_hash", "return_wp"}
        illegal = sealed_fields & changes.keys()
        if illegal:
            self._count("refusal_sealed_slot_write")
            raise WorkspaceRefusal("sealed_slot_write",
                                   f"sealed slots immutable: {sorted(illegal)}")
        from dataclasses import replace
        new = replace(block, block_version=block.block_version + 1,
                      prev_block_hash=block.block_hash, block_hash="", **changes)
        sealed = self._seal(new)
        self._count("gate_writes")
        return sealed

    def write_permit_ref(self, block: WorkspaceBlock, permit_ref: str | None) -> WorkspaceBlock:
        """R9: reference only (digest+nonce). Never a cached approval."""
        return self._gate_write(block, permit_ref=permit_ref)

    def write_evidence_cursor(self, block: WorkspaceBlock, seq: int) -> WorkspaceBlock:
        if seq < block.evidence_cursor:
            self._count("refusal_cursor_regression")
            raise WorkspaceRefusal("cursor_regression", "evidence cursor never rewinds")
        return self._gate_write(block, evidence_cursor=seq)

    def write_return_pc(self, block: WorkspaceBlock, verb: str, step: int) -> WorkspaceBlock:
        return self._gate_write(block, return_pc=(verb, step))

    def write_status(self, block: WorkspaceBlock, outcome: str, reason: str = "") -> WorkspaceBlock:
        return self._gate_write(block, status=(outcome, reason))

    # -- validation ---------------------------------------------------
    def stale_reason(self, block: WorkspaceBlock) -> str | None:
        snap = self.snapshot()
        if block.policy_hash != snap.policy_hash or \
                block.policy_version != snap.policy_version:
            return (f"stale_policy block={block.policy_hash[:12]}v{block.policy_version} "
                    f"current={snap.policy_hash[:12]}v{snap.policy_version}")
        if snap.revocation_generation is not None and \
                block.revocation_generation != snap.revocation_generation:
            return (f"stale_revocation_generation block={block.revocation_generation} "
                    f"current={snap.revocation_generation}")
        return None

    def reading(self) -> dict[str, Any]:
        snap = self.snapshot()
        with self._lock:
            counts = dict(self._counts)
        return {
            "schema": SCHEMA,
            "max_block_bytes": MAX_BLOCK_BYTES,
            "counts": counts,
            "revocation_generation_source": snap.source,
            "revocation_generation": snap.revocation_generation,
            "revocation_generation_gap": snap.generation_gap,
            "gap_note": ("no canonical revocation-generation counter is wired; "
                         "revocation without policy change may not stale a block"
                         if snap.generation_gap else ""),
            "authority_effect": "none",
        }


class WorkspaceLane:
    """One execution lane: a current-workspace pointer plus a parent stack."""

    def __init__(self, gate: WorkspaceGate, registry: WorkspaceRegistry,
                 lane_id: str | None = None,
                 depth_cap: int = DEFAULT_DEPTH_CAP) -> None:
        self._gate = gate
        self._registry = registry
        self.lane_id = lane_id or uuid.uuid4().hex[:12]
        self._depth_cap = depth_cap
        self._current: WorkspaceBlock | None = None
        self._stack: list[WorkspaceBlock] = []
        self._counts: dict[str, int] = {}
        self._max_depth = 0
        self._in_flight_intent: str | None = None
        self._crash_unknown: str | None = None

    @property
    def current(self) -> WorkspaceBlock | None:
        return self._current

    @property
    def depth(self) -> int:
        return len(self._stack) + (1 if self._current else 0)

    def job_view(self) -> JobView | None:
        return JobView(self._current) if self._current else None

    def _count(self, key: str) -> None:
        self._counts[key] = self._counts.get(key, 0) + 1

    def _refuse(self, reason: str, verdict: str = "UNKNOWN",
                detail: str = "") -> SwitchResult:
        self._count(f"refusal_{reason}")
        self._gate._count(f"refusal_{reason}")
        self._gate._emit({"event": "workspace_refusal", "lane": self.lane_id,
                          "reason": reason, "verdict": verdict, "detail": detail})
        return SwitchResult(False, "refused", reason, verdict, "", detail)

    # -- switch -------------------------------------------------------
    def switch_in(self, block: WorkspaceBlock) -> SwitchResult:
        if self._current is not None:
            return self._refuse("lane_occupied",
                                detail="switch out or spawn before switching in")
        if not block.verify():
            return self._refuse("forged_block",
                                detail="block hash does not verify; UNKNOWN")
        stale = self._gate.stale_reason(block)
        if stale:
            return self._refuse("stale_workspace", detail=stale)
        claim = self._registry.claim(block.job_id, self.lane_id)
        if claim:
            return self._refuse(claim, detail="one workspace, one lane")
        self._current = block
        self._max_depth = max(self._max_depth, self.depth)
        self._count("switches_in")
        self._gate._emit({"event": "workspace_switch_in", "lane": self.lane_id,
                          "job_id": block.job_id, "block_hash": block.block_hash})
        return SwitchResult(True, "switched", block_hash=block.block_hash)

    def switch_out(self, *, status: tuple[str, str] | None = None,
                   resume: tuple[str, int] | None = None,
                   evidence_cursor: int | None = None,
                   terminal: bool = False) -> SwitchResult:
        if self._current is None:
            return self._refuse("no_current_workspace", verdict="")
        block = self._current
        if resume is not None:
            block = self._gate.write_return_pc(block, resume[0], resume[1])
        if evidence_cursor is not None:
            block = self._gate.write_evidence_cursor(block, evidence_cursor)
        if status is not None:
            block = self._gate.write_status(block, status[0], status[1])
        self._registry.release(block.job_id, terminal=terminal)
        self._current = None
        self._in_flight_intent = None
        self._count("switches_out")
        self._gate._emit({"event": "workspace_switch_out", "lane": self.lane_id,
                          "job_id": block.job_id, "block_hash": block.block_hash})
        # Caller keeps the returned sealed version via last_block.
        self._last_block = block
        return SwitchResult(True, "switched", block_hash=block.block_hash)

    _last_block: WorkspaceBlock | None = None

    @property
    def last_block(self) -> WorkspaceBlock | None:
        return self._last_block

    def require_current(self, intent_hash: str) -> SwitchResult:
        """No ambient context: verb intent must match current workspace."""
        if self._current is None:
            return self._refuse("no_current_workspace",
                                detail="verb with no current workspace refuses")
        if self._current.intent_hash != intent_hash:
            return self._refuse(
                "intent_mismatch",
                detail="workspace intent does not match verb intent; "
                       "context is never inherited silently")
        return SwitchResult(True, "switched", block_hash=self._current.block_hash)

    # -- nested BLWP --------------------------------------------------
    def spawn(self, *, principal: str, session_id: str, intent_hash: str,
              bounds: Bounds, pack_epochs: tuple[tuple[str, str], ...] = (),
              audit_head_hash: str = "", audit_seq: int = 0,
              sensor_pricing_hash: str = "",
              execution_context_hash: str = "") -> SwitchResult:
        parent = self._current
        if parent is None:
            return self._refuse("spawn_without_parent", verdict="")
        if self.depth >= self._depth_cap:
            return self._refuse("depth_cap",
                                detail=f"depth {self.depth} at cap {self._depth_cap}")
        if not bounds.is_subset_of(parent.bounds):
            return self._refuse("bounds_widening",
                                detail="child bounds must be a subset of parent")
        parent_packs = dict(parent.pack_epochs)
        for pack_id, pack_hash in pack_epochs:
            if parent_packs.get(pack_id) != pack_hash:
                return self._refuse("pack_widening",
                                    detail=f"pack {pack_id} not in parent set at same hash")
        try:
            child = self._gate.allocate(
                principal=principal, session_id=session_id,
                intent_hash=intent_hash, bounds=bounds,
                audit_head_hash=audit_head_hash, audit_seq=audit_seq,
                pack_epochs=pack_epochs,
                sensor_pricing_hash=sensor_pricing_hash,
                execution_context_hash=execution_context_hash,
                parent_job_id=parent.job_id, return_wp=parent.block_hash)
        except WorkspaceRefusal as exc:
            return self._refuse(exc.reason, detail=exc.detail)
        claim = self._registry.claim(child.job_id, self.lane_id)
        if claim:  # pragma: no cover - fresh uuid
            return self._refuse(claim)
        self._stack.append(parent)
        self._current = child
        self._max_depth = max(self._max_depth, self.depth)
        self._count("spawns")
        self._gate._emit({"event": "workspace_spawn", "lane": self.lane_id,
                          "parent_hash": parent.block_hash,
                          "child_hash": child.block_hash, "depth": self.depth})
        return SwitchResult(True, "switched", block_hash=child.block_hash)

    def return_to_parent(self, *, status: tuple[str, str] = ("returned", ""),
                         terminal_child: bool = True) -> SwitchResult:
        if self._current is None or not self._stack:
            return self._refuse("return_without_parent", verdict="")
        child = self._gate.write_status(self._current, status[0], status[1])
        self._last_block = child
        self._registry.release(child.job_id, terminal=terminal_child)
        parent = self._stack.pop()
        stale = self._gate.stale_reason(parent)
        if stale:
            self._current = None
            self._registry.release(parent.job_id)
            return self._refuse("stale_parent_on_return", detail=stale)
        self._current = parent
        self._count("returns")
        self._gate._emit({"event": "workspace_return", "lane": self.lane_id,
                          "child_hash": child.block_hash,
                          "parent_hash": parent.block_hash})
        return SwitchResult(True, "returned", block_hash=parent.block_hash)

    # -- crash / reconcile --------------------------------------------
    def begin_verb(self, intent_hash: str) -> SwitchResult:
        check = self.require_current(intent_hash)
        if check.ok:
            self._in_flight_intent = intent_hash
        return check

    def crash(self) -> dict[str, Any]:
        """In-flight verb outcome is UNKNOWN until reconciled. No replay."""
        unknown = self._in_flight_intent
        self._crash_unknown = unknown
        if self._current is not None:
            self._registry.release(self._current.job_id)
        self._current = None
        self._stack.clear()
        self._in_flight_intent = None
        self._count("crashes")
        return {"verdict": "UNKNOWN" if unknown else "no_verb_in_flight",
                "in_flight_intent": unknown,
                "note": "reconcile against audit chain + permit spent-state; "
                        "never replay blindly (no double-spend)"}

    def reconcile_crash(self, *, permit_spent: bool | None) -> dict[str, Any]:
        if self._crash_unknown is None:
            return {"verdict": "nothing_to_reconcile"}
        if permit_spent is None:
            return {"verdict": "UNKNOWN",
                    "in_flight_intent": self._crash_unknown,
                    "note": "spent-state unproven; stays UNKNOWN"}
        intent, self._crash_unknown = self._crash_unknown, None
        self._count("crashes_reconciled")
        return {"verdict": "reconciled_spent" if permit_spent else "reconciled_not_landed",
                "in_flight_intent": intent,
                "note": ("permit spent; do not re-execute" if permit_spent
                         else "verb did not land; fresh evaluate required, "
                              "never silent replay")}

    def reading(self) -> dict[str, Any]:
        return {
            "lane_id": self.lane_id,
            "current_job_id": self._current.job_id if self._current else None,
            "current_block_hash": self._current.block_hash if self._current else None,
            "depth": self.depth,
            "max_depth": self._max_depth,
            "depth_cap": self._depth_cap,
            "counts": dict(self._counts),
            "crash_unknown": self._crash_unknown,
            "authority_effect": "none",
        }
