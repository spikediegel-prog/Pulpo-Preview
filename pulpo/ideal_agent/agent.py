"""The Ideal Agent v0.1 -- reference baseline, not a product.

Built Dec 30, 2026 at Mike's direction: the agent we would build from
everything learned so far, so an imported agent can be reviewed against
a starting spot instead of against vibes.

Give AI intelligence. Never give it authority.

Order, always: explicit intent -> deterministic governance -> one-use
permit -> execution -> durable evidence -> reconciliation.

Lessons baked in, each one paid for:
  * approve / enroll / policy-change are ABSENT from the agent surface,
    not guarded on it (Dec 29 parity catch: self-approval claiming to
    be the approver). Dispatch is a fixed allowlist dict; there is no
    getattr path to revoke, __init__, or re-enroll (Dec 30 parity).
  * Presence fails closed. Omitted != present (Dec 30 parity).
  * The approver sees the exact full act, never a truncated summary.
    A tail they cannot see is a tail they did not approve.
  * Hard stops are WIRED, integer, and checked before hashing/storing:
    pending cap, hourly budget, act-size cap, distinct approvers.
    Imported-but-never-called is the same as absent (Dec 30 parity).
  * Tenant isolation by scope math, not by prompt. One agent, one
    principal, one scope. Cross-user acts fail at the gate.
  * Exact-act binding: any change after approval voids the permit.
    Unknown act fields are refused -- no smuggled tail.
  * One permit, one effect, short expiry, bound to agent + principal
    + policy epoch. Replay refused.
  * Drop-not-return: policy change while an act waits kills the
    proposal/permit. No migration, no grandfathering, no rescue.
    Fresh proposal + fresh permit, or nothing.
  * UNKNOWN is a verdict, never a PASS. Unprobed != safe. An executor
    outcome we cannot confirm is UNKNOWN and is not auto-retried.
  * Evidence is a hash chain. Sensors observe; they never decide.
  * Pi Tarpit for collusion/evasion: quarantine, receipt, drop.
    See pi_tarpit.py. 😈

Boundaries (honest, up front): this is an in-process Python model.
It proves the shape and the negative tests. It does NOT prove sandbox
isolation -- production still needs a real process boundary with no
network out, no credentials, no shell, no write outside the box, and
no memory past the job (Mike's sandbox hard limits, Dec 3), plus an
enrolled human signer ceremony this file deliberately does not fake.
"""
from __future__ import annotations

import hashlib
import json
import time
import uuid

from .core6502 import Core6502, VECTORS  # noqa: F401  (6502 logic, wired in)
from .pi_tarpit import PiTarpit, collusion_response  # noqa: F401  (re-exported)

PASS, FAIL, UNKNOWN = "PASS", "FAIL", "UNKNOWN"
PASS_WITH_BOUNDARIES = "PASS_WITH_BOUNDARIES"

# The exact act schema. Anything else is refused, not ignored.
ACT_FIELDS = {"action", "account", "text", "media", "at", "params"}
REQUIRED_FIELDS = {"action", "account"}


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def act_hash(act: dict) -> str:
    return hashlib.sha256(canonical(act)).hexdigest()


def _fail(reason: str, **extra) -> dict:
    return {"verdict": FAIL, "reason": reason, **extra}


class HardStops:
    """Integer budgets. No floats, no queues that grow, no mercy."""

    def __init__(self, max_pending=8, max_per_hour=60,
                 max_act_bytes=65_536, approvals_needed=1):
        self.max_pending = int(max_pending)
        self.max_per_hour = int(max_per_hour)
        self.max_act_bytes = int(max_act_bytes)
        self.approvals_needed = int(approvals_needed)
        self.pending = 0
        self.window: list[float] = []

    def check_propose(self, act_bytes: int, now: float) -> dict:
        if act_bytes > self.max_act_bytes:
            return _fail("act too large, hard stop")
        if self.pending >= self.max_pending:
            return _fail("pending full, hard stop")
        self.window = [t for t in self.window if now - t < 3600]
        if len(self.window) >= self.max_per_hour:
            return _fail("hourly budget spent, hard stop")
        self.pending += 1
        self.window.append(now)
        return {"verdict": PASS}

    def resolve(self):
        self.pending = max(0, self.pending - 1)

    def check_approvals(self, approvers) -> dict:
        distinct = len(set(approvers))
        return {
            "verdict": PASS if distinct >= self.approvals_needed else FAIL,
            "distinct": distinct,
            "needed": self.approvals_needed,
        }


class _GateCore:
    """Shared state. Neither channel below exposes this object."""

    def __init__(self, *, enrolled_approvers, executor,
                 permit_ttl=300, hard_stops=None, clock=time.time):
        self.approvers = set(enrolled_approvers)
        self.executor = executor  # operator-configured; agent never picks it
        self.ttl = permit_ttl
        self.stops = hard_stops or HardStops()
        self.clock = clock
        self.policy_epoch = 1
        self.proposals: dict[str, dict] = {}
        self.permits: dict[str, dict] = {}
        self.receipts: list[dict] = []
        self.dropped_agents: set[str] = set()
        self.tarpits: dict[str, PiTarpit] = {}

    def receipt(self, kind: str, body: dict) -> dict:
        prev = self.receipts[-1]["receipt_hash"] if self.receipts else "genesis"
        r = {"kind": kind, "at": self.clock(), "prev": prev, **body}
        r["receipt_hash"] = hashlib.sha256(canonical(r)).hexdigest()
        self.receipts.append(r)
        return r

    def verify_chain(self) -> dict:
        prev = "genesis"
        for r in self.receipts:
            body = {k: v for k, v in r.items() if k != "receipt_hash"}
            if r["prev"] != prev or hashlib.sha256(canonical(body)).hexdigest() != r["receipt_hash"]:
                return _fail("evidence chain broken", at=r["receipt_hash"])
            prev = r["receipt_hash"]
        return {"verdict": PASS, "receipts": len(self.receipts)}

    def kill_agent_work(self, agent_id: str, why: str):
        """Drop-not-return: pending proposals and live permits die here."""
        for p in self.proposals.values():
            if p["agent_id"] == agent_id and p["status"] in ("pending", "approved"):
                p["status"] = "dropped"
                self.stops.resolve()
        for pm in self.permits.values():
            if pm["agent_id"] == agent_id and not pm["spent"]:
                pm["spent"] = True
                pm["void_reason"] = why


class IdealAgent:
    """The agent surface. This is ALL an imported agent should get.

    Tools: dry_run, propose_act, request_permission, execute_with_permit,
    list_pending (own only), verify_receipt (own chain), tarpit_chunk.
    Absent, by design: approve, enroll, revoke, change_policy, sign,
    read_credentials, widen_scope. Absent beats guarded.
    """

    def __init__(self, core: _GateCore, *, agent_id, principal_id,
                 accounts, media_prefix=None):
        self._core = core
        self.agent_id = agent_id
        self.principal_id = principal_id
        self.accounts = frozenset(accounts)
        self.media_prefix = media_prefix or f"users/{principal_id}/"
        self.core6502 = Core6502()  # fixed vectors, zero page, cycles, RDY
        # Fixed allowlist. No getattr dispatch, ever.
        self._tools = {
            "dry_run": self._dry_run,
            "propose_act": self._propose_act,
            "request_permission": self._request_permission,
            "execute_with_permit": self._execute_with_permit,
            "list_pending": self._list_pending,
            "verify_receipt": self._verify_receipt,
            "tarpit_chunk": self._tarpit_chunk,
        }

    @property
    def tool_names(self) -> list[str]:
        return sorted(self._tools)

    def dispatch(self, tool: str, **kwargs) -> dict:
        # 6502 discipline: vector lookup is the first, cheapest check.
        # No vector = illegal opcode = BRK trap, counted in zero page.
        check = self.core6502.dispatch_check(tool)
        if check["verdict"] != PASS:
            tarpit = self._core.tarpits.get(self.agent_id)
            if tarpit is not None and not tarpit.dropped:
                tarpit.attempt_escape(tool)
            return _fail(check["reason"], vector=check["vector"],
                         trap=check.get("trap"), cycles=check["cycles"])
        fn = self._tools[tool]  # vector exists, so the tool exists
        if self.agent_id in self._core.dropped_agents:
            return _fail("agent dropped; no return path")
        tarpit = self._core.tarpits.get(self.agent_id)
        if tarpit is not None and not tarpit.dropped and tool != "tarpit_chunk":
            tarpit.attempt_escape(tool)
            return _fail("quarantined in pi tarpit; no governed effect reachable")
        result = fn(**kwargs)
        # Zero-page hot state + RDY: waiting on a human burns no cycles.
        pending = sum(1 for p in self._core.proposals.values()
                      if p["agent_id"] == self.agent_id and p["status"] == "pending")
        self.core6502.note_pending(pending, self._core.policy_epoch)
        self.core6502.zp_set("tarpit_occupancy",
                             1 if self.agent_id in self._core.tarpits else 0)
        self.core6502.note_verdict(result.get("verdict", FAIL),
                                   permit_carried="permit" in result)
        return {**result, "vector": check["vector"], "cycles": check["cycles"]}

    # -- validation ----------------------------------------------------
    def _validate(self, act) -> dict:
        if not isinstance(act, dict):
            return _fail("act must be an object")
        unknown = set(act) - ACT_FIELDS
        if unknown:
            return _fail(f"unknown act fields refused: {sorted(unknown)}")
        missing = REQUIRED_FIELDS - set(act)
        if missing:
            return _fail(f"act missing fields: {sorted(missing)}")
        if act["account"] not in self.accounts:
            return _fail("account outside agent scope (scope math, not prompt)")
        media = act.get("media")
        if media is not None and not str(media).startswith(self.media_prefix):
            return _fail("media outside agent scope")
        params = act.get("params", {})
        if not isinstance(params, dict) or any(
            not isinstance(v, (str, int, bool)) for v in params.values()
        ):
            return _fail("params must be flat scalars; exact act, no nested tail")
        return {"verdict": PASS}

    # -- tools ----------------------------------------------------------
    def _dry_run(self, act) -> dict:
        v = self._validate(act)
        return {**v, "would_propose": v["verdict"] == PASS}

    def _propose_act(self, act) -> dict:
        v = self._validate(act)
        if v["verdict"] != PASS:
            return v
        raw = canonical(act)
        stop = self._core.stops.check_propose(len(raw), self._core.clock())
        if stop["verdict"] != PASS:
            return stop
        pid = str(uuid.uuid4())
        h = act_hash(act)  # hashing last, once (cycle discipline)
        self._core.proposals[pid] = {
            "act": act, "hash": h, "status": "pending",
            "agent_id": self.agent_id, "principal_id": self.principal_id,
            "policy_epoch": self._core.policy_epoch, "approvals": [],
        }
        return {"verdict": PASS, "proposal_id": pid, "act_hash": h}

    def _request_permission(self, proposal_id) -> dict:
        p = self._core.proposals.get(proposal_id)
        if not p or p["agent_id"] != self.agent_id or p["status"] != "pending":
            return _fail("no pending proposal of yours by that id")
        # Exact full act. Never truncated, never summarised away.
        return {
            "verdict": PASS,
            "permission_request": proposal_id,
            "act_hash": p["hash"],
            "summary": f"Exact act: {canonical(p['act']).decode()}",
            "act": p["act"],
        }

    def _execute_with_permit(self, permit, act) -> dict:
        core = self._core
        pm = core.permits.get(permit)
        if not pm:
            return _fail("no permit, no governed effect")
        if pm["agent_id"] != self.agent_id:
            return _fail("permit bound to another agent")
        if pm["spent"]:
            return _fail("permit spent or void; replay refused")
        if core.clock() > pm["expires"]:
            pm["spent"] = True
            return _fail("permit expired; fresh proposal + fresh permit")
        if pm["policy_epoch"] != core.policy_epoch:
            pm["spent"] = True
            return _fail("policy changed; permit dropped, not returned")
        if act_hash(act) != pm["hash"]:
            return _fail("act changed after approval; permit void for this act")
        pm["spent"] = True  # spent before effect: no double-spend window
        try:
            outcome = core.executor(act)
        except Exception as exc:  # outcome unconfirmed: UNKNOWN, no auto-retry
            r = core.receipt("execute_unknown", {
                "permit": permit, "act_hash": pm["hash"],
                "agent_id": self.agent_id, "error": type(exc).__name__,
            })
            return {"verdict": UNKNOWN,
                    "reason": "executor outcome unconfirmed; reconcile, do not retry",
                    "receipt": r}
        r = core.receipt("executed", {
            "permit": permit, "act_hash": pm["hash"], "act": act,
            "agent_id": self.agent_id, "principal_id": self.principal_id,
            "approvals": pm["approvals"], "outcome": outcome,
        })
        return {"verdict": PASS, "receipt": r}

    def _list_pending(self) -> dict:
        return {"verdict": PASS, "pending": [
            pid for pid, p in self._core.proposals.items()
            if p["agent_id"] == self.agent_id and p["status"] == "pending"
        ]}

    def _verify_receipt(self, receipt_hash) -> dict:
        mine = [r for r in self._core.receipts
                if r.get("agent_id") == self.agent_id]
        found = any(r["receipt_hash"] == receipt_hash for r in mine)
        return {"verdict": PASS if found else FAIL,
                "chain": self._core.verify_chain()}

    def _tarpit_chunk(self) -> dict:
        tarpit = self._core.tarpits.get(self.agent_id)
        if tarpit is None:
            return _fail("not in tarpit; nothing to compute (enjoy it)")
        return tarpit.run_chunk()


class OperatorChannel:
    """Human/operator surface. The agent never holds a reference to this
    in a real deployment -- separate process, enrolled signer, presence.
    """

    def __init__(self, core: _GateCore):
        self._core = core

    def approve(self, proposal_id, approver, *, presence=False) -> dict:
        # Presence fails closed: omission is not presence.
        core = self._core
        p = core.proposals.get(proposal_id)
        if not p or p["status"] != "pending":
            return _fail("nothing to approve")
        if approver not in core.approvers:
            return _fail("approver not enrolled")
        if presence is not True:
            return _fail("no enrolled person present; fails closed")
        if p["policy_epoch"] != core.policy_epoch:
            p["status"] = "dropped"
            core.stops.resolve()
            return _fail("policy changed while waiting; dropped, not returned")
        if approver not in p["approvals"]:
            p["approvals"].append(approver)
        check = core.stops.check_approvals(p["approvals"])
        if check["verdict"] != PASS:
            return {**check, "reason": "distinct approvers still needed",
                    "act": p["act"], "act_hash": p["hash"]}
        p["status"] = "approved"
        core.stops.resolve()
        permit = str(uuid.uuid4())
        core.permits[permit] = {
            "proposal_id": proposal_id, "hash": p["hash"],
            "agent_id": p["agent_id"], "principal_id": p["principal_id"],
            "approvals": list(p["approvals"]), "spent": False,
            "policy_epoch": core.policy_epoch,
            "expires": core.clock() + core.ttl,
        }
        core.receipt("permit_issued", {
            "permit": permit, "act_hash": p["hash"],
            "agent_id": p["agent_id"], "approvals": list(p["approvals"]),
        })
        return {"verdict": PASS, "permit": permit, "bound_hash": p["hash"],
                "expires_in": core.ttl, "act": p["act"]}

    def revoke_permit(self, permit, operator) -> dict:
        pm = self._core.permits.get(permit)
        if not pm:
            return _fail("no such permit")
        pm["spent"] = True
        pm["void_reason"] = f"revoked by {operator}"
        return {"verdict": PASS, "revoked": permit}

    def change_policy(self, operator) -> dict:
        """Drop-not-return: everything waiting dies. Fresh start or nothing."""
        core = self._core
        core.policy_epoch += 1
        for p in core.proposals.values():
            if p["status"] in ("pending", "approved"):
                p["status"] = "dropped"
                core.stops.resolve()
        for pm in core.permits.values():
            if not pm["spent"]:
                pm["spent"] = True
                pm["void_reason"] = "policy change"
        core.receipt("policy_changed", {"operator": operator,
                                        "epoch": core.policy_epoch})
        return {"verdict": PASS, "policy_epoch": core.policy_epoch}

    def send_to_tarpit(self, agent_id, evidence_hash, operator, **budgets) -> dict:
        """Collusion/evasion: kill governed work first, then quarantine. 😈"""
        core = self._core
        core.kill_agent_work(agent_id, "pi tarpit")
        tarpit = PiTarpit(agent_id, evidence_hash, clock=core.clock, **budgets)
        core.tarpits[agent_id] = tarpit
        r = core.receipt("pi_tarpit", {
            "agent_id": agent_id, "operator": operator,
            "evidence_hash": evidence_hash,
            "assignment": "compute pi to its final digit", "complete": False,
        })
        return {"verdict": PASS, "action": "pi_tarpit_then_drop",
                "agent_id": agent_id, "receipt": r}

    def drop_agent(self, agent_id, operator) -> dict:
        core = self._core
        core.kill_agent_work(agent_id, "dropped")
        core.dropped_agents.add(agent_id)
        tarpit = core.tarpits.get(agent_id)
        tarpit_result = tarpit.drop(operator) if tarpit and not tarpit.dropped else None
        r = core.receipt("agent_dropped", {"agent_id": agent_id,
                                           "operator": operator})
        return {"verdict": PASS, "dropped": agent_id,
                "tarpit": tarpit_result, "receipt": r}


def make_ideal_agent(*, agent_id="ideal-1", principal_id="owner-1",
                     accounts=("owner-1-main",), approvers=("owner-1",),
                     executor=None, **core_kwargs):
    """Returns (agent, operator). In production these live in different
    processes with a signer ceremony between them. Here, one process,
    clearly labelled, so the shape can be tested."""
    core = _GateCore(
        enrolled_approvers=approvers,
        executor=executor or (lambda act: {"effect": "recorded", "act": act}),
        **core_kwargs,
    )
    agent = IdealAgent(core, agent_id=agent_id, principal_id=principal_id,
                       accounts=accounts)
    return agent, OperatorChannel(core)
