"""General chassis v0.2 -- one shape to govern them all.

Mike, Dec 30: "lets build the agent to end all agents... we can't build
one agent to rule them all, or can we?"

Answer baked into this file:
  * One INSTANCE to rule them all: NO. One agent with every tool, every
    principal, standing authority is a single point of compromise with
    a nice logo. Correctness != authority, and generality != authority.
  * One CHASSIS to govern them all: YES. One governed shape, many
    ephemeral instances -- per principal, per job -- with swappable
    brains and operator-enrolled skill packs.
  * The agent to end all agents ends UNGOVERNED agents, not plurality.
    Like an OS kernel: one kernel, many programs, none of them root.

Key line: make intelligence general. Keep authority specific.

How generality works here without widening authority:
  * Brain = intelligence. Any model/human/imported agent that can emit
    a proposed act dict. Brain output is untrusted input, always.
    Swap the brain, authority does not move one inch.
  * Skill pack = a bounded family of acts (publish, send, discount,
    restart...), enrolled by the OPERATOR only, version-pinned by hash,
    with per-action risk tier, required params, and hard param caps.
    A 40% discount against a 10% pack cap fails before a human is
    even bothered. Governance prices consequence first.
  * Risk tier decides approvals: tier 1 = one enrolled approver with
    presence; tier 2 = two DISTINCT approvers with presence, and no
    permit exists until both are in. Tier 0 = observe only, no effect.
  * Executor routing is operator-configured per action. The agent
    never chooses its own effector.
  * One job, then done: closing the job drops pending work and clears
    job context. No memory past the job unless separately governed.

Terminology (Mike, Dec 10): "agent" is the thing being governed.
The chassis is the governed environment, never the agent.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field

from .agent import FAIL, PASS, UNKNOWN, canonical, make_ideal_agent

TIER_OBSERVE, TIER_STANDARD, TIER_CONSEQUENTIAL = 0, 1, 2
APPROVALS_BY_TIER = {TIER_OBSERVE: 0, TIER_STANDARD: 1, TIER_CONSEQUENTIAL: 2}


@dataclass(frozen=True)
class ParamRule:
    required: bool = True
    max_value: int | None = None        # hard cap, checked pre-approval
    allowed: tuple | None = None        # exact allowed values, if set


@dataclass(frozen=True)
class ActionRule:
    tier: int
    params: dict = field(default_factory=dict)  # name -> ParamRule


@dataclass(frozen=True)
class SkillPack:
    name: str
    version: str
    actions: dict  # action name -> ActionRule

    @property
    def pack_hash(self) -> str:
        body = {
            "name": self.name, "version": self.version,
            "actions": {a: {"tier": r.tier, "params": {
                p: {"required": pr.required, "max_value": pr.max_value,
                    "allowed": pr.allowed}
                for p, pr in r.params.items()}}
                for a, r in sorted(self.actions.items())},
        }
        return hashlib.sha256(canonical(body)).hexdigest()


# Example packs. Real packs are operator-authored per deployment;
# these exist so the shape can be tested, not as a product catalogue.
PUBLISH_PACK = SkillPack("publish", "1.0.0", {
    "publish": ActionRule(TIER_STANDARD),
    "observe_feed": ActionRule(TIER_OBSERVE),
})
COMMERCE_PACK = SkillPack("commerce", "1.0.0", {
    "issue_discount": ActionRule(TIER_CONSEQUENTIAL, {
        "discount_percent": ParamRule(max_value=10),
        "audience_size": ParamRule(max_value=1000),
    }),
    "read_catalog": ActionRule(TIER_OBSERVE),
})
COMMS_PACK = SkillPack("comms", "1.0.0", {
    "send_message": ActionRule(TIER_CONSEQUENTIAL, {
        "recipient_count": ParamRule(max_value=50),
    }),
    "draft_message": ActionRule(TIER_STANDARD),
})


def _fail(reason, **extra):
    return {"verdict": FAIL, "reason": reason, **extra}


class GeneralAgent:
    """One ephemeral instance: one principal, one job, enrolled packs only.

    The brain proposes. The chassis validates against packs. The gate
    (ideal_agent) permits. The operator approves. Nobody does two jobs.
    """

    def __init__(self, agent, operator, *, job_id, packs, executors, approvers):
        self._agent = agent            # IdealAgent surface (governed)
        self._operator = operator      # held gate-side, never given to brain
        self._approvers = frozenset(approvers)
        self.job_id = job_id
        self._packs = {p.name: p for p in packs}
        self._executors = dict(executors)  # action -> operator callable
        self._tier_approvals: dict[str, list[str]] = {}
        self._proposal_tier: dict[str, int] = {}
        self.closed = False
        self.job_context: dict = {}    # dies with the job

    # -- introspection (safe to show the brain) -------------------------
    def capabilities(self) -> dict:
        """What this instance may propose. Not what it may do -- proposing
        is all it can ever do. Effects need permits."""
        return {
            "verdict": PASS, "job_id": self.job_id,
            "packs": {name: {"version": p.version, "hash": p.pack_hash,
                             "actions": sorted(p.actions)}
                      for name, p in sorted(self._packs.items())},
            "tools": self._agent.tool_names,
            "core6502": self._agent.core6502.snapshot(),
        }

    def dispatch(self, tool, **kwargs):
        """Brain-facing tool surface: exactly the ideal agent's, no more.
        enroll_pack / approve / change_policy are absent here too."""
        if self.closed:
            return _fail("job closed; instance is done, memory and all")
        return self._agent.dispatch(tool, **kwargs)

    # -- pack validation --------------------------------------------------
    def _validate_against_packs(self, act):
        if not isinstance(act, dict) or "action" not in act:
            return _fail("act has no action"), None
        for pack in self._packs.values():
            rule = pack.actions.get(act["action"])
            if rule is None:
                continue
            params = act.get("params", {})
            for name, pr in rule.params.items():
                if pr.required and name not in params:
                    return _fail(f"{act['action']} requires param {name}"), None
                if name in params:
                    v = params[name]
                    if pr.max_value is not None and (
                            not isinstance(v, int) or isinstance(v, bool)
                            or v > pr.max_value):
                        return _fail(
                            f"{name}={v!r} exceeds pack cap {pr.max_value}; "
                            "refused before approval"), None
                    if pr.allowed is not None and v not in pr.allowed:
                        return _fail(f"{name}={v!r} not in allowed values"), None
            extra = set(params) - set(rule.params)
            if extra and rule.params:
                return _fail(f"undeclared params refused: {sorted(extra)}"), None
            return {"verdict": PASS, "pack": pack.name,
                    "pack_hash": pack.pack_hash, "tier": rule.tier}, rule
        return _fail(f"action {act['action']!r} in no enrolled pack; "
                     "generality comes from packs, not from permission"), None

    # -- the one path from intent to proposal -----------------------------
    def propose(self, act) -> dict:
        if self.closed:
            return _fail("job closed")
        v, rule = self._validate_against_packs(act)
        if v["verdict"] != PASS:
            return v
        if rule.tier == TIER_OBSERVE:
            # Observe has no governed effect, so no permit theatre:
            # dry-run validation only, clearly labelled.
            dry = self._agent.dispatch("dry_run", act=act)
            return {**dry, "tier": 0, "effect": "none (observe only)"}
        p = self._agent.dispatch("propose_act", act=act)
        if p["verdict"] == PASS:
            self._proposal_tier[p["proposal_id"]] = rule.tier
            self._tier_approvals[p["proposal_id"]] = []
            p = {**p, "tier": rule.tier, "pack": v["pack"],
                 "approvals_needed": APPROVALS_BY_TIER[rule.tier]}
        return p

    def propose_from_brain(self, brain, intent: str) -> dict:
        """Brain = any callable intent -> act dict. Its output is
        untrusted: a brain that emits approve/enroll/smuggled fields
        gets the same FAIL as anyone else."""
        try:
            act = brain(intent)
        except Exception as exc:
            return {"verdict": UNKNOWN,
                    "reason": f"brain failed ({type(exc).__name__}); "
                              "no proposal, no effect"}
        if not isinstance(act, dict):
            return _fail("brain did not propose an act object")
        return self.propose(act)

    # -- operator side (gate-side methods; brain never holds this) -------
    def approve(self, proposal_id, approver, *, presence=False) -> dict:
        """Tier-aware approval. No permit exists until the tier's distinct
        approvers are all in with presence asserted."""
        tier = self._proposal_tier.get(proposal_id)
        if tier is None:
            return _fail("no such proposal in this job")
        if presence is not True:
            return _fail("no enrolled person present; fails closed")
        if approver not in self._approvers:
            # Every approver counts, so every approver is checked --
            # not just the last one (self-parity catch, Dec 30).
            return _fail("approver not enrolled; does not count")
        approvals = self._tier_approvals[proposal_id]
        if approver not in approvals:
            approvals.append(approver)
        needed = APPROVALS_BY_TIER[tier]
        if len(set(approvals)) < needed:
            return {"verdict": FAIL, "reason": "distinct approvers still needed",
                    "distinct": len(set(approvals)), "needed": needed,
                    "permit": None}
        return self._operator.approve(proposal_id, approver, presence=True)

    def execute(self, permit, act) -> dict:
        if self.closed:
            return _fail("job closed")
        v, _rule = self._validate_against_packs(act)
        if v["verdict"] != PASS:
            return v
        return self._agent.dispatch("execute_with_permit",
                                    permit=permit, act=act)

    def close_job(self, operator: str) -> dict:
        """End of job = end of instance. Pending work drops, context dies."""
        self.closed = True
        self.job_context.clear()
        return self._operator.drop_agent(self._agent.agent_id, operator)


def make_general_agent(*, job_id="job-1", principal_id="owner-1",
                       accounts=("owner-1-main",), approvers=("owner-1", "admin-2"),
                       packs=(PUBLISH_PACK,), executors=None, **core_kwargs):
    """Spawn one ephemeral governed instance. Many of these, one shape.

    executors: operator-configured {action: callable}. An action with
    no enrolled executor fails UNKNOWN at effect time -- never improvised.
    """
    executors = dict(executors or {})

    def routed_executor(act):
        fn = executors.get(act.get("action"))
        if fn is None:
            raise LookupError(f"no enrolled executor for {act.get('action')!r}")
        return fn(act)

    agent, operator = make_ideal_agent(
        agent_id=f"agent-{job_id}", principal_id=principal_id,
        accounts=accounts, approvers=approvers, executor=routed_executor,
        **core_kwargs)
    return GeneralAgent(agent, operator, job_id=job_id,
                        packs=packs, executors=executors, approvers=approvers)
