"""Mux ingress dispatch (Preview harvest Stage 3, 2026-12-25).

Aggregates carriage, never authority. Agent requests enter
class queues (authority / evidence / observation), ingress
policing bounds observation with stated shed, authority
in-system cap derives from a signed tolerance budget, and a
deterministic schedule table decides order: authority first,
evidence per-agent round-robin, observation 8:1 aging.
Each item keeps identity and is handed downstream unchanged;
the serial stream cannot tell muxed from single-agent.
This module grants nothing: no permit, no execution, no
policy widening. Sensors may price inside signed bounds;
they do not reorder authority."""
from __future__ import annotations

import hashlib
import json
from collections import deque
from dataclasses import dataclass

_ENCODER = json.JSONEncoder(sort_keys=True, separators=(",", ":"))


@dataclass(frozen=True)
class MuxPolicy:
    tolerance_s: float = 0.0025
    authority_service_s: float = 0.001
    residual_s: float = 0.00002
    max_lower_service_s: float = 0.0002
    observation_bound: int = 500
    aging_ratio: int = 8

    @property
    def authority_cap(self) -> int:
        budget = (self.tolerance_s - self.residual_s
                  - self.max_lower_service_s)
        return max(1, int(budget // self.authority_service_s))

    @property
    def policy_hash(self) -> str:
        body = {"tolerance_s": self.tolerance_s,
                "authority_service_s": self.authority_service_s,
                "residual_s": self.residual_s,
                "max_lower_service_s": self.max_lower_service_s,
                "observation_bound": self.observation_bound,
                "aging_ratio": self.aging_ratio,
                "authority_cap": self.authority_cap}
        return hashlib.sha256(
            _ENCODER.encode(body).encode()).hexdigest()


class MuxIngress:
    def __init__(self, policy: MuxPolicy | None = None):
        self.policy = policy or MuxPolicy()
        self._authority = deque()
        self._parked = deque()
        self._evidence = {}
        self._evidence_rr = deque()
        self._observation = deque()
        self._evidence_since_observation = 0
        self._authority_in_system = 0
        self.shed_observation = 0
        self.parked_total = 0

    def submit(self, agent, cls, item) -> bool:
        entry = (agent, item)
        if cls == "authority":
            if self._authority_in_system >= self.policy.authority_cap:
                self._parked.append(entry)
                self.parked_total += 1
                return True
            self._authority_in_system += 1
            self._authority.append(entry)
            return True
        if cls == "evidence":
            queue = self._evidence.setdefault(agent, deque())
            if not queue:
                self._evidence_rr.append(agent)
            queue.append(entry)
            return True
        if cls == "observation":
            if len(self._observation) >= self.policy.observation_bound:
                self.shed_observation += 1
                return False
            self._observation.append(entry)
            return True
        raise ValueError(f"unknown class {cls!r}")

    def _release_parked(self):
        while (self._parked and self._authority_in_system
               < self.policy.authority_cap):
            self._authority_in_system += 1
            self._authority.append(self._parked.popleft())

    def next(self):
        """Next (cls, agent, item) in schedule order, or None.
        Authority completion must be reported via complete()
        to release parked authority acts."""
        if self._authority:
            agent, item = self._authority.popleft()
            return "authority", agent, item
        if (self._observation and self._evidence_since_observation
                >= self.policy.aging_ratio):
            self._evidence_since_observation = 0
            agent, item = self._observation.popleft()
            return "observation", agent, item
        while self._evidence_rr:
            agent = self._evidence_rr.popleft()
            queue = self._evidence[agent]
            if queue:
                entry = queue.popleft()
                if queue:
                    self._evidence_rr.append(agent)
                self._evidence_since_observation += 1
                return "evidence", entry[0], entry[1]
        if self._observation:
            agent, item = self._observation.popleft()
            return "observation", agent, item
        return None

    def complete(self, cls):
        if cls == "authority":
            self._authority_in_system = max(
                0, self._authority_in_system - 1)
            self._release_parked()

    def pending(self) -> int:
        return (len(self._authority) + len(self._parked)
                + len(self._observation)
                + sum(len(q) for q in self._evidence.values()))

    def reading(self):
        return {
            "policy_hash": self.policy.policy_hash,
            "authority_cap": self.policy.authority_cap,
            "authority_in_system": self._authority_in_system,
            "parked": len(self._parked),
            "parked_total": self.parked_total,
            "shed_observation": self.shed_observation,
            "pending": self.pending(),
        }
