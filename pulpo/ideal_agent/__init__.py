"""Ideal Agent reference package (0.4 fastpath, 2026-12-30).

Governed agent yardstick built into Pulpo Preview at Mike Diegel's
direction. Agent surface only: approve/enroll/revoke/change-policy are
absent, not guarded. Make intelligence general; keep authority specific.
In-process model: proves shape and refusals, not sandbox isolation.
No real effector wired by this package.
"""
from .agent import make_ideal_agent
from .chassis import GeneralAgent, make_general_agent
from .core6502 import Core6502, VECTORS
from .fastpath import SchemaRegistry, verify_audit, verify_fast
from .oldschool import PagedEvidence
from .pi_tarpit import PiTarpit

__all__ = ["make_ideal_agent", "GeneralAgent", "make_general_agent", "Core6502", "VECTORS",
           "SchemaRegistry", "verify_audit", "verify_fast",
           "PagedEvidence", "PiTarpit"]
