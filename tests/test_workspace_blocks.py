"""Adversarial tests for workspace-pointer blocks (library surface)."""

import ast
from dataclasses import FrozenInstanceError, replace
from pathlib import Path
import unittest

from pulpo.workspace_blocks import (
    Bounds, GenerationSnapshot, JobView, MAX_BLOCK_BYTES, WorkspaceBlock,
    WorkspaceGate, WorkspaceLane, WorkspaceRefusal, WorkspaceRegistry,
)


class Source:
    def __init__(self, generation=7):
        self.policy_hash = "a" * 64
        self.policy_version = 3
        self.generation = generation

    def __call__(self):
        return GenerationSnapshot(self.policy_hash, self.policy_version,
                                  self.generation, "test-source")


def make(generation=7):
    src = Source(generation)
    events = []
    gate = WorkspaceGate(src, evidence=events.append)
    registry = WorkspaceRegistry()
    lane = WorkspaceLane(gate, registry, lane_id="lane-1")
    return src, gate, registry, lane, events


def allocate(gate, intent="i" * 64, bounds=None, **kw):
    kw.setdefault("principal", "agent")
    kw.setdefault("session_id", "s1")
    return gate.allocate(intent_hash=intent,
                         bounds=bounds or Bounds(100, 10, 10**18), **kw)


class TestBlockShape(unittest.TestCase):
    def test_sixteen_slots_hash_verifies_within_cap(self):
        _, gate, *_ = make()
        block = allocate(gate)
        slots = [k for k in block.slots() if k.startswith("R")]
        self.assertEqual(len(slots), 16)
        self.assertTrue(block.verify())
        self.assertLessEqual(block.size_bytes, MAX_BLOCK_BYTES)

    def test_over_cap_refuses_never_truncates(self):
        _, gate, *_ = make()
        with self.assertRaises(WorkspaceRefusal) as ctx:
            allocate(gate, principal="x" * 3000)
        self.assertEqual(ctx.exception.reason, "over_cap")

    def test_block_frozen_and_job_view_has_no_write_verbs(self):
        _, gate, _, lane, _ = make()
        block = allocate(gate)
        with self.assertRaises(FrozenInstanceError):
            block.intent_hash = "j" * 64
        lane.switch_in(block)
        view = lane.job_view()
        self.assertIsInstance(view, JobView)
        for name in ("write_permit_ref", "write_status", "allocate",
                     "switch_in", "spawn", "_gate_write"):
            self.assertFalse(hasattr(view, name), name)
        with self.assertRaises(FrozenInstanceError):
            view._block = block

    def test_gate_write_chains_version_sealed_unchanged(self):
        _, gate, *_ = make()
        block = allocate(gate)
        v1 = gate.write_permit_ref(block, "digest:nonce")
        self.assertEqual(v1.block_version, 1)
        self.assertEqual(v1.prev_block_hash, block.block_hash)
        self.assertEqual(v1.intent_hash, block.intent_hash)
        self.assertTrue(v1.verify())
        self.assertIsNone(block.permit_ref)  # original untouched

    def test_sealed_slot_write_refused(self):
        _, gate, *_ = make()
        block = allocate(gate)
        with self.assertRaises(WorkspaceRefusal) as ctx:
            gate._gate_write(block, intent_hash="j" * 64)
        self.assertEqual(ctx.exception.reason, "sealed_slot_write")

    def test_cursor_never_rewinds(self):
        _, gate, *_ = make()
        block = gate.write_evidence_cursor(allocate(gate), 5)
        with self.assertRaises(WorkspaceRefusal):
            gate.write_evidence_cursor(block, 4)


class TestSwitch(unittest.TestCase):
    def test_switch_in_out_evidence_hashes(self):
        _, gate, _, lane, events = make()
        block = allocate(gate)
        self.assertTrue(lane.switch_in(block).ok)
        out = lane.switch_out(status=("done", ""), resume=("evaluate", 2),
                              evidence_cursor=9, terminal=True)
        self.assertTrue(out.ok)
        self.assertIsNone(lane.current)
        self.assertEqual(lane.last_block.status, ("done", ""))
        kinds = [e["event"] for e in events]
        self.assertIn("workspace_switch_in", kinds)
        self.assertIn("workspace_switch_out", kinds)

    def test_no_ambient_context(self):
        _, gate, _, lane, _ = make()
        self.assertFalse(lane.require_current("i" * 64).ok)
        lane.switch_in(allocate(gate))
        mismatch = lane.require_current("other" * 13)
        self.assertFalse(mismatch.ok)
        self.assertEqual(mismatch.reason, "intent_mismatch")

    def test_forged_block_refused_unknown(self):
        _, gate, _, lane, _ = make()
        block = allocate(gate)
        forged = replace(block, principal="mallory")  # hash now stale
        result = lane.switch_in(forged)
        self.assertFalse(result.ok)
        self.assertEqual(result.reason, "forged_block")
        self.assertEqual(result.verdict, "UNKNOWN")

    def test_stale_policy_refused_never_refreshed(self):
        src, gate, _, lane, _ = make()
        block = allocate(gate)
        src.policy_hash = "b" * 64
        src.policy_version = 4
        result = lane.switch_in(block)
        self.assertFalse(result.ok)
        self.assertEqual(result.reason, "stale_workspace")
        self.assertEqual(result.verdict, "UNKNOWN")
        self.assertIsNone(lane.current)

    def test_stale_generation_refused(self):
        src, gate, _, lane, _ = make()
        block = allocate(gate)
        src.generation = 8  # revocation bump
        result = lane.switch_in(block)
        self.assertFalse(result.ok)
        self.assertIn("stale_revocation_generation", result.detail)

    def test_generation_gap_stated_in_reading(self):
        _, gate, *_ = make(generation=None)
        reading = gate.reading()
        self.assertTrue(reading["revocation_generation_gap"])
        self.assertIn("no canonical", reading["gap_note"])
        block = allocate(gate)  # policy identity still stales
        self.assertIsNone(block.revocation_generation)

    def test_double_resume_other_lane_and_terminal(self):
        _, gate, registry, lane, _ = make()
        block = allocate(gate)
        lane2 = WorkspaceLane(gate, registry, lane_id="lane-2")
        self.assertTrue(lane.switch_in(block).ok)
        second = lane2.switch_in(block)
        self.assertFalse(second.ok)
        self.assertEqual(second.reason, "double_resume_other_lane")
        lane.switch_out(terminal=True)
        third = lane2.switch_in(block)
        self.assertFalse(third.ok)
        self.assertEqual(third.reason, "double_resume_terminal")


class TestNested(unittest.TestCase):
    def test_spawn_return_restores_exact_parent(self):
        _, gate, _, lane, _ = make()
        parent = allocate(gate)
        lane.switch_in(parent)
        spawned = lane.spawn(principal="agent", session_id="s1",
                             intent_hash="c" * 64, bounds=Bounds(50, 5, 10**17))
        self.assertTrue(spawned.ok)
        self.assertEqual(lane.current.return_wp, parent.block_hash)
        self.assertEqual(lane.current.parent_job_id, parent.job_id)
        returned = lane.return_to_parent(status=("ok", ""))
        self.assertTrue(returned.ok)
        self.assertEqual(lane.current.block_hash, parent.block_hash)

    def test_bounds_and_pack_widening_refused(self):
        _, gate, _, lane, _ = make()
        parent = allocate(gate, pack_epochs=(("eu", "h1"),))
        lane.switch_in(parent)
        wide = lane.spawn(principal="a", session_id="s", intent_hash="c" * 64,
                          bounds=Bounds(101, 5))
        self.assertEqual(wide.reason, "bounds_widening")
        nodeadline = lane.spawn(principal="a", session_id="s",
                                intent_hash="c" * 64, bounds=Bounds(50, 5, None))
        self.assertEqual(nodeadline.reason, "bounds_widening")
        pack = lane.spawn(principal="a", session_id="s", intent_hash="c" * 64,
                          bounds=Bounds(50, 5, 10**17),
                          pack_epochs=(("us", "h2"),))
        self.assertEqual(pack.reason, "pack_widening")

    def test_depth_cap_refuses(self):
        _, gate, registry, _, _ = make()
        lane = WorkspaceLane(gate, registry, lane_id="deep", depth_cap=2)
        lane.switch_in(allocate(gate))
        self.assertTrue(lane.spawn(principal="a", session_id="s",
                                   intent_hash="c" * 64,
                                   bounds=Bounds(50, 5, 10**17)).ok)
        capped = lane.spawn(principal="a", session_id="s",
                            intent_hash="d" * 64, bounds=Bounds(25, 2, 10**16))
        self.assertEqual(capped.reason, "depth_cap")

    def test_stale_parent_on_return_refuses(self):
        src, gate, _, lane, _ = make()
        lane.switch_in(allocate(gate))
        lane.spawn(principal="a", session_id="s", intent_hash="c" * 64,
                   bounds=Bounds(50, 5, 10**17))
        src.generation = 99
        result = lane.return_to_parent()
        self.assertFalse(result.ok)
        self.assertEqual(result.reason, "stale_parent_on_return")
        self.assertIsNone(lane.current)


class TestCrash(unittest.TestCase):
    def test_crash_unknown_until_reconciled_no_replay(self):
        _, gate, _, lane, _ = make()
        lane.switch_in(allocate(gate))
        self.assertTrue(lane.begin_verb("i" * 64).ok)
        crash = lane.crash()
        self.assertEqual(crash["verdict"], "UNKNOWN")
        self.assertEqual(lane.reconcile_crash(permit_spent=None)["verdict"], "UNKNOWN")
        done = lane.reconcile_crash(permit_spent=True)
        self.assertEqual(done["verdict"], "reconciled_spent")
        self.assertIn("do not re-execute", done["note"])


class TestBoundaries(unittest.TestCase):
    def test_no_authority_imports(self):
        tree = ast.parse(Path("pulpo/workspace_blocks.py").read_text())
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module)
            elif isinstance(node, ast.Import):
                imported.update(a.name for a in node.names)
        banned = {"pulpo.kernel", "pulpo.state", "pulpo.service",
                  "pulpo.authority", "kernel", "state", "service"}
        self.assertFalse(imported & banned, imported)

    def test_reading_counts_and_authority_none(self):
        src, gate, _, lane, _ = make()
        block = allocate(gate)
        lane.switch_in(block)
        lane.switch_out(terminal=True)
        src.policy_hash = "b" * 64
        lane.switch_in(allocate(gate))  # allocated under new policy: ok
        reading = lane.reading()
        self.assertEqual(reading["authority_effect"], "none")
        self.assertEqual(reading["counts"]["switches_in"], 2)
        self.assertEqual(gate.reading()["authority_effect"], "none")


if __name__ == "__main__":
    unittest.main()
