import ast
import unittest
from pathlib import Path

from pulpo.policy_bytecode import (
    DENY, NO_OPINION, REQUIRE_APPROVAL, UNKNOWN, BytecodeRefusal, Program,
    compile_rules, evaluate)

CTX = {"verb": "pay", "target": "vendor/acme", "amount": 500,
       "generation": 7}


class BytecodeTests(unittest.TestCase):
    def test_deny_rule(self):
        p = compile_rules([{"when": {"verb_in": ["pay"],
                                     "amount_gt": 100},
                            "then": "deny"}])
        self.assertEqual(evaluate(p, CTX).result, DENY)

    def test_no_opinion_when_not_matched(self):
        p = compile_rules([{"when": {"verb_in": ["delete"]},
                            "then": "deny"}])
        self.assertEqual(evaluate(p, CTX).result, NO_OPINION)

    def test_require_approval_prefix(self):
        p = compile_rules([{"when": {"target_prefix": "vendor/"},
                            "then": "require_approval"}])
        self.assertEqual(evaluate(p, CTX).result, REQUIRE_APPROVAL)

    def test_amount_boundaries(self):
        p = compile_rules([{"when": {"amount_gt": 500}, "then": "deny"}])
        self.assertEqual(evaluate(p, CTX).result, NO_OPINION)
        p2 = compile_rules([{"when": {"amount_lte": 500},
                             "then": "deny"}])
        self.assertEqual(evaluate(p2, CTX).result, DENY)

    def test_and_conditions(self):
        p = compile_rules([{"when": {"verb_in": ["pay"],
                                     "target_prefix": "internal/"},
                            "then": "deny"}])
        self.assertEqual(evaluate(p, CTX).result, NO_OPINION)

    def test_no_allow_action_compiles(self):
        with self.assertRaises(BytecodeRefusal):
            compile_rules([{"when": {"verb_in": ["pay"]},
                            "then": "allow"}])

    def test_unknown_when_key_refused(self):
        with self.assertRaises(BytecodeRefusal):
            compile_rules([{"when": {"shell": "x"}, "then": "deny"}])

    def test_roundtrip_and_tamper(self):
        p = compile_rules([{"when": {"verb_in": ["pay"]},
                            "then": "deny"}])
        raw = p.serialize()
        self.assertEqual(Program.deserialize(raw).program_hash,
                         p.program_hash)
        with self.assertRaises(BytecodeRefusal):
            Program.deserialize(raw[:-2] + b"xx")

    def test_backward_jump_unknown(self):
        p = Program((), bytes([0x03, 0]))  # const index out of range
        self.assertEqual(evaluate(p, CTX).result, UNKNOWN)
        loop = Program((True,), bytes([0x0C, 0, 0, 0x00]))
        self.assertEqual(evaluate(loop, CTX).result, UNKNOWN)

    def test_unknown_opcode_and_truncated(self):
        self.assertEqual(evaluate(Program((), bytes([0x7F])),
                                  CTX).result, UNKNOWN)
        self.assertEqual(evaluate(Program((), bytes([0x03])),
                                  CTX).result, UNKNOWN)
        self.assertEqual(evaluate(Program((), b""), CTX).result, UNKNOWN)

    def test_fuel_exhaustion_unknown(self):
        p = compile_rules([{"when": {"verb_in": ["pay"],
                                     "target_prefix": "vendor/",
                                     "amount_gt": 1},
                            "then": "deny"}])
        self.assertEqual(evaluate(p, CTX, fuel=2).result, UNKNOWN)
        self.assertEqual(evaluate(p, CTX, fuel=0).result, UNKNOWN)
        self.assertEqual(evaluate(p, CTX, fuel=99999).result, UNKNOWN)

    def test_bad_context_unknown(self):
        p = compile_rules([{"when": {"verb_in": ["pay"]},
                            "then": "deny"}])
        for bad in ({}, dict(CTX, amount="500"), dict(CTX, extra=1),
                    dict(CTX, amount=True)):
            self.assertEqual(evaluate(p, bad).result, UNKNOWN)

    def test_stack_underflow_unknown(self):
        p = Program((), bytes([0x09, 0x00]))  # AND with empty stack
        self.assertEqual(evaluate(p, CTX).result, UNKNOWN)

    def test_evidence_hash_binds_inputs(self):
        p = compile_rules([{"when": {"verb_in": ["pay"]},
                            "then": "deny"}])
        a = evaluate(p, CTX)
        b = evaluate(p, dict(CTX, amount=501))
        self.assertNotEqual(a.evidence_hash, b.evidence_hash)
        self.assertFalse(a.wired)

    def test_no_io_imports(self):
        src = Path("pulpo/policy_bytecode.py").read_text()
        tree = ast.parse(src)
        mods = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                mods.update(a.name.split(".")[0] for a in node.names)
            if isinstance(node, ast.ImportFrom) and node.module:
                mods.add(node.module.split(".")[0])
        self.assertLessEqual(mods, {"hashlib", "json", "dataclasses",
                                    "typing", "__future__"})


if __name__ == "__main__":
    unittest.main()
