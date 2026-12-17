"""GPL-style policy bytecode (Austin sequence, last).

TI-99 GPL idea: compact interpreted program, deterministic, bounded.
Narrow-only by construction: a program can DENY, REQUIRE_APPROVAL,
or offer NO_OPINION. There is no ALLOW opcode and no grant path --
bytecode can only narrow a permit decision made elsewhere, never
widen it. No IO, no network, no imports beyond hashlib/json.

Termination is structural: jumps are forward-only, code/constants/
stack are capped, and a fuel cap bounds steps. Malformed programs
or contexts read UNKNOWN, never repaired, never a silent pass.
Library surface, wired=False until kernel/service adopts.
Permit consume untouched, never group-commit.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any

SCHEMA = "pulpo.policy-bytecode.v1"
DENY = "DENY"
REQUIRE_APPROVAL = "REQUIRE_APPROVAL"
NO_OPINION = "NO_OPINION"
UNKNOWN = "UNKNOWN"

MAX_CODE = 4096
MAX_CONSTS = 64
MAX_CONST_LEN = 256
MAX_STACK = 32
MAX_FUEL = 1024
DEFAULT_FUEL = 256

# Opcodes
OP_HALT_NO_OPINION = 0x00
OP_DENY = 0x01
OP_REQUIRE_APPROVAL = 0x02
OP_PUSH_CONST = 0x03      # u8 const index (str or int)
OP_LOAD_FIELD = 0x04      # u8 field id
OP_EQ = 0x05              # pop b, pop a -> bool (same type only)
OP_PREFIX = 0x06          # pop prefix str, pop value str -> bool
OP_LE = 0x07              # pop b int, pop a int -> a <= b
OP_GE = 0x08              # pop b int, pop a int -> a >= b
OP_AND = 0x09
OP_OR = 0x0A
OP_NOT = 0x0B
OP_JMP_IF_FALSE = 0x0C    # u16 forward addr, pop bool
OP_IN_CONSTS = 0x0D       # u8 count, count*u8 const idx; pop value -> bool

FIELDS = {"verb": 0, "target": 1, "amount": 2, "generation": 3}
_FIELD_TYPES = {0: str, 1: str, 2: int, 3: int}
_OPERAND_LEN = {OP_HALT_NO_OPINION: 0, OP_DENY: 0, OP_REQUIRE_APPROVAL: 0,
                OP_PUSH_CONST: 1, OP_LOAD_FIELD: 1, OP_EQ: 0, OP_PREFIX: 0,
                OP_LE: 0, OP_GE: 0, OP_AND: 0, OP_OR: 0, OP_NOT: 0,
                OP_JMP_IF_FALSE: 2, OP_IN_CONSTS: None}


class BytecodeRefusal(ValueError):
    """Malformed program/context. Verdict UNKNOWN, nothing evaluated."""


@dataclass(frozen=True)
class Program:
    constants: tuple
    code: bytes

    @property
    def program_hash(self) -> str:
        return hashlib.sha256(self.serialize()).hexdigest()

    def serialize(self) -> bytes:
        env = {"schema": SCHEMA, "constants": list(self.constants),
               "code": self.code.hex()}
        return json.dumps(env, sort_keys=True,
                          separators=(",", ":")).encode()

    @classmethod
    def deserialize(cls, raw: bytes) -> "Program":
        try:
            env = json.loads(raw.decode())
            if not isinstance(env, dict) or set(env) != {
                    "schema", "constants", "code"}:
                raise ValueError("fields")
            if env["schema"] != SCHEMA:
                raise ValueError("schema")
            consts = env["constants"]
            if not isinstance(consts, list) or len(consts) > MAX_CONSTS:
                raise ValueError("consts")
            for c in consts:
                if isinstance(c, bool) or not isinstance(c, (str, int)):
                    raise ValueError("const type")
                if isinstance(c, str) and len(c) > MAX_CONST_LEN:
                    raise ValueError("const len")
            code = bytes.fromhex(env["code"])
            prog = cls(tuple(consts), code)
            if prog.serialize() != raw:
                raise ValueError("non-canonical")
            _validate(prog)
            return prog
        except Exception as exc:
            raise BytecodeRefusal(f"UNKNOWN program: {exc}") from exc


def _validate(prog: Program) -> None:
    code = prog.code
    if not code or len(code) > MAX_CODE:
        raise BytecodeRefusal("code size")
    if len(prog.constants) > MAX_CONSTS:
        raise BytecodeRefusal("consts")
    pc = 0
    while pc < len(code):
        op = code[pc]
        if op not in _OPERAND_LEN:
            raise BytecodeRefusal(f"unknown opcode {op:#x} at {pc}")
        if op == OP_IN_CONSTS:
            if pc + 1 >= len(code):
                raise BytecodeRefusal("truncated")
            count = code[pc + 1]
            if count == 0 or pc + 2 + count > len(code):
                raise BytecodeRefusal("in-consts bounds")
            for i in range(count):
                if code[pc + 2 + i] >= len(prog.constants):
                    raise BytecodeRefusal("const index")
            pc += 2 + count
            continue
        n = _OPERAND_LEN[op]
        if pc + 1 + n > len(code):
            raise BytecodeRefusal("truncated")
        if op == OP_PUSH_CONST and code[pc + 1] >= len(prog.constants):
            raise BytecodeRefusal("const index")
        if op == OP_LOAD_FIELD and code[pc + 1] not in _FIELD_TYPES:
            raise BytecodeRefusal("field id")
        if op == OP_JMP_IF_FALSE:
            addr = int.from_bytes(code[pc + 1:pc + 3], "big")
            if addr <= pc or addr >= len(code):
                raise BytecodeRefusal("jump must be forward in-bounds")
        pc += 1 + n


@dataclass(frozen=True)
class Verdict:
    result: str
    steps: int
    evidence_hash: str
    wired: bool = False


def evaluate(prog: Program, context: dict,
             fuel: int = DEFAULT_FUEL) -> Verdict:
    """Evaluate narrow-only. Malformed -> UNKNOWN verdict, never grant."""
    try:
        _validate(prog)
        if not isinstance(fuel, int) or isinstance(fuel, bool) \
                or fuel <= 0 or fuel > MAX_FUEL:
            raise BytecodeRefusal("fuel")
        ctx = {}
        for name, fid in FIELDS.items():
            if name not in context:
                raise BytecodeRefusal(f"missing field {name}")
            v = context[name]
            if isinstance(v, bool) or not isinstance(v, _FIELD_TYPES[fid]):
                raise BytecodeRefusal(f"field type {name}")
            if isinstance(v, str) and len(v) > MAX_CONST_LEN:
                raise BytecodeRefusal("field len")
            ctx[fid] = v
        if set(context) != set(FIELDS):
            raise BytecodeRefusal("extra context fields")
    except BytecodeRefusal:
        return Verdict(UNKNOWN, 0, _evidence(prog, context, UNKNOWN, 0))

    code, stack, pc, steps = prog.code, [], 0, 0

    def push(v):
        if len(stack) >= MAX_STACK:
            raise BytecodeRefusal("stack")
        stack.append(v)

    def pop():
        if not stack:
            raise BytecodeRefusal("underflow")
        return stack.pop()

    try:
        while True:
            if steps >= fuel:
                raise BytecodeRefusal("fuel exhausted")
            if pc >= len(code):
                raise BytecodeRefusal("ran off end")
            op, steps = code[pc], steps + 1
            if op == OP_HALT_NO_OPINION:
                result = NO_OPINION
                break
            if op == OP_DENY:
                result = DENY
                break
            if op == OP_REQUIRE_APPROVAL:
                result = REQUIRE_APPROVAL
                break
            if op == OP_PUSH_CONST:
                push(prog.constants[code[pc + 1]])
                pc += 2
            elif op == OP_LOAD_FIELD:
                push(ctx[code[pc + 1]])
                pc += 2
            elif op == OP_EQ:
                b, a = pop(), pop()
                if type(a) is not type(b):
                    raise BytecodeRefusal("eq type")
                push(a == b)
                pc += 1
            elif op == OP_PREFIX:
                p, v = pop(), pop()
                if not isinstance(p, str) or not isinstance(v, str):
                    raise BytecodeRefusal("prefix type")
                push(v.startswith(p))
                pc += 1
            elif op in (OP_LE, OP_GE):
                b, a = pop(), pop()
                if not isinstance(a, int) or isinstance(a, bool) \
                        or not isinstance(b, int) or isinstance(b, bool):
                    raise BytecodeRefusal("cmp type")
                push(a <= b if op == OP_LE else a >= b)
                pc += 1
            elif op in (OP_AND, OP_OR):
                b, a = pop(), pop()
                if not isinstance(a, bool) or not isinstance(b, bool):
                    raise BytecodeRefusal("logic type")
                push(a and b if op == OP_AND else a or b)
                pc += 1
            elif op == OP_NOT:
                a = pop()
                if not isinstance(a, bool):
                    raise BytecodeRefusal("not type")
                push(not a)
                pc += 1
            elif op == OP_JMP_IF_FALSE:
                a = pop()
                if not isinstance(a, bool):
                    raise BytecodeRefusal("jmp type")
                pc = int.from_bytes(code[pc + 1:pc + 3], "big") \
                    if not a else pc + 3
            elif op == OP_IN_CONSTS:
                count = code[pc + 1]
                vals = [prog.constants[code[pc + 2 + i]]
                        for i in range(count)]
                v = pop()
                push(any(type(v) is type(x) and v == x for x in vals))
                pc += 2 + count
            else:  # pragma: no cover - _validate already refused
                raise BytecodeRefusal("opcode")
    except BytecodeRefusal:
        return Verdict(UNKNOWN, steps,
                       _evidence(prog, context, UNKNOWN, steps))
    return Verdict(result, steps, _evidence(prog, context, result, steps))


def _evidence(prog: Any, context: Any, result: str, steps: int) -> str:
    try:
        ph = prog.program_hash
    except Exception:
        ph = "unknown"
    body = {"program": ph, "context": context, "result": result,
            "steps": steps}
    return hashlib.sha256(json.dumps(
        body, sort_keys=True, separators=(",", ":"),
        default=str).encode()).hexdigest()


def compile_rules(rules: list) -> Program:
    """Compile policy subset to bytecode. Rules narrow only.

    Each rule: {"when": {"verb_in": [...], "target_prefix": str,
    "amount_gt": int, "amount_lte": int}, "then": "deny"|
    "require_approval"}. Unknown keys/actions refuse compilation.
    """
    consts: list = []

    def const(v):
        if v not in consts:
            if len(consts) >= MAX_CONSTS:
                raise BytecodeRefusal("too many constants")
            consts.append(v)
        return consts.index(v)

    code = bytearray()
    fixups = []
    for rule in rules:
        if not isinstance(rule, dict) or set(rule) != {"when", "then"}:
            raise BytecodeRefusal("rule shape")
        when, then = rule["when"], rule["then"]
        if then not in ("deny", "require_approval"):
            raise BytecodeRefusal("then must narrow")
        if not isinstance(when, dict) or not when or \
                not set(when) <= {"verb_in", "target_prefix",
                                  "amount_gt", "amount_lte"}:
            raise BytecodeRefusal("when shape")
        conds = 0
        if "verb_in" in when:
            verbs = when["verb_in"]
            if not isinstance(verbs, list) or not verbs or \
                    len(verbs) > 16 or \
                    not all(isinstance(v, str) and v for v in verbs):
                raise BytecodeRefusal("verb_in")
            code += bytes([OP_LOAD_FIELD, FIELDS["verb"], OP_IN_CONSTS,
                           len(verbs)] + [const(v) for v in verbs])
            conds += 1
        if "target_prefix" in when:
            p = when["target_prefix"]
            if not isinstance(p, str) or not p:
                raise BytecodeRefusal("target_prefix")
            code += bytes([OP_LOAD_FIELD, FIELDS["target"],
                           OP_PUSH_CONST, const(p), OP_PREFIX])
            conds += 1
        if "amount_gt" in when:
            n = when["amount_gt"]
            if not isinstance(n, int) or isinstance(n, bool):
                raise BytecodeRefusal("amount_gt")
            # amount >= gt+1  == amount > gt
            code += bytes([OP_LOAD_FIELD, FIELDS["amount"],
                           OP_PUSH_CONST, const(n + 1), OP_GE])
            conds += 1
        if "amount_lte" in when:
            n = when["amount_lte"]
            if not isinstance(n, int) or isinstance(n, bool):
                raise BytecodeRefusal("amount_lte")
            code += bytes([OP_LOAD_FIELD, FIELDS["amount"],
                           OP_PUSH_CONST, const(n), OP_LE])
            conds += 1
        for _ in range(conds - 1):
            code.append(OP_AND)
        fixups.append(len(code))
        code += bytes([OP_JMP_IF_FALSE, 0, 0])
        code.append(OP_DENY if then == "deny" else OP_REQUIRE_APPROVAL)
        addr = len(code)
        code[fixups[-1] + 1:fixups[-1] + 3] = addr.to_bytes(2, "big")
    code.append(OP_HALT_NO_OPINION)
    prog = Program(tuple(consts), bytes(code))
    _validate(prog)
    return prog
