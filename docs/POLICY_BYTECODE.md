# GPL policy bytecode

Austin sequence, last (revocation #250, workspace #251, GROM/bank
#252, bytecode last). TI-99 GPL mechanism: compact deterministic
interpreted program.

Narrow-only by construction: DENY, REQUIRE_APPROVAL, or NO_OPINION.
No ALLOW opcode, no grant path; bytecode only narrows a decision
made elsewhere. Forward-only jumps, capped code/constants/stack,
fuel cap; malformed program/context/fuel reads UNKNOWN. No IO or
network imports (AST-pinned). Compiler subset: verb_in,
target_prefix, amount_gt, amount_lte. Evidence hash binds program,
context, result, steps. Library wired=False; kernel/service
adoption is the canonical step. Permit consume untouched.
