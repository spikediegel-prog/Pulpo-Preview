"""Ported from PSAT wire v1.1 (private repo spikediegel-prog/PSAT, commit cff1e1ca; local beta-poc-v1/). No wire change: the wire format, check order, and refusal names are exactly as in v1.1.
Only the import paths changed, to live under pulpo.psat.
"""
"""Pulpo-native control flags — v2 p.5. One byte in the routing header,
covered by hash + signature. TCP names (PSH/RST/FIN/ACK) are NOT used.
"""
PUSH = 0x01     # deliver now, do not batch; timing only, never authority
ABORT = 0x02    # abort transit, revoke permit, terminate workload, log
CLOSE = 0x04    # no more fragments; fragment record may be reassembled
RECEIPT = 0x08  # signed delivery receipt marker (delivery only, not execution)

NAMES = {PUSH: "PUSH", ABORT: "ABORT", CLOSE: "CLOSE", RECEIPT: "RECEIPT"}


def flag_names(flags: int):
    return [name for bit, name in NAMES.items() if flags & bit]
