"""Ported from PSAT wire v1.1 (private repo spikediegel-prog/PSAT, commit cff1e1ca; local beta-poc-v1/). No wire change: the wire format, check order, and refusal names are exactly as in v1.1.
Only the import paths changed, to live under pulpo.psat.
"""
"""CRC32C (Castagnoli) — pure Python, no external dependency.

Polynomial 0x1EDC6F41, reflected 0x82F63B78. Table-driven, verified
against the known check value: crc32c(b"123456789") == 0xE3069283.
"""
_TABLE = []
for _n in range(256):
    _c = _n
    for _ in range(8):
        _c = (_c >> 1) ^ 0x82F63B78 if (_c & 1) else (_c >> 1)
    _TABLE.append(_c)


def crc32c(data: bytes, crc: int = 0) -> int:
    """CRC32C of ``data``. ``crc`` lets a caller continue a running check."""
    c = (~crc) & 0xFFFFFFFF
    for b in data:
        c = _TABLE[(c ^ b) & 0xFF] ^ (c >> 8)
    return (~c) & 0xFFFFFFFF


def crc32c_hex(data: bytes) -> str:
    return format(crc32c(data), "08x")
