"""Vendored QR Code encoder (byte mode, EC level M, versions 1-10).

Written for Pulpo authenticator enrollment: the otpauth URI is
rendered as an inline SVG so the operator scans instead of typing a
32-character base32 key by hand (measured failure class, Lane 0
2026-12-19). No third-party dependency: adding one would need
dependency admission and ISO bundle changes for a single screen.

Scope is deliberately narrow: byte mode only, error-correction
level M, smallest fitting version 1-10 (213 bytes). Anything larger
refuses loudly; the manual key remains the fallback. The encoder
holds no secret of its own -- it renders exactly the string given,
and callers must treat the SVG like the URI it encodes: shown once,
never logged or stored.
"""

from __future__ import annotations

__all__ = ["QrError", "encode_qr", "qr_svg"]


class QrError(ValueError):
    pass


# EC level M tables, versions 1..10 (index 0 unused).
_ECC_PER_BLOCK = (0, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26)
_NUM_BLOCKS = (0, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5)
_REMAINDER_BITS = (0, 0, 7, 7, 7, 7, 7, 0, 0, 0, 0)
_ALIGNMENT = (
    (), (), (6, 18), (6, 22), (6, 26), (6, 30), (6, 34),
    (6, 22, 38), (6, 24, 42), (6, 26, 46), (6, 28, 50),
)
_MAX_VERSION = 10
_EC_FORMAT_BITS = 0b00  # level M


def _total_codewords(version: int) -> int:
    result = (16 * version + 128) * version + 64
    if version >= 2:
        num_align = version // 7 + 2
        result -= (25 * num_align - 10) * num_align - 55
        if version >= 7:
            result -= 36
    return result // 8


def _data_codewords(version: int) -> int:
    return (_total_codewords(version)
            - _ECC_PER_BLOCK[version] * _NUM_BLOCKS[version])


def _capacity_bytes(version: int) -> int:
    header_bits = 4 + (8 if version <= 9 else 16)
    return (_data_codewords(version) * 8 - header_bits) // 8


# --- Galois field GF(256), primitive 0x11D ---
_EXP = [0] * 512
_LOG = [0] * 256
_x = 1
for _i in range(255):
    _EXP[_i] = _x
    _LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= 0x11D
for _i in range(255, 512):
    _EXP[_i] = _EXP[_i - 255]


def _gf_mul(a: int, b: int) -> int:
    return 0 if a == 0 or b == 0 else _EXP[_LOG[a] + _LOG[b]]


def _rs_divisor(degree: int) -> list:
    result = [0] * (degree - 1) + [1]
    root = 1
    for _ in range(degree):
        for j in range(len(result)):
            result[j] = _gf_mul(result[j], root)
            if j + 1 < len(result):
                result[j] ^= result[j + 1]
        root = _gf_mul(root, 0x02)
    return result


def _rs_remainder(data: list, divisor: list) -> list:
    result = [0] * len(divisor)
    for byte in data:
        factor = byte ^ result.pop(0)
        result.append(0)
        for (i, coef) in enumerate(divisor):
            result[i] ^= _gf_mul(coef, factor)
    return result


class _BitBuffer:
    def __init__(self):
        self.bits = []

    def append(self, value: int, length: int):
        for i in range(length - 1, -1, -1):
            self.bits.append((value >> i) & 1)

    def __len__(self):
        return len(self.bits)


def _data_bitstream(payload: bytes, version: int) -> list:
    capacity_bits = _data_codewords(version) * 8
    buf = _BitBuffer()
    buf.append(0b0100, 4)  # byte mode
    buf.append(len(payload), 8 if version <= 9 else 16)
    for byte in payload:
        buf.append(byte, 8)
    if len(buf) > capacity_bits:
        raise QrError("payload does not fit version")
    buf.append(0, min(4, capacity_bits - len(buf)))
    buf.append(0, (-len(buf)) % 8)
    pad = 0xEC
    while len(buf) < capacity_bits:
        buf.append(pad, 8)
        pad ^= 0xEC ^ 0x11
    out = []
    for i in range(0, len(buf.bits), 8):
        byte = 0
        for bit in buf.bits[i:i + 8]:
            byte = (byte << 1) | bit
        out.append(byte)
    return out


def _interleave_with_ecc(data: list, version: int) -> list:
    num_blocks = _NUM_BLOCKS[version]
    ecc_len = _ECC_PER_BLOCK[version]
    total = _total_codewords(version)
    short_block_len = total // num_blocks
    long_blocks = total % num_blocks
    divisor = _rs_divisor(ecc_len)
    blocks = []
    k = 0
    for i in range(num_blocks):
        data_len = short_block_len - ecc_len + (1 if i >= num_blocks - long_blocks else 0)
        block = data[k:k + data_len]
        k += data_len
        blocks.append((block, _rs_remainder(block, divisor)))
    # Interleave data codewords first, then ECC codewords. Short
    # blocks simply have no data at the final data index; their ECC
    # must not be interleaved into that slot (versions 8-10).
    result = []
    for i in range(max(len(b[0]) for b in blocks)):
        for block, _ecc in blocks:
            if i < len(block):
                result.append(block[i])
    for i in range(ecc_len):
        for _block, ecc in blocks:
            result.append(ecc[i])
    return result


def encode_qr(text: str) -> list:
    """Return module matrix (list of rows of bool, True=dark),
    without quiet zone. Byte mode, EC level M, versions 1-10."""
    if not isinstance(text, str) or not text:
        raise QrError("QR payload must be a non-empty string")
    payload = text.encode("utf-8")
    version = None
    for v in range(1, _MAX_VERSION + 1):
        if len(payload) <= _capacity_bytes(v):
            version = v
            break
    if version is None:
        raise QrError(
            f"QR payload too large for vendored encoder "
            f"({len(payload)} bytes > {_capacity_bytes(_MAX_VERSION)}); "
            "use the manual key")
    data = _data_bitstream(payload, version)
    codewords = _interleave_with_ecc(data, version)
    bits = []
    for byte in codewords:
        for i in range(7, -1, -1):
            bits.append((byte >> i) & 1)
    bits.extend([0] * _REMAINDER_BITS[version])

    size = version * 4 + 17
    modules = [[False] * size for _ in range(size)]
    function = [[False] * size for _ in range(size)]

    def set_fn(x, y, dark):
        if 0 <= x < size and 0 <= y < size:
            modules[y][x] = dark
            function[y][x] = True

    # Timing patterns
    for i in range(size):
        set_fn(6, i, i % 2 == 0)
        set_fn(i, 6, i % 2 == 0)
    # Finder patterns with separators
    for dx, dy in ((0, 0), (size - 7, 0), (0, size - 7)):
        for y in range(-1, 8):
            for x in range(-1, 8):
                xx, yy = dx + x, dy + y
                if 0 <= xx < size and 0 <= yy < size:
                    dist = max(abs(x - 3), abs(y - 3))
                    set_fn(xx, yy, dist != 2 and dist != 4)
    # Alignment patterns
    align = _ALIGNMENT[version]
    for cy in align:
        for cx in align:
            if (cx == align[0] and cy == align[0]) or \
               (cx == align[0] and cy == align[-1]) or \
               (cx == align[-1] and cy == align[0]):
                continue
            for dy in range(-2, 3):
                for dx in range(-2, 3):
                    set_fn(cx + dx, cy + dy,
                           max(abs(dx), abs(dy)) != 1)
    # Reserve format bits (drawn per-mask later); dark module
    for i in range(9):
        if not function[8][i]:
            set_fn(i, 8, False)
        if not function[i][8]:
            set_fn(8, i, False)
    for i in range(8):
        set_fn(size - 1 - i, 8, False)
        set_fn(8, size - 1 - i, False)
    set_fn(8, size - 8, True)  # dark module
    # Version info
    if version >= 7:
        rem = version
        for _ in range(12):
            rem = (rem << 1) ^ ((rem >> 11) * 0x1F25)
        vbits = version << 12 | rem
        for i in range(18):
            dark = ((vbits >> i) & 1) != 0
            set_fn(size - 11 + i % 3, i // 3, dark)
            set_fn(i // 3, size - 11 + i % 3, dark)

    # Place data bits in zigzag, skipping column 6
    i = 0
    right = size - 1
    while right >= 1:
        if right == 6:
            right = 5
        for vertical in range(size):
            for j in range(2):
                x = right - j
                upward = ((right + 1) & 2) == 0
                y = size - 1 - vertical if upward else vertical
                if not function[y][x]:
                    modules[y][x] = i < len(bits) and bits[i] == 1
                    i += 1
        right -= 2

    # Choose mask with lowest penalty
    best = None
    for mask in range(8):
        candidate = [row[:] for row in modules]
        for y in range(size):
            for x in range(size):
                if not function[y][x] and _mask_bit(mask, x, y):
                    candidate[y][x] = not candidate[y][x]
        _draw_format(candidate, size, mask)
        penalty = _penalty(candidate, size)
        if best is None or penalty < best[0]:
            best = (penalty, candidate)
    return best[1]


def _mask_bit(mask: int, x: int, y: int) -> bool:
    if mask == 0:
        return (x + y) % 2 == 0
    if mask == 1:
        return y % 2 == 0
    if mask == 2:
        return x % 3 == 0
    if mask == 3:
        return (x + y) % 3 == 0
    if mask == 4:
        return (x // 3 + y // 2) % 2 == 0
    if mask == 5:
        return (x * y) % 2 + (x * y) % 3 == 0
    if mask == 6:
        return ((x * y) % 2 + (x * y) % 3) % 2 == 0
    return ((x + y) % 2 + (x * y) % 3) % 2 == 0


def _draw_format(modules, size, mask):
    data = _EC_FORMAT_BITS << 3 | mask
    rem = data
    for _ in range(10):
        rem = (rem << 1) ^ ((rem >> 9) * 0x537)
    bits = (data << 10 | rem) ^ 0x5412
    for i in range(6):
        modules[i][8] = ((bits >> i) & 1) != 0
    modules[7][8] = ((bits >> 6) & 1) != 0
    modules[8][8] = ((bits >> 7) & 1) != 0
    modules[8][7] = ((bits >> 8) & 1) != 0
    for i in range(9, 15):
        modules[8][14 - i] = ((bits >> i) & 1) != 0
    for i in range(8):
        modules[8][size - 1 - i] = ((bits >> i) & 1) != 0
    for i in range(8, 15):
        modules[size - 15 + i][8] = ((bits >> i) & 1) != 0
    modules[size - 8][8] = True  # dark module


def _penalty(modules, size) -> int:
    penalty = 0
    # Runs of >=5 same color in rows/columns
    for transpose in (False, True):
        for i in range(size):
            run_color = None
            run_len = 0
            for j in range(size):
                color = modules[j][i] if transpose else modules[i][j]
                if color == run_color:
                    run_len += 1
                    if run_len == 5:
                        penalty += 3
                    elif run_len > 5:
                        penalty += 1
                else:
                    run_color = color
                    run_len = 1
    # 2x2 blocks
    for y in range(size - 1):
        for x in range(size - 1):
            if modules[y][x] == modules[y][x + 1] == \
               modules[y + 1][x] == modules[y + 1][x + 1]:
                penalty += 3
    # Finder-like patterns
    for transpose in (False, True):
        for i in range(size):
            bits = 0
            for j in range(size):
                color = modules[j][i] if transpose else modules[i][j]
                bits = ((bits << 1) & 0x7FF) | (1 if color else 0)
                if j >= 10 and bits in (0b10111010000, 0b00001011101):
                    penalty += 40
    # Balance
    dark = sum(sum(1 for c in row if c) for row in modules)
    total = size * size
    k = (abs(dark * 20 - total * 10) + total - 1) // total - 1
    penalty += max(k, 0) * 10
    return penalty


def qr_svg(text: str, *, scale: int = 9, border: int = 4) -> str:
    """Inline SVG for the payload. White background, black modules,
    quiet zone included. Treat like the payload: shown once."""
    modules = encode_qr(text)
    size = len(modules)
    dim = (size + border * 2) * scale
    path = []
    for y, row in enumerate(modules):
        for x, dark in enumerate(row):
            if dark:
                path.append(
                    f"M{(x + border) * scale} {(y + border) * scale}"
                    f"h{scale}v{scale}h-{scale}z")
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{dim}" '
        f'height="{dim}" viewBox="0 0 {dim} {dim}" role="img" '
        f'aria-label="Authenticator enrollment QR code">'
        f'<rect width="{dim}" height="{dim}" fill="#ffffff"/>'
        f'<path d="{"".join(path)}" fill="#000000"/></svg>')
