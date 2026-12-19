"""Vendored QR encoder tests.

Verification is structural + round-trip: an independent decoder
here extracts codewords from the matrix, checks format BCH,
deinterleaves blocks, asserts Reed-Solomon syndromes are zero, and
parses the byte-mode payload back. No third-party decoder exists in
the tree (that is the point of vendoring); a real phone scan is the
live proof and stays UNKNOWN until Lane 0 runs it.
"""

import string
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from pulpo.qr_code import (  # noqa: E402
    QrError, encode_qr, qr_svg, _ALIGNMENT, _ECC_PER_BLOCK,
    _NUM_BLOCKS, _gf_mul, _mask_bit, _total_codewords)


def decode(modules):
    size = len(modules)
    version = (size - 17) // 4
    coords = [None] * 15
    for i in range(6):
        coords[i] = (i, 8)
    coords[6] = (7, 8)
    coords[7] = (8, 8)
    coords[8] = (8, 7)
    for i in range(9, 15):
        coords[i] = (8, 14 - i)
    bits = 0
    for i, (x, y) in enumerate(coords):
        if modules[y][x]:
            bits |= 1 << i
    unmasked = bits ^ 0x5412
    data = unmasked >> 10
    assert data >> 3 == 0, "EC level must be M (00)"
    mask = data & 7
    rem = unmasked
    for i in range(14, 9, -1):
        if (rem >> i) & 1:
            rem ^= 0x537 << (i - 10)
    assert rem == 0, "format BCH check failed"
    function = [[False] * size for _ in range(size)]

    def mark(x, y):
        if 0 <= x < size and 0 <= y < size:
            function[y][x] = True

    for i in range(size):
        mark(6, i)
        mark(i, 6)
    for dx, dy in ((0, 0), (size - 7, 0), (0, size - 7)):
        for y in range(-1, 8):
            for x in range(-1, 8):
                mark(dx + x, dy + y)
    align = _ALIGNMENT[version]
    for cy in align:
        for cx in align:
            if len(align) > 1 and (cx, cy) in (
                    (align[0], align[0]), (align[0], align[-1]),
                    (align[-1], align[0])):
                continue
            for dy in range(-2, 3):
                for dx in range(-2, 3):
                    mark(cx + dx, cy + dy)
    for i in range(9):
        mark(i, 8)
        mark(8, i)
    for i in range(8):
        mark(size - 1 - i, 8)
        mark(8, size - 1 - i)
    if version >= 7:
        for i in range(18):
            mark(size - 11 + i % 3, i // 3)
            mark(i // 3, size - 11 + i % 3)
    raw = []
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
                    bit = modules[y][x]
                    if _mask_bit(mask, x, y):
                        bit = not bit
                    raw.append(1 if bit else 0)
        right -= 2
    total = _total_codewords(version)
    codewords = []
    for i in range(total):
        byte = 0
        for bit in raw[i * 8:i * 8 + 8]:
            byte = (byte << 1) | bit
        codewords.append(byte)
    num_blocks = _NUM_BLOCKS[version]
    ecc_len = _ECC_PER_BLOCK[version]
    short = total // num_blocks
    long_blocks = total % num_blocks
    blocks = [[] for _ in range(num_blocks)]
    idx = 0
    for i in range(short + 1):
        for bi in range(num_blocks):
            block_len = short + (1 if bi >= num_blocks - long_blocks
                                 else 0)
            if i < block_len:
                blocks[bi].append(codewords[idx])
                idx += 1
    assert idx == total
    for block in blocks:
        for power in range(ecc_len):
            root = 1
            for _ in range(power):
                root = _gf_mul(root, 2)
            acc = 0
            for coef in block:
                acc = _gf_mul(acc, root) ^ coef
            assert acc == 0, "Reed-Solomon syndrome nonzero"
    data_bytes = []
    for block in blocks:
        data_bytes.extend(block[:len(block) - ecc_len])
    stream = []
    for byte in data_bytes:
        for i in range(7, -1, -1):
            stream.append((byte >> i) & 1)

    def take(n):
        value = 0
        for _ in range(n):
            value = (value << 1) | stream.pop(0)
        return value

    assert take(4) == 0b0100, "byte mode expected"
    length = take(8 if version <= 9 else 16)
    return bytes(take(8) for _ in range(length)).decode()


class QrEncoderTests(unittest.TestCase):
    def test_roundtrip_all_versions(self):
        cases = ["A", "HELLO WORLD"]
        for n in (14, 15, 26, 42, 62, 84, 106, 122, 152, 180, 213):
            cases.append("x" * n)
            cases.append("".join(
                string.printable[i % 90] for i in range(n)))
        for text in cases:
            self.assertEqual(decode(encode_qr(text)), text)

    def test_otpauth_uri_roundtrip(self):
        uri = ("otpauth://totp/Pulpo%3Aoperator%40example.com"
               "?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
               "&issuer=Pulpo&algorithm=SHA1&digits=6&period=30")
        self.assertEqual(decode(encode_qr(uri)), uri)

    def test_too_large_refuses_loudly(self):
        with self.assertRaises(QrError) as ctx:
            encode_qr("x" * 214)
        self.assertIn("manual key", str(ctx.exception))
        with self.assertRaises(QrError):
            encode_qr("")

    def test_svg_shape(self):
        svg = qr_svg("otpauth://totp/Pulpo%3Amike?secret=JBSWY3DPEHPK3PXP")
        self.assertTrue(svg.startswith("<svg"))
        self.assertIn('fill="#ffffff"', svg)
        self.assertIn('fill="#000000"', svg)
        self.assertNotIn("JBSWY3DPEHPK3PXP", svg)


class QrEnrollmentTests(unittest.TestCase):
    def test_cc_enroll_returns_qr_and_malformed_hint(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "cc_agent_qr",
            ROOT / "installer/html-control-center/agent.py")
        agent = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(agent)
        with tempfile.TemporaryDirectory() as tmp:
            service = agent.SignerService(
                pulpo_path=str(ROOT),
                store_dir=str(Path(tmp) / "signer-enrollment"))
            self.assertTrue(service.available, service.import_error)
            enrolled = service.stepup_enroll({"subject": "mike"})
            self.assertTrue(enrolled["qr_svg"].startswith("<svg"))
            self.assertEqual(
                decode(encode_qr(enrolled["otpauth_uri"])),
                enrolled["otpauth_uri"])
            # Recovery-code shape at confirm: coachable hint, and it
            # must not count as a mismatch toward lockout.
            with self.assertRaises(Exception) as ctx:
                service.stepup_confirm(
                    {"subject": "mike", "code": "ABCD-EF12-3456"})
            self.assertIn("not a recovery code", str(ctx.exception))
            status = service.stepup_status()
            self.assertEqual(
                status["credentials"]["mike"]["status"],
                "pending")


if __name__ == "__main__":
    unittest.main()
