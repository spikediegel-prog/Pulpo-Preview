"""Hamming SECDED (72,64) over sealed telemetry-page payloads.

Old-school ECC memory, applied to a page of sensor observations: every
8 payload bytes carry one ECC byte (7 Hamming parity bits + 1 overall
parity bit). The syndrome *locates* single-bit damage and *detects*
double-bit damage. It never silently repairs anything: a correction is
a proposal, and the page hash disposes. If the corrected bytes do not
hash to the sealed page hash exactly, the result is UNKNOWN.

This is telemetry integrity, not authority. Nothing here can authorize,
issue, widen, or spend anything.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

WORD_BYTES = 8          # 64 data bits
CODEWORD_BITS = 71      # 64 data + 7 Hamming parity
PARITY_POSITIONS = (1, 2, 4, 8, 16, 32, 64)   # 1-indexed codeword slots
_DATA_POSITIONS = tuple(p for p in range(1, CODEWORD_BITS + 1)
                        if p not in PARITY_POSITIONS)


def _codeword(data_word: int, ecc_byte: int) -> list[int]:
    """Assemble the 71-bit codeword (index 0 = position 1)."""
    bits = [0] * CODEWORD_BITS
    for i, pos in enumerate(_DATA_POSITIONS):
        bits[pos - 1] = (data_word >> (63 - i)) & 1
    for i, pos in enumerate(PARITY_POSITIONS):
        bits[pos - 1] = (ecc_byte >> (6 - i)) & 1
    return bits


def _syndrome(bits: list[int]) -> int:
    """XOR of the 1-indexed positions of set bits; 0 means Hamming-clean."""
    syn = 0
    for pos, bit in enumerate(bits, start=1):
        if bit:
            syn ^= pos
    return syn


def encode_word(data_word: int) -> int:
    """Return the ECC byte for one 64-bit word.

    Bits 6..0 are the Hamming parity bits for positions 1,2,4,...,64;
    bit 7 is overall parity over the whole 71-bit codeword (even).
    """
    bits = _codeword(data_word, 0)
    ecc = 0
    for i, pos in enumerate(PARITY_POSITIONS):
        parity = 0
        for p in range(1, CODEWORD_BITS + 1):
            if p & pos and p != pos:
                parity ^= bits[p - 1]
        bits[pos - 1] = parity
        ecc |= parity << (6 - i)
    overall = 0
    for bit in bits:
        overall ^= bit
    return ecc | (overall << 7)


def ecc_encode(payload: bytes) -> bytes:
    """One ECC byte per 8 payload bytes; tail zero-padded to a word."""
    out = bytearray()
    for off in range(0, len(payload), WORD_BYTES):
        chunk = payload[off:off + WORD_BYTES].ljust(WORD_BYTES, b"\x00")
        out.append(encode_word(int.from_bytes(chunk, "big")))
    return bytes(out)


@dataclass
class EccResult:
    status: str                     # clean | corrected_proposed |
                                    # double_error | invalid
    payload: bytes | None = None    # corrected candidate, if proposed
    corrected_bits: list = field(default_factory=list)
    # each: (word_index, codeword_position or "overall")
    words_checked: int = 0
    detail: str = ""


def ecc_check(payload: bytes, ecc: bytes) -> EccResult:
    """Check payload against its ECC bytes; propose single-bit fixes.

    Per word: syndrome 0 + overall ok = clean; syndrome != 0 + overall
    bad = single error at the syndrome position; syndrome 0 + overall
    bad = the overall parity bit itself flipped; syndrome != 0 +
    overall ok = double error, detected, fail closed. A proposed
    correction is NOT accepted here -- see verify_page_payload().
    """
    words = (len(payload) + WORD_BYTES - 1) // WORD_BYTES
    if len(ecc) != words:
        return EccResult("invalid", words_checked=words,
                         detail=f"ECC length {len(ecc)} != {words} words")
    corrected = bytearray(payload.ljust(words * WORD_BYTES, b"\x00"))
    fixes: list = []
    for w in range(words):
        chunk = bytes(corrected[w * WORD_BYTES:(w + 1) * WORD_BYTES])
        data_word = int.from_bytes(chunk, "big")
        ecc_byte = ecc[w]
        bits = _codeword(data_word, ecc_byte & 0x7F)
        syn = _syndrome(bits)
        overall_bad = (sum(bits) + ((ecc_byte >> 7) & 1)) % 2 == 1
        if syn == 0 and not overall_bad:
            continue
        if syn != 0 and overall_bad:
            if syn > CODEWORD_BITS:
                return EccResult("double_error", words_checked=words,
                                 detail=f"word {w}: syndrome {syn} out of range")
            fixes.append((w, syn))
            if syn in _DATA_POSITIONS:
                i = _DATA_POSITIONS.index(syn)
                byte_i = w * WORD_BYTES + i // 8
                corrected[byte_i] ^= 1 << (7 - (i % 8))
            # parity-position flip: payload bytes unchanged, ECC was wrong
        elif syn == 0 and overall_bad:
            fixes.append((w, "overall"))
        else:  # syn != 0 and overall ok: double-bit damage
            return EccResult(
                "double_error", words_checked=words,
                detail=f"word {w}: double-bit damage detected "
                       f"(syndrome {syn}); fail closed")
    if fixes:
        return EccResult("corrected_proposed",
                         payload=bytes(corrected[:len(payload)]),
                         corrected_bits=fixes, words_checked=words,
                         detail=f"{len(fixes)} single-bit correction(s) proposed")
    return EccResult("clean", payload=payload, words_checked=words,
                     detail="all words Hamming-clean")


@dataclass
class PageVerifyResult:
    status: str          # VERIFIED_CLEAN | CORRECTED_AND_HASH_VERIFIED | UNKNOWN
    payload: bytes | None = None
    ecc: EccResult | None = None
    detail: str = ""


def verify_page_payload(payload: bytes, ecc: bytes,
                        expected_hash: str) -> PageVerifyResult:
    """Correction proposes, the exact hash disposes.

    Clean ECC + hash match: VERIFIED_CLEAN. Single-bit damage whose
    proposed correction then hashes exactly: CORRECTED_AND_HASH_VERIFIED,
    with every corrected bit reported. Anything else -- double-bit
    damage, forged ECC, hash mismatch after correction -- is UNKNOWN.
    The damaged bytes are never handed back as if they were good.
    """
    result = ecc_check(payload, ecc)
    if result.status in ("double_error", "invalid"):
        return PageVerifyResult("UNKNOWN", ecc=result, detail=result.detail)
    candidate = result.payload if result.payload is not None else payload
    digest = hashlib.sha256(candidate).hexdigest()
    if digest != expected_hash:
        return PageVerifyResult(
            "UNKNOWN", ecc=result,
            detail="hash mismatch after ECC check; correction not accepted")
    if result.status == "clean":
        return PageVerifyResult("VERIFIED_CLEAN", payload=candidate,
                                ecc=result, detail="ECC clean, hash exact")
    return PageVerifyResult(
        "CORRECTED_AND_HASH_VERIFIED", payload=candidate, ecc=result,
        detail=f"corrected bits {result.corrected_bits}, hash then exact")
