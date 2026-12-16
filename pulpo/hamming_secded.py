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


# Table-driven encode: Hamming parity is linear over GF(2), so the
# ECC byte for a word is the XOR of per-byte contributions. Tables
# are built from encode_word itself (the reference construction
# above) at import; equivalence is pinned by test against
# encode_word on random words. This is the flush-dwell fast path:
# the bit-by-bit walk cost ~71 ms per 16 KiB page locally and
# taxed append throughput through GIL contention even off-path.
_ENCODE_TABLES = tuple(
    tuple(encode_word(value << (8 * (WORD_BYTES - 1 - i)))
          for value in range(256))
    for i in range(WORD_BYTES))


def ecc_encode(payload: bytes) -> bytes:
    """One ECC byte per 8 payload bytes; tail zero-padded to a word."""
    out = bytearray()
    tables = _ENCODE_TABLES
    for off in range(0, len(payload), WORD_BYTES):
        chunk = payload[off:off + WORD_BYTES]
        ecc = 0
        for i, byte in enumerate(chunk):
            ecc ^= tables[i][byte]
        out.append(ecc)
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
    # ECC accounting, stated on every result: hash-first means a
    # hash-exact page does not pay the syndrome walk, and the result
    # says so instead of claiming an ECC check that never ran.
    ecc_checked: bool = False
    ecc_status: str = "not_checked_hash_exact"


def verify_page_payload(payload: bytes, ecc: bytes,
                        expected_hash: str) -> PageVerifyResult:
    """Hash first; correction proposes, the exact hash disposes.

    The page hash is exactness; ECC is redundancy for locating
    damage. So: hash-exact payload -> VERIFIED_CLEAN without paying
    the pure-Python syndrome walk (Beta 2026-12-15: ECC verify
    dominated cold-fault cost), with ecc_checked=False stated --
    never a silent claim that ECC was verified. Corrupt/forged ECC
    beside a hash-exact payload therefore does not impeach the
    payload, and is not reported as known-good either: ECC state is
    "not_checked_hash_exact" until a scrub or a damaged read checks
    it. Only when the hash fails does ECC run: single-bit damage
    whose proposed correction then hashes exactly is
    CORRECTED_AND_HASH_VERIFIED with every corrected bit reported;
    double-bit damage, forged ECC beside damaged payload, or hash
    mismatch after correction all read UNKNOWN. The damaged bytes
    are never handed back as if they were good.
    """
    if hashlib.sha256(payload).hexdigest() == expected_hash:
        return PageVerifyResult(
            "VERIFIED_CLEAN", payload=payload,
            detail="hash exact; ECC not consulted (hash-first fast path)",
            ecc_checked=False, ecc_status="not_checked_hash_exact")
    result = ecc_check(payload, ecc)
    if result.status in ("double_error", "invalid"):
        return PageVerifyResult("UNKNOWN", ecc=result,
                                detail=result.detail,
                                ecc_checked=True, ecc_status=result.status)
    candidate = result.payload if result.payload is not None else payload
    if hashlib.sha256(candidate).hexdigest() != expected_hash:
        return PageVerifyResult(
            "UNKNOWN", ecc=result,
            detail="hash mismatch after ECC check; correction not accepted",
            ecc_checked=True, ecc_status=result.status)
    # Hash failed on the stored bytes but the ECC proposal hashes
    # exactly. (result.status "clean" here would mean the stored
    # payload already hashed exact, handled above.)
    return PageVerifyResult(
        "CORRECTED_AND_HASH_VERIFIED", payload=candidate, ecc=result,
        detail=f"corrected bits {result.corrected_bits}, hash then exact",
        ecc_checked=True, ecc_status=result.status)
