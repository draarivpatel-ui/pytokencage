"""Pure Python scrypt fallback used only when hashlib.scrypt is unavailable.

The public hashing layer prefers the operating system's audited hashlib.scrypt
implementation. This module exists for Python builds whose OpenSSL or LibreSSL
does not expose scrypt. It implements the ROMix, BlockMix and Salsa20/8
construction specified in RFC 7914 using only the standard library.
"""
from __future__ import annotations

import hashlib
import struct
from typing import List, Sequence, Tuple

_MASK32 = 0xFFFFFFFF
_SALSA_STRUCT = struct.Struct("<16I")


def _salsa20_8_words(
    v0: int, v1: int, v2: int, v3: int,
    v4: int, v5: int, v6: int, v7: int,
    v8: int, v9: int, v10: int, v11: int,
    v12: int, v13: int, v14: int, v15: int,
) -> tuple:
    x0, x1, x2, x3 = v0, v1, v2, v3
    x4, x5, x6, x7 = v4, v5, v6, v7
    x8, x9, x10, x11 = v8, v9, v10, v11
    x12, x13, x14, x15 = v12, v13, v14, v15
    for _ in range(4):
        t = (x0 + x12) & _MASK32
        x4 = (x4 ^ ((t << 7) | (t >> 25))) & _MASK32
        t = (x4 + x0) & _MASK32
        x8 = (x8 ^ ((t << 9) | (t >> 23))) & _MASK32
        t = (x8 + x4) & _MASK32
        x12 = (x12 ^ ((t << 13) | (t >> 19))) & _MASK32
        t = (x12 + x8) & _MASK32
        x0 = (x0 ^ ((t << 18) | (t >> 14))) & _MASK32
        t = (x5 + x1) & _MASK32
        x9 = (x9 ^ ((t << 7) | (t >> 25))) & _MASK32
        t = (x9 + x5) & _MASK32
        x13 = (x13 ^ ((t << 9) | (t >> 23))) & _MASK32
        t = (x13 + x9) & _MASK32
        x1 = (x1 ^ ((t << 13) | (t >> 19))) & _MASK32
        t = (x1 + x13) & _MASK32
        x5 = (x5 ^ ((t << 18) | (t >> 14))) & _MASK32
        t = (x10 + x6) & _MASK32
        x14 = (x14 ^ ((t << 7) | (t >> 25))) & _MASK32
        t = (x14 + x10) & _MASK32
        x2 = (x2 ^ ((t << 9) | (t >> 23))) & _MASK32
        t = (x2 + x14) & _MASK32
        x6 = (x6 ^ ((t << 13) | (t >> 19))) & _MASK32
        t = (x6 + x2) & _MASK32
        x10 = (x10 ^ ((t << 18) | (t >> 14))) & _MASK32
        t = (x15 + x11) & _MASK32
        x3 = (x3 ^ ((t << 7) | (t >> 25))) & _MASK32
        t = (x3 + x15) & _MASK32
        x7 = (x7 ^ ((t << 9) | (t >> 23))) & _MASK32
        t = (x7 + x3) & _MASK32
        x11 = (x11 ^ ((t << 13) | (t >> 19))) & _MASK32
        t = (x11 + x7) & _MASK32
        x15 = (x15 ^ ((t << 18) | (t >> 14))) & _MASK32
        t = (x0 + x3) & _MASK32
        x1 = (x1 ^ ((t << 7) | (t >> 25))) & _MASK32
        t = (x1 + x0) & _MASK32
        x2 = (x2 ^ ((t << 9) | (t >> 23))) & _MASK32
        t = (x2 + x1) & _MASK32
        x3 = (x3 ^ ((t << 13) | (t >> 19))) & _MASK32
        t = (x3 + x2) & _MASK32
        x0 = (x0 ^ ((t << 18) | (t >> 14))) & _MASK32
        t = (x5 + x4) & _MASK32
        x6 = (x6 ^ ((t << 7) | (t >> 25))) & _MASK32
        t = (x6 + x5) & _MASK32
        x7 = (x7 ^ ((t << 9) | (t >> 23))) & _MASK32
        t = (x7 + x6) & _MASK32
        x4 = (x4 ^ ((t << 13) | (t >> 19))) & _MASK32
        t = (x4 + x7) & _MASK32
        x5 = (x5 ^ ((t << 18) | (t >> 14))) & _MASK32
        t = (x10 + x9) & _MASK32
        x11 = (x11 ^ ((t << 7) | (t >> 25))) & _MASK32
        t = (x11 + x10) & _MASK32
        x8 = (x8 ^ ((t << 9) | (t >> 23))) & _MASK32
        t = (x8 + x11) & _MASK32
        x9 = (x9 ^ ((t << 13) | (t >> 19))) & _MASK32
        t = (x9 + x8) & _MASK32
        x10 = (x10 ^ ((t << 18) | (t >> 14))) & _MASK32
        t = (x15 + x14) & _MASK32
        x12 = (x12 ^ ((t << 7) | (t >> 25))) & _MASK32
        t = (x12 + x15) & _MASK32
        x13 = (x13 ^ ((t << 9) | (t >> 23))) & _MASK32
        t = (x13 + x12) & _MASK32
        x14 = (x14 ^ ((t << 13) | (t >> 19))) & _MASK32
        t = (x14 + x13) & _MASK32
        x15 = (x15 ^ ((t << 18) | (t >> 14))) & _MASK32
    return (
        (v0 + x0) & _MASK32,
        (v1 + x1) & _MASK32,
        (v2 + x2) & _MASK32,
        (v3 + x3) & _MASK32,
        (v4 + x4) & _MASK32,
        (v5 + x5) & _MASK32,
        (v6 + x6) & _MASK32,
        (v7 + x7) & _MASK32,
        (v8 + x8) & _MASK32,
        (v9 + x9) & _MASK32,
        (v10 + x10) & _MASK32,
        (v11 + x11) & _MASK32,
        (v12 + x12) & _MASK32,
        (v13 + x13) & _MASK32,
        (v14 + x14) & _MASK32,
        (v15 + x15) & _MASK32
    )


def _block_mix_words(words: Sequence[int], r: int) -> Tuple[int, ...]:
    block_count = 2 * r
    if len(words) != block_count * 16:
        raise ValueError("BlockMix input has an invalid length")
    x = tuple(words[-16:])
    mixed: List[Tuple[int, ...]] = [()] * block_count
    for index in range(block_count):
        offset = index * 16
        x = _salsa20_8_words(
            x[0] ^ words[offset],
            x[1] ^ words[offset + 1],
            x[2] ^ words[offset + 2],
            x[3] ^ words[offset + 3],
            x[4] ^ words[offset + 4],
            x[5] ^ words[offset + 5],
            x[6] ^ words[offset + 6],
            x[7] ^ words[offset + 7],
            x[8] ^ words[offset + 8],
            x[9] ^ words[offset + 9],
            x[10] ^ words[offset + 10],
            x[11] ^ words[offset + 11],
            x[12] ^ words[offset + 12],
            x[13] ^ words[offset + 13],
            x[14] ^ words[offset + 14],
            x[15] ^ words[offset + 15],
        )
        mixed[index] = x
    ordered = mixed[::2] + mixed[1::2]
    return tuple(word for part in ordered for word in part)


def _integerify_words(words: Sequence[int]) -> int:
    # The first eight bytes of the final 64 byte block are words minus16 and
    # minus15 in little-endian order.
    return words[-16] | (words[-15] << 32)


def _romix(block: bytes, n: int, r: int) -> bytes:
    block_struct = struct.Struct("<" + str(16 * 2 * r) + "I")
    x = list(block_struct.unpack(block))
    saved = []
    pack = block_struct.pack
    for _ in range(n):
        saved.append(pack(*x))
        x = list(_block_mix_words(x, r))
    if n & (n - 1):
        modulus = n
        use_mask = False
    else:
        modulus = n - 1
        use_mask = True
    for _ in range(n):
        index = _integerify_words(x)
        index = index & modulus if use_mask else index % modulus
        saved_words = block_struct.unpack(saved[index])
        x = list(_block_mix_words([left ^ right for left, right in zip(x, saved_words)], r))
    return pack(*x)


def scrypt_pure(password: bytes, salt: bytes, n: int, r: int, p: int, dklen: int) -> bytes:
    """Derive a key with scrypt according to RFC 7914.

    Bounds are deliberately enforced by the caller. This function assumes valid
    positive parameters so it remains a direct implementation of the standard.
    """
    if not isinstance(password, bytes) or not isinstance(salt, bytes):
        raise TypeError("password and salt must be bytes")
    block_size = 128 * r
    initial = hashlib.pbkdf2_hmac("sha256", password, salt, 1, dklen=p * block_size)
    mixed_parts = []
    for index in range(p):
        offset = index * block_size
        mixed_parts.append(_romix(initial[offset : offset + block_size], n, r))
    mixed = b"".join(mixed_parts)
    return hashlib.pbkdf2_hmac("sha256", password, mixed, 1, dklen=dklen)
