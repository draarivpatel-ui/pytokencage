"""Shared test helpers. All values are synthetic test material."""
from __future__ import annotations

import sys
import os

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))

from pytokencage.tokens import BASE62_ALPHABET, token_checksum


def strong_pepper(seed=0):
    return bytes((index * 73 + 19 + seed) % 256 for index in range(32))


def strong_pepper_text():
    return "".join(chr(33 + ((index * 37 + 11) % 90)) for index in range(40))


def fixed_secret(length=43):
    repeated = (BASE62_ALPHABET * ((length // len(BASE62_ALPHABET)) + 2))
    return repeated[:length]


def build_token(prefix, secret, key_id=None):
    checksum = token_checksum(prefix, key_id, secret)
    return prefix + "_" + (key_id + "_" if key_id is not None else "") + secret + checksum


def one_bit_partner(char):
    for candidate in BASE62_ALPHABET:
        if candidate != char and bin(ord(char) ^ ord(candidate)).count("1") == 1:
            return candidate
    raise AssertionError("every base62 character should have a one-bit partner")


def replace_char(text, index, replacement):
    return text[:index] + replacement + text[index + 1 :]


def swap_adjacent(text, index):
    chars = list(text)
    chars[index], chars[index + 1] = chars[index + 1], chars[index]
    return "".join(chars)


def b64url_len(byte_count):
    return (byte_count * 8 + 5) // 6
