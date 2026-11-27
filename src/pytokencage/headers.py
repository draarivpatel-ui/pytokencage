"""Strict HTTP credential header extraction."""
from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Optional, Tuple

from .errors import ERR_LIMIT_EXCEEDED, fail, invalid_input, invalid_options

DEFAULT_HEADER_MAX_LENGTH = 1024
MAX_HEADER_LENGTH = 8192
MIN_HEADER_LENGTH = 16
TOKEN68_RE = re.compile(r"^[A-Za-z0-9._~+/\-]+={0,2}$")
HEADER_NAME_RE = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")


def _normalize_max_length(max_length: Optional[int]) -> int:
    if max_length is None:
        return DEFAULT_HEADER_MAX_LENGTH
    if isinstance(max_length, bool) or not isinstance(max_length, int) or max_length < MIN_HEADER_LENGTH or max_length > MAX_HEADER_LENGTH:
        invalid_options("max_length must be an integer in range", "max_length")
    return max_length


def _header_text(value: object) -> Optional[str]:
    if isinstance(value, str):
        return value
    if isinstance(value, (bytes, bytearray, memoryview)):
        try:
            return bytes(value).decode("ascii")
        except (TypeError, ValueError, UnicodeDecodeError):
            return None
    return None


def _credential_text(value: object) -> str:
    text = _header_text(value)
    if text is None:
        invalid_input("credential header value must be a string or ASCII bytes")
    return text


def _single_sequence_value(values: object) -> str:
    if len(values) != 1:  # type: ignore[arg-type]
        invalid_input("multiple credential header values are not accepted")
    return _credential_text(values[0])  # type: ignore[index]


def _is_header_pair(value: object) -> bool:
    return isinstance(value, (list, tuple)) and len(value) == 2


def _collect_header_value(input_value: object, name: str) -> Tuple[bool, Optional[str]]:
    wanted = name.lower()
    if isinstance(input_value, (str, bytes, bytearray, memoryview)):
        return True, _credential_text(input_value)
    if isinstance(input_value, (list, tuple)):
        if len(input_value) == 0:
            return False, None
        pair_flags = [_is_header_pair(item) for item in input_value]
        if all(pair_flags):
            items = list(input_value)
        elif any(pair_flags):
            invalid_input("header sequences cannot mix name-value pairs and raw values")
        else:
            return True, _single_sequence_value(input_value)
    else:
        items = None

    if items is None:
        if isinstance(input_value, Mapping):
            items = list(input_value.items())
        elif hasattr(input_value, "items"):
            try:
                items = list(input_value.items())  # type: ignore[attr-defined]
            except Exception:
                items = None
    if items is None:
        invalid_input("headers must be a string, sequence, mapping or mapping-like object")

    found = None
    count = 0
    for raw_key, value in items:
        key = _header_text(raw_key)
        if key is None:
            continue
        if key.lower() == wanted:
            count += 1
            found = value
    if count > 1:
        invalid_input("multiple credential headers are not accepted")
    if count == 0 or found is None:
        return False, None
    if isinstance(found, (list, tuple)):
        found = _single_sequence_value(found)
    return True, _credential_text(found)


def _assert_ascii_header_value(value: str, max_length: int) -> None:
    if len(value) > max_length:
        fail(ERR_LIMIT_EXCEEDED, "credential header exceeds the configured length bound", limit=max_length, actual=len(value))
    for char in value:
        codepoint = ord(char)
        if codepoint < 32 or codepoint > 126:
            invalid_input("credential header contains control or non-ASCII characters")


def valid_token68(value: str) -> bool:
    return isinstance(value, str) and TOKEN68_RE.fullmatch(value) is not None


def extract_bearer_token(input_value: object, *, max_length: Optional[int] = None) -> Optional[str]:
    """Extract one RFC 6750 Bearer token, or None when no Bearer credential exists."""
    length_limit = _normalize_max_length(max_length)
    present, value = _collect_header_value(input_value, "authorization")
    if not present or value is None:
        return None
    _assert_ascii_header_value(value, length_limit)
    if len(value) == 0:
        invalid_input("authorization header is empty")
    if value[:6].lower() != "bearer":
        return None
    if len(value) == 6:
        invalid_input("bearer authorization header is missing a token")
    if value[6].isspace() and value[6] != " ":
        invalid_input("bearer authorization separator must be a space")
    if value[6] != " ":
        return None
    index = 6
    while index < len(value) and value[index] == " ":
        index += 1
    token = value[index:]
    if len(token) == 0:
        invalid_input("bearer authorization header is missing a token")
    if not valid_token68(token):
        invalid_input("bearer token contains characters outside the RFC 6750 token68 syntax")
    return token


def extract_api_key_header(
    input_value: object,
    *,
    name: str = "x-api-key",
    max_length: Optional[int] = None,
) -> Optional[str]:
    """Extract one opaque API key header value with strict token68 syntax."""
    length_limit = _normalize_max_length(max_length)
    if not isinstance(name, str) or len(name) == 0 or len(name) > 64 or not HEADER_NAME_RE.fullmatch(name):
        invalid_options("API key header name is not a valid HTTP field name", "name")
    present, value = _collect_header_value(input_value, name)
    if not present or value is None:
        return None
    _assert_ascii_header_value(value, length_limit)
    if len(value) == 0:
        invalid_input("API key header is empty")
    if not valid_token68(value):
        invalid_input("API key header contains whitespace or characters outside the opaque token syntax")
    return value
