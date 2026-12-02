"""Prefixed, checksummed opaque token generation and inspection."""
from __future__ import annotations

import hmac
import json
import math
import re
import secrets
import zlib
from dataclasses import dataclass, field
from typing import Any, Dict, Optional, Tuple

from .errors import (
    ERR_CONFIGURATION,
    ERR_INVALID_KEY_ID,
    ERR_INVALID_PREFIX,
    ERR_INVALID_TOKEN,
    ERR_LIMIT_EXCEEDED,
    ERR_VENDOR_PREFIX,
    ERR_WEAK_ENTROPY,
    fail,
    invalid_input,
    invalid_options,
)

BASE62_ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
BASE62_BITS = math.log2(62)
BASE62_REJECTION_LIMIT = 248
CHECKSUM_LENGTH = 6
KEY_ID_LENGTH = 10
MIN_BYTES = 16
DEFAULT_BYTES = 32
MAX_BYTES = 64
MIN_SECRET_CHARS = int(math.ceil((MIN_BYTES * 8) / BASE62_BITS))
MAX_SECRET_CHARS = int(math.ceil((MAX_BYTES * 8) / BASE62_BITS))
DEFAULT_MAX_TOKEN_LENGTH = 256
MAX_TOKEN_LENGTH_LIMIT = 1024
MAX_SECRET_INPUT_LENGTH = 4096
TOKEN_FORMAT = "tokencage-v1"

PREFIX_RE = re.compile(r"^[a-z][a-z0-9_]{1,23}$")
BASE62_RE = re.compile(r"^[0-9A-Za-z]+$")
UPPERCASE_RE = re.compile(r"[A-Z]")

# These are prefix identities only, never sample credential values. Matching is
# exact or at an underscore boundary so a harmless prefix such as "npmcafe" is
# not blocked merely because it begins with the letters of a registry prefix.
VENDOR_LIKE_PREFIXES = frozenset(
    (
        "ghp",
        "gho",
        "ghu",
        "ghs",
        "ghr",
        "github_pat",
        "sk",
        "sk_live",
        "sk_test",
        "akia",
        "xoxb",
        "xoxp",
        "xoxa",
        "xoxr",
        "xoxs",
        "aiza",
        "npm",
        "pypi",
        "hf",
        "shpat",
        "whsec",
    )
)


@dataclass(frozen=True)
class PrefixValidation:
    valid: bool
    code: str
    reason: str
    vendor_like: bool = False
    warnings: Tuple[str, ...] = ()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "valid": self.valid,
            "code": self.code,
            "reason": self.reason,
            "vendor_like": self.vendor_like,
            "warnings": list(self.warnings),
        }


@dataclass(frozen=True)
class KeyIdValidation:
    valid: bool
    code: str
    reason: str

    def to_dict(self) -> Dict[str, Any]:
        return {"valid": self.valid, "code": self.code, "reason": self.reason}


@dataclass(frozen=True)
class Inspection:
    """Public token metadata. This type deliberately has no secret field."""

    valid: bool
    code: str
    reason: str
    format: str = TOKEN_FORMAT
    prefix: Optional[str] = None
    key_id: Optional[str] = None
    has_key_id: bool = False
    secret_length: int = 0
    entropy_bits: int = 0
    length: int = 0
    redacted: str = "[REDACTED]"
    warnings: Tuple[str, ...] = ()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "valid": self.valid,
            "code": self.code,
            "reason": self.reason,
            "format": self.format,
            "prefix": self.prefix,
            "key_id": self.key_id,
            "has_key_id": self.has_key_id,
            "secret_length": self.secret_length,
            "entropy_bits": self.entropy_bits,
            "length": self.length,
            "redacted": self.redacted,
            "warnings": list(self.warnings),
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":"))


@dataclass(frozen=True)
class GenerateResult:
    """Generated token details. The raw token is omitted from repr."""

    token: str = field(repr=False)
    prefix: str = ""
    key_id: Optional[str] = None
    has_key_id: bool = False
    bytes: int = DEFAULT_BYTES
    secret_length: int = 0
    entropy_bits: int = 0
    format: str = TOKEN_FORMAT
    redacted: str = "[REDACTED]"
    warnings: Tuple[str, ...] = ()

    def to_dict(self, *, include_token: bool = False) -> Dict[str, Any]:
        output = {
            "prefix": self.prefix,
            "key_id": self.key_id,
            "has_key_id": self.has_key_id,
            "bytes": self.bytes,
            "secret_length": self.secret_length,
            "entropy_bits": self.entropy_bits,
            "format": self.format,
            "redacted": self.redacted,
            "warnings": list(self.warnings),
        }
        if include_token:
            output["token"] = self.token
        return output

    def to_json(self, *, include_token: bool = False) -> str:
        return json.dumps(self.to_dict(include_token=include_token), sort_keys=True, separators=(",", ":"))


@dataclass(frozen=True)
class _ParsedToken:
    inspection: Inspection
    secret: str


def _is_vendor_like_prefix(prefix: str) -> bool:
    for vendor in VENDOR_LIKE_PREFIXES:
        if prefix == vendor or prefix.startswith(vendor + "_"):
            return True
    return False


def validate_prefix(prefix: object, *, allow_vendor_like_prefix: bool = False) -> PrefixValidation:
    if not isinstance(allow_vendor_like_prefix, bool):
        invalid_options("allow_vendor_like_prefix must be a boolean", "allow_vendor_like_prefix")
    if not isinstance(prefix, str):
        return PrefixValidation(False, "invalid-type", "prefix must be a string")
    vendor_like = _is_vendor_like_prefix(prefix)
    if not PREFIX_RE.fullmatch(prefix) or prefix.endswith("_") or "__" in prefix:
        return PrefixValidation(
            False,
            "invalid-format",
            "prefix must match lowercase ASCII token prefix rules",
            vendor_like=vendor_like,
        )
    if vendor_like and not allow_vendor_like_prefix:
        return PrefixValidation(
            False,
            "vendor-prefix",
            "prefix resembles a third-party vendor token prefix",
            vendor_like=True,
        )
    warnings = ("prefix resembles a third-party vendor token prefix",) if vendor_like else ()
    return PrefixValidation(True, "ok", "ok", vendor_like=vendor_like, warnings=warnings)


def assert_valid_prefix(prefix: object, allow_vendor_like_prefix: bool = False) -> PrefixValidation:
    result = validate_prefix(prefix, allow_vendor_like_prefix=allow_vendor_like_prefix)
    if result.valid:
        return result
    if result.code == "vendor-prefix":
        fail(ERR_VENDOR_PREFIX, result.reason)
    fail(ERR_INVALID_PREFIX, result.reason)
    raise AssertionError("unreachable")


def validate_key_id(key_id: object) -> KeyIdValidation:
    if not isinstance(key_id, str):
        return KeyIdValidation(False, "invalid-type", "key id must be a string")
    if len(key_id) != KEY_ID_LENGTH:
        return KeyIdValidation(False, "invalid-length", "key id must be exactly 10 base62 characters")
    if not BASE62_RE.fullmatch(key_id):
        return KeyIdValidation(False, "invalid-character", "key id must contain only base62 characters")
    if not UPPERCASE_RE.search(key_id):
        return KeyIdValidation(False, "non-canonical", "key id must contain at least one uppercase letter")
    return KeyIdValidation(True, "ok", "ok")


def _is_canonical_key_id(value: str) -> bool:
    return validate_key_id(value).valid


def _assert_key_id_shape(key_id: object) -> str:
    result = validate_key_id(key_id)
    if result.valid and isinstance(key_id, str):
        return key_id
    fail(ERR_INVALID_KEY_ID, result.reason)
    raise AssertionError("unreachable")


def _normalize_byte_count(value: object) -> int:
    if value is None:
        return DEFAULT_BYTES
    if isinstance(value, bool) or not isinstance(value, int) or value > MAX_BYTES:
        invalid_options("bytes must be an integer in range", "bytes")
    if value < MIN_BYTES:
        fail(ERR_WEAK_ENTROPY, "token entropy is below the 128 bit floor", field="bytes", limit=MIN_BYTES, actual=int(value))
    return int(value)


def secret_length_for_bytes(byte_count: int) -> int:
    return int(math.ceil((byte_count * 8) / BASE62_BITS))


def _random_base62(length: int) -> str:
    output = []
    produced = 0
    while produced < length:
        needed = length - produced
        chunk = secrets.token_bytes(max(16, needed * 2))
        for byte in chunk:
            if byte >= BASE62_REJECTION_LIMIT:
                continue
            output.append(BASE62_ALPHABET[byte % 62])
            produced += 1
            if produced == length:
                break
    return "".join(output)


def _random_key_id() -> str:
    for _ in range(4096):
        candidate = _random_base62(KEY_ID_LENGTH)
        if UPPERCASE_RE.search(candidate):
            return candidate
    fail(ERR_CONFIGURATION, "unable to generate a canonical key id")
    raise AssertionError("unreachable")


def _encode_base62_uint32(value: int) -> str:
    remaining = value & 0xFFFFFFFF
    output = ""
    while True:
        output = BASE62_ALPHABET[remaining % 62] + output
        remaining //= 62
        if remaining == 0:
            break
    return output.rjust(CHECKSUM_LENGTH, "0")


def checksum_payload(prefix: str, key_id: Optional[str], secret: str) -> str:
    """Return the exact ASCII payload covered by the public CRC32 checksum."""
    return "tc1\n" + prefix + "\n" + ("" if key_id is None else key_id) + "\n" + secret


def token_checksum(prefix: str, key_id: Optional[str], secret: str) -> str:
    payload = checksum_payload(prefix, key_id, secret).encode("ascii")
    return _encode_base62_uint32(zlib.crc32(payload) & 0xFFFFFFFF)


def _normalize_inspect_arguments(
    prefix: Optional[str],
    key_id: Optional[bool],
    max_length: Optional[int],
    allow_vendor_like_prefix: bool,
) -> Tuple[Optional[str], Optional[bool], int, bool]:
    expected_prefix = None
    if prefix is not None:
        expected = validate_prefix(prefix, allow_vendor_like_prefix=True)
        if not expected.valid:
            invalid_options("prefix expectation is not a valid token prefix", "prefix")
        expected_prefix = prefix
    if key_id is not None and not isinstance(key_id, bool):
        invalid_options("key_id must be a boolean", "key_id")
    if max_length is None:
        length_limit = DEFAULT_MAX_TOKEN_LENGTH
    elif isinstance(max_length, bool) or not isinstance(max_length, int):
        invalid_options("max_length must be an integer in range", "max_length")
    else:
        minimum = CHECKSUM_LENGTH + MIN_SECRET_CHARS + 3
        if max_length < minimum or max_length > MAX_TOKEN_LENGTH_LIMIT:
            invalid_options("max_length must be an integer in range", "max_length")
        length_limit = max_length
    if not isinstance(allow_vendor_like_prefix, bool):
        invalid_options("allow_vendor_like_prefix must be a boolean", "allow_vendor_like_prefix")
    return expected_prefix, key_id, length_limit, allow_vendor_like_prefix


def _inspection_failure(code: str, reason: str, length: int) -> Inspection:
    return Inspection(valid=False, code=code, reason=reason, length=length)


def _parse_token(
    token: object,
    *,
    prefix: Optional[str] = None,
    key_id: Optional[bool] = None,
    max_length: Optional[int] = None,
    allow_vendor_like_prefix: bool = False,
) -> _ParsedToken:
    expected_prefix, key_id_expectation, length_limit, allow_vendor = _normalize_inspect_arguments(
        prefix, key_id, max_length, allow_vendor_like_prefix
    )
    if not isinstance(token, str):
        return _ParsedToken(_inspection_failure("invalid-type", "token must be a string", 0), "")
    token_length = len(token)
    if token_length > length_limit:
        return _ParsedToken(_inspection_failure("too-long", "token exceeds the configured length bound", token_length), "")
    if token_length == 0:
        return _ParsedToken(_inspection_failure("invalid-shape", "token is empty", 0), "")
    for char in token:
        codepoint = ord(char)
        if codepoint < 33 or codepoint > 126:
            return _ParsedToken(
                _inspection_failure("invalid-character", "token contains whitespace, control or non-ASCII characters", token_length),
                "",
            )

    body_start = token.rfind("_")
    if body_start <= 0 or body_start == token_length - 1:
        return _ParsedToken(_inspection_failure("invalid-shape", "token does not contain a prefix and body separator", token_length), "")
    left = token[:body_start]
    body = token[body_start + 1 :]
    if len(body) < MIN_SECRET_CHARS + CHECKSUM_LENGTH or len(body) > MAX_SECRET_CHARS + CHECKSUM_LENGTH:
        return _ParsedToken(_inspection_failure("invalid-shape", "token body length is outside the supported range", token_length), "")
    if not BASE62_RE.fullmatch(body):
        return _ParsedToken(_inspection_failure("invalid-character", "token body must contain only base62 characters", token_length), "")

    secret = body[:-CHECKSUM_LENGTH]
    checksum = body[-CHECKSUM_LENGTH:]
    parsed_prefix = left
    parsed_key_id = None
    key_separator = left.rfind("_")
    if key_separator > 0:
        candidate = left[key_separator + 1 :]
        if _is_canonical_key_id(candidate):
            parsed_key_id = candidate
            parsed_prefix = left[:key_separator]

    has_key_id = parsed_key_id is not None
    entropy_bits = int(math.floor(len(secret) * BASE62_BITS))

    def shaped_failure(code: str, reason: str, echo_prefix: bool = True) -> Inspection:
        # A prefix that failed validation may be part of some other credential, so it is never echoed.
        return Inspection(
            valid=False,
            code=code,
            reason=reason,
            prefix=parsed_prefix if echo_prefix else None,
            key_id=parsed_key_id if echo_prefix else None,
            has_key_id=has_key_id,
            secret_length=len(secret),
            entropy_bits=entropy_bits,
            length=token_length,
        )

    prefix_result = validate_prefix(parsed_prefix, allow_vendor_like_prefix=allow_vendor)
    if not prefix_result.valid:
        vendor = prefix_result.code == "vendor-prefix"
        return _ParsedToken(
            shaped_failure("vendor-prefix" if vendor else "invalid-prefix", prefix_result.reason, echo_prefix=vendor),
            secret,
        )
    if expected_prefix is not None and parsed_prefix != expected_prefix:
        return _ParsedToken(shaped_failure("prefix-mismatch", "token prefix does not match the expected prefix"), secret)
    if key_id_expectation is True and not has_key_id:
        return _ParsedToken(shaped_failure("key-id-missing", "token does not carry a key id"), secret)
    if key_id_expectation is False and has_key_id:
        return _ParsedToken(shaped_failure("key-id-unexpected", "token carries an unexpected key id"), secret)

    expected_checksum = token_checksum(parsed_prefix, parsed_key_id, secret)
    checksum_matches = hmac.compare_digest(checksum.encode("ascii"), expected_checksum.encode("ascii"))
    inspection = Inspection(
        valid=checksum_matches,
        code="ok" if checksum_matches else "checksum-mismatch",
        reason="ok" if checksum_matches else "token checksum does not match its payload",
        prefix=parsed_prefix,
        key_id=parsed_key_id,
        has_key_id=has_key_id,
        secret_length=len(secret),
        entropy_bits=entropy_bits,
        length=token_length,
        redacted="[REDACTED]",
        warnings=prefix_result.warnings,
    )
    return _ParsedToken(inspection, secret)


def _redact_parsed(parsed: _ParsedToken) -> str:
    inspection = parsed.inspection
    if not inspection.valid:
        return "[REDACTED]"
    if inspection.has_key_id:
        return str(inspection.prefix) + "_" + str(inspection.key_id) + "_..."
    return str(inspection.prefix) + "_..."


def _finalize_inspection(parsed: _ParsedToken) -> Inspection:
    redacted = _redact_parsed(parsed)
    current = parsed.inspection
    return Inspection(
        valid=current.valid,
        code=current.code,
        reason=current.reason,
        format=current.format,
        prefix=current.prefix,
        key_id=current.key_id,
        has_key_id=current.has_key_id,
        secret_length=current.secret_length,
        entropy_bits=current.entropy_bits,
        length=current.length,
        redacted=redacted,
        warnings=current.warnings,
    )


def inspect_token(
    token: object,
    *,
    prefix: Optional[str] = None,
    key_id: Optional[bool] = None,
    max_length: Optional[int] = None,
    allow_vendor_like_prefix: bool = False,
) -> Inspection:
    """Inspect a token without returning or exposing raw secret material."""
    parsed = _parse_token(
        token,
        prefix=prefix,
        key_id=key_id,
        max_length=max_length,
        allow_vendor_like_prefix=allow_vendor_like_prefix,
    )
    return _finalize_inspection(parsed)


def is_valid_token_format(token: object, **kwargs: Any) -> bool:
    return inspect_token(token, **kwargs).valid


def generate_token_details(
    prefix: str,
    *,
    bytes: Optional[int] = DEFAULT_BYTES,
    key_id: bool = False,
    allow_vendor_like_prefix: bool = False,
) -> GenerateResult:
    if not isinstance(key_id, bool):
        invalid_options("key_id must be a boolean", "key_id")
    prefix_result = assert_valid_prefix(prefix, allow_vendor_like_prefix)
    byte_count = _normalize_byte_count(bytes)
    secret_length = secret_length_for_bytes(byte_count)
    secret = _random_base62(secret_length)
    generated_key_id = _random_key_id() if key_id else None
    checksum = token_checksum(prefix, generated_key_id, secret)
    token = prefix + "_" + (generated_key_id + "_" if generated_key_id is not None else "") + secret + checksum
    parsed = _parse_token(token, allow_vendor_like_prefix=allow_vendor_like_prefix)
    return GenerateResult(
        token=token,
        prefix=prefix,
        key_id=generated_key_id,
        has_key_id=key_id,
        bytes=byte_count,
        secret_length=secret_length,
        entropy_bits=int(math.floor(secret_length * BASE62_BITS)),
        redacted=_redact_parsed(parsed),
        warnings=prefix_result.warnings,
    )


def generate_token(prefix: str, **kwargs: Any) -> str:
    return generate_token_details(prefix, **kwargs).token


def redact_token(token: object, **kwargs: Any) -> str:
    parsed = _parse_token(token, **kwargs)
    return _redact_parsed(parsed)


def mask_token(token: object, **kwargs: Any) -> str:
    return redact_token(token, **kwargs)


def validate_secret_input(secret: object, label: str) -> str:
    if not isinstance(secret, str) or len(secret) == 0:
        invalid_input(label + " must be a non-empty string")
    if len(secret) > MAX_SECRET_INPUT_LENGTH:
        fail(ERR_LIMIT_EXCEEDED, label + " exceeds the input length bound", limit=MAX_SECRET_INPUT_LENGTH, actual=len(secret))
    try:
        secret.encode("utf-8")
    except UnicodeEncodeError:
        invalid_input(label + " must be valid UTF-8")
    return secret


def safe_secret_for_verify(secret: object) -> bool:
    if not isinstance(secret, str) or not 0 < len(secret) <= MAX_SECRET_INPUT_LENGTH:
        return False
    try:
        secret.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


class SecretToken:
    """Immutable redacting wrapper for a token that must occasionally be revealed."""

    __slots__ = ("_token",)

    def __init__(self, token: str) -> None:
        object.__setattr__(self, "_token", validate_secret_input(token, "token"))

    def __setattr__(self, name: str, value: Any) -> None:
        raise AttributeError("SecretToken is immutable")

    def __delattr__(self, name: str) -> None:
        raise AttributeError("SecretToken is immutable")

    def __copy__(self) -> "SecretToken":
        return self

    def __deepcopy__(self, memo: Any) -> "SecretToken":
        return self

    def __reduce_ex__(self, protocol: int) -> object:
        raise TypeError("SecretToken cannot be pickled")

    def __reduce__(self) -> object:
        raise TypeError("SecretToken cannot be pickled")

    def reveal(self) -> str:
        return self._token

    def redacted(self) -> str:
        return redact_token(self._token)

    def to_json(self) -> str:
        return self.redacted()

    def __str__(self) -> str:
        return self.redacted()

    def __repr__(self) -> str:
        return "<SecretToken " + self.redacted() + ">"

    def __format__(self, format_spec: str) -> str:
        return format(self.redacted(), format_spec)


def token_json_default(value: object) -> object:
    """JSON serializer fallback that redacts SecretToken and serializes public results."""
    if isinstance(value, SecretToken):
        return value.to_json()
    to_dict = getattr(value, "to_dict", None)
    if callable(to_dict):
        return to_dict()
    raise TypeError("object is not JSON serializable")


class SecretTokenJSONEncoder(json.JSONEncoder):
    def default(self, value: object) -> object:
        try:
            return token_json_default(value)
        except TypeError:
            return super().default(value)


def assert_token_format(token: object, **kwargs: Any) -> Inspection:
    inspection = inspect_token(token, **kwargs)
    if not inspection.valid:
        fail(ERR_INVALID_TOKEN, "token does not satisfy tokencage format requirements")
    return inspection
