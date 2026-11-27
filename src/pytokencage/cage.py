"""High-level TokenCage facade."""
from __future__ import annotations

from typing import Any, Mapping, Optional

from .errors import ERR_CONFIGURATION, ERR_INVALID_TOKEN, fail, invalid_options
from .hashing import (
    RESULT_INVALID_FORMAT,
    TokenVerifier,
    VerifyResult,
    _normalize_verifier_config,
    parse_encoded_hash,
)
from .records import create_token_record, verify_token_record
from .tokens import (
    CHECKSUM_LENGTH,
    DEFAULT_MAX_TOKEN_LENGTH,
    KEY_ID_LENGTH,
    MAX_TOKEN_LENGTH_LIMIT,
    MIN_SECRET_CHARS,
    GenerateResult,
    Inspection,
    _normalize_byte_count,
    assert_valid_prefix,
    generate_token_details,
    inspect_token,
    is_valid_token_format,
    redact_token,
    secret_length_for_bytes,
)


class TokenCage:
    """Immutable facade binding one token shape to optional pepper rotation."""

    __slots__ = (
        "prefix",
        "bytes",
        "key_id",
        "max_token_length",
        "allow_vendor_like_prefix",
        "versions",
        "current_version",
        "_verifier",
        "_frozen",
    )

    def __init__(
        self,
        prefix: str,
        *,
        bytes: Optional[int] = 32,
        key_id: bool = False,
        allow_vendor_like_prefix: bool = False,
        max_token_length: int = DEFAULT_MAX_TOKEN_LENGTH,
        pepper: object = None,
        version: Optional[str] = None,
        peppers: object = None,
        current_version: Optional[str] = None,
    ) -> None:
        if not isinstance(key_id, bool):
            invalid_options("key_id must be a boolean", "key_id")
        if not isinstance(allow_vendor_like_prefix, bool):
            invalid_options("allow_vendor_like_prefix must be a boolean", "allow_vendor_like_prefix")
        assert_valid_prefix(prefix, allow_vendor_like_prefix)
        byte_count = _normalize_byte_count(bytes)
        if (
            isinstance(max_token_length, bool)
            or not isinstance(max_token_length, int)
            or max_token_length < CHECKSUM_LENGTH + MIN_SECRET_CHARS + 3
            or max_token_length > MAX_TOKEN_LENGTH_LIMIT
        ):
            invalid_options("max_token_length must be an integer in range", "max_token_length")
        generated_length = (
            len(prefix)
            + 1
            + (KEY_ID_LENGTH + 1 if key_id else 0)
            + secret_length_for_bytes(byte_count)
            + CHECKSUM_LENGTH
        )
        if generated_length > max_token_length:
            invalid_options("max_token_length is smaller than the token shape this cage generates", "max_token_length")

        verifier = None
        versions = ()
        normalized_current = None
        if pepper is not None or peppers is not None:
            normalized = _normalize_verifier_config(
                pepper=pepper, version=version, peppers=peppers, current_version=current_version
            )
            verifier = TokenVerifier._from_normalized(normalized)
            versions = normalized.versions
            normalized_current = normalized.current_version

        object.__setattr__(self, "prefix", prefix)
        object.__setattr__(self, "bytes", byte_count)
        object.__setattr__(self, "key_id", key_id)
        object.__setattr__(self, "max_token_length", max_token_length)
        object.__setattr__(self, "allow_vendor_like_prefix", allow_vendor_like_prefix)
        object.__setattr__(self, "versions", versions)
        object.__setattr__(self, "current_version", normalized_current)
        object.__setattr__(self, "_verifier", verifier)
        object.__setattr__(self, "_frozen", True)

    def __setattr__(self, name: str, value: object) -> None:
        raise AttributeError("TokenCage is immutable")

    def __delattr__(self, name: str) -> None:
        raise AttributeError("TokenCage is immutable")

    def __repr__(self) -> str:
        return (
            "<TokenCage prefix="
            + repr(self.prefix)
            + " bytes="
            + repr(self.bytes)
            + " key_id="
            + repr(self.key_id)
            + ">"
        )

    def _require_verifier(self) -> TokenVerifier:
        if self._verifier is None:
            fail(ERR_CONFIGURATION, "this token cage was created without pepper configuration")
        return self._verifier

    def _inspect_options(self) -> dict:
        return {
            "prefix": self.prefix,
            "key_id": self.key_id,
            "max_length": self.max_token_length,
            "allow_vendor_like_prefix": self.allow_vendor_like_prefix,
        }

    def generate(self, *, bytes: Optional[int] = None) -> GenerateResult:
        byte_count = self.bytes if bytes is None else _normalize_byte_count(bytes)
        generated_length = (
            len(self.prefix)
            + 1
            + (KEY_ID_LENGTH + 1 if self.key_id else 0)
            + secret_length_for_bytes(byte_count)
            + CHECKSUM_LENGTH
        )
        if generated_length > self.max_token_length:
            invalid_options("byte override exceeds the cage token length bound", "bytes")
        return generate_token_details(
            self.prefix,
            bytes=byte_count,
            key_id=self.key_id,
            allow_vendor_like_prefix=self.allow_vendor_like_prefix,
        )

    def inspect(self, token: object) -> Inspection:
        return inspect_token(token, **self._inspect_options())

    def is_valid_format(self, token: object) -> bool:
        return is_valid_token_format(token, **self._inspect_options())

    def redact(self, token: object) -> str:
        return redact_token(token, **self._inspect_options())

    def hash(self, token: str) -> str:
        verifier = self._require_verifier()
        if not self.inspect(token).valid:
            fail(ERR_INVALID_TOKEN, "token does not satisfy this cage's format requirements")
        return verifier.hash(token)

    def verify(self, token: object, encoded_hash: object) -> bool:
        return self.verify_and_rotate(token, encoded_hash).valid

    def verify_and_rotate(self, token: object, encoded_hash: object) -> VerifyResult:
        verifier = self._require_verifier()
        inspection = self.inspect(token)
        if not inspection.valid:
            return VerifyResult(
                False,
                False,
                None,
                None,
                None,
                None,
                "token does not satisfy tokencage format requirements",
                RESULT_INVALID_FORMAT,
            )
        return verifier.verify_and_rotate(token, encoded_hash)

    def create_record(self, token: str, **record_options: Any):
        protected = {"prefix", "key_id", "allow_vendor_like_prefix", "pepper", "version", "peppers", "current_version"}
        if protected.intersection(record_options):
            invalid_options("record options cannot override cage binding or pepper configuration", "record_options")
        algorithm = record_options.get("algorithm", "hmac-sha256")
        merged = dict(record_options)
        merged["prefix"] = self.prefix
        merged["key_id"] = self.key_id
        merged["allow_vendor_like_prefix"] = self.allow_vendor_like_prefix
        if algorithm == "hmac-sha256":
            verifier = self._require_verifier()
            merged["pepper"] = verifier._current_pepper
            merged["version"] = verifier.current_version
        return create_token_record(token, **merged)

    def verify_record(self, token: object, record: object, **record_options: Any):
        protected = {"prefix", "key_id", "allow_vendor_like_prefix", "pepper", "version", "peppers", "current_version"}
        if protected.intersection(record_options):
            invalid_options("record options cannot override cage binding or pepper configuration", "record_options")
        merged = dict(record_options)
        merged["prefix"] = self.prefix
        merged["key_id"] = self.key_id
        merged["allow_vendor_like_prefix"] = self.allow_vendor_like_prefix
        if hasattr(record, "hash"):
            encoded = record.hash
        elif isinstance(record, Mapping):
            encoded = record.get("hash")
        else:
            encoded = None
        parsed = parse_encoded_hash(encoded)
        if parsed is not None and parsed.algorithm == "hmac-sha256":
            verifier = self._require_verifier()
            merged["peppers"] = dict(verifier._pepper_map)
            merged["current_version"] = verifier.current_version
        return verify_token_record(token, record, **merged)


def create_token_cage(prefix: str, **kwargs: Any) -> TokenCage:
    return TokenCage(prefix, **kwargs)
