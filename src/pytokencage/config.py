"""Safe JSON configuration linting for the command line interface."""
from __future__ import annotations

import json
import os
import stat
import unicodedata
from dataclasses import dataclass
from typing import Dict, Tuple

from .errors import ERR_INVALID_INPUT, ERR_LIMIT_EXCEEDED, TokenCageError, fail, invalid_input
from .hashing import MAX_PEPPER_VERSIONS, validate_pepper, validate_version
from .tokens import (
    CHECKSUM_LENGTH,
    KEY_ID_LENGTH,
    MAX_TOKEN_LENGTH_LIMIT,
    MIN_SECRET_CHARS,
    _normalize_byte_count,
    secret_length_for_bytes,
    validate_prefix,
)

CONFIG_MAX_BYTES = 1024 * 1024
CONFIG_KEYS = frozenset(
    (
        "prefix",
        "bytes",
        "key_id",
        "max_token_length",
        "allow_vendor_like_prefix",
        "pepper",
        "version",
        "peppers",
        "current_version",
    )
)


@dataclass(frozen=True)
class ConfigIssue:
    field: str
    code: str
    reason: str

    def to_dict(self) -> Dict[str, str]:
        return {"field": self.field, "code": self.code, "reason": self.reason}


@dataclass(frozen=True)
class ConfigLintResult:
    valid: bool
    errors: Tuple[ConfigIssue, ...]
    warnings: Tuple[str, ...] = ()

    def to_dict(self) -> Dict[str, object]:
        return {
            "valid": self.valid,
            "errors": [issue.to_dict() for issue in self.errors],
            "warnings": list(self.warnings),
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":"))


class _DuplicateKeyError(ValueError):
    pass


def neutralize_terminal_text(value: object, *, max_length: int = 256) -> str:
    """Remove terminal control, escape and formatting codepoints from text."""
    try:
        text = str(value)
    except Exception:
        text = "[unprintable error]"
    output = []
    for char in text:
        category = unicodedata.category(char)
        if category in ("Cc", "Cf", "Cs"):
            output.append("?")
        else:
            output.append(char)
        if len(output) >= max_length:
            break
    return "".join(output)


def read_config_file_bytes(path: object) -> bytes:
    """Read a regular config file without following symlinks, with a 1 MiB cap."""
    if not isinstance(path, str) or len(path) == 0 or len(path) > 1024 or "\x00" in path:
        invalid_input("config path must be a non-empty bounded string")
    try:
        path_info = os.lstat(path)
    except OSError:
        fail(ERR_INVALID_INPUT, "config file cannot be opened as a regular file")
    if not stat.S_ISREG(path_info.st_mode):
        fail(ERR_INVALID_INPUT, "config path must name a regular file")
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_NONBLOCK"):
        flags |= os.O_NONBLOCK
    try:
        fd = os.open(path, flags)
    except OSError:
        fail(ERR_INVALID_INPUT, "config file cannot be opened as a regular file")
    try:
        try:
            info = os.fstat(fd)
        except OSError:
            fail(ERR_INVALID_INPUT, "config file cannot be inspected")
        if not stat.S_ISREG(info.st_mode):
            fail(ERR_INVALID_INPUT, "config path must name a regular file")
        if info.st_size > CONFIG_MAX_BYTES:
            fail(ERR_LIMIT_EXCEEDED, "config file exceeds the 1 MiB size bound", limit=CONFIG_MAX_BYTES, actual=info.st_size)
        chunks = []
        remaining = info.st_size
        while remaining > 0:
            try:
                chunk = os.read(fd, min(65536, remaining))
            except BlockingIOError:
                continue
            except OSError:
                fail(ERR_INVALID_INPUT, "config file cannot be read")
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
            if sum(len(part) for part in chunks) > CONFIG_MAX_BYTES:
                fail(ERR_LIMIT_EXCEEDED, "config file exceeds the 1 MiB size bound", limit=CONFIG_MAX_BYTES)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _reject_duplicate_keys(pairs):
    output = {}
    for key, value in pairs:
        if key in output:
            raise _DuplicateKeyError(key)
        output[key] = value
    return output


def _parse_config_json(text: str):
    try:
        return json.loads(text, object_pairs_hook=_reject_duplicate_keys), None
    except _DuplicateKeyError:
        return None, ConfigIssue("$", "duplicate-key", "config contains a duplicate object key")
    except json.JSONDecodeError:
        return None, ConfigIssue("$", "invalid-json", "config is not valid JSON")
    except RecursionError:
        return None, ConfigIssue("$", "invalid-json", "config nesting exceeds the parser bound")


def lint_config_text(text: object) -> ConfigLintResult:
    if not isinstance(text, str):
        return ConfigLintResult(False, (ConfigIssue("$", "invalid-type", "config must be UTF-8 JSON text"),))
    data, parse_issue = _parse_config_json(text)
    if parse_issue is not None:
        return ConfigLintResult(False, (parse_issue,))
    if not isinstance(data, dict):
        return ConfigLintResult(False, (ConfigIssue("$", "invalid-type", "config root must be a JSON object"),))

    errors = []
    warnings = []

    def add(field: str, code: str, reason: str) -> None:
        errors.append(ConfigIssue(field, code, reason))

    # Unknown key names are never echoed: a wrong file could use secrets as keys.
    if set(data) - CONFIG_KEYS:
        add("$", "unknown-key", "config contains an unknown key")

    prefix = data.get("prefix")
    prefix_valid = False
    vendor_warning = False
    if prefix is None:
        add("prefix", "required", "prefix is required")
    else:
        prefix_result = validate_prefix(prefix, allow_vendor_like_prefix=True)
        if not prefix_result.valid:
            add("prefix", prefix_result.code, prefix_result.reason)
        else:
            prefix_valid = True
            vendor_warning = prefix_result.vendor_like
            if prefix_result.vendor_like:
                warnings.append("prefix resembles a third-party vendor token prefix")

    byte_count = 32
    if "bytes" in data:
        try:
            byte_count = _normalize_byte_count(data["bytes"])
        except TokenCageError as exc:
            add("bytes", "invalid-value", exc.reason)

    key_id = data.get("key_id", False)
    if not isinstance(key_id, bool):
        add("key_id", "invalid-type", "key_id must be a boolean")
        key_id = False

    allow_vendor = data.get("allow_vendor_like_prefix", False)
    if not isinstance(allow_vendor, bool):
        add("allow_vendor_like_prefix", "invalid-type", "allow_vendor_like_prefix must be a boolean")
        allow_vendor = False
    if vendor_warning and not allow_vendor:
        add("prefix", "vendor-prefix", "vendor-like prefixes require an explicit allow_vendor_like_prefix opt in")

    max_token_length = data.get("max_token_length", 256)
    max_length_valid = True
    if (
        isinstance(max_token_length, bool)
        or not isinstance(max_token_length, int)
        or max_token_length < CHECKSUM_LENGTH + MIN_SECRET_CHARS + 3
        or max_token_length > MAX_TOKEN_LENGTH_LIMIT
    ):
        add("max_token_length", "invalid-value", "max_token_length is outside the supported range")
        max_length_valid = False
    if prefix_valid and max_length_valid and isinstance(prefix, str):
        generated_length = len(prefix) + 1 + (KEY_ID_LENGTH + 1 if key_id else 0) + secret_length_for_bytes(byte_count) + CHECKSUM_LENGTH
        if generated_length > max_token_length:
            add("max_token_length", "invalid-value", "max_token_length is smaller than the configured token shape")

    has_pepper = "pepper" in data and data["pepper"] is not None
    has_peppers = "peppers" in data and data["peppers"] is not None
    if has_pepper and has_peppers:
        add("peppers", "conflict", "use either pepper or peppers, not both")
    configured_versions = []
    if has_pepper:
        pepper_result = validate_pepper(data["pepper"])
        if not pepper_result.valid:
            add("pepper", pepper_result.code, pepper_result.reason)
        version_value = data.get("version")
        current_value = data.get("current_version")
        version_label = None
        current_label = None
        if version_value is not None:
            try:
                version_label = validate_version(version_value)
            except TokenCageError as exc:
                add("version", "invalid-value", exc.reason)
        if current_value is not None:
            try:
                current_label = validate_version(current_value)
            except TokenCageError as exc:
                add("current_version", "invalid-value", exc.reason)
        if version_label is not None and current_label is not None and version_label != current_label:
            add("current_version", "conflict", "version and current_version must match when one pepper is configured")
        configured_versions.append(version_label or current_label or "v1")
    elif has_peppers:
        peppers = data["peppers"]
        if not isinstance(peppers, dict) or len(peppers) == 0 or len(peppers) > MAX_PEPPER_VERSIONS:
            add("peppers", "invalid-value", "peppers must be a non-empty bounded object")
        else:
            for version_label in sorted(peppers):
                try:
                    configured_versions.append(validate_version(version_label))
                except TokenCageError as exc:
                    add("peppers", "invalid-value", exc.reason)
                    continue
                pepper_result = validate_pepper(peppers[version_label])
                if not pepper_result.valid:
                    add("peppers", pepper_result.code, pepper_result.reason)
    elif "version" in data or "current_version" in data:
        add("peppers", "required", "a pepper or peppers object is required when versions are configured")

    if len(set(configured_versions)) != len(configured_versions):
        add("peppers", "duplicate-version", "pepper versions must be unique")
    if has_peppers:
        current = data.get("current_version")
        if current is None:
            if len(configured_versions) > 1:
                add("current_version", "required", "current_version is required when multiple peppers are configured")
        else:
            try:
                current_validated = validate_version(current)
                if configured_versions and current_validated not in configured_versions:
                    add("current_version", "invalid-value", "current_version must exist in peppers")
            except TokenCageError as exc:
                add("current_version", "invalid-value", exc.reason)
    elif "current_version" in data and not has_pepper:
        add("current_version", "invalid-value", "current_version requires pepper configuration")

    return ConfigLintResult(not errors, tuple(errors), tuple(warnings))


def lint_config_bytes(data: bytes) -> ConfigLintResult:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return ConfigLintResult(False, (ConfigIssue("$", "invalid-encoding", "config is not valid UTF-8"),))
    return lint_config_text(text)
