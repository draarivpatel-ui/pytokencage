"""At-rest token hashing, pepper validation and zero-downtime rotation."""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import math
import re
import secrets
from dataclasses import dataclass
from typing import Any, Dict, Mapping, Optional, Tuple

from ._scrypt import scrypt_pure
from .errors import (
    ERR_CONFIGURATION,
    ERR_WEAK_PEPPER,
    fail,
    invalid_options,
)
from .tokens import inspect_token, safe_secret_for_verify, validate_secret_input

RESULT_OK = "ok"
RESULT_INVALID_INPUT = "invalid-input"
RESULT_INVALID_FORMAT = "invalid-format"
RESULT_INVALID_HASH = "invalid-hash"
RESULT_HASH_MISMATCH = "hash-mismatch"
RESULT_UNKNOWN_KEY_VERSION = "unknown-key-version"
RESULT_UNSUPPORTED_ALGORITHM = "unsupported-algorithm"
RESULT_INVALID_RECORD = "invalid-record"
RESULT_REVOKED = "revoked"
RESULT_EXPIRED = "expired"
RESULT_NOT_YET_VALID = "not-yet-valid"
RESULT_INSUFFICIENT_SCOPES = "insufficient-scopes"

RESULT_CODES = frozenset(
    (
        RESULT_OK,
        RESULT_INVALID_INPUT,
        RESULT_INVALID_FORMAT,
        RESULT_INVALID_HASH,
        RESULT_HASH_MISMATCH,
        RESULT_UNKNOWN_KEY_VERSION,
        RESULT_UNSUPPORTED_ALGORITHM,
        RESULT_INVALID_RECORD,
        RESULT_REVOKED,
        RESULT_EXPIRED,
        RESULT_NOT_YET_VALID,
        RESULT_INSUFFICIENT_SCOPES,
    )
)

HMAC_DIGEST_LENGTH = 32
SCRYPT_SALT_LENGTH = 16
SCRYPT_KEY_LENGTH = 32
MAX_HASH_INPUT_LENGTH = 4096
MAX_ENCODED_HASH_LENGTH = 512
MAX_PEPPER_BYTES = 256
MIN_PEPPER_BYTES = 32
MAX_PEPPER_VERSIONS = 32
SCRYPT_MAX_MEMORY_BYTES = 64 * 1024 * 1024
VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$")
B64URL_RE = re.compile(r"^[A-Za-z0-9\-_]+$")
SCRYPT_PARAM_RE = re.compile(r"^N=([0-9]+),r=([0-9]+),p=([0-9]+)$")
NATIVE_SCRYPT_AVAILABLE = hasattr(hashlib, "scrypt")


@dataclass(frozen=True)
class ScryptParams:
    n: int = 16384
    r: int = 8
    p: int = 1

    def to_dict(self) -> Dict[str, int]:
        return {"n": self.n, "r": self.r, "p": self.p}


@dataclass(frozen=True)
class PepperValidation:
    valid: bool
    code: str
    reason: str
    length_bytes: int = 0
    entropy_bits_per_byte: float = 0.0
    unique_bytes: int = 0
    warnings: Tuple[str, ...] = ()

    def to_dict(self) -> Dict[str, object]:
        return {
            "valid": self.valid,
            "code": self.code,
            "reason": self.reason,
            "length_bytes": self.length_bytes,
            "entropy_bits_per_byte": self.entropy_bits_per_byte,
            "unique_bytes": self.unique_bytes,
            "warnings": list(self.warnings),
        }


@dataclass(frozen=True)
class VerifyResult:
    valid: bool
    needs_rehash: bool
    next_hash: Optional[str]
    version: Optional[str]
    key_id: Optional[str]
    prefix: Optional[str]
    reason: str
    code: str

    def to_dict(self) -> Dict[str, object]:
        return {
            "valid": self.valid,
            "needs_rehash": self.needs_rehash,
            "next_hash": self.next_hash,
            "version": self.version,
            "key_id": self.key_id,
            "prefix": self.prefix,
            "reason": self.reason,
            "code": self.code,
        }


@dataclass(frozen=True)
class _ParsedHash:
    algorithm: str
    version: Optional[str] = None
    digest: bytes = b""
    params: Optional[ScryptParams] = None
    salt: bytes = b""


@dataclass(frozen=True)
class _VerifierConfig:
    current_version: str
    versions: Tuple[str, ...]
    pepper_map: Mapping[str, bytes]
    current_pepper: bytes


def _encode_base64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _decode_base64url(text: object, expected_length: int) -> Optional[bytes]:
    if not isinstance(text, str) or not text or not B64URL_RE.fullmatch(text):
        return None
    padded = text + "=" * ((4 - len(text) % 4) % 4)
    standard = padded.replace("-", "+").replace("_", "/")
    try:
        decoded = base64.b64decode(standard.encode("ascii"), validate=True)
    except (binascii.Error, ValueError):
        return None
    if len(decoded) != expected_length:
        return None
    if _encode_base64url(decoded) != text:
        return None
    return decoded


def pepper_to_bytes(pepper: object) -> Optional[bytes]:
    """Return immutable pepper bytes, copying mutable input exactly once."""
    if isinstance(pepper, str):
        try:
            return pepper.encode("utf-8")
        except UnicodeEncodeError:
            return None
    if isinstance(pepper, bytes):
        return pepper
    if isinstance(pepper, (bytearray, memoryview)):
        return bytes(pepper)
    return None


def _shannon_entropy_bits_per_byte(data: bytes) -> float:
    counts = {}
    for byte in data:
        counts[byte] = counts.get(byte, 0) + 1
    entropy = 0.0
    length = float(len(data))
    for count in counts.values():
        probability = count / length
        entropy -= probability * math.log2(probability)
    return entropy


def _mostly_periodic(data: bytes) -> bool:
    maximum_period = min(16, len(data) // 2)
    for period in range(1, maximum_period + 1):
        same = 0
        total = 0
        for index in range(period, len(data)):
            total += 1
            if data[index] == data[index - period]:
                same += 1
        if total and same / total > 0.95:
            return True
    return False


def _mostly_sequential(data: bytes) -> bool:
    if len(data) < 2:
        return False
    sequential = 0
    for index in range(1, len(data)):
        difference = data[index] - data[index - 1]
        if difference == 1 or difference == -1:
            sequential += 1
    return sequential / (len(data) - 1) > 0.7


def _looks_like_private_key_material(data: bytes) -> bool:
    upper = data.upper()
    return (
        b"-----BEGIN" in upper
        or b"PRIVATE KEY-----" in upper
        or b"OPENSSH PRIVATE KEY" in upper
    )


def _assess_pepper_bytes(data: bytes) -> PepperValidation:
    length_bytes = len(data)
    unique_bytes = len(set(data))
    entropy = _shannon_entropy_bits_per_byte(data) if data else 0.0
    reasons = []
    if length_bytes < MIN_PEPPER_BYTES:
        reasons.append("pepper is shorter than 32 bytes")
    if length_bytes > MAX_PEPPER_BYTES:
        reasons.append("pepper is longer than 256 bytes")
    if unique_bytes < 16:
        reasons.append("pepper does not contain enough distinct byte values")
    if entropy < 3.0:
        reasons.append("pepper byte distribution is too regular")
    if _mostly_periodic(data):
        reasons.append("pepper is mostly repeating")
    if _mostly_sequential(data):
        reasons.append("pepper is mostly sequential")
    if _looks_like_private_key_material(data):
        reasons.append("pepper appears to be private key material")
    return PepperValidation(
        valid=not reasons,
        code="ok" if not reasons else "weak-pepper",
        reason="ok" if not reasons else reasons[0],
        length_bytes=length_bytes,
        entropy_bits_per_byte=round(entropy, 2),
        unique_bytes=unique_bytes,
    )


def validate_pepper(pepper: object) -> PepperValidation:
    data = pepper_to_bytes(pepper)
    if data is None:
        if isinstance(pepper, str):
            return PepperValidation(False, "invalid-encoding", "pepper must be valid UTF-8")
        return PepperValidation(False, "invalid-type", "pepper must be a string or byte-like object")
    return _assess_pepper_bytes(data)


def assert_strong_pepper(pepper: object) -> bytes:
    data = pepper_to_bytes(pepper)
    if data is None or not _assess_pepper_bytes(data).valid:
        fail(ERR_WEAK_PEPPER, "pepper does not meet tokencage strength requirements")
    return data if data is not None else b""


def validate_version(version: object, fallback: Optional[str] = None) -> str:
    if version is None:
        if fallback is not None:
            return fallback
        invalid_options("version is required", "version")
    if not isinstance(version, str) or not VERSION_RE.fullmatch(version):
        invalid_options("version must be a safe version label", "version")
    return version


def validate_scrypt_params(params: object) -> bool:
    if not isinstance(params, ScryptParams):
        return False
    n = params.n
    r = params.r
    p = params.p
    if isinstance(n, bool) or isinstance(r, bool) or isinstance(p, bool):
        return False
    if not isinstance(n, int) or n < 16384 or n > 65536 or (n & (n - 1)) != 0:
        return False
    if not isinstance(r, int) or r < 8 or r > 16:
        return False
    if not isinstance(p, int) or p < 1 or p > 4:
        return False
    return 128 * n * r * p <= SCRYPT_MAX_MEMORY_BYTES


def normalize_scrypt_options(value: object = None) -> ScryptParams:
    if value is None:
        return ScryptParams()
    if isinstance(value, ScryptParams):
        params = value
    elif isinstance(value, Mapping):
        unknown = set(value) - {"n", "N", "r", "p"}
        if unknown:
            invalid_options("scrypt options contain an unknown key", "scrypt")
        if "n" in value and "N" in value:
            invalid_options("scrypt options cannot contain both n and N", "scrypt")
        raw_n = value.get("n", value.get("N", 16384))
        params = ScryptParams(raw_n, value.get("r", 8), value.get("p", 1))
    else:
        invalid_options("scrypt options must be a mapping or ScryptParams", "scrypt")
        raise AssertionError("unreachable")
    if not validate_scrypt_params(params):
        invalid_options("scrypt parameters are below the hardened floor or above the memory ceiling", "scrypt")
    return params


def _scrypt_max_memory(params: ScryptParams) -> int:
    return min(SCRYPT_MAX_MEMORY_BYTES + 1024 * 1024, 128 * params.n * params.r * params.p + 1024 * 1024)


def scrypt_digest(secret: str, salt: bytes, params: ScryptParams) -> bytes:
    password = secret.encode("utf-8")
    if NATIVE_SCRYPT_AVAILABLE:
        try:
            return hashlib.scrypt(  # type: ignore[attr-defined]
                password,
                salt=salt,
                n=params.n,
                r=params.r,
                p=params.p,
                dklen=SCRYPT_KEY_LENGTH,
                maxmem=_scrypt_max_memory(params),
            )
        except (ValueError, MemoryError, OverflowError) as exc:
            fail(ERR_CONFIGURATION, "scrypt key derivation failed")
            raise AssertionError("unreachable") from exc
    return scrypt_pure(password, salt, params.n, params.r, params.p, SCRYPT_KEY_LENGTH)


def _hmac_sha256(secret: str, pepper: bytes) -> bytes:
    return hmac.new(pepper, secret.encode("utf-8"), hashlib.sha256).digest()


def _normalize_hash_arguments(
    algorithm: str,
    pepper: object,
    version: Optional[str],
    scrypt: object,
) -> Tuple[str, Optional[bytes], str, Optional[ScryptParams]]:
    if algorithm not in ("hmac-sha256", "scrypt"):
        invalid_options("algorithm must be hmac-sha256 or scrypt", "algorithm")
    if algorithm == "hmac-sha256":
        if scrypt is not None:
            invalid_options("scrypt options are not valid for hmac-sha256", "scrypt")
        if pepper is None:
            invalid_options("pepper is required for hmac-sha256", "pepper")
        pepper_bytes = assert_strong_pepper(pepper)
        return algorithm, pepper_bytes, validate_version(version, "v1"), None
    if pepper is not None:
        invalid_options("pepper is not used by the scrypt format", "pepper")
    if version is not None:
        invalid_options("version is not used by the scrypt format", "version")
    return algorithm, None, "", normalize_scrypt_options(scrypt)


def hash_token(
    token: str,
    *,
    algorithm: str = "hmac-sha256",
    pepper: object = None,
    version: Optional[str] = None,
    scrypt: object = None,
) -> str:
    """Hash a high-entropy token or a short code for at-rest storage."""
    secret = validate_secret_input(token, "token")
    normalized_algorithm, pepper_bytes, normalized_version, scrypt_params = _normalize_hash_arguments(
        algorithm, pepper, version, scrypt
    )
    if normalized_algorithm == "hmac-sha256":
        digest = _hmac_sha256(secret, pepper_bytes if pepper_bytes is not None else b"")
        return "tc1$hmac-sha256$" + normalized_version + "$" + _encode_base64url(digest)
    params = scrypt_params if scrypt_params is not None else ScryptParams()
    salt = secrets.token_bytes(SCRYPT_SALT_LENGTH)
    derived = scrypt_digest(secret, salt, params)
    parameter_text = "N=" + str(params.n) + ",r=" + str(params.r) + ",p=" + str(params.p)
    return "tc1$scrypt$" + parameter_text + "$" + _encode_base64url(salt) + "$" + _encode_base64url(derived)


def parse_encoded_hash(encoded_hash: object) -> Optional[_ParsedHash]:
    if not isinstance(encoded_hash, str) or not encoded_hash or len(encoded_hash) > MAX_ENCODED_HASH_LENGTH:
        return None
    parts = encoded_hash.split("$")
    if len(parts) < 2 or parts[0] != "tc1":
        return None
    if len(parts) == 4 and parts[1] == "hmac-sha256":
        if not VERSION_RE.fullmatch(parts[2]):
            return None
        digest = _decode_base64url(parts[3], HMAC_DIGEST_LENGTH)
        if digest is None:
            return None
        return _ParsedHash("hmac-sha256", version=parts[2], digest=digest)
    if len(parts) == 5 and parts[1] == "scrypt":
        match = SCRYPT_PARAM_RE.fullmatch(parts[2])
        if match is None:
            return None
        raw_n, raw_r, raw_p = match.groups()
        if raw_n != str(int(raw_n)) or raw_r != str(int(raw_r)) or raw_p != str(int(raw_p)):
            return None
        params = ScryptParams(int(raw_n), int(raw_r), int(raw_p))
        # This bound check intentionally happens before any key derivation. It
        # is the CPU and memory denial-of-service guard for attacker-controlled
        # PHC strings.
        if not validate_scrypt_params(params):
            return None
        salt = _decode_base64url(parts[3], SCRYPT_SALT_LENGTH)
        digest = _decode_base64url(parts[4], SCRYPT_KEY_LENGTH)
        if salt is None or digest is None:
            return None
        return _ParsedHash("scrypt", digest=digest, params=params, salt=salt)
    return None


def _verifier_call_options(config: object = None, keyword_options: Optional[Dict[str, object]] = None) -> Dict[str, object]:
    allowed = {"pepper", "version", "peppers", "current_version"}
    options: Dict[str, object] = {}
    if config is not None:
        if not isinstance(config, Mapping):
            invalid_options("verifier config must be a mapping", "config")
        options.update(dict(config))
    for key, value in (keyword_options or {}).items():
        if value is None:
            continue
        if key in options:
            invalid_options("verifier config contains a duplicate key", key)
        options[key] = value
    unknown = set(options) - allowed
    if unknown:
        unknown_key = next(iter(unknown))
        invalid_options(
            "verifier config contains an unknown key",
            unknown_key if isinstance(unknown_key, str) else None,
        )
    return options


def _normalize_verifier_config(
    *,
    pepper: object = None,
    version: Optional[str] = None,
    peppers: object = None,
    current_version: Optional[str] = None,
) -> _VerifierConfig:
    if pepper is not None and peppers is not None:
        invalid_options("use either pepper or peppers, not both", "peppers")
    entries = []
    if pepper is not None:
        single_version = validate_version(version, current_version if current_version is not None else "v1")
        entries.append((single_version, pepper))
    elif peppers is not None:
        if not isinstance(peppers, Mapping):
            invalid_options("peppers must be a mapping of version labels to peppers", "peppers")
        if len(peppers) == 0 or len(peppers) > MAX_PEPPER_VERSIONS:
            invalid_options("peppers map is empty or too large", "peppers")
        for pepper_version, pepper_value in peppers.items():
            entries.append((validate_version(pepper_version), pepper_value))
    else:
        invalid_options("a pepper or peppers map is required", "peppers")

    pepper_map = {}
    for pepper_version, pepper_value in entries:
        if pepper_version in pepper_map:
            invalid_options("pepper versions must be unique", "peppers")
        pepper_map[pepper_version] = assert_strong_pepper(pepper_value)

    if current_version is None:
        if len(entries) != 1:
            invalid_options("current_version is required when multiple peppers are configured", "current_version")
        normalized_current = entries[0][0]
    else:
        normalized_current = validate_version(current_version)
    if normalized_current not in pepper_map:
        invalid_options("current_version must exist in peppers", "current_version")
    return _VerifierConfig(
        current_version=normalized_current,
        versions=tuple(pepper_map.keys()),
        pepper_map=dict(pepper_map),
        current_pepper=pepper_map[normalized_current],
    )


def _rotation_result(
    valid: bool,
    reason: str,
    code: str,
    *,
    needs_rehash: bool = False,
    next_hash: Optional[str] = None,
    version: Optional[str] = None,
    key_id: Optional[str] = None,
    prefix: Optional[str] = None,
) -> VerifyResult:
    return VerifyResult(valid, needs_rehash, next_hash, version, key_id, prefix, reason, code)


def _verifier_verify_and_rotate(config: _VerifierConfig, token: object, encoded_hash: object) -> VerifyResult:
    if not safe_secret_for_verify(token):
        return _rotation_result(False, "token is missing or exceeds the input length bound", RESULT_INVALID_INPUT)
    parsed = parse_encoded_hash(encoded_hash)
    if parsed is None:
        return _rotation_result(False, "encoded hash is malformed or unsupported", RESULT_INVALID_HASH)
    if parsed.algorithm != "hmac-sha256":
        return _rotation_result(False, "pepper rotation applies only to hmac-sha256 records", RESULT_UNSUPPORTED_ALGORITHM)

    pepper = config.pepper_map.get(parsed.version)
    # Always perform one HMAC, even when the version is unknown. This keeps the
    # unknown-version path from being a trivial no-work timing oracle.
    digest = _hmac_sha256(token, pepper if pepper is not None else config.current_pepper)
    digest_matches = hmac.compare_digest(digest, parsed.digest)
    if pepper is None:
        return _rotation_result(False, "encoded hash uses an unknown key version", RESULT_UNKNOWN_KEY_VERSION, version=parsed.version)
    if not digest_matches:
        return _rotation_result(False, "token does not match the stored hash", RESULT_HASH_MISMATCH, version=parsed.version)

    inspection = inspect_token(token)
    needs_rehash = parsed.version != config.current_version
    next_hash = None
    if needs_rehash:
        upgraded = _hmac_sha256(token, config.current_pepper)
        next_hash = "tc1$hmac-sha256$" + config.current_version + "$" + _encode_base64url(upgraded)
    return _rotation_result(
        True,
        "ok",
        RESULT_OK,
        needs_rehash=needs_rehash,
        next_hash=next_hash,
        version=parsed.version,
        key_id=inspection.key_id if inspection.valid else None,
        prefix=inspection.prefix if inspection.valid else None,
    )


class TokenVerifier:
    """Peppered HMAC verifier with zero-downtime version rotation."""

    __slots__ = ("current_version", "versions", "_pepper_map", "_current_pepper")

    def __init__(
        self,
        config: object = None,
        *,
        pepper: object = None,
        version: Optional[str] = None,
        peppers: object = None,
        current_version: Optional[str] = None,
    ) -> None:
        options = _verifier_call_options(
            config, {"pepper": pepper, "version": version, "peppers": peppers, "current_version": current_version}
        )
        normalized = _normalize_verifier_config(**options)
        object.__setattr__(self, "current_version", normalized.current_version)
        object.__setattr__(self, "versions", normalized.versions)
        object.__setattr__(self, "_pepper_map", dict(normalized.pepper_map))
        object.__setattr__(self, "_current_pepper", normalized.current_pepper)

    @classmethod
    def _from_normalized(cls, normalized: _VerifierConfig) -> "TokenVerifier":
        instance = cls.__new__(cls)
        object.__setattr__(instance, "current_version", normalized.current_version)
        object.__setattr__(instance, "versions", normalized.versions)
        object.__setattr__(instance, "_pepper_map", dict(normalized.pepper_map))
        object.__setattr__(instance, "_current_pepper", normalized.current_pepper)
        return instance

    def __setattr__(self, name: str, value: object) -> None:
        raise AttributeError("TokenVerifier is immutable")

    def __delattr__(self, name: str) -> None:
        raise AttributeError("TokenVerifier is immutable")

    def __repr__(self) -> str:
        return "<TokenVerifier current_version=" + repr(self.current_version) + " versions=" + repr(self.versions) + ">"

    def _config(self) -> _VerifierConfig:
        return _VerifierConfig(self.current_version, self.versions, dict(self._pepper_map), self._current_pepper)

    def has_version(self, version: object) -> bool:
        return isinstance(version, str) and version in self._pepper_map

    def hash(self, token: str) -> str:
        secret = validate_secret_input(token, "token")
        digest = _hmac_sha256(secret, self._current_pepper)
        return "tc1$hmac-sha256$" + self.current_version + "$" + _encode_base64url(digest)

    def verify(self, token: object, encoded_hash: object) -> bool:
        return self.verify_and_rotate(token, encoded_hash).valid

    def verify_and_rotate(self, token: object, encoded_hash: object) -> VerifyResult:
        return _verifier_verify_and_rotate(self._config(), token, encoded_hash)


def create_token_verifier(config: object = None, **kwargs: Any) -> TokenVerifier:
    return TokenVerifier(config, **kwargs)


def verify_and_rotate(token: object, encoded_hash: object, config: object = None, **kwargs: Any) -> VerifyResult:
    return TokenVerifier(config, **kwargs).verify_and_rotate(token, encoded_hash)


def verify_token_hash(
    token: object,
    encoded_hash: object,
    config: object = None,
    *,
    pepper: object = None,
    version: Optional[str] = None,
    peppers: object = None,
    current_version: Optional[str] = None,
) -> bool:
    """Verify an encoded HMAC or scrypt hash without raising for bad input."""
    if not safe_secret_for_verify(token) or not isinstance(encoded_hash, str):
        return False
    parsed = parse_encoded_hash(encoded_hash)
    if parsed is None:
        return False
    if parsed.algorithm == "scrypt":
        params = parsed.params if parsed.params is not None else ScryptParams()
        candidate = scrypt_digest(token, parsed.salt, params)
        return hmac.compare_digest(candidate, parsed.digest)
    options = _verifier_call_options(
        config, {"pepper": pepper, "version": version, "peppers": peppers, "current_version": current_version}
    )
    normalized = _normalize_verifier_config(**options)
    return _verifier_verify_and_rotate(normalized, token, encoded_hash).valid
