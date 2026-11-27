"""Scoped, expiring and revocable token records."""
from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Dict, Mapping, Optional, Tuple

from .errors import invalid_options
from .hashing import (
    RESULT_EXPIRED,
    RESULT_HASH_MISMATCH,
    RESULT_INSUFFICIENT_SCOPES,
    RESULT_INVALID_FORMAT,
    RESULT_INVALID_INPUT,
    RESULT_INVALID_RECORD,
    RESULT_NOT_YET_VALID,
    RESULT_OK,
    RESULT_REVOKED,
    TokenVerifier,
    parse_encoded_hash,
    verify_token_hash,
    hash_token,
)
from .tokens import inspect_token, safe_secret_for_verify, validate_key_id, validate_prefix, validate_secret_input

MAX_SCOPES = 64
MAX_SCOPE_LENGTH = 64
MAX_CLOCK_SKEW_SECONDS = 300.0
MAX_TTL_SECONDS = 31536000.0
MAX_EPOCH_SECONDS = 4102444800.0
SCOPE_RE = re.compile(r"^[a-z0-9][a-z0-9:._-]{0,63}$")
ISO_TIME_RE = re.compile(
    r"^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]{1,6}))?(Z|([+-])([0-9]{2}):([0-9]{2}))$"
)
RECORD_TYPE = "tokencage-record"
RECORD_VERSION = 1
RECORD_KEYS = frozenset(
    ("type", "version", "hash", "prefix", "key_id", "scopes", "created_at", "expires_at", "revoked_at", "last_used_at")
)


@dataclass(frozen=True)
class TokenRecord:
    """Frozen storage record for one hashed token."""

    hash: str
    prefix: Optional[str]
    key_id: Optional[str]
    scopes: Tuple[str, ...]
    created_at: str
    expires_at: Optional[str]
    revoked_at: Optional[str]
    last_used_at: Optional[str]
    type: str = RECORD_TYPE
    version: int = RECORD_VERSION

    def to_dict(self) -> Dict[str, object]:
        return {
            "type": self.type,
            "version": self.version,
            "hash": self.hash,
            "prefix": self.prefix,
            "key_id": self.key_id,
            "scopes": list(self.scopes),
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "revoked_at": self.revoked_at,
            "last_used_at": self.last_used_at,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":"))


@dataclass(frozen=True)
class RecordVerifyResult:
    valid: bool
    reason: str
    code: str
    needs_rehash: bool = False
    next_hash: Optional[str] = None
    key_id: Optional[str] = None
    prefix: Optional[str] = None
    record: Optional[TokenRecord] = None

    def to_dict(self) -> Dict[str, object]:
        return {
            "valid": self.valid,
            "reason": self.reason,
            "code": self.code,
            "needs_rehash": self.needs_rehash,
            "next_hash": self.next_hash,
            "key_id": self.key_id,
            "prefix": self.prefix,
            "record": self.record.to_dict() if self.record is not None else None,
        }


@dataclass(frozen=True)
class _NormalizedRecord:
    record: TokenRecord
    created: datetime
    expires: Optional[datetime]
    revoked: Optional[datetime]
    last_used: Optional[datetime]


def parse_iso_time(value: object) -> Optional[datetime]:
    """Parse the strict ISO timestamp shape accepted in stored records."""
    if not isinstance(value, str):
        return None
    match = ISO_TIME_RE.fullmatch(value)
    if match is None:
        return None
    year, month, day, hour, minute, second = (int(match.group(index)) for index in range(1, 7))
    fraction = match.group(7) or ""
    microsecond = int(fraction.ljust(6, "0")) if fraction else 0
    zone = match.group(8)
    try:
        base = datetime(year, month, day, hour, minute, second, microsecond, tzinfo=timezone.utc)
    except ValueError:
        return None
    if zone == "Z":
        result = base
    else:
        offset_hour = int(match.group(10))
        offset_minute = int(match.group(11))
        if offset_hour > 23 or offset_minute > 59:
            return None
        offset = timedelta(hours=offset_hour, minutes=offset_minute)
        if match.group(9) == "-":
            offset = -offset
        result = base - offset
    result = result.astimezone(timezone.utc)
    if result.year < 1970 or result.year > 2100:
        return None
    return result


def iso_from_datetime(value: datetime) -> str:
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        invalid_options("value must be a timezone-aware datetime", "value")
    utc = value.astimezone(timezone.utc)
    return (
        "{:04d}-{:02d}-{:02d}T{:02d}:{:02d}:{:02d}.{:06d}Z".format(
            utc.year, utc.month, utc.day, utc.hour, utc.minute, utc.second, utc.microsecond
        )
    )


def _coerce_time(value: object, field: str) -> datetime:
    if isinstance(value, datetime):
        if value.tzinfo is None or value.utcoffset() is None:
            invalid_options(field + " must be timezone aware", field)
        result = value.astimezone(timezone.utc)
    elif isinstance(value, (int, float)) and not isinstance(value, bool):
        if not math.isfinite(float(value)) or float(value) < 0.0 or float(value) > MAX_EPOCH_SECONDS:
            invalid_options(field + " must be an epoch timestamp in range", field)
        result = datetime.fromtimestamp(float(value), tz=timezone.utc)
    elif isinstance(value, str):
        parsed = parse_iso_time(value)
        if parsed is None:
            invalid_options(field + " must be a strict ISO timestamp", field)
        result = parsed if parsed is not None else datetime.fromtimestamp(0, tz=timezone.utc)
    else:
        invalid_options(field + " must be a datetime, epoch timestamp or ISO time string", field)
        raise AssertionError("unreachable")
    if result.year < 1970 or result.year > 2100:
        invalid_options(field + " is outside the supported year range", field)
    return result


def _coerce_duration_seconds(value: object, field: str, maximum: float, *, allow_zero: bool) -> float:
    if isinstance(value, timedelta):
        seconds = value.total_seconds()
    elif isinstance(value, (int, float)) and not isinstance(value, bool):
        seconds = float(value)
    else:
        invalid_options(field + " must be a duration in seconds", field)
        raise AssertionError("unreachable")
    if not math.isfinite(seconds) or seconds > maximum or seconds < 0.0 or (seconds == 0.0 and not allow_zero):
        invalid_options(field + " is outside the supported duration range", field)
    return seconds


def normalize_scopes(scopes: object, field: str = "scopes") -> Tuple[str, ...]:
    if scopes is None:
        return ()
    if isinstance(scopes, (str, bytes)) or not isinstance(scopes, (list, tuple)) or len(scopes) > MAX_SCOPES:
        invalid_options(field + " must be a list or tuple within the scope count bound", field)
    output = []
    seen = set()
    for scope in scopes:
        if not isinstance(scope, str) or len(scope) > MAX_SCOPE_LENGTH or not SCOPE_RE.fullmatch(scope):
            invalid_options(field + " contains an invalid scope", field)
        if scope not in seen:
            seen.add(scope)
            output.append(scope)
    return tuple(output)


def has_scopes(record_scopes: object, required_scopes: object) -> bool:
    if not isinstance(record_scopes, (list, tuple)) or not isinstance(required_scopes, (list, tuple)):
        return False
    held = set()
    for scope in record_scopes:
        if not isinstance(scope, str):
            return False
        held.add(scope)
    for scope in required_scopes:
        if not isinstance(scope, str) or scope not in held:
            return False
    return True


def create_token_record(
    token: str,
    *,
    algorithm: str = "hmac-sha256",
    pepper: object = None,
    version: Optional[str] = None,
    scrypt: object = None,
    scopes: object = None,
    created_at: object = None,
    now: object = None,
    expires_at: object = None,
    ttl: object = None,
    ttl_seconds: object = None,
    prefix: Optional[str] = None,
    key_id: Optional[bool] = None,
    require_format: bool = True,
    allow_vendor_like_prefix: bool = False,
) -> TokenRecord:
    """Create a frozen, storage-ready record for a presented token or code."""
    secret = validate_secret_input(token, "token")
    if not isinstance(require_format, bool):
        invalid_options("require_format must be a boolean", "require_format")
    current_time = _coerce_time(now, "now") if now is not None else datetime.now(timezone.utc)
    created_time = _coerce_time(created_at, "created_at") if created_at is not None else current_time
    if created_time > current_time:
        invalid_options("created_at cannot be in the future", "created_at")
    if expires_at is not None and (ttl is not None or ttl_seconds is not None):
        invalid_options("use either expires_at or a TTL, not both", "expires_at")
    if ttl is not None and ttl_seconds is not None:
        invalid_options("use either ttl or ttl_seconds, not both", "ttl")
    expires_time = None
    if expires_at is not None:
        expires_time = _coerce_time(expires_at, "expires_at")
    elif ttl is not None or ttl_seconds is not None:
        ttl_value = ttl if ttl is not None else ttl_seconds
        ttl_length = _coerce_duration_seconds(ttl_value, "ttl", MAX_TTL_SECONDS, allow_zero=False)
        expires_time = created_time + timedelta(seconds=ttl_length)
    if expires_time is not None and expires_time <= created_time:
        invalid_options("expires_at must be after created_at", "expires_at")

    inspection = inspect_token(
        secret, prefix=prefix, key_id=key_id, allow_vendor_like_prefix=allow_vendor_like_prefix
    )
    if require_format and not inspection.valid:
        from .errors import ERR_INVALID_TOKEN, fail

        fail(ERR_INVALID_TOKEN, "token does not satisfy tokencage format requirements")
    encoded = hash_token(secret, algorithm=algorithm, pepper=pepper, version=version, scrypt=scrypt)
    return TokenRecord(
        hash=encoded,
        prefix=inspection.prefix if inspection.valid else None,
        key_id=inspection.key_id if inspection.valid else None,
        scopes=normalize_scopes(scopes),
        created_at=iso_from_datetime(created_time),
        expires_at=iso_from_datetime(expires_time) if expires_time is not None else None,
        revoked_at=None,
        last_used_at=None,
    )


def _normalize_stored_record(record: object) -> Tuple[bool, str, Optional[_NormalizedRecord]]:
    if isinstance(record, TokenRecord):
        data = record.to_dict()
    elif isinstance(record, Mapping):
        data = dict(record)
    else:
        return False, "record must be a TokenRecord or mapping", None
    if set(data) != RECORD_KEYS:
        return False, "record fields do not exactly match the schema", None
    if data["type"] != RECORD_TYPE or type(data["version"]) is not int or data["version"] != RECORD_VERSION:
        return False, "record type or schema version is unsupported", None
    if parse_encoded_hash(data["hash"]) is None:
        return False, "record hash is malformed", None
    prefix = data["prefix"]
    key_id = data["key_id"]
    if prefix is not None and (not isinstance(prefix, str) or not validate_prefix(prefix, allow_vendor_like_prefix=True).valid):
        return False, "record prefix is invalid", None
    if key_id is not None and not validate_key_id(key_id).valid:
        return False, "record key id is invalid", None
    if key_id is not None and prefix is None:
        return False, "record key id cannot exist without a prefix", None
    try:
        scopes = normalize_scopes(data["scopes"], "record.scopes")
    except (TypeError, ValueError):
        return False, "record scopes are invalid", None
    created = parse_iso_time(data["created_at"])
    if created is None:
        return False, "record created_at is invalid", None
    expires = None
    if data["expires_at"] is not None:
        expires = parse_iso_time(data["expires_at"])
        if expires is None:
            return False, "record expires_at is invalid", None
        if expires <= created:
            return False, "record expiry is not after creation", None
    revoked = None
    if data["revoked_at"] is not None:
        revoked = parse_iso_time(data["revoked_at"])
        if revoked is None:
            return False, "record revoked_at is invalid", None
        if revoked < created:
            return False, "record revocation precedes creation", None
    last_used = None
    if data["last_used_at"] is not None:
        last_used = parse_iso_time(data["last_used_at"])
        if last_used is None:
            return False, "record last_used_at is invalid", None
        if last_used < created:
            return False, "record last_used_at precedes creation", None
    normalized = TokenRecord(
        hash=data["hash"],
        prefix=prefix,
        key_id=key_id,
        scopes=scopes,
        created_at=data["created_at"],
        expires_at=data["expires_at"],
        revoked_at=data["revoked_at"],
        last_used_at=data["last_used_at"],
    )
    return True, "ok", _NormalizedRecord(normalized, created, expires, revoked, last_used)


def _record_result(
    valid: bool,
    reason: str,
    code: str,
    *,
    needs_rehash: bool = False,
    next_hash: Optional[str] = None,
    key_id: Optional[str] = None,
    prefix: Optional[str] = None,
    record: Optional[TokenRecord] = None,
) -> RecordVerifyResult:
    return RecordVerifyResult(valid, reason, code, needs_rehash, next_hash, key_id, prefix, record)


def verify_token_record(
    token: object,
    record: object,
    *,
    pepper: object = None,
    version: Optional[str] = None,
    peppers: object = None,
    current_version: Optional[str] = None,
    required_scopes: object = None,
    now: object = None,
    clock_skew: object = 0,
    clock_skew_seconds: object = None,
    prefix: Optional[str] = None,
    key_id: Optional[bool] = None,
    require_format: bool = True,
    allow_vendor_like_prefix: bool = False,
) -> RecordVerifyResult:
    """Verify a token against a stored record and its metadata bindings."""
    if clock_skew_seconds is not None:
        default_clock_skew = clock_skew == 0 or clock_skew == timedelta(0)
        if not default_clock_skew:
            invalid_options("use either clock_skew or clock_skew_seconds, not both", "clock_skew")
    skew_value = clock_skew_seconds if clock_skew_seconds is not None else clock_skew
    skew_seconds = _coerce_duration_seconds(skew_value, "clock_skew", MAX_CLOCK_SKEW_SECONDS, allow_zero=True)
    skew = timedelta(seconds=skew_seconds)
    current_time = _coerce_time(now, "now") if now is not None else datetime.now(timezone.utc)
    required = normalize_scopes(required_scopes, "required_scopes")
    if not isinstance(require_format, bool):
        invalid_options("require_format must be a boolean", "require_format")

    if not safe_secret_for_verify(token):
        return _record_result(False, "token is missing or exceeds the input length bound", RESULT_INVALID_INPUT)
    ok, reason, stored = _normalize_stored_record(record)
    if not ok or stored is None:
        return _record_result(False, reason, RESULT_INVALID_RECORD)
    safe_record = stored.record

    if stored.revoked is not None:
        return _record_result(False, "token record has been revoked", RESULT_REVOKED, record=safe_record)
    if current_time < stored.created - skew:
        return _record_result(False, "token record creation time is beyond the clock skew bound", RESULT_NOT_YET_VALID, record=safe_record)
    if stored.expires is not None and current_time >= stored.expires + skew:
        return _record_result(False, "token record has expired", RESULT_EXPIRED, record=safe_record)
    if stored.last_used is not None and stored.last_used > current_time + skew:
        return _record_result(False, "record last_used_at is beyond the clock skew bound", RESULT_INVALID_RECORD, record=safe_record)
    if not has_scopes(safe_record.scopes, required):
        return _record_result(False, "token record does not carry every required scope", RESULT_INSUFFICIENT_SCOPES, record=safe_record)

    inspection = inspect_token(
        token, prefix=prefix, key_id=key_id, allow_vendor_like_prefix=allow_vendor_like_prefix
    )
    if require_format and not inspection.valid:
        return _record_result(False, "token does not satisfy tokencage format requirements", RESULT_INVALID_FORMAT, record=safe_record)
    if inspection.valid:
        metadata_mismatch = safe_record.prefix != inspection.prefix or safe_record.key_id != inspection.key_id
    else:
        metadata_mismatch = safe_record.prefix is not None or safe_record.key_id is not None
    if metadata_mismatch:
        return _record_result(False, "record metadata does not match the presented token", RESULT_HASH_MISMATCH, record=safe_record)

    parsed_hash = parse_encoded_hash(safe_record.hash)
    if parsed_hash is None:
        return _record_result(False, "record hash is malformed", RESULT_INVALID_RECORD, record=safe_record)
    if parsed_hash.algorithm == "scrypt":
        if not verify_token_hash(token, safe_record.hash):
            return _record_result(False, "token does not match the stored hash", RESULT_HASH_MISMATCH, record=safe_record)
        return _record_result(
            True,
            "ok",
            RESULT_OK,
            key_id=inspection.key_id if inspection.valid else None,
            prefix=inspection.prefix if inspection.valid else None,
            record=safe_record,
        )

    verifier = TokenVerifier(pepper=pepper, version=version, peppers=peppers, current_version=current_version)
    rotation = verifier.verify_and_rotate(token, safe_record.hash)
    if not rotation.valid:
        return _record_result(False, rotation.reason, rotation.code, record=safe_record)
    return _record_result(
        True,
        "ok",
        RESULT_OK,
        needs_rehash=rotation.needs_rehash,
        next_hash=rotation.next_hash,
        key_id=inspection.key_id if inspection.valid else rotation.key_id,
        prefix=inspection.prefix if inspection.valid else rotation.prefix,
        record=safe_record,
    )
