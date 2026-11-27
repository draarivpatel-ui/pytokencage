"""Shared exception types and stable error codes."""
from __future__ import annotations

import json
from typing import Any, Dict, Optional


ERR_INVALID_INPUT = "ERR_TOKENCAGE_INVALID_INPUT"
ERR_INVALID_OPTIONS = "ERR_TOKENCAGE_INVALID_OPTIONS"
ERR_INVALID_PREFIX = "ERR_TOKENCAGE_INVALID_PREFIX"
ERR_VENDOR_PREFIX = "ERR_TOKENCAGE_VENDOR_PREFIX"
ERR_INVALID_KEY_ID = "ERR_TOKENCAGE_INVALID_KEY_ID"
ERR_WEAK_ENTROPY = "ERR_TOKENCAGE_WEAK_ENTROPY"
ERR_WEAK_PEPPER = "ERR_TOKENCAGE_WEAK_PEPPER"
ERR_INVALID_TOKEN = "ERR_TOKENCAGE_INVALID_TOKEN"
ERR_INVALID_HASH = "ERR_TOKENCAGE_INVALID_HASH"
ERR_INVALID_RECORD = "ERR_TOKENCAGE_INVALID_RECORD"
ERR_LIMIT_EXCEEDED = "ERR_TOKENCAGE_LIMIT_EXCEEDED"
ERR_CONFIGURATION = "ERR_TOKENCAGE_CONFIGURATION"

ERROR_CODES = frozenset(
    (
        ERR_INVALID_INPUT,
        ERR_INVALID_OPTIONS,
        ERR_INVALID_PREFIX,
        ERR_VENDOR_PREFIX,
        ERR_INVALID_KEY_ID,
        ERR_WEAK_ENTROPY,
        ERR_WEAK_PEPPER,
        ERR_INVALID_TOKEN,
        ERR_INVALID_HASH,
        ERR_INVALID_RECORD,
        ERR_LIMIT_EXCEEDED,
        ERR_CONFIGURATION,
    )
)


class TokenCageError(ValueError):
    """A safe, machine-readable pytokencage failure.

    Error messages never include token, password, pepper or key material.
    Optional machine fields carry only bounds and observed sizes.
    """

    def __init__(
        self,
        code: str,
        reason: str,
        *,
        field: Optional[str] = None,
        limit: Optional[int] = None,
        actual: Optional[int] = None,
    ) -> None:
        super().__init__(reason)
        if code not in ERROR_CODES:
            raise ValueError("unknown pytokencage error code")
        self.code = code
        self.reason = reason
        self.field = field
        self.limit = limit
        self.actual = actual

    def to_dict(self) -> Dict[str, Any]:
        output = {
            "name": self.__class__.__name__,
            "code": self.code,
            "reason": self.reason,
            "message": str(self),
        }
        if self.field is not None:
            output["field"] = self.field
        if self.limit is not None:
            output["limit"] = self.limit
        if self.actual is not None:
            output["actual"] = self.actual
        return output

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":"))


def fail(
    code: str,
    reason: str,
    *,
    field: Optional[str] = None,
    limit: Optional[int] = None,
    actual: Optional[int] = None,
) -> None:
    raise TokenCageError(code, reason, field=field, limit=limit, actual=actual)


def invalid_input(reason: str) -> None:
    fail(ERR_INVALID_INPUT, reason)


def invalid_options(reason: str, field: Optional[str] = None) -> None:
    fail(ERR_INVALID_OPTIONS, reason, field=field)
