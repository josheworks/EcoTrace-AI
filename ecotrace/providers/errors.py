"""Unified provider error classification."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from enum import Enum
from typing import Dict, Optional

from ecotrace.utils.sanitization import RedactionConfig, sanitize_error_message


class ProviderErrorCategory(str, Enum):
    """Canonical provider error categories across all adapters."""

    RATE_LIMIT = "rate_limit"
    TIMEOUT = "timeout"
    AUTH = "auth"
    BAD_REQUEST = "bad_request"
    NOT_FOUND = "not_found"
    SERVER_ERROR = "server_error"
    CONNECTION_ERROR = "connection_error"
    CANCELLED = "cancelled"
    UNKNOWN = "unknown"


@dataclass
class ProviderErrorInfo:
    """Structured error classification returned by provider adapters."""

    category: str
    retryable: bool
    status_code: Optional[int] = None
    provider_code: Optional[str] = None
    sanitized_message: str = ""

    def to_dict(self) -> Dict[str, object]:
        return {
            "category": self.category,
            "retryable": self.retryable,
            "status_code": self.status_code,
            "provider_code": self.provider_code,
            "sanitized_message": self.sanitized_message,
        }


def _extract_status_code(error: BaseException) -> Optional[int]:
    for attr in ("status_code", "http_status", "status"):
        val = getattr(error, attr, None)
        if isinstance(val, int) and 100 <= val <= 599:
            return val
    resp = getattr(error, "response", None)
    if resp is not None:
        val = getattr(resp, "status_code", None)
        if isinstance(val, int) and 100 <= val <= 599:
            return val
    return None


def classify_provider_error(
    error: BaseException,
    redaction_config: Optional[RedactionConfig] = None,
) -> ProviderErrorInfo:
    """Classify an arbitrary provider exception into canonical category + retryability."""
    msg = sanitize_error_message(error, config=redaction_config)
    msg_lower = msg.lower()
    exc_name = type(error).__name__.lower()
    status_code = _extract_status_code(error)
    raw_code = getattr(error, "code", None)
    provider_code = str(raw_code) if raw_code is not None else None

    if isinstance(error, (asyncio.CancelledError, KeyboardInterrupt)) or "cancel" in exc_name:
        return ProviderErrorInfo(
            category=ProviderErrorCategory.CANCELLED.value,
            retryable=False,
            status_code=status_code,
            provider_code=provider_code,
            sanitized_message=msg,
        )

    if (
        isinstance(error, TimeoutError)
        or status_code in (408, 504)
        or "timeout" in exc_name
        or "timed out" in msg_lower
        or "deadline_exceeded" in msg_lower
    ):
        return ProviderErrorInfo(
            category=ProviderErrorCategory.TIMEOUT.value,
            retryable=True,
            status_code=status_code,
            provider_code=provider_code,
            sanitized_message=msg,
        )

    if (
        status_code == 429
        or "ratelimit" in exc_name
        or "rate_limit" in msg_lower
        or "rate limit" in msg_lower
        or "resource_exhausted" in msg_lower
        or "too many requests" in msg_lower
    ):
        return ProviderErrorInfo(
            category=ProviderErrorCategory.RATE_LIMIT.value,
            retryable=True,
            status_code=status_code,
            provider_code=provider_code,
            sanitized_message=msg,
        )

    if (
        status_code in (401, 403)
        or "auth" in exc_name
        or "permission" in exc_name
        or "unauthenticated" in msg_lower
        or "permission_denied" in msg_lower
        or "invalid api key" in msg_lower
        or "unauthorized" in msg_lower
    ):
        return ProviderErrorInfo(
            category=ProviderErrorCategory.AUTH.value,
            retryable=False,
            status_code=status_code,
            provider_code=provider_code,
            sanitized_message=msg,
        )

    if status_code == 404 or "notfound" in exc_name or "not found" in msg_lower:
        return ProviderErrorInfo(
            category=ProviderErrorCategory.NOT_FOUND.value,
            retryable=False,
            status_code=status_code,
            provider_code=provider_code,
            sanitized_message=msg,
        )

    if (
        status_code in (400, 422)
        or "badrequest" in exc_name
        or "invalid_argument" in msg_lower
        or "invalid request" in msg_lower
    ):
        return ProviderErrorInfo(
            category=ProviderErrorCategory.BAD_REQUEST.value,
            retryable=False,
            status_code=status_code,
            provider_code=provider_code,
            sanitized_message=msg,
        )

    if status_code is not None and 500 <= status_code <= 599:
        return ProviderErrorInfo(
            category=ProviderErrorCategory.SERVER_ERROR.value,
            retryable=True,
            status_code=status_code,
            provider_code=provider_code,
            sanitized_message=msg,
        )

    if (
        isinstance(error, (ConnectionError, OSError))
        or "connection" in exc_name
        or "network" in msg_lower
    ):
        return ProviderErrorInfo(
            category=ProviderErrorCategory.CONNECTION_ERROR.value,
            retryable=True,
            status_code=status_code,
            provider_code=provider_code,
            sanitized_message=msg,
        )

    return ProviderErrorInfo(
        category=ProviderErrorCategory.UNKNOWN.value,
        retryable=False,
        status_code=status_code,
        provider_code=provider_code,
        sanitized_message=msg,
    )
