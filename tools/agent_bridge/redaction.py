"""Secret and credential redaction utilities for ADOMO Agent Bridge."""

from __future__ import annotations

import re
from typing import Any, Mapping

REDACTED_TOKEN = "[REDACTED]"

# Patterns covering common API keys, tokens, auth headers, private keys, and URLs.
_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    # PEM / private key blocks
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            re.IGNORECASE,
        ),
        "-----BEGIN PRIVATE KEY-----\n[REDACTED]\n-----END PRIVATE KEY-----",
    ),
    # GitHub personal/OAuth/fine-grained tokens
    (
        re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{12,}\b"),
        REDACTED_TOKEN,
    ),
    (
        re.compile(r"\bgithub_pat_[A-Za-z0-9_]{16,}\b"),
        REDACTED_TOKEN,
    ),
    # OpenAI / Anthropic / Groq / Google / ADOMO / EcoTrace API keys
    (
        re.compile(r"\bsk-(?:proj-|ant-[a-z0-9-]+-)?[A-Za-z0-9_-]{16,}\b"),
        REDACTED_TOKEN,
    ),
    (
        re.compile(r"\bgsk_[A-Za-z0-9]{16,}\b"),
        REDACTED_TOKEN,
    ),
    (
        re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b"),
        REDACTED_TOKEN,
    ),
    (
        re.compile(r"\b(?:adomo|ecotrace)_(?:live|test|key|sec)_[A-Za-z0-9_-]{10,}\b", re.IGNORECASE),
        REDACTED_TOKEN,
    ),
    # AWS Access Key IDs
    (
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        REDACTED_TOKEN,
    ),
    # HTTP Authorization headers
    (
        re.compile(r"(?i)(authorization\s*[:=]\s*(?:bearer|basic|token)\s+)[^\s,;\"']+"),
        rf"\1{REDACTED_TOKEN}",
    ),
    (
        re.compile(r"(?i)\b(bearer\s+)[A-Za-z0-9._~+/=-]{12,}"),
        rf"\1{REDACTED_TOKEN}",
    ),
    # Embedded credentials in URLs (scheme://user:pass@host)
    (
        re.compile(r"(https?://)([^:/\s]+):([^@/\s]+)@"),
        rf"\1\2:{REDACTED_TOKEN}@",
    ),
    # Key=value or Key: value environment/secret assignments
    (
        re.compile(
            r"(?im)\b([A-Z0-9_]*(?:API_KEY|SECRET_KEY|ACCESS_TOKEN|AUTH_TOKEN|REFRESH_TOKEN|"
            r"GITHUB_TOKEN|GH_TOKEN|OPENAI_API_KEY|ANTHROPIC_API_KEY|DATABASE_URL|"
            r"PASSWORD|PASSWD|SECRET|CREDENTIAL|PRIVATE_KEY)[A-Z0-9_]*)"
            r"(\s*[:=]\s*)(['\"]?)([^\s'\"\n]+)\3"
        ),
        rf"\1\2\3{REDACTED_TOKEN}\3",
    ),
)

_SENSITIVE_FIELD_NAMES = frozenset(
    {
        "api_key",
        "secret",
        "secret_key",
        "token",
        "access_token",
        "refresh_token",
        "github_token",
        "gh_token",
        "password",
        "passwd",
        "authorization",
        "database_url",
        "private_key",
        "credential",
        "credentials",
    }
)


def redact_text(text: str) -> str:
    """Return a copy of text with credentials, keys, and tokens redacted."""
    if not text:
        return text
    result = text
    for pattern, replacement in _SECRET_PATTERNS:
        result = pattern.sub(replacement, result)
    return result


def redact_value(value: Any, *, key_hint: str | None = None) -> Any:
    """Recursively redact sensitive values inside strings, mappings, and sequences."""
    if key_hint is not None:
        normalized_key = key_hint.strip().lower()
        if normalized_key in _SENSITIVE_FIELD_NAMES or any(
            marker in normalized_key
            for marker in ("secret", "password", "passwd", "token", "api_key", "private_key")
        ):
            return REDACTED_TOKEN

    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, Mapping):
        return {str(k): redact_value(v, key_hint=str(k)) for k, v in value.items()}
    if isinstance(value, list):
        return [redact_value(item) for item in value]
    if isinstance(value, tuple):
        return tuple(redact_value(item) for item in value)
    return value


def redact_mapping(data: Mapping[str, Any]) -> dict[str, Any]:
    """Return a shallow/deep redacted dict copy of a mapping."""
    redacted = redact_value(data)
    return dict(redacted)
