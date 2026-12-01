"""Sanitization utilities for redacting sensitive secrets and API keys."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Pattern, Set

# Common API key and credential regex patterns
_DEFAULT_SECRET_PATTERNS: List[Pattern[str]] = [
    re.compile(r"sk-or-v1-[a-zA-Z0-9_-]{16,}"),  # OpenRouter API keys
    re.compile(r"sk-ant-[a-zA-Z0-9_-]{16,}"),  # Anthropic API keys
    re.compile(r"sk-[a-zA-Z0-9_-]{20,}"),  # OpenAI API keys
    re.compile(r"gsk_[a-zA-Z0-9_-]{20,}"),  # Groq API keys
    re.compile(r"AIzaSy[a-zA-Z0-9_-]{20,}"),  # Google/Gemini API keys
    re.compile(r"hf_[a-zA-Z0-9]{16,}"),  # HuggingFace tokens
    re.compile(r"Bearer\s+[a-zA-Z0-9._~+/-]+=*", re.IGNORECASE),  # Bearer tokens
    re.compile(r"(?<=://)[^:@/\s]+:[^@/\s]+(?=@)"),  # URL embedded user:password
]

# Key names/substrings to redact regardless of pattern match
_DEFAULT_SENSITIVE_KEY_SUBSTRINGS: Set[str] = {
    "api_key",
    "apikey",
    "secret",
    "authorization",
    "auth_token",
    "access_token",
    "refresh_token",
    "id_token",
    "session_token",
    "token",
    "bearer",
    "password",
    "passwd",
    "x-api-key",
    "x-goog-api-key",
    "private_key",
    "client_secret",
}

# Numeric usage metric keys that contain "token" as a noun, never a credential
_PRESERVED_METRIC_KEYS: Set[str] = {
    "input_tokens",
    "output_tokens",
    "total_tokens",
    "prompt_tokens",
    "completion_tokens",
    "cached_tokens",
    "reasoning_tokens",
    "audio_tokens",
    "prompt_token_count",
    "candidates_token_count",
    "total_token_count",
    "cached_content_token_count",
    "thoughts_token_count",
    "reported_input_tokens",
    "reported_output_tokens",
    "reported_total_tokens",
    "estimated_input_tokens",
    "estimated_output_tokens",
    "estimated_total_tokens",
    "tokens_avoided",
    "wasted_tokens",
    "max_tokens",
    "token_count",
    "native_tokens_prompt",
    "native_tokens_completion",
    "native_tokens_reasoning",
    "native_tokens_cached",
}


@dataclass
class RedactionConfig:
    """Configurable redaction rules for metadata, payloads, and error strings."""

    sensitive_keys: Set[str] = field(
        default_factory=lambda: set(_DEFAULT_SENSITIVE_KEY_SUBSTRINGS)
    )
    preserved_keys: Set[str] = field(
        default_factory=lambda: set(_PRESERVED_METRIC_KEYS)
    )
    patterns: List[Pattern[str]] = field(
        default_factory=lambda: list(_DEFAULT_SECRET_PATTERNS)
    )
    replacement: str = "[REDACTED]"
    custom_redactor: Optional[Callable[[Any], Any]] = None

    def add_sensitive_key(self, key: str) -> None:
        """Add an additional key substring to redact."""
        self.sensitive_keys.add(key.lower().strip())

    def add_pattern(self, pattern: str | Pattern[str]) -> None:
        """Add an additional regex pattern to redact."""
        if isinstance(pattern, str):
            self.patterns.append(re.compile(pattern))
        else:
            self.patterns.append(pattern)


class Redactor:
    """Applies configurable redaction to strings, dicts, lists, and error messages."""

    def __init__(self, config: Optional[RedactionConfig] = None) -> None:
        self._config = config or RedactionConfig()

    @property
    def config(self) -> RedactionConfig:
        return self._config

    def _is_sensitive_key(self, key: Any) -> bool:
        key_lower = str(key).lower().strip()
        if key_lower in self._config.preserved_keys:
            return False
        if (
            key_lower.endswith("_tokens")
            or key_lower.endswith("_token_count")
            or key_lower.startswith("native_tokens_")
        ):
            return False
        return any(sens in key_lower for sens in self._config.sensitive_keys)

    def redact(self, data: Any) -> Any:
        """Recursively redact secrets and sensitive keys from data structures."""
        if isinstance(data, str):
            sanitized = data
            for pattern in self._config.patterns:
                sanitized = pattern.sub(self._config.replacement, sanitized)
            if self._config.custom_redactor is not None:
                sanitized = self._config.custom_redactor(sanitized)
            return sanitized

        if isinstance(data, dict):
            result: Dict[str, Any] = {}
            for key, value in data.items():
                if self._is_sensitive_key(key):
                    result[key] = self._config.replacement
                else:
                    result[key] = self.redact(value)
            return result

        if isinstance(data, list):
            return [self.redact(item) for item in data]

        if isinstance(data, tuple):
            return tuple(self.redact(item) for item in data)

        if self._config.custom_redactor is not None:
            return self._config.custom_redactor(data)

        return data

    def redact_error(self, error: BaseException | str) -> str:
        """Sanitize an exception or error string so secrets are never exposed."""
        text = str(error) if isinstance(error, BaseException) else str(error)
        return str(self.redact(text))


_DEFAULT_REDACTOR = Redactor()


def redact_secrets(
    data: Any, config: Optional[RedactionConfig] = None
) -> Any:
    """Recursively redact secrets and API keys from data structures.

    Args:
        data: Dict, list, string, or primitive to sanitize.
        config: Optional RedactionConfig overriding default rules.

    Returns:
        A sanitized copy of the data.
    """
    if config is None:
        return _DEFAULT_REDACTOR.redact(data)
    return Redactor(config).redact(data)


def sanitize_error_message(
    error: BaseException | str, config: Optional[RedactionConfig] = None
) -> str:
    """Return a sanitized error message safe for storage and logging."""
    if config is None:
        return _DEFAULT_REDACTOR.redact_error(error)
    return Redactor(config).redact_error(error)
