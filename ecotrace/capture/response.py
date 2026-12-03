"""Response capture module."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, Optional

from ecotrace.storage.models import UsageSource
from ecotrace.utils.sanitization import RedactionConfig, redact_secrets, sanitize_content


@dataclass
class ResponseCapture:
    """Captures and normalizes AI response data.

    Separates provider-reported usage from missing/unavailable usage while
    preserving integer token fields for legacy consumers, and sanitizes
    response text and provider metadata by default.
    """

    response: Optional[str] = None
    input_tokens: int = 0
    output_tokens: int = 0
    total_tokens: int = 0
    latency_ms: float = 0.0
    provider_metadata: Dict[str, Any] = field(default_factory=dict)
    usage_available: Optional[bool] = None
    usage_source: Optional[str] = None
    reported_input_tokens: Optional[int] = None
    reported_output_tokens: Optional[int] = None
    reported_total_tokens: Optional[int] = None
    model: Optional[str] = None
    finish_reason: Optional[str] = None
    is_streaming: bool = False
    ttft_ms: Optional[float] = None
    redaction_config: Optional[RedactionConfig] = field(default=None, repr=False)
    sanitize_content_enabled: bool = field(default=True, repr=False)

    def __post_init__(self) -> None:
        """Normalize usage availability, reported token counts, and sanitize payloads."""
        has_reported = any(
            val is not None
            for val in (
                self.reported_input_tokens,
                self.reported_output_tokens,
                self.reported_total_tokens,
            )
        )

        if self.usage_available is False:
            self.reported_input_tokens = None
            self.reported_output_tokens = None
            self.reported_total_tokens = None
            if self.usage_source is None:
                self.usage_source = UsageSource.UNAVAILABLE.value
        elif has_reported:
            if self.usage_available is None:
                self.usage_available = True
            if self.reported_total_tokens is None and (
                self.reported_input_tokens is not None
                or self.reported_output_tokens is not None
            ):
                self.reported_total_tokens = (self.reported_input_tokens or 0) + (
                    self.reported_output_tokens or 0
                )
            if self.input_tokens == 0 and self.reported_input_tokens is not None:
                self.input_tokens = self.reported_input_tokens
            if self.output_tokens == 0 and self.reported_output_tokens is not None:
                self.output_tokens = self.reported_output_tokens
            if self.total_tokens == 0 and self.reported_total_tokens is not None:
                self.total_tokens = self.reported_total_tokens
            if self.usage_source is None:
                self.usage_source = UsageSource.PROVIDER_REPORTED.value
        else:
            if self.total_tokens == 0 and (self.input_tokens or self.output_tokens):
                self.total_tokens = self.input_tokens + self.output_tokens
            if self.usage_available is None:
                self.usage_available = bool(
                    self.input_tokens or self.output_tokens or self.total_tokens
                )
            if self.usage_available:
                self.reported_input_tokens = self.input_tokens
                self.reported_output_tokens = self.output_tokens
                self.reported_total_tokens = self.total_tokens
                if self.usage_source is None:
                    self.usage_source = UsageSource.PROVIDER_REPORTED.value
            else:
                self.reported_input_tokens = None
                self.reported_output_tokens = None
                self.reported_total_tokens = None
                if self.usage_source is None:
                    self.usage_source = UsageSource.UNAVAILABLE.value

        if self.sanitize_content_enabled and self.response is not None:
            self.response = sanitize_content(self.response, config=self.redaction_config)

        if self.provider_metadata:
            self.provider_metadata = redact_secrets(
                self.provider_metadata, config=self.redaction_config
            )

    def to_dict(self, include_content: bool = True) -> Dict[str, Any]:
        """Serialize to a plain dictionary."""
        return {
            "response": self.response if include_content else None,
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "total_tokens": self.total_tokens,
            "reported_input_tokens": self.reported_input_tokens,
            "reported_output_tokens": self.reported_output_tokens,
            "reported_total_tokens": self.reported_total_tokens,
            "usage_available": bool(self.usage_available),
            "usage_source": self.usage_source,
            "latency_ms": self.latency_ms,
            "ttft_ms": self.ttft_ms,
            "model": self.model,
            "finish_reason": self.finish_reason,
            "is_streaming": self.is_streaming,
            "provider_metadata": self.provider_metadata,
        }
