"""Core data models for EcoTrace."""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional, Union


def _generate_id() -> str:
    return uuid.uuid4().hex


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class TelemetryStatus(str, Enum):
    """Canonical lifecycle statuses for traces, spans, and provider attempts."""

    RUNNING = "running"
    SUCCESS = "success"
    ERROR = "error"
    TIMEOUT = "timeout"
    CANCELLED = "cancelled"


class UsageSource(str, Enum):
    """Provenance for token usage values."""

    PROVIDER_REPORTED = "provider_reported"
    ESTIMATED = "estimated"
    UNAVAILABLE = "unavailable"


@dataclass
class ProviderAttempt:
    """Telemetry for a single provider/model invocation inside a Span.

    Reported token usage is strictly separated from estimated token usage.
    Missing usage is explicitly marked unavailable rather than fabricated or
    silently converted to zero.
    """

    provider: str
    model: str
    attempt_number: int = 1
    attempt_id: str = field(default_factory=_generate_id)
    trace_id: str = ""
    span_id: str = ""
    started_at: datetime = field(default_factory=_utc_now)
    ended_at: Optional[datetime] = None
    latency_ms: Optional[float] = None
    ttft_ms: Optional[float] = None
    status: str = TelemetryStatus.RUNNING.value
    error_type: Optional[str] = None
    error_message: Optional[str] = None
    is_retry: bool = False
    is_fallback: bool = False
    is_streaming: bool = False
    reported_input_tokens: Optional[int] = None
    reported_output_tokens: Optional[int] = None
    reported_total_tokens: Optional[int] = None
    usage_available: bool = False
    usage_source: str = UsageSource.UNAVAILABLE.value
    estimated_input_tokens: Optional[int] = None
    estimated_output_tokens: Optional[int] = None
    estimated_total_tokens: Optional[int] = None
    estimated_cost_usd: Optional[float] = None
    request_hash: Optional[str] = None
    prompt: Optional[Union[str, List[Dict[str, Any]]]] = None
    response: Optional[str] = None
    content_captured: bool = False
    metadata: Dict[str, Any] = field(default_factory=dict)

    @property
    def succeeded(self) -> bool:
        return self.status == TelemetryStatus.SUCCESS.value

    @property
    def failed(self) -> bool:
        return self.status in (
            TelemetryStatus.ERROR.value,
            TelemetryStatus.TIMEOUT.value,
            TelemetryStatus.CANCELLED.value,
        )

    @property
    def input_tokens(self) -> Optional[int]:
        """Provider-reported input tokens, or None if unavailable."""
        return self.reported_input_tokens

    @property
    def output_tokens(self) -> Optional[int]:
        """Provider-reported output tokens, or None if unavailable."""
        return self.reported_output_tokens

    @property
    def total_tokens(self) -> Optional[int]:
        """Provider-reported total tokens, or None if unavailable."""
        return self.reported_total_tokens

    def to_dict(self) -> Dict[str, Any]:
        """Serialize attempt to a plain dictionary."""
        return {
            "attempt_id": self.attempt_id,
            "trace_id": self.trace_id,
            "span_id": self.span_id,
            "provider": self.provider,
            "model": self.model,
            "attempt_number": self.attempt_number,
            "started_at": self.started_at.isoformat() if self.started_at else None,
            "ended_at": self.ended_at.isoformat() if self.ended_at else None,
            "latency_ms": self.latency_ms,
            "ttft_ms": self.ttft_ms,
            "status": self.status,
            "error_type": self.error_type,
            "error_message": self.error_message,
            "is_retry": self.is_retry,
            "is_fallback": self.is_fallback,
            "is_streaming": self.is_streaming,
            "reported_input_tokens": self.reported_input_tokens,
            "reported_output_tokens": self.reported_output_tokens,
            "reported_total_tokens": self.reported_total_tokens,
            "usage_available": self.usage_available,
            "usage_source": self.usage_source,
            "estimated_input_tokens": self.estimated_input_tokens,
            "estimated_output_tokens": self.estimated_output_tokens,
            "estimated_total_tokens": self.estimated_total_tokens,
            "estimated_cost_usd": self.estimated_cost_usd,
            "request_hash": self.request_hash,
            "prompt": self.prompt,
            "response": self.response,
            "content_captured": self.content_captured,
            "metadata": self.metadata,
        }


@dataclass
class Span:
    """Execution span within a Trace (e.g. LLM generation, tool call, fallback)."""

    name: str
    trace_id: str = ""
    span_id: str = field(default_factory=_generate_id)
    parent_span_id: Optional[str] = None
    kind: str = "custom"
    started_at: datetime = field(default_factory=_utc_now)
    ended_at: Optional[datetime] = None
    duration_ms: Optional[float] = None
    status: str = TelemetryStatus.RUNNING.value
    error_type: Optional[str] = None
    error_message: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)
    attempts: List[ProviderAttempt] = field(default_factory=list)

    @property
    def attempt_count(self) -> int:
        return len(self.attempts)

    @property
    def failed_attempt_count(self) -> int:
        return sum(1 for a in self.attempts if a.failed)

    @property
    def successful_attempt_count(self) -> int:
        return sum(1 for a in self.attempts if a.succeeded)

    @property
    def final_attempt(self) -> Optional[ProviderAttempt]:
        return self.attempts[-1] if self.attempts else None

    def to_dict(self) -> Dict[str, Any]:
        """Serialize span and its provider attempts to a plain dictionary."""
        return {
            "span_id": self.span_id,
            "trace_id": self.trace_id,
            "parent_span_id": self.parent_span_id,
            "name": self.name,
            "kind": self.kind,
            "started_at": self.started_at.isoformat() if self.started_at else None,
            "ended_at": self.ended_at.isoformat() if self.ended_at else None,
            "duration_ms": self.duration_ms,
            "status": self.status,
            "error_type": self.error_type,
            "error_message": self.error_message,
            "metadata": self.metadata,
            "attempts": [a.to_dict() for a in self.attempts],
        }


@dataclass
class Trace:
    """Top-level logical AI operation trace containing Spans and ProviderAttempts."""

    name: str = "ai_request"
    trace_id: str = field(default_factory=_generate_id)
    session_id: Optional[str] = None
    project: Optional[str] = None
    started_at: datetime = field(default_factory=_utc_now)
    ended_at: Optional[datetime] = None
    duration_ms: Optional[float] = None
    status: str = TelemetryStatus.RUNNING.value
    error_type: Optional[str] = None
    error_message: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)
    spans: List[Span] = field(default_factory=list)
    request_event_ids: List[str] = field(default_factory=list)

    @property
    def all_attempts(self) -> List[ProviderAttempt]:
        """Return all provider attempts across spans ordered by start/attempt number."""
        attempts: List[ProviderAttempt] = []
        for span in self.spans:
            attempts.extend(span.attempts)
        attempts.sort(key=lambda a: (a.started_at, a.attempt_number))
        return attempts

    @property
    def total_attempts(self) -> int:
        return len(self.all_attempts)

    @property
    def failed_attempts(self) -> int:
        return sum(1 for a in self.all_attempts if a.failed)

    @property
    def successful_attempts(self) -> int:
        return sum(1 for a in self.all_attempts if a.succeeded)

    @property
    def final_attempt(self) -> Optional[ProviderAttempt]:
        attempts = self.all_attempts
        if not attempts:
            return None
        for attempt in reversed(attempts):
            if attempt.succeeded:
                return attempt
        return attempts[-1]

    @property
    def final_provider(self) -> Optional[str]:
        attempt = self.final_attempt
        return attempt.provider if attempt else None

    @property
    def final_model(self) -> Optional[str]:
        attempt = self.final_attempt
        return attempt.model if attempt else None

    @property
    def outcome(self) -> str:
        return self.status

    @property
    def provider_latencies(self) -> List[Dict[str, Any]]:
        """Return per-attempt latency records without fabricating missing latencies."""
        return [
            {
                "attempt_id": a.attempt_id,
                "attempt_number": a.attempt_number,
                "provider": a.provider,
                "model": a.model,
                "status": a.status,
                "latency_ms": a.latency_ms,
                "ttft_ms": a.ttft_ms,
            }
            for a in self.all_attempts
        ]

    @property
    def usage_summary(self) -> Dict[str, Any]:
        """Aggregate reported token usage across attempts without inventing missing data."""
        attempts = self.all_attempts
        with_usage = [a for a in attempts if a.usage_available]
        if not with_usage:
            return {
                "usage_available": False,
                "usage_source": UsageSource.UNAVAILABLE.value,
                "reported_input_tokens": None,
                "reported_output_tokens": None,
                "reported_total_tokens": None,
                "attempts_with_usage": 0,
                "attempts_without_usage": len(attempts),
            }

        in_vals = [a.reported_input_tokens for a in with_usage if a.reported_input_tokens is not None]
        out_vals = [a.reported_output_tokens for a in with_usage if a.reported_output_tokens is not None]
        tot_vals = [a.reported_total_tokens for a in with_usage if a.reported_total_tokens is not None]

        rep_in = sum(in_vals) if in_vals else None
        rep_out = sum(out_vals) if out_vals else None
        if tot_vals:
            rep_tot: Optional[int] = sum(tot_vals)
        elif rep_in is not None or rep_out is not None:
            rep_tot = (rep_in or 0) + (rep_out or 0)
        else:
            rep_tot = None

        return {
            "usage_available": True,
            "usage_source": UsageSource.PROVIDER_REPORTED.value,
            "reported_input_tokens": rep_in,
            "reported_output_tokens": rep_out,
            "reported_total_tokens": rep_tot,
            "attempts_with_usage": len(with_usage),
            "attempts_without_usage": len(attempts) - len(with_usage),
        }

    def to_dict(self) -> Dict[str, Any]:
        """Serialize trace, spans, and summary metrics to a plain dictionary."""
        return {
            "trace_id": self.trace_id,
            "session_id": self.session_id,
            "project": self.project,
            "name": self.name,
            "started_at": self.started_at.isoformat() if self.started_at else None,
            "ended_at": self.ended_at.isoformat() if self.ended_at else None,
            "duration_ms": self.duration_ms,
            "status": self.status,
            "outcome": self.outcome,
            "error_type": self.error_type,
            "error_message": self.error_message,
            "metadata": self.metadata,
            "total_attempts": self.total_attempts,
            "failed_attempts": self.failed_attempts,
            "successful_attempts": self.successful_attempts,
            "final_provider": self.final_provider,
            "final_model": self.final_model,
            "provider_latencies": self.provider_latencies,
            "usage_summary": self.usage_summary,
            "spans": [s.to_dict() for s in self.spans],
            "request_event_ids": list(self.request_event_ids),
        }


@dataclass
class RequestEvent:
    """Normalized AI request event.

    This is the core data model consumed by all analysis, optimization,
    and impact modules. It is provider-agnostic and optionally linked to
    a Trace/Span/ProviderAttempt.
    """

    provider: str
    model: str
    prompt: Union[str, List[Dict[str, Any]]]
    request_id: str = field(default_factory=_generate_id)
    session_id: Optional[str] = None
    timestamp: datetime = field(default_factory=_utc_now)
    response: Optional[str] = None
    input_tokens: int = 0
    output_tokens: int = 0
    total_tokens: int = 0
    latency_ms: float = 0.0
    request_hash: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)
    trace_id: Optional[str] = None
    span_id: Optional[str] = None
    attempt_id: Optional[str] = None
    project: Optional[str] = None
    status: str = TelemetryStatus.SUCCESS.value
    error_type: Optional[str] = None
    error_message: Optional[str] = None
    usage_available: bool = False
    usage_source: str = UsageSource.UNAVAILABLE.value
    reported_input_tokens: Optional[int] = None
    reported_output_tokens: Optional[int] = None
    reported_total_tokens: Optional[int] = None
    content_captured: bool = True

    def to_dict(self) -> Dict[str, Any]:
        """Serialize the event to a plain dictionary."""
        return {
            "request_id": self.request_id,
            "session_id": self.session_id,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "provider": self.provider,
            "model": self.model,
            "prompt": self.prompt,
            "response": self.response,
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "total_tokens": self.total_tokens,
            "latency_ms": self.latency_ms,
            "request_hash": self.request_hash,
            "metadata": self.metadata,
            "trace_id": self.trace_id,
            "span_id": self.span_id,
            "attempt_id": self.attempt_id,
            "project": self.project,
            "status": self.status,
            "error_type": self.error_type,
            "error_message": self.error_message,
            "usage_available": self.usage_available,
            "usage_source": self.usage_source,
            "reported_input_tokens": self.reported_input_tokens,
            "reported_output_tokens": self.reported_output_tokens,
            "reported_total_tokens": self.reported_total_tokens,
            "content_captured": self.content_captured,
        }


@dataclass
class TrackingResult:
    """Result returned from a tracking operation.

    Wraps a RequestEvent with additional tracking metadata.
    """

    event: RequestEvent
    is_duplicate: bool = False
    duplicate_count: int = 0
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        """Serialize the result."""
        return {
            "event": self.event.to_dict(),
            "is_duplicate": self.is_duplicate,
            "duplicate_count": self.duplicate_count,
            "metadata": self.metadata,
        }
