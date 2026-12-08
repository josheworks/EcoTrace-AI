"""Versioned Unified Event Schema for EcoTrace Cloud (SDK & Proxy compatible)."""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional, Union

from ecotrace.storage.models import ProviderAttempt, RequestEvent, Span, TelemetryStatus, Trace
from ecotrace.utils.hashing import compute_prompt_hashes, hash_string

CURRENT_SCHEMA_VERSION = "1.0"
SUPPORTED_SCHEMA_VERSIONS = frozenset({"1.0"})


class IntegrationSource(str, Enum):
    """Telemetry origin source."""

    SDK = "sdk"
    PROXY = "proxy"


def _default_event_id() -> str:
    return f"evt_{uuid.uuid4().hex}"


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


@dataclass
class UnifiedEvent:
    """Versioned canonical LLM observability event shared by SDK and Proxy.

    Missing token or cost measurements remain ``None`` rather than being
    fabricated or coerced to zero. Raw prompt/response text is omitted by
    default (``content_captured=False``) and only retained when explicitly
    permitted and sanitized.
    """

    provider: str
    model: str
    event_id: str = field(default_factory=_default_event_id)
    schema_version: str = CURRENT_SCHEMA_VERSION
    tenant_id: str = ""
    project_id: str = ""
    trace_id: Optional[str] = None
    request_id: Optional[str] = None
    integration_source: str = IntegrationSource.SDK.value
    timestamp: datetime = field(default_factory=_utc_now)
    endpoint: Optional[str] = None
    http_method: Optional[str] = None
    request_status: str = TelemetryStatus.SUCCESS.value
    latency_ms: Optional[float] = None

    input_tokens: Optional[int] = None
    output_tokens: Optional[int] = None
    total_tokens: Optional[int] = None

    input_cost: Optional[float] = None
    output_cost: Optional[float] = None
    total_cost: Optional[float] = None
    currency: str = "USD"

    prompt_hash: Optional[str] = None
    normalized_prompt_hash: Optional[str] = None
    prompt_metadata: Dict[str, Any] = field(default_factory=dict)

    response_status: Optional[int] = None
    error_type: Optional[str] = None
    finish_reason: Optional[str] = None

    environment: Optional[str] = None
    tags: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    content_captured: bool = False
    prompt: Optional[Union[str, List[Dict[str, Any]]]] = None
    response: Optional[str] = None

    @property
    def usage_available(self) -> bool:
        return any(
            v is not None
            for v in (self.input_tokens, self.output_tokens, self.total_tokens)
        )

    @property
    def cost_available(self) -> bool:
        return any(
            v is not None
            for v in (self.input_cost, self.output_cost, self.total_cost)
        )

    def to_dict(self, *, include_content: bool = True) -> Dict[str, Any]:
        """Serialize to JSON-compatible dictionary."""
        data: Dict[str, Any] = {
            "event_id": self.event_id,
            "schema_version": self.schema_version,
            "tenant_id": self.tenant_id,
            "project_id": self.project_id,
            "trace_id": self.trace_id,
            "request_id": self.request_id,
            "provider": self.provider,
            "model": self.model,
            "integration_source": self.integration_source,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "endpoint": self.endpoint,
            "http_method": self.http_method,
            "request_status": self.request_status,
            "latency_ms": self.latency_ms,
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "total_tokens": self.total_tokens,
            "input_cost": self.input_cost,
            "output_cost": self.output_cost,
            "total_cost": self.total_cost,
            "currency": self.currency,
            "prompt_hash": self.prompt_hash,
            "normalized_prompt_hash": self.normalized_prompt_hash,
            "prompt_metadata": dict(self.prompt_metadata),
            "response_status": self.response_status,
            "error_type": self.error_type,
            "finish_reason": self.finish_reason,
            "environment": self.environment,
            "tags": list(self.tags),
            "metadata": dict(self.metadata),
            "content_captured": self.content_captured,
        }
        if include_content and self.content_captured:
            data["prompt"] = self.prompt
            data["response"] = self.response
        return data

    @classmethod
    def from_request_event(
        cls,
        event: RequestEvent,
        *,
        tenant_id: str = "",
        project_id: Optional[str] = None,
        integration_source: str = IntegrationSource.SDK.value,
        include_content: bool = False,
    ) -> "UnifiedEvent":
        """Convert an existing SDK RequestEvent into a versioned UnifiedEvent."""
        if event.usage_available:
            in_tok = event.reported_input_tokens
            out_tok = event.reported_output_tokens
            tot_tok = event.reported_total_tokens
            if in_tok is None and out_tok is None and tot_tok is None:
                in_tok = event.input_tokens
                out_tok = event.output_tokens
                tot_tok = event.total_tokens
        elif event.total_tokens > 0 or event.input_tokens > 0 or event.output_tokens > 0:
            in_tok = event.input_tokens
            out_tok = event.output_tokens
            tot_tok = event.total_tokens
        else:
            in_tok = None
            out_tok = None
            tot_tok = None

        meta = dict(event.metadata or {})
        prompt_hash = event.request_hash
        norm_hash = meta.get("normalized_prompt_hash")
        raw_pm = meta.get("prompt_metadata")
        prompt_meta = dict(raw_pm) if isinstance(raw_pm, dict) else {}
        if event.content_captured and event.prompt:
            exact_h, norm_h = compute_prompt_hashes(
                event.prompt, model=event.model, provider=event.provider
            )
            prompt_hash = prompt_hash or exact_h
            norm_hash = norm_hash or norm_h
            prompt_meta = extract_prompt_metadata(event.prompt, prompt_meta)
        elif prompt_hash and not norm_hash:
            norm_hash = prompt_hash
        env = meta.get("environment")
        raw_tags = meta.get("tags")
        tags = (
            [str(t) for t in raw_tags]
            if isinstance(raw_tags, list)
            else []
        )

        captured = bool(include_content and event.content_captured)
        return cls(
            event_id=event.request_id,
            schema_version=CURRENT_SCHEMA_VERSION,
            tenant_id=tenant_id,
            project_id=project_id or event.project or "",
            trace_id=event.trace_id,
            request_id=event.request_id,
            provider=event.provider,
            model=event.model,
            integration_source=integration_source,
            timestamp=event.timestamp or _utc_now(),
            endpoint=meta.get("endpoint"),
            http_method=meta.get("http_method"),
            request_status=event.status or TelemetryStatus.SUCCESS.value,
            latency_ms=event.latency_ms if event.latency_ms is not None else None,
            input_tokens=in_tok,
            output_tokens=out_tok,
            total_tokens=tot_tok,
            prompt_hash=prompt_hash,
            normalized_prompt_hash=norm_hash,
            prompt_metadata=prompt_meta,
            response_status=meta.get("response_status"),
            error_type=event.error_type,
            finish_reason=meta.get("finish_reason"),
            environment=str(env) if env is not None else None,
            tags=tags,
            metadata=meta,
            content_captured=captured,
            prompt=event.prompt if captured else None,
            response=event.response if captured else None,
        )

    @classmethod
    def from_trace(
        cls,
        trace: Trace,
        *,
        tenant_id: str = "",
        project_id: Optional[str] = None,
        integration_source: str = IntegrationSource.SDK.value,
        include_content: bool = False,
    ) -> "UnifiedEvent":
        """Project a Trace and its final ProviderAttempt into a UnifiedEvent."""
        att: Optional[ProviderAttempt] = trace.final_attempt or (
            trace.all_attempts[-1] if trace.all_attempts else None
        )
        provider = att.provider if att else "unknown"
        model = att.model if att else "unknown"
        usage = trace.usage_summary
        in_tok = usage["reported_input_tokens"] if usage.get("usage_available") else None
        out_tok = usage["reported_output_tokens"] if usage.get("usage_available") else None
        tot_tok = usage["reported_total_tokens"] if usage.get("usage_available") else None

        prompt_hash = None
        norm_hash = None
        if att is not None:
            prompt_hash = att.metadata.get("exact_request_hash") or att.request_hash
            norm_hash = att.request_hash
            if att.content_captured and att.prompt is not None:
                exact_h, norm_h = compute_prompt_hashes(
                    att.prompt, model=model, provider=provider
                )
                prompt_hash = prompt_hash or exact_h
                norm_hash = norm_hash or norm_h

        meta = dict(trace.metadata or {})
        if att and att.metadata:
            for k, v in att.metadata.items():
                meta.setdefault(k, v)
        raw_pm = meta.get("prompt_metadata")
        prompt_meta = dict(raw_pm) if isinstance(raw_pm, dict) else {}
        if att and att.content_captured and att.prompt is not None:
            prompt_meta = extract_prompt_metadata(att.prompt, prompt_meta)

        captured = bool(include_content and att and att.content_captured)
        return cls(
            event_id=trace.trace_id,
            schema_version=CURRENT_SCHEMA_VERSION,
            tenant_id=tenant_id,
            project_id=project_id or trace.project or "",
            trace_id=trace.trace_id,
            request_id=att.attempt_id if att else trace.trace_id,
            provider=provider,
            model=model,
            integration_source=integration_source,
            timestamp=trace.started_at or _utc_now(),
            endpoint=meta.get("endpoint"),
            http_method=meta.get("http_method"),
            request_status=trace.status,
            latency_ms=trace.duration_ms if trace.duration_ms is not None else (att.latency_ms if att else None),
            input_tokens=in_tok,
            output_tokens=out_tok,
            total_tokens=tot_tok,
            total_cost=att.estimated_cost_usd if att else None,
            prompt_hash=prompt_hash,
            normalized_prompt_hash=norm_hash,
            prompt_metadata=prompt_meta,
            response_status=meta.get("response_status"),
            error_type=trace.error_type or (att.error_type if att else None),
            finish_reason=meta.get("finish_reason"),
            environment=meta.get("environment"),
            tags=[str(t) for t in meta.get("tags", [])] if isinstance(meta.get("tags"), list) else [],
            metadata=meta,
            content_captured=captured,
            prompt=att.prompt if (captured and att) else None,
            response=att.response if (captured and att) else None,
        )

    def to_trace(self) -> Trace:
        """Convert to Trace/Span/ProviderAttempt for reuse with existing detectors & analyzers."""
        attempt = ProviderAttempt(
            attempt_id=self.request_id or self.event_id,
            trace_id=self.trace_id or self.event_id,
            provider=self.provider,
            model=self.model,
            started_at=self.timestamp,
            latency_ms=self.latency_ms,
            status=self.request_status,
            error_type=self.error_type,
            reported_input_tokens=self.input_tokens,
            reported_output_tokens=self.output_tokens,
            reported_total_tokens=self.total_tokens,
            usage_available=self.usage_available,
            usage_source="provider_reported" if self.usage_available else "unavailable",
            estimated_cost_usd=self.total_cost,
            request_hash=self.normalized_prompt_hash or self.prompt_hash,
            prompt=self.prompt if self.content_captured else None,
            response=self.response if self.content_captured else None,
            content_captured=self.content_captured,
            metadata={
                **self.metadata,
                "exact_request_hash": self.prompt_hash,
                "prompt_metadata": self.prompt_metadata,
                "finish_reason": self.finish_reason,
                "integration_source": self.integration_source,
            },
        )
        span = Span(
            name=self.endpoint or "llm.request",
            trace_id=self.trace_id or self.event_id,
            kind="llm",
            started_at=self.timestamp,
            duration_ms=self.latency_ms,
            status=self.request_status,
            error_type=self.error_type,
            attempts=[attempt],
        )
        return Trace(
            trace_id=self.trace_id or self.event_id,
            project=self.project_id,
            name=self.endpoint or "ai_request",
            started_at=self.timestamp,
            duration_ms=self.latency_ms,
            status=self.request_status,
            error_type=self.error_type,
            metadata={
                **self.metadata,
                "environment": self.environment,
                "tags": list(self.tags),
                "integration_source": self.integration_source,
            },
            spans=[span],
            request_event_ids=[self.event_id],
        )


def compute_system_prompt_hash(prompt: Union[str, List[Dict[str, Any]]]) -> Optional[str]:
    """Extract and hash a system prompt prefix for repeated-context detection without storing raw text."""
    if isinstance(prompt, list) and prompt:
        first = prompt[0]
        if isinstance(first, dict) and first.get("role") == "system":
            text = str(first.get("content", "")).strip()
            if text:
                return hash_string(text)
    return None


def extract_prompt_metadata(
    prompt: Optional[Union[str, List[Dict[str, Any]]]],
    existing: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Derive privacy-safe structural prompt metadata without storing raw prompt text."""
    meta = dict(existing or {})
    if prompt is None:
        return meta
    if isinstance(prompt, str):
        meta.setdefault("char_length", len(prompt))
        meta.setdefault("message_count", 1)
    elif isinstance(prompt, list):
        meta.setdefault("message_count", len(prompt))
        total_chars = sum(
            len(str(m.get("content", "")))
            for m in prompt
            if isinstance(m, dict)
        )
        meta.setdefault("char_length", total_chars)
        sys_hash = compute_system_prompt_hash(prompt)
        if sys_hash:
            meta.setdefault("system_prompt_hash", sys_hash)
    return meta
