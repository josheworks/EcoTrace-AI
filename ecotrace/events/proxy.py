"""Proxy-compatible UnifiedEvent builder (future OpenAI-compatible proxy contract)."""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Union

from ecotrace.events.schema import IntegrationSource, UnifiedEvent
from ecotrace.events.validation import validate_and_normalize_event
from ecotrace.storage.models import TelemetryStatus


def build_proxy_unified_event(
    *,
    provider: str,
    model: str,
    tenant_id: str,
    project_id: str,
    endpoint: str = "/v1/chat/completions",
    http_method: str = "POST",
    response_status: int = 200,
    latency_ms: Optional[float] = None,
    prompt: Optional[Union[str, List[Dict[str, Any]]]] = None,
    response: Optional[str] = None,
    usage: Optional[Dict[str, Any]] = None,
    finish_reason: Optional[str] = None,
    error_type: Optional[str] = None,
    event_id: Optional[str] = None,
    trace_id: Optional[str] = None,
    request_id: Optional[str] = None,
    environment: Optional[str] = None,
    tags: Optional[List[str]] = None,
    metadata: Optional[Dict[str, Any]] = None,
    allow_content_capture: bool = False,
    capture_content: bool = False,
) -> UnifiedEvent:
    """Convert an HTTP proxy LLM request/response into a validated UnifiedEvent.

    Shares the exact validation, normalization, hashing, and redaction pipeline
    used by SDK ingestion so Proxy and SDK telemetry are structurally identical.
    """
    usage_dict = usage or {}
    in_tok = usage_dict.get("prompt_tokens", usage_dict.get("input_tokens"))
    out_tok = usage_dict.get("completion_tokens", usage_dict.get("output_tokens"))
    tot_tok = usage_dict.get("total_tokens")

    req_status = (
        TelemetryStatus.SUCCESS.value
        if 200 <= response_status < 400 and not error_type
        else TelemetryStatus.ERROR.value
    )

    raw_payload: Dict[str, Any] = {
        "provider": provider,
        "model": model,
        "integration_source": IntegrationSource.PROXY.value,
        "endpoint": endpoint,
        "http_method": http_method,
        "request_status": req_status,
        "response_status": response_status,
        "latency_ms": latency_ms,
        "input_tokens": in_tok,
        "output_tokens": out_tok,
        "total_tokens": tot_tok,
        "finish_reason": finish_reason,
        "error_type": error_type,
        "trace_id": trace_id,
        "request_id": request_id,
        "environment": environment,
        "tags": tags or [],
        "metadata": metadata or {},
        "prompt": prompt,
        "response": response,
        "capture_content": capture_content,
    }
    if event_id is not None:
        raw_payload["event_id"] = event_id
    return validate_and_normalize_event(
        raw_payload,
        tenant_id=tenant_id,
        project_id=project_id,
        allow_content_capture=allow_content_capture,
    )
