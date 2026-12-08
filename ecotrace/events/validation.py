"""Validation, normalization, and privacy redaction for UnifiedEvent payloads."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple, Union

from ecotrace.events.schema import (
    CURRENT_SCHEMA_VERSION,
    SUPPORTED_SCHEMA_VERSIONS,
    IntegrationSource,
    UnifiedEvent,
    extract_prompt_metadata,
)
from ecotrace.exceptions import ValidationError
from ecotrace.storage.models import TelemetryStatus
from ecotrace.utils.hashing import compute_prompt_hashes
from ecotrace.utils.sanitization import RedactionConfig, redact_secrets, sanitize_content

_ALLOWED_SOURCES = {s.value for s in IntegrationSource}
_ALLOWED_STATUSES = {s.value for s in TelemetryStatus} | {"ok", "failed"}
_ALLOWED_HTTP_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
_SENSITIVE_HEADER_KEYS = {
    "authorization",
    "proxy-authorization",
    "x-api-key",
    "x-goog-api-key",
    "api-key",
    "cookie",
    "set-cookie",
    "x-auth-token",
}


def _parse_timestamp(raw: Any) -> datetime:
    if raw is None or raw == "":
        return datetime.now(timezone.utc)
    if isinstance(raw, datetime):
        return raw if raw.tzinfo is not None else raw.replace(tzinfo=timezone.utc)
    if isinstance(raw, (int, float)):
        return datetime.fromtimestamp(float(raw), tz=timezone.utc)
    if isinstance(raw, str):
        text = raw.strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(text)
        except ValueError as exc:
            raise ValidationError(f"Invalid timestamp format: {raw!r}") from exc
        return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)
    raise ValidationError(f"Unsupported timestamp type: {type(raw).__name__}")


def _parse_optional_non_neg_int(val: Any, field_name: str) -> Optional[int]:
    if val is None:
        return None
    if isinstance(val, bool) or not isinstance(val, int):
        raise ValidationError(f"{field_name} must be an integer or null")
    if val < 0:
        raise ValidationError(f"{field_name} must be non-negative")
    return val


def _parse_optional_non_neg_float(val: Any, field_name: str) -> Optional[float]:
    if val is None:
        return None
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ValidationError(f"{field_name} must be a number or null")
    fval = float(val)
    if fval < 0:
        raise ValidationError(f"{field_name} must be non-negative")
    return fval


def _normalize_status(raw: Any) -> str:
    if raw is None:
        return TelemetryStatus.SUCCESS.value
    if not isinstance(raw, str) or not raw.strip():
        raise ValidationError("request_status must be a non-empty string")
    val = raw.strip().lower()
    if val == "ok":
        return TelemetryStatus.SUCCESS.value
    if val == "failed":
        return TelemetryStatus.ERROR.value
    if val not in _ALLOWED_STATUSES:
        raise ValidationError(
            f"Unsupported request_status {raw!r}; allowed: {sorted(_ALLOWED_STATUSES)}"
        )
    return val


def _strip_auth_headers_from_dict(data: Dict[str, Any]) -> Dict[str, Any]:
    """Ensure provider authorization headers and header maps are never persisted."""
    cleaned: Dict[str, Any] = {}
    for k, v in data.items():
        kl = str(k).lower().strip()
        if kl in _SENSITIVE_HEADER_KEYS:
            continue
        if kl in ("headers", "request_headers", "response_headers") and isinstance(v, dict):
            sub = {
                sk: sv
                for sk, sv in v.items()
                if str(sk).lower().strip() not in _SENSITIVE_HEADER_KEYS
            }
            cleaned[k] = sub
        elif isinstance(v, dict):
            cleaned[k] = _strip_auth_headers_from_dict(v)
        else:
            cleaned[k] = v
    return cleaned


def _extract_prompt_metadata(
    prompt: Optional[Union[str, List[Dict[str, Any]]]],
    existing: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    """Derive safe structural prompt metadata without storing raw prompt text."""
    return extract_prompt_metadata(prompt, existing)


def validate_and_normalize_event(
    payload: Any,
    *,
    tenant_id: str,
    project_id: str,
    allow_content_capture: bool = False,
    redaction_config: Optional[RedactionConfig] = None,
) -> UnifiedEvent:
    """Validate an incoming raw event payload, normalize fields, and enforce privacy.

    ``tenant_id`` and ``project_id`` MUST come from the authenticated API key
    context rather than trusting client-supplied values.
    """
    if not isinstance(payload, dict):
        raise ValidationError("Event payload must be a JSON object")

    schema_version = str(payload.get("schema_version") or CURRENT_SCHEMA_VERSION).strip()
    if schema_version not in SUPPORTED_SCHEMA_VERSIONS:
        raise ValidationError(
            f"Unsupported schema_version {schema_version!r}; supported: {sorted(SUPPORTED_SCHEMA_VERSIONS)}"
        )

    provider_raw = payload.get("provider")
    if not isinstance(provider_raw, str) or not provider_raw.strip():
        raise ValidationError("provider must be a non-empty string")
    provider = provider_raw.strip().lower()

    model_raw = payload.get("model")
    if not isinstance(model_raw, str) or not model_raw.strip():
        raise ValidationError("model must be a non-empty string")
    model = model_raw.strip()

    source_raw = payload.get("integration_source", IntegrationSource.SDK.value)
    if not isinstance(source_raw, str) or source_raw.strip().lower() not in _ALLOWED_SOURCES:
        raise ValidationError(
            f"integration_source must be one of {sorted(_ALLOWED_SOURCES)}"
        )
    integration_source = source_raw.strip().lower()

    event_id_raw = payload.get("event_id")
    if event_id_raw is not None:
        if not isinstance(event_id_raw, str) or not event_id_raw.strip():
            raise ValidationError("event_id must be a non-empty string when provided")
        event_id = event_id_raw.strip()
        if len(event_id) > 128:
            raise ValidationError("event_id exceeds maximum length of 128 characters")
    else:
        event_id = f"evt_{uuid.uuid4().hex}"

    trace_id = payload.get("trace_id")
    if trace_id is not None and (not isinstance(trace_id, str) or not trace_id.strip()):
        raise ValidationError("trace_id must be a non-empty string when provided")
    request_id = payload.get("request_id")
    if request_id is not None and (not isinstance(request_id, str) or not request_id.strip()):
        raise ValidationError("request_id must be a non-empty string when provided")

    timestamp = _parse_timestamp(payload.get("timestamp"))
    latency_ms = _parse_optional_non_neg_float(payload.get("latency_ms"), "latency_ms")
    request_status = _normalize_status(
        payload.get("request_status") if "request_status" in payload else payload.get("status")
    )

    endpoint = payload.get("endpoint")
    if endpoint is not None and not isinstance(endpoint, str):
        raise ValidationError("endpoint must be a string or null")
    if isinstance(endpoint, str):
        endpoint = redact_secrets(endpoint.strip(), config=redaction_config)

    http_method = payload.get("http_method")
    if http_method is not None:
        if not isinstance(http_method, str) or http_method.strip().upper() not in _ALLOWED_HTTP_METHODS:
            raise ValidationError(f"Unsupported http_method: {http_method!r}")
        http_method = http_method.strip().upper()

    input_tokens = _parse_optional_non_neg_int(payload.get("input_tokens"), "input_tokens")
    output_tokens = _parse_optional_non_neg_int(payload.get("output_tokens"), "output_tokens")
    total_tokens = _parse_optional_non_neg_int(payload.get("total_tokens"), "total_tokens")
    if total_tokens is None and (input_tokens is not None or output_tokens is not None):
        total_tokens = (input_tokens or 0) + (output_tokens or 0)

    input_cost = _parse_optional_non_neg_float(payload.get("input_cost"), "input_cost")
    output_cost = _parse_optional_non_neg_float(payload.get("output_cost"), "output_cost")
    total_cost = _parse_optional_non_neg_float(payload.get("total_cost"), "total_cost")
    if total_cost is None and (input_cost is not None or output_cost is not None):
        total_cost = round((input_cost or 0.0) + (output_cost or 0.0), 8)

    currency_raw = payload.get("currency", "USD")
    if not isinstance(currency_raw, str) or not currency_raw.strip():
        raise ValidationError("currency must be a non-empty string")
    currency = currency_raw.strip().upper()[:10]

    response_status = payload.get("response_status")
    if response_status is not None:
        if isinstance(response_status, bool) or not isinstance(response_status, int):
            raise ValidationError("response_status must be an integer HTTP status code or null")
        if response_status < 100 or response_status > 599:
            raise ValidationError("response_status must be between 100 and 599")

    error_type = payload.get("error_type")
    if error_type is not None and not isinstance(error_type, str):
        raise ValidationError("error_type must be a string or null")
    finish_reason = payload.get("finish_reason")
    if finish_reason is not None and not isinstance(finish_reason, str):
        raise ValidationError("finish_reason must be a string or null")

    environment = payload.get("environment")
    if environment is not None:
        if not isinstance(environment, str) or not environment.strip():
            raise ValidationError("environment must be a non-empty string or null")
        environment = environment.strip()[:64]

    raw_tags = payload.get("tags", [])
    if raw_tags is None:
        tags: List[str] = []
    elif isinstance(raw_tags, list) and all(isinstance(t, str) for t in raw_tags):
        tags = [str(redact_secrets(t.strip(), config=redaction_config)) for t in raw_tags if t.strip()][:50]
    else:
        raise ValidationError("tags must be a list of strings")

    raw_metadata = payload.get("metadata", {})
    if raw_metadata is None:
        raw_metadata = {}
    elif not isinstance(raw_metadata, dict):
        raise ValidationError("metadata must be an object")
    clean_metadata = redact_secrets(
        _strip_auth_headers_from_dict(raw_metadata),
        config=redaction_config,
    )

    raw_prompt_meta = payload.get("prompt_metadata", {})
    if raw_prompt_meta is None:
        raw_prompt_meta = {}
    elif not isinstance(raw_prompt_meta, dict):
        raise ValidationError("prompt_metadata must be an object")

    raw_prompt = payload.get("prompt")
    if raw_prompt is not None and not isinstance(raw_prompt, (str, list)):
        raise ValidationError("prompt must be a string, message list, or null")
    raw_response = payload.get("response")
    if raw_response is not None and not isinstance(raw_response, str):
        raise ValidationError("response must be a string or null")

    prompt_hash = payload.get("prompt_hash")
    if prompt_hash is not None and not isinstance(prompt_hash, str):
        raise ValidationError("prompt_hash must be a string or null")
    normalized_prompt_hash = payload.get("normalized_prompt_hash")
    if normalized_prompt_hash is not None and not isinstance(normalized_prompt_hash, str):
        raise ValidationError("normalized_prompt_hash must be a string or null")

    if raw_prompt is not None:
        exact_h, norm_h = compute_prompt_hashes(raw_prompt, model=model, provider=provider)
        prompt_hash = prompt_hash or exact_h
        normalized_prompt_hash = normalized_prompt_hash or norm_h
    elif prompt_hash and not normalized_prompt_hash:
        normalized_prompt_hash = prompt_hash

    clean_prompt_meta = redact_secrets(
        _extract_prompt_metadata(raw_prompt, _strip_auth_headers_from_dict(raw_prompt_meta)),
        config=redaction_config,
    )

    requested_capture = bool(payload.get("capture_content", False))
    effective_capture = bool(allow_content_capture and requested_capture and (raw_prompt is not None or raw_response is not None))
    stored_prompt = (
        sanitize_content(raw_prompt, config=redaction_config)
        if effective_capture and raw_prompt is not None
        else None
    )
    stored_response = (
        sanitize_content(raw_response, config=redaction_config)
        if effective_capture and raw_response is not None
        else None
    )

    return UnifiedEvent(
        event_id=event_id,
        schema_version=schema_version,
        tenant_id=tenant_id,
        project_id=project_id,
        trace_id=trace_id.strip() if isinstance(trace_id, str) else None,
        request_id=request_id.strip() if isinstance(request_id, str) else event_id,
        provider=provider,
        model=model,
        integration_source=integration_source,
        timestamp=timestamp,
        endpoint=endpoint,
        http_method=http_method,
        request_status=request_status,
        latency_ms=latency_ms,
        input_tokens=input_tokens,
        output_tokens=output_tokens,
        total_tokens=total_tokens,
        input_cost=input_cost,
        output_cost=output_cost,
        total_cost=total_cost,
        currency=currency,
        prompt_hash=prompt_hash,
        normalized_prompt_hash=normalized_prompt_hash,
        prompt_metadata=clean_prompt_meta,
        response_status=response_status,
        error_type=error_type.strip() if isinstance(error_type, str) else None,
        finish_reason=finish_reason.strip() if isinstance(finish_reason, str) else None,
        environment=environment,
        tags=tags,
        metadata=clean_metadata,
        content_captured=effective_capture,
        prompt=stored_prompt,
        response=stored_response,
    )


def check_tenant_payload_mismatch(
    payload: Dict[str, Any],
    *,
    auth_tenant_id: str,
    auth_project_id: str,
) -> Optional[Tuple[str, str]]:
    """Return ``(field, reason)`` if client explicitly attempted cross-tenant/project spoofing."""
    req_tenant = payload.get("tenant_id")
    if req_tenant is not None and str(req_tenant).strip() != "" and str(req_tenant).strip() != auth_tenant_id:
        return ("tenant_id", "Client-supplied tenant_id does not match authenticated tenant")
    req_proj = payload.get("project_id") or payload.get("project")
    if req_proj is not None and str(req_proj).strip() != "" and str(req_proj).strip() != auth_project_id:
        return ("project_id", "Client-supplied project_id does not match authenticated project")
    return None
