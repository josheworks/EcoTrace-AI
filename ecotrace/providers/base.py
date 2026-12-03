"""Base provider interface and shared normalization helpers."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Dict, List, Optional, Tuple, Union

from ecotrace.capture.request import RequestCapture
from ecotrace.capture.response import ResponseCapture
from ecotrace.providers.errors import ProviderErrorInfo, classify_provider_error
from ecotrace.utils.sanitization import RedactionConfig


def _safe_int(value: Any) -> Optional[int]:
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _safe_float(value: Any) -> Optional[float]:
    if value is None or isinstance(value, bool):
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _read_field(obj: Any, key: str, default: Any = None) -> Any:
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


def sanitize_provider_metadata(
    raw: Dict[str, Any],
    *,
    strip_content: bool = False,
) -> Dict[str, Any]:
    """Build safe provider metadata dictionary without storing sensitive content when stripped."""
    if not isinstance(raw, dict):
        return {}
    if not strip_content:
        return dict(raw)
    excluded = {"choices", "candidates", "messages", "prompt", "content", "text", "response"}
    return {k: v for k, v in raw.items() if str(k).lower() not in excluded}


def extract_openai_compatible_usage_metadata(raw_response: Any) -> Dict[str, Any]:
    """Extract extra provider-reported usage metadata (cached/reasoning tokens, timings)."""
    if raw_response is None or isinstance(raw_response, str):
        return {}
    details: Dict[str, Any] = {}
    usage = _read_field(raw_response, "usage")
    if usage is not None:
        prompt_details = _read_field(usage, "prompt_tokens_details")
        if prompt_details is not None:
            cached = _safe_int(_read_field(prompt_details, "cached_tokens"))
            if cached is not None:
                details["cached_tokens"] = cached
        comp_details = _read_field(usage, "completion_tokens_details")
        if comp_details is not None:
            reasoning = _safe_int(_read_field(comp_details, "reasoning_tokens"))
            if reasoning is not None:
                details["reasoning_tokens"] = reasoning
        or_cost = _safe_float(_read_field(usage, "cost"))
        if or_cost is not None:
            details["provider_reported_cost_usd"] = or_cost

    system_fp = _read_field(raw_response, "system_fingerprint")
    if system_fp is not None:
        details["system_fingerprint"] = str(system_fp)

    return details


def normalize_openai_compatible_response(
    raw_response: Any,
    *,
    strip_content: bool = False,
) -> ResponseCapture:
    """Normalize OpenAI-compatible dict or SDK response objects (OpenAI, Groq, OpenRouter)."""
    if raw_response is None:
        return ResponseCapture(usage_available=False)

    if isinstance(raw_response, str):
        return ResponseCapture(
            response=None if strip_content else raw_response,
            usage_available=False,
        )

    usage = _read_field(raw_response, "usage")
    choices = _read_field(raw_response, "choices") or []
    model = _read_field(raw_response, "model")

    content: Optional[str] = None
    finish_reason: Optional[str] = None
    if choices:
        first_choice = choices[0]
        finish_reason = _read_field(first_choice, "finish_reason")
        message = _read_field(first_choice, "message")
        raw_content: Any = None
        if message is not None:
            raw_content = _read_field(message, "content")
        else:
            delta = _read_field(first_choice, "delta")
            if delta is not None:
                raw_content = _read_field(delta, "content")

        if isinstance(raw_content, list):
            parts: List[str] = []
            for item in raw_content:
                if isinstance(item, str):
                    parts.append(item)
                else:
                    text_val = _read_field(item, "text")
                    if isinstance(text_val, str):
                        parts.append(text_val)
            content = "\n".join(parts) if parts else None
        elif raw_content is not None:
            content = str(raw_content)

    in_tok = _safe_int(_read_field(usage, "prompt_tokens")) if usage is not None else None
    out_tok = _safe_int(_read_field(usage, "completion_tokens")) if usage is not None else None
    tot_tok = _safe_int(_read_field(usage, "total_tokens")) if usage is not None else None
    usage_present = any(v is not None for v in (in_tok, out_tok, tot_tok))

    metadata: Dict[str, Any] = {}
    if isinstance(raw_response, dict):
        metadata = sanitize_provider_metadata(raw_response, strip_content=strip_content)
    else:
        response_id = _read_field(raw_response, "id")
        if response_id is not None:
            metadata["id"] = response_id
        if model is not None:
            metadata["model"] = model
        if finish_reason is not None:
            metadata["finish_reason"] = finish_reason
        if usage_present:
            metadata["usage"] = {
                "prompt_tokens": in_tok,
                "completion_tokens": out_tok,
                "total_tokens": tot_tok,
            }

    extra_usage = extract_openai_compatible_usage_metadata(raw_response)
    if extra_usage:
        metadata["usage_details"] = extra_usage

    return ResponseCapture(
        response=None if strip_content else content,
        reported_input_tokens=in_tok,
        reported_output_tokens=out_tok,
        reported_total_tokens=tot_tok,
        usage_available=usage_present,
        model=str(model) if model is not None else None,
        finish_reason=str(finish_reason) if finish_reason is not None else None,
        provider_metadata=metadata,
    )


class BaseProvider(ABC):
    """Abstract base class for all AI provider integrations."""

    aliases: Tuple[str, ...] = ()

    @property
    @abstractmethod
    def name(self) -> str:
        """Return the canonical provider name (e.g., 'openai')."""
        ...

    @abstractmethod
    def normalize_request(
        self,
        prompt: Union[str, List[Dict[str, Any]]],
        model: str,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> RequestCapture:
        """Normalize a raw request into a RequestCapture."""
        ...

    @abstractmethod
    def normalize_response(
        self,
        raw_response: Any,
    ) -> ResponseCapture:
        """Normalize a raw provider response into a ResponseCapture."""
        ...

    def identify_model(
        self,
        raw_response: Any = None,
        request_model: Optional[str] = None,
    ) -> str:
        """Identify the effective model name from response metadata or fallback to request_model."""
        if raw_response is not None and not isinstance(raw_response, str):
            model = _read_field(raw_response, "model") or _read_field(raw_response, "model_version")
            if model:
                return str(model)
        return request_model or "unknown"

    def extract_usage_metadata(self, raw_response: Any) -> Dict[str, Any]:
        """Extract provider-specific usage metadata beyond basic token counts."""
        return extract_openai_compatible_usage_metadata(raw_response)

    def classify_error(
        self,
        error: BaseException,
        redaction_config: Optional[RedactionConfig] = None,
    ) -> ProviderErrorInfo:
        """Classify a provider exception into category and retryability."""
        return classify_provider_error(error, redaction_config=redaction_config)

    def extract_stream_chunk(self, chunk: Any) -> Tuple[Optional[str], Optional[ResponseCapture]]:
        """Extract text delta and optional final usage capture from a streaming chunk."""
        if chunk is None:
            return None, None
        if isinstance(chunk, str):
            return chunk, None
        choices = _read_field(chunk, "choices") or []
        text_delta: Optional[str] = None
        if choices:
            delta = _read_field(choices[0], "delta")
            if delta is not None:
                text_delta = _read_field(delta, "content")
        usage = _read_field(chunk, "usage")
        if usage is not None:
            cap = normalize_openai_compatible_response(chunk, strip_content=True)
            cap.is_streaming = True
            return text_delta, cap
        return text_delta, None

    def __repr__(self) -> str:
        return f"{self.__class__.__name__}(name={self.name!r})"
