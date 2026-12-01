"""Google Gemini provider implementation."""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple, Union

from ecotrace.capture.request import RequestCapture
from ecotrace.capture.response import ResponseCapture
from ecotrace.providers.base import (
    BaseProvider,
    _read_field,
    _safe_int,
    sanitize_provider_metadata,
)


class GeminiProvider(BaseProvider):
    """Provider integration for Google Gemini."""

    aliases: Tuple[str, ...] = ("google", "google-genai", "vertex-gemini")

    @property
    def name(self) -> str:
        return "gemini"

    def normalize_request(
        self,
        prompt: Union[str, List[Dict[str, Any]]],
        model: str,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> RequestCapture:
        """Normalize a Gemini request."""
        return RequestCapture(
            prompt=prompt,
            provider=self.name,
            model=model,
            metadata=metadata or {},
        )

    def extract_usage_metadata(self, raw_response: Any) -> Dict[str, Any]:
        if raw_response is None or isinstance(raw_response, str):
            return {}
        usage = _read_field(raw_response, "usage_metadata")
        if usage is None:
            return {}
        details: Dict[str, Any] = {}
        cached = _safe_int(_read_field(usage, "cached_content_token_count"))
        if cached is not None:
            details["cached_tokens"] = cached
        thoughts = _safe_int(_read_field(usage, "thoughts_token_count"))
        if thoughts is not None:
            details["reasoning_tokens"] = thoughts
        return details

    def normalize_response(
        self,
        raw_response: Any,
    ) -> ResponseCapture:
        """Normalize a Gemini API response (dict or google-genai SDK response object)."""
        if raw_response is None:
            return ResponseCapture(usage_available=False)

        if isinstance(raw_response, str):
            return ResponseCapture(response=raw_response, usage_available=False)

        usage = _read_field(raw_response, "usage_metadata")
        in_tok = _safe_int(_read_field(usage, "prompt_token_count")) if usage is not None else None
        out_tok = (
            _safe_int(_read_field(usage, "candidates_token_count"))
            if usage is not None
            else None
        )
        tot_tok = _safe_int(_read_field(usage, "total_token_count")) if usage is not None else None
        usage_present = any(v is not None for v in (in_tok, out_tok, tot_tok))

        content: Optional[str] = None
        finish_reason: Optional[str] = None
        if isinstance(raw_response, dict):
            candidates = raw_response.get("candidates", [])
            if candidates:
                finish_reason = candidates[0].get("finish_reason")
                parts = candidates[0].get("content", {}).get("parts", [])
                if parts:
                    content = parts[0].get("text")
            metadata = sanitize_provider_metadata(raw_response)
        else:
            content = getattr(raw_response, "text", None)
            candidates = getattr(raw_response, "candidates", None) or []
            if candidates:
                finish_reason = getattr(candidates[0], "finish_reason", None)
                if content is None:
                    c_content = getattr(candidates[0], "content", None)
                    parts = getattr(c_content, "parts", None) or []
                    if parts:
                        content = getattr(parts[0], "text", None)
            metadata = {}
            if usage_present:
                metadata["usage_metadata"] = {
                    "prompt_token_count": in_tok,
                    "candidates_token_count": out_tok,
                    "total_token_count": tot_tok,
                }
            if finish_reason is not None:
                metadata["finish_reason"] = str(finish_reason)

        extra = self.extract_usage_metadata(raw_response)
        if extra:
            metadata["usage_details"] = extra

        model = _read_field(raw_response, "model_version") or _read_field(raw_response, "model")

        return ResponseCapture(
            response=content,
            reported_input_tokens=in_tok,
            reported_output_tokens=out_tok,
            reported_total_tokens=tot_tok,
            usage_available=usage_present,
            model=str(model) if model is not None else None,
            finish_reason=str(finish_reason) if finish_reason is not None else None,
            provider_metadata=metadata,
        )

    def extract_stream_chunk(self, chunk: Any) -> Tuple[Optional[str], Optional[ResponseCapture]]:
        """Extract text delta and optional usage_metadata from a Gemini stream chunk."""
        if chunk is None:
            return None, None
        if isinstance(chunk, str):
            return chunk, None
        text_delta = _read_field(chunk, "text")
        if text_delta is None:
            candidates = _read_field(chunk, "candidates") or []
            if candidates:
                c_content = _read_field(candidates[0], "content")
                parts = _read_field(c_content, "parts") or []
                if parts:
                    text_delta = _read_field(parts[0], "text")
        usage = _read_field(chunk, "usage_metadata")
        if usage is not None:
            cap = self.normalize_response(chunk)
            cap.is_streaming = True
            return text_delta, cap
        return text_delta, None
