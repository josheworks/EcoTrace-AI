"""OpenRouter provider implementation."""

from __future__ import annotations

from typing import Any, Dict

from ecotrace.capture.response import ResponseCapture
from ecotrace.providers.base import _read_field, _safe_int
from ecotrace.providers.openai_compatible import OpenAICompatibleProvider


class OpenRouterProvider(OpenAICompatibleProvider):
    """Provider integration for OpenRouter (OpenAI-compatible API + upstream routing metadata)."""

    aliases = ("open-router", "open_router")

    def __init__(self) -> None:
        super().__init__(provider_name="openrouter")

    def extract_usage_metadata(self, raw_response: Any) -> Dict[str, Any]:
        details = super().extract_usage_metadata(raw_response)
        upstream_provider = _read_field(raw_response, "provider")
        if upstream_provider is not None:
            details["upstream_provider"] = str(upstream_provider)
        usage = _read_field(raw_response, "usage")
        if usage is not None:
            for key in ("native_tokens_prompt", "native_tokens_completion"):
                val = _safe_int(_read_field(usage, key))
                if val is not None:
                    details[key] = val
        return details

    def normalize_response(self, raw_response: Any) -> ResponseCapture:
        cap = super().normalize_response(raw_response)
        extra = self.extract_usage_metadata(raw_response)
        if extra:
            cap.provider_metadata["usage_details"] = extra
        return cap
