"""Groq provider implementation."""

from __future__ import annotations

from typing import Any, Dict

from ecotrace.capture.response import ResponseCapture
from ecotrace.providers.base import _read_field, _safe_float
from ecotrace.providers.openai_compatible import OpenAICompatibleProvider


class GroqProvider(OpenAICompatibleProvider):
    """Provider integration for Groq (OpenAI-compatible chat API + x_groq timings)."""

    aliases = ()

    def __init__(self) -> None:
        super().__init__(provider_name="groq")

    def extract_usage_metadata(self, raw_response: Any) -> Dict[str, Any]:
        details = super().extract_usage_metadata(raw_response)
        x_groq = _read_field(raw_response, "x_groq")
        usage = _read_field(x_groq, "usage") if x_groq is not None else _read_field(raw_response, "usage")
        if usage is not None:
            timing: Dict[str, float] = {}
            for key in ("queue_time", "prompt_time", "completion_time", "total_time"):
                val = _safe_float(_read_field(usage, key))
                if val is not None:
                    timing[key] = val
            if timing:
                details["groq_timing_seconds"] = timing
        if x_groq is not None:
            req_id = _read_field(x_groq, "id")
            if req_id is not None:
                details["groq_request_id"] = str(req_id)
        return details

    def normalize_response(self, raw_response: Any) -> ResponseCapture:
        cap = super().normalize_response(raw_response)
        extra = self.extract_usage_metadata(raw_response)
        if extra:
            cap.provider_metadata["usage_details"] = extra
        return cap
