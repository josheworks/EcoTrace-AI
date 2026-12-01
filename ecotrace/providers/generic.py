"""Generic provider for arbitrary AI services."""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Union

from ecotrace.capture.request import RequestCapture
from ecotrace.capture.response import ResponseCapture
from ecotrace.providers.base import BaseProvider, _safe_int


class GenericProvider(BaseProvider):
    """Fallback provider for AI services without a dedicated integration."""

    def __init__(self, provider_name: str = "generic") -> None:
        self._name = provider_name

    @property
    def name(self) -> str:
        return self._name

    def normalize_request(
        self,
        prompt: Union[str, List[Dict[str, Any]]],
        model: str,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> RequestCapture:
        """Wrap user-supplied request data."""
        return RequestCapture(
            prompt=prompt,
            provider=self.name,
            model=model,
            metadata=metadata or {},
        )

    def normalize_response(
        self,
        raw_response: Any,
    ) -> ResponseCapture:
        """Normalize a generic response."""
        if raw_response is None:
            return ResponseCapture(usage_available=False)

        if isinstance(raw_response, dict):
            in_tok = _safe_int(raw_response.get("input_tokens"))
            out_tok = _safe_int(raw_response.get("output_tokens"))
            tot_tok = _safe_int(raw_response.get("total_tokens"))
            usage_present = any(v is not None for v in (in_tok, out_tok, tot_tok))
            return ResponseCapture(
                response=raw_response.get("response"),
                reported_input_tokens=in_tok,
                reported_output_tokens=out_tok,
                reported_total_tokens=tot_tok,
                usage_available=usage_present,
                latency_ms=float(raw_response.get("latency_ms", 0.0) or 0.0),
                model=raw_response.get("model"),
                finish_reason=raw_response.get("finish_reason"),
                provider_metadata=dict(raw_response),
            )

        if isinstance(raw_response, str):
            return ResponseCapture(response=raw_response, usage_available=False)

        return ResponseCapture(response=str(raw_response), usage_available=False)
