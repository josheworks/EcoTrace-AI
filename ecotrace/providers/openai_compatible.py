"""Generic OpenAI-compatible provider adapter."""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple, Union

from ecotrace.capture.request import RequestCapture
from ecotrace.capture.response import ResponseCapture
from ecotrace.providers.base import BaseProvider, normalize_openai_compatible_response


class OpenAICompatibleProvider(BaseProvider):
    """Adapter for any OpenAI-compatible chat/completions API endpoint.

    Can be instantiated directly with a custom `provider_name` (e.g. 'together',
    'fireworks', 'vllm', 'ollama') or subclassed for provider-specific nuances.
    """

    aliases: Tuple[str, ...] = ("openai-compatible", "openai_compatible")

    def __init__(self, provider_name: str = "openai-compatible") -> None:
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
        if isinstance(prompt, str):
            messages: List[Dict[str, Any]] = [{"role": "user", "content": prompt}]
        else:
            messages = prompt

        return RequestCapture(
            prompt=messages,
            provider=self.name,
            model=model,
            metadata=metadata or {},
        )

    def normalize_response(self, raw_response: Any) -> ResponseCapture:
        return normalize_openai_compatible_response(raw_response)
