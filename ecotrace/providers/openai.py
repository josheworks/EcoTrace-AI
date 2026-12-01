"""OpenAI provider implementation."""

from __future__ import annotations

from ecotrace.providers.openai_compatible import OpenAICompatibleProvider


class OpenAIProvider(OpenAICompatibleProvider):
    """Provider integration for OpenAI."""

    aliases = ()

    def __init__(self) -> None:
        super().__init__(provider_name="openai")
