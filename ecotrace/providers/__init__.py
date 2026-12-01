"""EcoTrace provider abstractions and registry."""

from ecotrace.providers.base import BaseProvider
from ecotrace.providers.errors import (
    ProviderErrorCategory,
    ProviderErrorInfo,
    classify_provider_error,
)
from ecotrace.providers.gemini import GeminiProvider
from ecotrace.providers.generic import GenericProvider
from ecotrace.providers.groq import GroqProvider
from ecotrace.providers.openai import OpenAIProvider
from ecotrace.providers.openai_compatible import OpenAICompatibleProvider
from ecotrace.providers.openrouter import OpenRouterProvider
from ecotrace.providers.registry import ProviderRegistry

__all__ = [
    "BaseProvider",
    "ProviderRegistry",
    "ProviderErrorCategory",
    "ProviderErrorInfo",
    "classify_provider_error",
    "OpenAICompatibleProvider",
    "OpenAIProvider",
    "OpenRouterProvider",
    "GeminiProvider",
    "GroqProvider",
    "GenericProvider",
]
