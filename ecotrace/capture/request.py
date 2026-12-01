"""Request capture module."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Union

from ecotrace.utils.sanitization import RedactionConfig, redact_secrets


@dataclass
class RequestCapture:
    """Captures and normalizes AI request data.

    Attributes:
        prompt: The user prompt string or list of message dicts.
        provider: The AI provider name (e.g., 'openai', 'gemini', 'groq', 'openrouter').
        model: The model identifier (e.g., 'gpt-4o-mini').
        metadata: Additional provider-specific or user-supplied metadata.
        redaction_config: Optional custom redaction configuration.
    """

    prompt: Union[str, List[Dict[str, Any]]]
    provider: str
    model: str
    metadata: Dict[str, Any] = field(default_factory=dict)
    redaction_config: Optional[RedactionConfig] = field(default=None, repr=False)

    def __post_init__(self) -> None:
        """Sanitize metadata to remove any secret API keys or credentials."""
        if self.metadata:
            self.metadata = redact_secrets(self.metadata, config=self.redaction_config)

    def to_dict(self, include_content: bool = True) -> Dict[str, Any]:
        """Serialize to a plain dictionary."""
        return {
            "prompt": self.prompt if include_content else None,
            "provider": self.provider,
            "model": self.model,
            "metadata": self.metadata,
        }
