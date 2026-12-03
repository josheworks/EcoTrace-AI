"""Request capture module."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Union

from ecotrace.utils.sanitization import RedactionConfig, redact_secrets, sanitize_content


@dataclass
class RequestCapture:
    """Captures and normalizes AI request data.

    Sanitizes metadata and prompt payloads by default so secrets/credentials
    are scrubbed before storage unless `sanitize_content=False`.
    """

    prompt: Union[str, List[Dict[str, Any]]]
    provider: str
    model: str
    metadata: Dict[str, Any] = field(default_factory=dict)
    redaction_config: Optional[RedactionConfig] = field(default=None, repr=False)
    sanitize_content_enabled: bool = field(default=True, repr=False)

    def __post_init__(self) -> None:
        """Sanitize metadata and prompt content to remove secrets and API keys."""
        if self.metadata:
            self.metadata = redact_secrets(self.metadata, config=self.redaction_config)
        if self.sanitize_content_enabled and self.prompt is not None:
            self.prompt = sanitize_content(self.prompt, config=self.redaction_config)

    def to_dict(self, include_content: bool = True) -> Dict[str, Any]:
        """Serialize to a plain dictionary."""
        return {
            "prompt": self.prompt if include_content else None,
            "provider": self.provider,
            "model": self.model,
            "metadata": self.metadata,
        }
