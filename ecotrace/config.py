"""EcoTrace configuration."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Any, Dict, Optional

from ecotrace.exceptions import ConfigurationError
from ecotrace.utils.sanitization import RedactionConfig


def _sdk_env(ecotrace_name: str, default: Optional[str] = None) -> Optional[str]:
    """Read `ECOTRACE_*` SDK env vars with `ADOMO_*` fallback compatibility."""
    val = os.environ.get(ecotrace_name)
    if val is not None:
        return val
    if ecotrace_name.startswith("ECOTRACE_"):
        adomo_name = "ADOMO_" + ecotrace_name[len("ECOTRACE_") :]
        adomo_val = os.environ.get(adomo_name)
        if adomo_val is not None:
            return adomo_val
    return default


@dataclass
class EcoTraceConfig:
    """Configuration for the EcoTrace SDK.

    Attributes:
        api_key: Optional API key for EcoTrace services.
        project: Optional project name for grouping tracked events.
        storage: Storage backend type ('memory' or 'sqlite').
        storage_path: Path for SQLite database file.
        enabled: Whether tracking is active.
        debug: Whether debug logging is enabled.
        capture_content: Global default controlling whether prompt/response bodies
            are persisted across all tracking APIs (`track`, `start_trace`, `@track`).
            Defaults to False (metadata-only privacy default).
        sanitize_content: When `capture_content=True`, scrubs secrets/credentials
            from prompt and response payloads before persistence (default True).
        allow_capture_override: Whether per-request `capture_content=True` overrides
            are permitted when global `capture_content=False` (default True).
        fail_open: When True (default), internal telemetry errors never break the
            host application.
        redaction: Optional custom RedactionConfig for secret/PII scrubbing.
        retention_days: Optional retention window hint in days.
        metadata: Additional configuration metadata.
    """

    api_key: Optional[str] = None
    project: Optional[str] = None
    storage: str = "memory"
    storage_path: str = "ecotrace.db"
    enabled: bool = True
    debug: bool = False
    capture_content: bool = False
    sanitize_content: bool = True
    allow_capture_override: bool = True
    fail_open: bool = True
    redaction: Optional[RedactionConfig] = None
    retention_days: Optional[int] = None
    metadata: Dict[str, Any] = field(default_factory=dict)
    endpoint: Optional[str] = None
    batch_size: int = 20
    flush_interval_seconds: float = 1.0
    max_buffer_size: int = 1000
    timeout_seconds: float = 5.0
    max_retries: int = 3
    retry_backoff_base: float = 0.25
    environment: Optional[str] = None

    def __post_init__(self) -> None:
        """Validate and normalize configuration after initialization."""
        if not isinstance(self.storage, str):
            raise ConfigurationError(
                f"Unsupported storage backend type: {type(self.storage).__name__}. "
                f"Supported: 'memory', 'sqlite', 'cloud'"
            )
        normalized_storage = self.storage.strip().lower()
        if normalized_storage not in ("memory", "sqlite", "cloud"):
            raise ConfigurationError(
                f"Unsupported storage backend: {self.storage!r}. "
                f"Supported: 'memory', 'sqlite', 'cloud'"
            )
        self.storage = normalized_storage

        if self.endpoint is not None:
            if not isinstance(self.endpoint, str) or not self.endpoint.strip():
                raise ConfigurationError("endpoint must be a non-empty URL string when provided.")
            cleaned_ep = self.endpoint.strip().rstrip("/")
            if not (cleaned_ep.startswith("http://") or cleaned_ep.startswith("https://")):
                raise ConfigurationError("endpoint must start with 'http://' or 'https://'.")
            self.endpoint = cleaned_ep

        if self.batch_size < 1:
            raise ConfigurationError("batch_size must be >= 1.")
        if self.max_buffer_size < 1:
            raise ConfigurationError("max_buffer_size must be >= 1.")
        if self.timeout_seconds <= 0:
            raise ConfigurationError("timeout_seconds must be > 0.")
        if self.max_retries < 0:
            raise ConfigurationError("max_retries must be >= 0.")

        if self.storage == "sqlite":
            if not isinstance(self.storage_path, str) or not self.storage_path.strip():
                raise ConfigurationError(
                    "storage_path must be a non-empty path (or ':memory:') when storage='sqlite'."
                )
            self.storage_path = self.storage_path.strip()

        if self.project is not None:
            if not isinstance(self.project, str) or not self.project.strip():
                raise ConfigurationError(
                    "project must be a non-empty string when provided."
                )
            self.project = self.project.strip()

        if self.metadata is None:
            self.metadata = {}
        elif not isinstance(self.metadata, dict):
            raise ConfigurationError("metadata must be a dictionary.")

        if self.retention_days is not None and self.retention_days < 0:
            raise ConfigurationError("retention_days must be non-negative.")

    @classmethod
    def from_env(cls) -> EcoTraceConfig:
        """Create configuration from environment variables (`ECOTRACE_*` with `ADOMO_*` alias support)."""
        retention_raw = _sdk_env("ECOTRACE_RETENTION_DAYS")
        retention_days = int(retention_raw) if retention_raw else None
        return cls(
            api_key=_sdk_env("ECOTRACE_API_KEY"),
            project=_sdk_env("ECOTRACE_PROJECT"),
            storage=_sdk_env("ECOTRACE_STORAGE", "memory") or "memory",
            storage_path=_sdk_env("ECOTRACE_STORAGE_PATH", "ecotrace.db") or "ecotrace.db",
            enabled=(_sdk_env("ECOTRACE_ENABLED", "true") or "true").lower() == "true",
            debug=(_sdk_env("ECOTRACE_DEBUG", "false") or "false").lower() == "true",
            capture_content=(
                (_sdk_env("ECOTRACE_CAPTURE_CONTENT", "false") or "false").lower() == "true"
            ),
            sanitize_content=(
                (_sdk_env("ECOTRACE_SANITIZE_CONTENT", "true") or "true").lower() == "true"
            ),
            allow_capture_override=(
                (_sdk_env("ECOTRACE_ALLOW_CAPTURE_OVERRIDE", "true") or "true").lower()
                == "true"
            ),
            fail_open=(_sdk_env("ECOTRACE_FAIL_OPEN", "true") or "true").lower() == "true",
            retention_days=retention_days,
            endpoint=_sdk_env("ECOTRACE_ENDPOINT") or None,
            batch_size=int(_sdk_env("ECOTRACE_BATCH_SIZE", "20") or "20"),
            flush_interval_seconds=float(_sdk_env("ECOTRACE_FLUSH_INTERVAL", "1.0") or "1.0"),
            max_buffer_size=int(_sdk_env("ECOTRACE_MAX_BUFFER_SIZE", "1000") or "1000"),
            timeout_seconds=float(_sdk_env("ECOTRACE_TIMEOUT_SECONDS", "5.0") or "5.0"),
            max_retries=int(_sdk_env("ECOTRACE_MAX_RETRIES", "3") or "3"),
            environment=_sdk_env("ECOTRACE_ENVIRONMENT") or None,
        )

    def __repr__(self) -> str:
        """Safe repr that does not expose API key."""
        return (
            f"EcoTraceConfig("
            f"api_key={'***' if self.api_key else None}, "
            f"endpoint={self.endpoint!r}, "
            f"project={self.project!r}, "
            f"storage={self.storage!r}, "
            f"capture_content={self.capture_content}, "
            f"sanitize_content={self.sanitize_content}, "
            f"fail_open={self.fail_open}, "
            f"enabled={self.enabled})"
        )
