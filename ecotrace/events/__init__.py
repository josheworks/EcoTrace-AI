"""EcoTrace versioned Unified Event Schema and validation helpers."""

from ecotrace.events.proxy import build_proxy_unified_event
from ecotrace.events.schema import (
    CURRENT_SCHEMA_VERSION,
    SUPPORTED_SCHEMA_VERSIONS,
    IntegrationSource,
    UnifiedEvent,
    compute_system_prompt_hash,
)
from ecotrace.events.validation import (
    check_tenant_payload_mismatch,
    validate_and_normalize_event,
)

__all__ = [
    "CURRENT_SCHEMA_VERSION",
    "SUPPORTED_SCHEMA_VERSIONS",
    "IntegrationSource",
    "UnifiedEvent",
    "compute_system_prompt_hash",
    "validate_and_normalize_event",
    "check_tenant_payload_mismatch",
    "build_proxy_unified_event",
]
