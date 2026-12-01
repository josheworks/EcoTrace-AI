"""EcoTrace AI - Production-oriented AI workload observability and optimization SDK.

Core pipeline:
OBSERVE → DETECT → ANALYZE → OPTIMIZE → MEASURE
"""

from typing import Any

from ecotrace.analysis.report import WorkloadAnalyzer, WorkloadReport
from ecotrace.analysis.workload import (
    AnalyticsFilter,
    TraceAnalyticsReport,
    WorkloadAnalyticsEngine,
)
from ecotrace.detection import (
    DetectionReport,
    InefficiencyDetectionEngine,
    InefficiencyFinding,
)
from ecotrace.optimization import (
    OptimizationAdvisor,
    OptimizationCategory,
    OptimizationComparison,
    OptimizationMeasurer,
    StructuredRecommendation,
)
from ecotrace.capture.request import RequestCapture
from ecotrace.capture.response import ResponseCapture
from ecotrace.client import EcoTrace
from ecotrace.config import EcoTraceConfig
from ecotrace.exceptions import (
    AnalysisError,
    CaptureError,
    ConfigurationError,
    EcoTraceError,
    OptimizationError,
    ProviderError,
    StorageError,
    ValidationError,
)
from ecotrace.integrations.decorators import track
from ecotrace.providers import (
    BaseProvider,
    GeminiProvider,
    GenericProvider,
    GroqProvider,
    OpenAICompatibleProvider,
    OpenAIProvider,
    OpenRouterProvider,
    ProviderErrorCategory,
    ProviderErrorInfo,
    ProviderRegistry,
)
from ecotrace.storage.models import (
    ProviderAttempt,
    RequestEvent,
    Span,
    TelemetryStatus,
    Trace,
    TrackingResult,
    UsageSource,
)
from ecotrace.tracking import get_current_span, get_current_trace
from ecotrace.utils.sanitization import RedactionConfig, Redactor, redact_secrets

__version__ = "0.1.2"


def __getattr__(name: str) -> Any:
    if name in ("create_app", "run_dashboard"):
        from ecotrace.dashboard.app import create_app, run_dashboard

        return create_app if name == "create_app" else run_dashboard
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__all__ = [
    "EcoTrace",
    "EcoTraceConfig",
    "Trace",
    "Span",
    "ProviderAttempt",
    "TelemetryStatus",
    "UsageSource",
    "RequestEvent",
    "TrackingResult",
    "RequestCapture",
    "ResponseCapture",
    "BaseProvider",
    "ProviderRegistry",
    "ProviderErrorCategory",
    "ProviderErrorInfo",
    "OpenAICompatibleProvider",
    "OpenAIProvider",
    "OpenRouterProvider",
    "GeminiProvider",
    "GroqProvider",
    "GenericProvider",
    "RedactionConfig",
    "Redactor",
    "redact_secrets",
    "get_current_trace",
    "get_current_span",
    "WorkloadReport",
    "WorkloadAnalyzer",
    "WorkloadAnalyticsEngine",
    "AnalyticsFilter",
    "TraceAnalyticsReport",
    "InefficiencyDetectionEngine",
    "DetectionReport",
    "InefficiencyFinding",
    "OptimizationAdvisor",
    "OptimizationCategory",
    "StructuredRecommendation",
    "OptimizationMeasurer",
    "OptimizationComparison",
    "track",
    "create_app",
    "run_dashboard",
    # Exceptions
    "EcoTraceError",
    "ConfigurationError",
    "ProviderError",
    "StorageError",
    "ValidationError",
    "CaptureError",
    "AnalysisError",
    "OptimizationError",
]
