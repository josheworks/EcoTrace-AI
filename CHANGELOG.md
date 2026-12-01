# Changelog

All notable changes to EcoTrace AI are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/2.0.0.html).

## [Unreleased]

### Added — Milestone M0 (Reliable Telemetry Foundation)
- Added `Trace`, `Span`, `ProviderAttempt`, `TelemetryStatus`, and `UsageSource` models in `ecotrace/storage/models.py`, with backward-compatible correlation fields on `RequestEvent`.
- Added `eco.start_trace()`, `trace.start_span()`, `span.attempt()`, and `span.record_attempt()` sync/async context-manager lifecycle APIs with `contextvars` propagation (`ecotrace/tracking/context.py`, `ecotrace/tracking/lifecycle.py`).
- Added `OpenRouterProvider` (`ecotrace/providers/openrouter.py`) and updated `ResponseCapture` and all providers to distinguish provider-reported usage from unavailable usage (`usage_available=False`, `reported_*_tokens=None`).
- Added metadata-only trace capture default (`EcoTraceConfig.capture_content=False`), `RedactionConfig`, `Redactor`, `sanitize_error_message`, and OpenRouter/Anthropic/HF/URL credential patterns while preserving numeric `*_tokens` keys (`ecotrace/utils/sanitization.py`).
- Added `StreamWrapper` and `AsyncStreamWrapper` (`ecotrace/capture/streaming.py`) for zero-copy streaming telemetry, TTFT tracking, and early-close cancellation detection.
- Added async function support and fail-open error handling to `@track` (`ecotrace/integrations/decorators.py`), `Tracker`, and `EcoTrace`.
- Added SQLite `traces`, `spans`, `provider_attempts`, and `schema_migrations` tables with idempotent migrations for existing databases (`ecotrace/storage/sqlite.py`) and matching `MemoryStorage` support.
- Added independent `examples/standalone_chatbot.py`, `tests/test_m0_telemetry_foundation.py`, and gated `tests/test_smoke_providers.py`.

### Added — Milestone M1 (Provider Integration Framework)
- Added plugin-friendly `ProviderRegistry` with aliases, lazy factories, and entry-point discovery without hardcoded fallback order (`ecotrace/providers/registry.py`).
- Added unified `classify_provider_error`, `ProviderErrorCategory`, and `ProviderErrorInfo` (`ecotrace/providers/errors.py`).
- Added `OpenAICompatibleProvider` (`ecotrace/providers/openai_compatible.py`) and provider-specific metadata/model extraction for OpenAI, OpenRouter, Groq (`x_groq`), and Gemini.
- Added `span.call()` and `span.acall()` wrappers in `ActiveSpan` (`ecotrace/tracking/lifecycle.py`).
- Added `tests/test_m1_provider_framework.py`.

### Added — Milestone M2 (Workload Analytics Engine)
- Added `WorkloadAnalyticsEngine`, `AnalyticsFilter`, `TraceAnalyticsReport`, `LatencySummary`, and `TokenCoverageSummary` (`ecotrace/analysis/workload.py`).
- Added `EcoTrace.analyze_traces()` (`ecotrace/client.py`) aggregating logical traces without double-counting retry/fallback attempts, with project/provider/model/request-type/interval grouping and strict unavailable vs. zero distinction.
- Added `tests/test_m2_workload_analytics.py`.

### Added — Milestone M3 (Workload Inefficiency Detection)
- Added `ecotrace/detection/` package with `ExactDuplicateDetector`, `SemanticSimilarityDetector`, `ContextEfficiencyDetector`, `CostInefficiencyDetector`, `LatencyInefficiencyDetector`, and `InefficiencyDetectionEngine`.
- Added `EcoTrace.detect_inefficiencies()` (`ecotrace/client.py`) enforcing project boundaries, evidence payloads, confidence scores, and conservative caveats.
- Added `tests/test_m3_inefficiency_detection.py`.

### Added — Milestone M4 (Optimization Intelligence)
- Added `OptimizationAdvisor`, `OptimizationCategory`, and `StructuredRecommendation` (`ecotrace/optimization/advisor.py`) across all 7 optimization categories without mutating host application behavior.
- Added `OptimizationMeasurer` and `OptimizationComparison` (`ecotrace/optimization/measurement.py`) for baseline-vs-optimized verification.
- Added `EcoTrace.recommend_optimizations()` and `EcoTrace.measure_optimization()` (`ecotrace/client.py`).
- Added `tests/test_m4_optimization_intelligence.py`.

### Added — Milestone M5 (Dashboard and Developer Experience)
- Extended `DashboardService` and FastAPI dashboard routes (`/api/traces`, `/api/traces/{trace_id}`, `/api/providers`, `/api/intelligence`, `/api/optimizations`, `/api/optimizations/compare`).
- Upgraded `ecotrace/dashboard/static/dashboard.html` with Trace Explorer (span/attempt hierarchy), Provider Analytics, Workload Intelligence, and Optimization Center views, and fixed null-cost rendering.
- Added `tests/test_m5_dashboard.py`.

### Added — Milestone M6 (Platform API and Project Management)
- Added `ecotrace/platform/` (`Project`, `APIKeyRecord`, `PlatformStore`, `create_platform_router`) with hashed API keys, scopes, and strict cross-project isolation under `/api/v1`.
- Added `delete_project_data()` across `BaseStorage`, `MemoryStorage`, and `SQLiteStorage`.
- Added `tests/test_m6_platform_api.py`.

### Added — Milestone M7 (Self-Hosted and SaaS Architecture)
- Added `DeploymentConfig`, `TelemetryBatchProcessor`, `UsageMeter`, and `enforce_retention` (`ecotrace/platform/deployment.py`).
- Added `PostgresStorage` and `POSTGRES_SCHEMA_SQL` (`ecotrace/storage/postgres.py`) with pluggable DBAPI connector.
- Added `Dockerfile`, `docker-compose.yml`, and `.dockerignore` for persistent SQLite self-hosted deployment.
- Added `tests/test_m7_deployment_and_saas.py`.
