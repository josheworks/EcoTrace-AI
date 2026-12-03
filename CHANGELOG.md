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

### Added & Changed — Milestones M8–M12 (Production Readiness Hardening)
- Added M8 concurrency, restart recovery, input validation, and overhead benchmark (`benchmarks/sdk_overhead.py`, `tests/test_m8_security_and_readiness.py`).
- Hardened privacy & sanitization: consistent `capture_content=False` enforcement across `EcoTrace.track()`, `start_trace()`, `@track`, disabled/fail-open paths, prompt/response secret redaction (`sanitize_content`), normalized + exact prompt hashes (`ecotrace/utils/hashing.py`, `ecotrace/utils/sanitization.py`, `tests/test_m9_privacy_and_sanitization.py`).
- Updated `pyproject.toml` to `requires-python = ">=3.10"` with `embeddings`, `postgres`, and `dev` optional extras; rewrote `README.md` and fixed `examples/ecotrace_demo.py` (`tests/test_m9_packaging_and_docs.py`).
- Hardened platform security & CORS: `POST /api/v1/projects` fails closed (`403`) without `admin_token` unless `allow_open_registration=True`; SaaS / `require_dashboard_auth` mode gates global `/api/*` dashboard routes; unsafe `CORS` wildcard + credentials rejected (`tests/test_m10_platform_security.py`).
- Added SQLite-backed `PersistentUsageLedger` (`ecotrace/platform/usage.py`), idempotent per-`(project_id, trace_id)` usage ledger, `/api/v1/usage/audit`, `QuotaPolicy`/`QuotaStatus`, actual `delete_traces_before()` retention execution, complete `PostgresStorage` trace/span/attempt CRUD, and `TelemetryBatchProcessor` overflow/error/flush hardening (`tests/test_m10_usage_and_reliability.py`).
- Optimized similarity search with precomputed `PromptFeatures` and rarest-key-first `BuiltInVectorSimilarity.select_candidate_indices` + honest non-embedding lexical fallback labeling (`ecotrace/analysis/similarity.py`, `ecotrace/detection/similarity.py`), normalized-vs-exact duplicate hashing (`ecotrace/detection/duplicates.py`), SQL-level trace summary and paginated fast-paths (`ecotrace/storage/sqlite.py`, `ecotrace/dashboard/service.py`), distinct `"Estimated opportunity"` vs `"Measured improvement"` labels (`ecotrace/optimization/`), and similarity scaling benchmark (`benchmarks/similarity_scale.py`, `tests/test_m11_scalability_and_analytics.py`).
