# EcoTrace AI — Master Roadmap

**Product Mission:** Help developers and organizations observe, analyze, and optimize AI application workloads across efficiency, token consumption, duplicate requests, context usage, provider performance, latency, and cost.

**Core Product Loop:** `OBSERVE -> DETECT -> ANALYZE -> OPTIMIZE -> MEASURE`

**Baseline (Audited):** 58 passing unit/integration tests across 17 test files (`ecotrace-ai` v0.1.2).

---

## Five-Layer Architecture

1. **Layer 1 — Developer SDK:** `EcoTrace`, `start_trace()`, `start_span()`, `record_attempt()`, `eco.track()`, `@track`, streaming & async instrumentation.
2. **Layer 2 — Telemetry Engine:** Normalization, trace/span/attempt correlation via `contextvars`, provider usage extraction, privacy-by-default metadata capture, secret redaction, fail-open guards, persistence.
3. **Layer 3 — Workload Intelligence:** Aggregate workload analytics (M2) and structured inefficiency detectors for exact duplicates, semantic similarity, context efficiency, cost, and latency (M3).
4. **Layer 4 — Optimization Engine:** Explainable, developer-controlled recommendations and baseline-vs-optimized measurement (M4).
5. **Layer 5 — Platform:** FastAPI observability dashboard (M5), authenticated multi-project Platform API (M6), self-hosted Docker/SQLite and SaaS-ready PostgreSQL/multi-tenant architecture (M7), security & performance hardening (M8).

---

## Milestones

### M0 — Reliable Telemetry Foundation
- `Trace`, `Span`, `ProviderAttempt` models + backward-compatible `RequestEvent` linkage.
- `contextvars`-based trace/span context propagation (`with eco.start_trace(...)`, `async with eco.start_trace(...)`).
- Provider error, timeout, and cancellation tracking.
- Explicit metric provenance: provider-reported vs. locally measured vs. estimated vs. unavailable (never fabricating token counts or turning missing usage into `0`).
- Privacy-by-default metadata-only trace capture with explicit opt-in `capture_content` and secret redaction (fixing `*_tokens` key collisions).
- Fail-open SDK execution (telemetry failures never crash host applications or alter provider exceptions/responses).
- Sync, async, streaming, and cancellation support.
- SQLite `traces`, `spans`, `provider_attempts` persistence + idempotent schema migrations.
- Independent tests + standalone chatbot/example + gated real-provider smoke tests.

### M1 — Provider Integration Framework
- Plugin-friendly provider adapter registry (`register_provider`, entry/protocol contract) with no hardcoded fallback ordering.
- Normalized adapters for OpenAI-compatible APIs, OpenRouter, Groq, and Gemini.
- Unified error classification (rate-limit, timeout, auth/permanent, server/transient, cancelled), streaming chunk accumulation, async normalization, and usage metadata extraction.

### M2 — Workload Analytics Engine
- Reliable workload analytics engine aggregating across logical traces (`Trace`) and attempts without double-counting retry/fallback attempts as independent user requests.
- Configurable time ranges, project/provider/model/interval/request-type grouping, reported usage coverage, P50/P95/P99 latency (with statistical meaningfulness guard), retry frequency, and cost breakdown (distinct `None` when pricing unconfigured).

### M3 — Workload Inefficiency Detection
- Independent, structured detectors emitting findings with `evidence`, `confidence`, and `finding_id`:
  - Exact Duplicate Detection (configurable normalization, time windows, project boundaries, privacy-preserving hashes).
  - Semantic Similarity (optional embeddings or built-in vector fallback, project-scoped).
  - Context Efficiency (repeated system/prefix context, oversized inputs, conservative evidence-based claims).
  - Cost Inefficiency (expensive repeats, spikes, substitution candidates).
  - Latency Inefficiency (slow requests, provider variance, retry overhead).

### M4 — Optimization Intelligence
- Structured optimization recommendations (`finding`, `explanation`, `evidence`, `expected_benefit`, `confidence`, `implementation_suggestion`, `risk`, `verification_method`) across caching, context reduction, model/provider selection, prompt efficiency, batching, and retry policies.
- Opt-in only (no automatic mutation of application behavior).
- Baseline-vs-optimized measurement engine comparing token, latency, cost, request, and error-rate deltas with strict baseline validation.

### M5 — Dashboard and Developer Experience
- Upgrade existing FastAPI dashboard & static UI (`ecotrace/dashboard/`) with Overview, Trace Explorer (trace list/details/span hierarchy/attempts), Provider Analytics, Workload Intelligence, Optimization Center, and Project Settings.

### M6 — Platform API and Project Management
- Secure FastAPI Platform API: project registration, API key management/hashing, project-scoped authentication & authorization, trace/analytics/recommendation/usage endpoints, export & deletion.

### M7 — Self-Hosted and SaaS Architecture
- Self-hosted Docker, `docker-compose`, env-driven config, persistent SQLite volume.
- SaaS-ready storage abstraction, PostgreSQL schema/adapter design, tenant/project isolation, usage metering, and safe background ingestion/retention hooks.

### M8 — Security and Production Readiness
- Security, concurrency, migration, storage-failure, and load/overhead benchmarks.
- Full documentation suite (`docs/`) and release checklist validation.
