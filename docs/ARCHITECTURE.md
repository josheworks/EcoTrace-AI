# EcoTrace AI — System Architecture

## Overview

EcoTrace AI is organized into five decoupled layers following the `OBSERVE -> DETECT -> ANALYZE -> OPTIMIZE -> MEASURE` pipeline:

```text
+-------------------------------------------------------------------+
| Layer 5: Platform (Dashboard UI, FastAPI API, Projects, Auth)     |
+-------------------------------------------------------------------+
| Layer 4: Optimization Engine (Recommendations, Before/After Sim)  |
+-------------------------------------------------------------------+
| Layer 3: Workload Intelligence (Analytics & Inefficiency Detectors)|
+-------------------------------------------------------------------+
| Layer 2: Telemetry Engine (Normalization, Privacy, Context, Store)|
+-------------------------------------------------------------------+
| Layer 1: Developer SDK (EcoTrace, start_trace, start_span, @track)|
+-------------------------------------------------------------------+
```

## Core Design Invariants

1. **Logical Requests vs. Provider Attempts:**
   - One logical AI operation = one `Trace`.
   - Sub-operations (LLM calls, tool execution, fallback orchestrators) = `Span`s inside that `Trace`.
   - Individual provider invocations (retries, fallbacks across providers/models) = `ProviderAttempt`s inside a `Span`.
   - Retries and fallbacks never inflate logical user request counts.

2. **Metric Provenance (Data Accuracy):**
   Every measurement carries explicit provenance:
   - `provider_reported`: Token counts extracted directly from provider response usage payloads.
   - `locally_measured`: Wall-clock / monotonic latencies (`latency_ms`, `ttft_ms`, `duration_ms`).
   - `estimated`: Optional client-side estimates (kept in dedicated `estimated_*` fields, never written into `reported_*` fields).
   - `unavailable`: Missing provider usage (`usage_available=False`, `reported_*_tokens=None`), never silently converted to `0`.
   - Pricing: `CostCalculator` returns `None` when pricing for a model is unconfigured.

3. **Privacy by Default:**
   - New trace/span/attempt APIs default to metadata-only (`capture_content=False`): prompts, responses, and raw request/response bodies are not persisted unless explicitly opted in.
   - Request hashes (`SHA-256`) are computed in memory before discarding content so duplicate detection still works without storing raw prompt text.
   - Redaction protects API keys, bearer tokens, authorization headers, and secret patterns across metadata, error messages, and debug logs while preserving numeric token-usage keys (`input_tokens`, `prompt_tokens`, `completion_tokens`, `total_tokens`, `*_token_count`).

4. **Fail-Open Reliability:**
   - Internal telemetry errors (normalization, redaction, event listeners, storage writes) are isolated, recorded in SDK diagnostics/safe logs, and never raise into host application code or alter provider responses/exceptions.

5. **Storage & Migrations:**
   - `BaseStorage` defines the persistence contract implemented by `MemoryStorage` and `SQLiteStorage` (and future PostgreSQL storage in M7).
   - `SQLiteStorage` uses WAL mode, parameterized queries, relational tables (`traces`, `spans`, `provider_attempts`, `request_events`), appropriate indexes, and idempotent schema migrations (`schema_migrations`).
