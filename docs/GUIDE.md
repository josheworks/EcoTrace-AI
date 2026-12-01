# EcoTrace AI — Developer Guide

## 1. Installation
```bash
pip install -e .
```
Core SDK features (`EcoTrace`, `start_trace`, `start_span`, `SQLiteStorage`, `MemoryStorage`, analytics, detectors, optimizer) require Python 3.8+ (tested on Python 3.12) and have zero mandatory runtime dependencies beyond the standard library. FastAPI and Uvicorn are required for the Dashboard and Platform API.

## 2. Quick Start
```python
from ecotrace import EcoTrace, EcoTraceConfig

eco = EcoTrace(config=EcoTraceConfig(project="my-app", storage="sqlite", storage_path="ecotrace.db"))

with eco.start_trace(name="chatbot_turn", metadata={"environment": "production"}) as trace:
    with trace.start_span(name="llm_generation", kind="llm") as span:
        with span.attempt(provider="openrouter", model="openai/gpt-4o-mini") as att:
            # Call your provider SDK normally, then attach raw response:
            att.set_response({
                "choices": [{"message": {"content": "Hello!"}}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
            })
```

## 3. SDK Architecture
See [ARCHITECTURE.md](ARCHITECTURE.md) for the five-layer breakdown: Developer SDK → Telemetry Engine → Workload Intelligence → Optimization Engine → Platform.

## 4. Trace, Span, and ProviderAttempt APIs
- `eco.start_trace(name, metadata=None, *, trace_id=None, capture_content=None)` (sync `with` and `async with`)
- `trace.start_span(name, kind="custom", metadata=None, parent_span_id=None)` (sync `with` and `async with`)
- `span.attempt(provider, model="unknown", ...)` (context manager recording latency, status, error classification, usage)
- `span.record_attempt(provider, model="unknown", status="success", ...)` (imperative recording)
- `span.call(provider, model, fn, *args, **kwargs)` and `await span.acall(...)`

## 5. Provider Integrations
Built-in adapters registered on `EcoTrace.providers` (`ProviderRegistry`):
- `openai` (`OpenAIProvider`)
- `openrouter` (`OpenRouterProvider`)
- `groq` (`GroqProvider`)
- `gemini` (`GeminiProvider`, aliases: `google`, `google-genai`, `vertex-gemini`)
- `openai-compatible` (`OpenAICompatibleProvider` for Together, Fireworks, vLLM, Ollama, etc.)
- `generic` (`GenericProvider`)

Register custom adapters with `eco.register_provider(my_adapter)` or Python entry points under `"ecotrace.providers"`.

## 6. Async Integration
Use `async with eco.start_trace(...)`, `async with trace.start_span(...)`, `async with span.attempt(...)`, `await span.acall(...)`, or `@track` on `async def` functions. Context propagates automatically via `contextvars`.

## 7. Streaming
Wrap sync or async iterators with `att.wrap_stream(stream)` or `att.wrap_async_stream(stream)`. Chunks are yielded unchanged while recording `ttft_ms`, `latency_ms`, final chunk usage (if emitted), and early-close cancellation (`TelemetryStatus.CANCELLED`).

## 8. Privacy & 9. Redaction
- **Metadata-only default:** `EcoTraceConfig.capture_content` defaults to `False`. Trace/span/attempt APIs compute `request_hash` in memory and discard prompt/response text unless `capture_content=True`.
- **Legacy compatibility:** `eco.track()` preserves legacy content capture unless `capture_content=False` is passed.
- **Redaction:** `Redactor` / `redact_secrets` scrub OpenAI, OpenRouter, Groq, Gemini, Anthropic, HuggingFace keys, Bearer headers, URL credentials, and sensitive dict keys while preserving numeric token metrics (`prompt_tokens`, `input_tokens`, `native_tokens_prompt`, etc.).

## 10. Storage & 17. Migration Guides
- `MemoryStorage` for ephemeral testing.
- `SQLiteStorage(db_path)` uses WAL mode, foreign keys, and automatic idempotent `schema_migrations` (upgrading legacy `request_events`-only databases safely).
- `PostgresStorage(dsn)` provides a SaaS-ready adapter using pluggable DBAPI connections (`psycopg` / `psycopg2`).

## 11. Analytics, 12. Inefficiency Detection, & 13. Optimization
- `eco.analyze_traces(...)` → `TraceAnalyticsReport` (logical requests without double-counting retries, strict `None` for unavailable metrics).
- `eco.detect_inefficiencies(...)` → `DetectionReport` across exact duplicates, semantic similarity, context efficiency, cost, and latency.
- `eco.recommend_optimizations(...)` → `List[StructuredRecommendation]` (developer-controlled, opt-in).
- `eco.measure_optimization(baseline_traces, optimized_traces)` → `OptimizationComparison` (validates both sets before claiming savings).

## 14. Dashboard & 18. Troubleshooting
Launch the local dashboard:
```bash
ecotrace dashboard --host 127.0.0.1 --port 8000 --db ecotrace.db
```
- **Missing costs / `None` values:** Configure model rates in `CostCalculator(pricing=...)`; EcoTrace never invents prices.
- **Real provider smoke tests skipped:** Set `ECOTRACE_RUN_REAL_TESTS=1` along with `OPENROUTER_API_KEY`, `GROQ_API_KEY`, or `GEMINI_API_KEY`.
- **Telemetry failures:** Inspect `eco.telemetry_errors` and `eco.telemetry_error_count`; fail-open mode prevents telemetry exceptions from crashing your app.
