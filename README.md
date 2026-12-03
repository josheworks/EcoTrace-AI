# EcoTrace AI

> **AI Workload Observability & Optimization SDK and Platform**

EcoTrace AI (`ecotrace-ai`) is a lightweight, provider-agnostic Python SDK and observability platform for recording, analyzing, and optimizing AI/LLM workloads.

---

## Core Pipeline

```text
OBSERVE ──> DETECT ──> ANALYZE ──> OPTIMIZE ──> MEASURE
```

- **Observe**: Hierarchical `Trace → Span → ProviderAttempt` telemetry plus legacy `eco.track()`, across OpenAI, OpenRouter, Groq, Gemini, OpenAI-compatible, and custom providers.
- **Detect**: Exact duplicates, lexical/optional-embedding similarity, context size patterns, cost concentration, and retry/latency overhead.
- **Analyze**: Logical request counts (never double-counting fallback/retry attempts), latency percentiles (`P50`, `P95`, sample-gated `P99`), and explicit usage-coverage reporting.
- **Optimize**: Developer-controlled recommendations with findings, evidence, risks, and verification methods.
- **Measure**: Baseline-vs-optimized comparisons without fabricating unmeasured savings.

---

## Installation

Requires **Python 3.10+**.

```bash
pip install ecotrace-ai
```

Optional extras:

```bash
pip install "ecotrace-ai[embeddings]"   # optional sentence-transformers backend
pip install "ecotrace-ai[postgres]"     # optional PostgreSQL DBAPI driver
```

---

## Minimal Quickstart

See [docs/QUICKSTART.md](docs/QUICKSTART.md) for the complete first-time developer guide (including OpenRouter HTTP & OpenAI SDK integration, verification, and troubleshooting).

### 1. Track Your First Request (`eco.track()`)

```python
from ecotrace import EcoTrace

eco = EcoTrace(
    project="shopeasy",
    storage="sqlite",
    capture_content=True,  # opt in to storing sanitized prompt/response text
)

result = eco.track(
    provider="openrouter",
    model="openai/gpt-4o-mini",
    prompt="Where is my order?",
    response="Your order is on its way.",
    latency_ms=420,
)
print(f"Tracked Event: {result.event.request_id} | Duplicate: {result.is_duplicate}")
eco.close()
```

You can also pass a raw OpenRouter JSON response dictionary to `response=...` so EcoTrace extracts `choices`, `prompt_tokens`, `completion_tokens`, `total_tokens`, and OpenRouter metadata automatically:

```python
from ecotrace import EcoTrace

with EcoTrace(project="shopeasy", storage="sqlite", capture_content=True) as eco:
    result = eco.track(
        provider="openrouter",
        model="openai/gpt-4o-mini",
        prompt="Where is my order?",
        response={
            "choices": [{"message": {"content": "Your order is on its way."}}],
            "usage": {"prompt_tokens": 14, "completion_tokens": 7, "total_tokens": 21},
        },
        latency_ms=420,
    )
    print(f"Tokens: {result.event.total_tokens} | Persisted: {len(eco.get_events(project='shopeasy'))}")
```

### 2. Optional OpenAI-Compatible Client Instrumentation (Zero Extra Dependencies)

If you use an OpenAI-compatible client pointed at OpenRouter (`base_url="https://openrouter.ai/api/v1"`), wrap it with `instrument(eco, client)` (shown here with a minimal local mock client):

```python
from types import SimpleNamespace
from ecotrace import EcoTrace
from ecotrace.integrations.openai import instrument

class MockOpenRouterClient:
    base_url = "https://openrouter.ai/api/v1"
    class chat:
        class completions:
            @staticmethod
            def create(**kwargs):
                return {
                    "model": kwargs["model"],
                    "choices": [{"message": {"content": "Your order is on its way."}}],
                    "usage": {"prompt_tokens": 12, "completion_tokens": 6, "total_tokens": 18},
                }

with EcoTrace(project="shopeasy", storage="sqlite", capture_content=True) as eco:
    client = instrument(eco, MockOpenRouterClient())
    resp = client.chat.completions.create(
        model="openai/gpt-4o-mini",
        messages=[{"role": "user", "content": "Where is my order?"}],
    )
    print(resp["choices"][0]["message"]["content"])
```

### 3. Trace-Based Telemetry (Multi-Span / Fallbacks / Streaming)

```python
from ecotrace import EcoTrace, EcoTraceConfig

eco = EcoTrace(
    config=EcoTraceConfig(
        project="customer-chatbot",
        storage="sqlite",
        storage_path="ecotrace.db",
    )
)

with eco.start_trace(name="chat_turn", metadata={"environment": "development"}) as trace:
    with trace.start_span(name="llm_generation", kind="llm") as span:
        with span.attempt(provider="openrouter", model="openai/gpt-4o-mini", prompt="How do I cache LLM calls?") as att:
            # Replace with your real provider call
            raw_response = {
                "choices": [{"message": {"content": "Use deterministic request hashes."}}],
                "usage": {"prompt_tokens": 12, "completion_tokens": 8, "total_tokens": 20},
            }
            att.set_response(raw_response)

report = eco.analyze_traces(project="customer-chatbot")
print(f"Logical requests: {report.total_requests} | Reported tokens: {report.tokens.total_tokens}")
eco.close()
```

---

## Configuration & Content Privacy Settings

By default, `EcoTraceConfig.capture_content` is **`False`** across all tracking APIs (`start_trace()`, `track()`, `@track`):

- **`capture_content=False` (default):** Prompts and responses are **not persisted**. Request hashes are computed in memory so duplicate detection still functions without storing raw text.
- **`capture_content=True, sanitize_content=True` (opt-in with sanitization):** Prompts and responses are persisted after scrubbing API keys, bearer tokens, authorization headers, inline passwords/secrets, and custom patterns.
- **`allow_capture_override=False`:** Locks down per-call `capture_content=True` overrides when strict metadata-only enforcement is required.

```python
from ecotrace import EcoTrace, EcoTraceConfig

# Opt in to sanitized content capture
eco = EcoTrace(
    config=EcoTraceConfig(
        project="my-app",
        capture_content=True,
        sanitize_content=True,
    )
)
```

---

## Provider Integration

Built-in provider adapters:

- `openai` (`OpenAIProvider`)
- `openrouter` (`OpenRouterProvider`)
- `groq` (`GroqProvider`)
- `gemini` (`GeminiProvider`, aliases `google`, `google-genai`)
- `openai-compatible` (`OpenAICompatibleProvider`)
- `generic` (`GenericProvider`)

Register custom adapters with `eco.register_provider(custom_adapter)`. Provider-reported token counts are kept strictly separate from missing usage (`usage_available=False`, `reported_*_tokens=None`).

---

## Storage Configuration

- **In-memory (default):** `EcoTrace(storage="memory")`
- **SQLite (tested persistent backend):** `EcoTrace(storage="sqlite", storage_path="ecotrace.db")` (WAL mode + automatic idempotent schema migrations).
- **PostgreSQL (experimental / driver-optional):** `PostgresStorage` adapter is provided in `ecotrace.storage.postgres`, though SQLite is the currently tested production persistence backend in this repository.

---

## Dashboard Startup

```bash
ecotrace dashboard --host 127.0.0.1 --port 8000 --db ecotrace.db
```

Open `http://127.0.0.1:8000/ecotrace/`. Seed sample events with `--seed`.

---

## Self-Hosted Setup & API Authentication

See [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) and [docs/API_REFERENCE.md](docs/API_REFERENCE.md):

```bash
export ECOTRACE_ADMIN_TOKEN="change-me-strong-token"
export ECOTRACE_CORS_ORIGINS="http://localhost:8000"
docker compose up -d --build
```

Authenticated Platform API (`/api/v1/*`) uses `Authorization: Bearer eco_...` or `X-API-Key: eco_...` headers with strict project isolation and hashed key storage.

---

## Examples

- [docs/QUICKSTART.md](docs/QUICKSTART.md) — First-time developer quickstart guide
- [examples/openrouter_quickstart.py](examples/openrouter_quickstart.py) — End-to-end OpenRouter + SQLite persistence quickstart
- [examples/standalone_chatbot.py](examples/standalone_chatbot.py) — Independent fallback chatbot with SQLite trace persistence
- [examples/basic_tracking.py](examples/basic_tracking.py) — Basic `eco.track()` usage
- [examples/provider_usage.py](examples/provider_usage.py) — Provider normalization formats
- [examples/decorator_usage.py](examples/decorator_usage.py) — `@track` decorator

---

## Troubleshooting

- **`Unconfigured` / `None` cost values:** Configure model rates in `CostCalculator(pricing=...)`; EcoTrace never invents model prices.
- **Prompts/responses appear empty in storage:** Set `capture_content=True` on `EcoTraceConfig` if you explicitly want prompt/response text persisted (metadata-only is the default).
- **Real-provider smoke tests skipped:** Set `ECOTRACE_RUN_REAL_TESTS=1` with `OPENROUTER_API_KEY`, `GROQ_API_KEY`, or `GEMINI_API_KEY`.

---

## License

[MIT License](LICENSE)
