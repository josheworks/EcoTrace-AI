# EcoTrace AI — First-Time Developer Quickstart

This guide shows you how to install EcoTrace AI, capture your first OpenRouter request in a few lines of Python, persist telemetry to SQLite, and inspect it in the dashboard — without reading any SDK internals.

---

## 1. What EcoTrace AI Does

EcoTrace AI (`ecotrace-ai`) is an AI workload observability and optimization SDK for Python. It helps you:

- Capture AI request and response telemetry (latency, model, provider, metadata, and provider-reported token usage).
- Detect exact duplicate and semantically similar prompts.
- Inspect token consumption and identify cost/latency optimization opportunities.
- View recorded telemetry in a built-in FastAPI web dashboard.

---

## 2. Installation

Requires **Python 3.10+**.

```bash
pip install ecotrace-ai
```

---

## 3. Initialize EcoTrace

Initialize `EcoTrace` with a `project` name and persistent `"sqlite"` storage (writes to `ecotrace.db` in the current directory by default):

```python
from ecotrace import EcoTrace

eco = EcoTrace(
    project="shopeasy",
    storage="sqlite",
)
```

> **Privacy Default (`capture_content=False`):**
> By default, EcoTrace stores metadata, token counts, latency, and a deterministic prompt hash — **not** raw prompt or response text.
> If you want prompt and response text stored in the database and visible in the dashboard (with API keys and bearer tokens automatically scrubbed), pass `capture_content=True`:
>
> ```python
> eco = EcoTrace(
>     project="shopeasy",
>     storage="sqlite",
>     capture_content=True,
> )
> ```

---

## 4. Capture One AI Request

Track a single request/response with `eco.track()`:

```python
from ecotrace import EcoTrace

eco = EcoTrace(
    project="shopeasy",
    storage="sqlite",
    capture_content=True,
)

result = eco.track(
    provider="openrouter",
    model="openai/gpt-4o-mini",
    prompt="Where is my order?",
    response="Your order is on its way.",
    latency_ms=420,
    metadata={"feature": "order_support"},
)

print("Recorded request ID:", result.event.request_id)
print("Duplicate:", result.is_duplicate)
eco.close()
```

You can also pass `capture_content=True` on an individual `eco.track(..., capture_content=True)` call if the client was created with the default `capture_content=False`.

---

## 5. Integrate with OpenRouter

OpenRouter exposes an OpenAI-compatible Chat Completions API at `https://openrouter.ai/api/v1`. EcoTrace has a built-in `"openrouter"` adapter that understands OpenRouter response payloads (including `choices`, `usage.prompt_tokens`, `usage.completion_tokens`, `usage.total_tokens`, and OpenRouter `provider` metadata).

### Option A — Manual Tracking with `eco.track()` (Recommended Starting Point)

Works with **any** HTTP library (`urllib`, `requests`, `httpx`, or `openai`):

```python
import json
import os
import time
import urllib.request
from ecotrace import EcoTrace

eco = EcoTrace(
    project="shopeasy",
    storage="sqlite",
    capture_content=True,
)

prompt = "Where is my order?"
model = "openai/gpt-4o-mini"

payload = {
    "model": model,
    "messages": [{"role": "user", "content": prompt}],
}

req = urllib.request.Request(
    "https://openrouter.ai/api/v1/chat/completions",
    data=json.dumps(payload).encode("utf-8"),
    headers={
        "Authorization": f"Bearer {os.environ['OPENROUTER_API_KEY']}",
        "Content-Type": "application/json",
    },
    method="POST",
)

start = time.perf_counter()
with urllib.request.urlopen(req, timeout=30) as resp:
    raw_response = json.loads(resp.read().decode("utf-8"))
latency_ms = (time.perf_counter() - start) * 1000.0

# Pass the full OpenRouter JSON response directly to eco.track()
result = eco.track(
    provider="openrouter",
    model=model,
    prompt=prompt,
    response=raw_response,
    latency_ms=round(latency_ms, 2),
    metadata={"endpoint": "order_status"},
)

print("Answer:", raw_response["choices"][0]["message"]["content"])
print(
    f"Tokens: in={result.event.input_tokens}, "
    f"out={result.event.output_tokens}, "
    f"total={result.event.total_tokens}, "
    f"usage_available={result.event.usage_available}"
)
eco.close()
```

### Option B — Optional Automatic Instrumentation for OpenAI SDK Clients

If your app uses the `openai` Python SDK pointed at OpenRouter (`pip install openai`), you can wrap `client.chat.completions.create` with `instrument(eco, client)`:

```python
import os
from openai import OpenAI
from ecotrace import EcoTrace
from ecotrace.integrations.openai import instrument

eco = EcoTrace(project="shopeasy", storage="sqlite", capture_content=True)

client = OpenAI(
    base_url="https://openrouter.ai/api/v1",
    api_key=os.environ["OPENROUTER_API_KEY"],
)

# Automatically records provider="openrouter", model, prompt, response,
# token usage, and latency on every chat.completions.create() call.
instrument(eco, client)

completion = client.chat.completions.create(
    model="openai/gpt-4o-mini",
    messages=[{"role": "user", "content": "Where is my order?"}],
)
print(completion.choices[0].message.content)
eco.close()
```

`instrument()` never alters your OpenAI request or response, never stores API keys or `Authorization` headers, and is fail-open if telemetry fails.

---

## 6. Persist Telemetry Across Restarts

When `storage="sqlite"` is used, EcoTrace saves events to `ecotrace.db` (or a custom path via `storage_path="data/shopeasy.db"`). Existing databases are opened and migrated safely — never overwritten.

```python
from ecotrace import EcoTrace

with EcoTrace(project="shopeasy", storage="sqlite", storage_path="ecotrace.db") as eco:
    events = eco.get_events(project="shopeasy")
    print(f"Persisted events for shopeasy: {len(events)}")
```

> Note: Calling `eco.get_events()` without `project=...` returns events from the **current** Python session only. Pass `project="shopeasy"` (or `all_sessions=True`) to read events from previous runs.

---

## 7. Launch the Dashboard

Launch the built-in FastAPI dashboard against the same SQLite database:

```bash
ecotrace dashboard --host 127.0.0.1 --port 8000 --db ecotrace.db
```

Or launch it directly from Python:

```python
from ecotrace import EcoTrace

eco = EcoTrace(project="shopeasy", storage="sqlite", storage_path="ecotrace.db")
eco.launch_dashboard(host="127.0.0.1", port=8000)
```

Then open **http://127.0.0.1:8000/ecotrace/** in your browser.

---

## 8. Verify That Events Were Recorded

### In Python

```python
from ecotrace import EcoTrace

with EcoTrace(project="shopeasy", storage="sqlite", storage_path="ecotrace.db") as eco:
    events = eco.get_events(project="shopeasy")
    for ev in events:
        print(
            ev.request_id,
            ev.provider,
            ev.model,
            f"tokens={ev.total_tokens} (reported={ev.usage_available})",
            f"latency_ms={ev.latency_ms}",
        )
```

### Via the Dashboard API

With `ecotrace dashboard` running:

```bash
curl "http://127.0.0.1:8000/api/overview?project=shopeasy"
curl "http://127.0.0.1:8000/api/requests?project=shopeasy"
```

---

## 9. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| Prompt is `""` and response is `None` in storage / dashboard | Privacy default `capture_content=False` is active | Pass `capture_content=True` to `EcoTrace(...)` or `eco.track(..., capture_content=True)` |
| `usage_available` is `False` and `reported_*_tokens` are `None` | Response did not include a `usage` object (e.g., plain string response or provider omitted usage) | EcoTrace never invents token counts; pass the full OpenRouter JSON/SDK response dict/object to `eco.track(..., response=raw_response)` |
| `eco.get_events()` returns `[]` in a new Python process | `get_events()` defaults to the current in-process session ID | Pass `eco.get_events(project="shopeasy")` or `eco.get_events(all_sessions=True)` |
| Dashboard shows 0 events | Dashboard started against a different `--db` path, or SDK used `storage="memory"` | Initialize with `storage="sqlite"` and pass the same `--db` path to `ecotrace dashboard` |
| `estimated_cost_usd` is `None` | Model pricing is not configured | EcoTrace never invents prices; pass `cost_calculator=CostCalculator(pricing=...)` if you want cost estimates |
| `ConfigurationError: Unsupported storage backend` | `storage` was set to something other than `"memory"` or `"sqlite"` | Use `storage="sqlite"` (persistent) or `storage="memory"` (in-memory) |
