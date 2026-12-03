# EcoTrace AI — Phase 0 Baseline Audit & Issue Inventory

**Date:** 2026-12-01  
**Baseline Test Run:** `pytest -v` → **104 passed, 3 skipped** (Python 3.12.3)

## Existing Public APIs Inspected
- `EcoTrace(api_key=None, project=None, storage=None, enabled=True, config=None, cost_calculator=None)` (`ecotrace/client.py`)
- `EcoTrace.track(provider, model, prompt, response=None, latency_ms=None, metadata=None, *, capture_content=None, status="success", error=None)` (`ecotrace/client.py`)
- `EcoTrace.start_trace(name="ai_request", metadata=None, *, trace_id=None, capture_content=None)` (`ecotrace/client.py`)
- `@track(...)` (`ecotrace/integrations/decorators.py`)
- `EcoTraceConfig` (`ecotrace/config.py`)
- `create_app`, `run_dashboard` (`ecotrace/dashboard/app.py`)
- `create_platform_router`, `PlatformStore`, `DeploymentConfig`, `TelemetryBatchProcessor`, `UsageMeter` (`ecotrace/platform/`)
- `MemoryStorage`, `SQLiteStorage`, `PostgresStorage` (`ecotrace/storage/`)

## Issue Inventory

| ID | Severity | Area | Affected Files | Description |
|---|---|---|---|---|
| ISSUE-A | High | Privacy & Capture Consistency | `ecotrace/client.py`, `ecotrace/integrations/decorators.py`, `ecotrace/tracking/tracker.py` | `eco.track()` defaults `effective_capture=True` when `capture_content is None`, ignoring `EcoTraceConfig.capture_content=False`; disabled fallback path also ignores `config.capture_content`. |
| ISSUE-B | Critical | Prompt & Response Sanitization | `ecotrace/utils/sanitization.py`, `ecotrace/capture/request.py`, `ecotrace/capture/response.py`, `ecotrace/tracking/tracker.py`, `ecotrace/tracking/lifecycle.py` | Prompts and responses are persisted unsanitized when `capture_content=True`; missing env-var/inline-password/header patterns and fail-safe custom redactor fallback. |
| ISSUE-C | Medium | Python Packaging Metadata | `pyproject.toml` | Declares `requires-python = ">=3.8"` and 3.8/3.9 classifiers while runtime dependencies/syntax target Python 3.10+ and only Python 3.12 is tested. |
| ISSUE-D | High | README & Quickstart Mismatch | `README.md`, `demo_external_chatbot/chatbot.py` | `README.md` passes unsupported `storage_path` to `EcoTrace(...)` and passes `(RequestCapture, ResponseCapture)` to `eco.track(...)`, references `/ecotrace-ai/`, and omits M0–M8 capabilities. |
| ISSUE-E | Critical | Platform Security & CORS | `ecotrace/platform/api.py`, `ecotrace/dashboard/app.py`, `ecotrace/cli.py`, `ecotrace/platform/deployment.py` | `create_app()` allows unauthenticated `POST /api/v1/projects` when `admin_token=None`, exposes unauthenticated `/api/*` alongside `/api/v1/*`, ignores `ECOTRACE_ADMIN_TOKEN`, and sets `CORSMiddleware(allow_origins=["*"], allow_credentials=True)`. |
| ISSUE-F | High | Persistent Usage Accounting & Batch Reliability | `ecotrace/platform/deployment.py`, `ecotrace/platform/api.py`, `ecotrace/storage/postgres.py` | `UsageMeter` is memory-only (lost on restart, no `trace_id` idempotency, no time-range queries); `enforce_retention()` only counts without deleting; `PostgresStorage` lacks `get_trace`/`get_traces`/etc. |
| ISSUE-G | Medium | Similarity Scalability, Dashboard Queries & Analytics Trust | `ecotrace/analysis/similarity.py`, `ecotrace/detection/similarity.py`, `ecotrace/detection/duplicates.py`, `ecotrace/dashboard/service.py`, `ecotrace/optimization/advisor.py` | Pairwise O(N^2) similarity stalls on 1,000–10,000 events; lexical TF-IDF wording overstates semantic understanding; `DashboardService` pulls 100k events into memory and ignores `traces` in `get_overview()`; metadata-only duplicate normalization misses whitespace/case variants. |
