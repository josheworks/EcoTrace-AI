# EcoTrace AI — API Reference

## Python SDK Entry Points
- `EcoTrace(api_key=None, project=None, storage=None, enabled=True, config=None, cost_calculator=None, endpoint=None, batch_size=20, flush_interval_seconds=1.0, max_buffer_size=1000, timeout_seconds=5.0, max_retries=3, environment=None)`
  - `start_trace(name="ai_request", metadata=None, *, trace_id=None, capture_content=None) -> ActiveTrace`
  - `track(provider, model, prompt, response=None, latency_ms=None, metadata=None, *, capture_content=None, status="success", error=None) -> TrackingResult`
  - `flush(timeout=5.0) -> bool` — Flush buffered events to EcoTrace Cloud.
  - `cloud_stats -> Optional[Dict[str, Any]]` — Cloud exporter delivery counters (`sent_count`, `duplicate_count`, `failed_count`, `dropped_count`, `retried_count`, `pending_count`).
  - `close() -> None` — Flush exporter and close local storage.
  - `get_trace`, `get_traces`, `get_attempts`, `analyze`, `analyze_traces`, `detect_inefficiencies`, `recommend_optimizations`, `measure_optimization`.
- Proxy contract helper: `build_proxy_unified_event(...)` in `ecotrace.events` constructs a validated `UnifiedEvent` with `integration_source="proxy"`.

## Cloud Ingestion & Multi-Tenant Platform API (`/api/v1`)
Authentication via `Authorization: Bearer et_live_...` or `X-API-Key: et_live_...` (legacy `eco_...` keys also supported). Every request enforces tenant & project isolation resolved strictly from the hashed API key, plus request-size limits (`413`), sliding-window rate limits (`429`), ingestion timeouts (`408`), and correlation headers (`X-Request-ID`, `X-Trace-ID`).

### Health & Provisioning
- `GET /api/v1/health` — Public health check verifying DB connectivity (`200` healthy / `503` degraded).
- `POST /api/v1/organizations` (`X-Admin-Token`) — Create an organization (tenant), initial project, and `et_live_` admin key.
- `POST /api/v1/projects` (`X-Admin-Token`) — Register a project (optionally inside an existing `tenant_id`).
- `GET /api/v1/projects` (`dashboard`/`read`) — List projects belonging to the authenticated tenant.
- `GET /api/v1/projects/me` (`dashboard`/`read`) — Authenticated project and organization metadata.
- `PATCH /api/v1/projects/me` (`admin`) — Update project `retention_days`, `capture_content_allowed`, or `environment` policy (audited).
- `POST /api/v1/organizations/projects` (`admin`) — Create an additional project strictly within the authenticated organization (audited).
- `GET /api/v1/organizations/users` (`admin`) — List users belonging to the authenticated organization.
- `POST /api/v1/organizations/users` (`admin`) — Create a user (`owner`, `admin`, `member`, `viewer`) strictly within the authenticated organization (audited).

### API Key Management & Audit
- `GET /api/v1/projects/keys` (`admin`) — List project API key metadata (hashes omitted).
- `POST /api/v1/projects/keys` (`admin`) — Issue scoped API key (`scopes`: `ingest`, `dashboard`, `admin`; optional `expires_in_days`).
- `POST /api/v1/projects/keys/{key_id}/rotate` (`admin`) — Issue replacement `et_live_` key and revoke previous key.
- `DELETE /api/v1/projects/keys/{key_id}` (`admin`) — Revoke key within project.
- `GET /api/v1/audit-logs` (`admin`) — Retrieve tenant/project security audit trail.

### Unified Event Ingestion (SDK & Proxy)
- `POST /api/v1/ingest/events` (`ingest`/`write`) — Validate, normalize, redact, and idempotently ingest a single `UnifiedEvent` (`schema_version="1.0"`). Rejects malformed payloads (`422`) and cross-tenant spoofing (`403`).
- `POST /api/v1/ingest/batch` (`ingest`/`write`) — Batch ingestion (`{"events": [...]}`) with per-item validation, idempotent deduplication (`event_id`), and `207 Multi-Status` reporting on partial failure.

### Observability, Detections, Analytics & Savings
- `GET /api/v1/overview?time_range=&start_time=&end_time=` (`dashboard`/`read`) — Observed KPIs, duplicate summary, estimated opportunities, verified savings, model/provider usage, daily trends.
- `GET /api/v1/events?provider=&model=&request_status=&integration_source=&environment=&search=&start_time=&end_time=&limit=50&offset=0` (`dashboard`/`read`) — Paginated, filtered unified events.
- `GET /api/v1/analytics?time_range=&start_time=&end_time=` (`dashboard`/`read`) — SQL-aggregated observed, duplicate, estimated, model/provider/project, daily & weekly analytics.
- `GET /api/v1/detections?detection_type=&status=&time_range=&start_time=&end_time=&limit=50&offset=0` (`dashboard`/`read`) — Exact duplicate, semantic similarity, and context efficiency detections (explicitly labeled as estimated opportunities).
- `GET /api/v1/savings` (`dashboard`/`read`) — Strictly separated `estimated` opportunities vs. `verified` measured savings and `optimization_records`.
- `POST /api/v1/savings/measure` (`admin`) — Measure and persist verified before/after savings across two time windows.
- `GET /api/v1/settings` (`dashboard`/`read`) — Tenant-safe storage dialect, project policy, and model pricing reference.
- `POST /api/v1/retention/enforce` (`admin`) — Enforce retention policy on `unified_events` for the authenticated project (audited).
- `GET /api/v1/recommendations`, `GET /api/v1/usage`, `GET /api/v1/usage/audit`, `GET /api/v1/export`, `DELETE /api/v1/data`.

### Legacy Trace Endpoints (Preserved)
- `POST /api/v1/telemetry/traces` (`ingest`/`write`)
- `GET /api/v1/telemetry/traces` (`dashboard`/`read`)
- `GET /api/v1/telemetry/traces/{trace_id}` (`dashboard`/`read`)

## OpenAI-Compatible Proxy / Base URL Endpoints
Customers can route any OpenAI-compatible SDK (`OpenAI(base_url=...)`) through Adomo without rewriting application code:
- `POST /v1/chat/completions` — Default OpenAI-compatible proxy (`provider` defaults to `openai`, or `X-EcoTrace-Provider`).
- `POST /proxy/{provider}/v1/chat/completions` — Provider-scoped proxy (`openai`, `openrouter`, `groq`, or custom with `X-EcoTrace-Upstream-URL`).
- `POST /api/v1/proxy/chat/completions` and `POST /api/v1/proxy/{provider}/v1/chat/completions` — API-prefixed proxy aliases.
- **Auth headers**: Pass Adomo API key (`ingest` scope) via `X-API-Key` (or `X-EcoTrace-Key` / `X-Adomo-Key`) while passing the upstream provider key in `Authorization: Bearer ...` (or pass Adomo key in `Authorization` and upstream key in `X-Provider-API-Key`).
- **Behavior**: Preserves upstream status codes, headers, response JSON, tool calls, and SSE streaming chunks verbatim; respects project privacy & content-capture policy; never fabricates token usage when omitted.

## Self-Hosted Dashboard Endpoints (`/api`)
- `GET /api/overview`, `GET /api/traces`, `GET /api/traces/{trace_id}`, `GET /api/providers`, `GET /api/intelligence`, `GET /api/optimizations`, `POST /api/optimizations/compare`, `GET /api/requests`, `GET /api/requests/{request_id}`, `GET /api/fingerprints`, `GET /api/models`, `GET /api/analytics`, `GET /api/recommendations`, `GET /api/settings`, `POST /api/seed`, `POST /api/clear`.
