# EcoTrace AI — API Reference

## Python SDK Entry Points
- `EcoTrace(api_key=None, project=None, storage=None, enabled=True, config=None, cost_calculator=None)`
  - `start_trace(name="ai_request", metadata=None, *, trace_id=None, capture_content=None) -> ActiveTrace`
  - `get_trace(trace_id: str) -> Optional[Trace]`
  - `get_traces(project=None, status=None, limit=100, offset=0) -> List[Trace]`
  - `get_attempts(trace_id=None, span_id=None, provider=None, limit=100) -> List[ProviderAttempt]`
  - `analyze_traces(...) -> TraceAnalyticsReport`
  - `detect_inefficiencies(...) -> DetectionReport`
  - `recommend_optimizations(...) -> List[StructuredRecommendation]`
  - `measure_optimization(baseline_traces, optimized_traces) -> OptimizationComparison`
  - `track(provider, model, prompt, response=None, latency_ms=None, metadata=None, *, capture_content=None, status="success", error=None) -> TrackingResult`
  - `analyze(...) -> WorkloadReport`

## Dashboard HTTP Endpoints (`/api`)
- `GET /api/overview?time_range=all`
- `GET /api/traces?project=&status=&provider=&time_range=all&limit=50&offset=0`
- `GET /api/traces/{trace_id}`
- `GET /api/providers?time_range=all&project=`
- `GET /api/intelligence?project=`
- `GET /api/optimizations?project=`
- `POST /api/optimizations/compare` (`{"baseline_trace_ids": [...], "optimized_trace_ids": [...]}`)
- `GET /api/requests`, `GET /api/requests/{request_id}`, `GET /api/fingerprints`, `GET /api/models`, `GET /api/analytics`, `GET /api/recommendations`, `GET /api/settings`

## Authenticated Platform API (`/api/v1`)
Authentication via `Authorization: Bearer eco_...` or `X-API-Key: eco_...`. Every endpoint strictly isolates records by the key's `project_id`.
- `POST /api/v1/projects` (optional `X-Admin-Token` guard) — Register project and issue initial admin key.
- `GET /api/v1/projects/me` (`read`) — Authenticated project details.
- `GET /api/v1/projects/keys` (`admin`) — List project API key metadata (hashes omitted).
- `POST /api/v1/projects/keys` (`admin`) — Issue scoped API key.
- `DELETE /api/v1/projects/keys/{key_id}` (`admin`) — Revoke key within project.
- `POST /api/v1/telemetry/traces` (`write`) — Ingest trace payload for authenticated project.
- `GET /api/v1/telemetry/traces` (`read`) — List traces for authenticated project.
- `GET /api/v1/telemetry/traces/{trace_id}` (`read`) — Retrieve trace (403 if cross-project).
- `GET /api/v1/analytics` (`read`) — Project-scoped M2 analytics.
- `GET /api/v1/usage` (`read`) — Project usage summary.
- `GET /api/v1/recommendations` (`read`) — Project optimization recommendations.
- `GET /api/v1/export` (`read`) — JSON export of project traces.
- `DELETE /api/v1/data` (`admin`) — Delete all telemetry belonging to authenticated project.
