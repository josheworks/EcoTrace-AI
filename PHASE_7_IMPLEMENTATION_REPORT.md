# ADOMO Cloud — Phase 7, 7.1 & 7.2: Analytics & Dashboard Parity Implementation Report

**Date:** 2026-12-14  
**Repository:** `/home/joe/Projects/EcoTrace-AI` (`ecotrace-ai==0.1.2`)  
**Scope:** Resolution of Audit Findings `AUD-04`, `AUD-05`, analytics/dashboard sub-items of `AUD-08` and `AUD-11`, Phase 7.1 Targeted Remediations, and Phase 7.2 Final Review Fixes  
**Phase 7 / 7.1 / 7.2 Validation Status:** **COMPLETE & VERIFIED**  
- Local regression suite: **`232 passed, 8 skipped`** (`0` failed; 5 skipped when `ECOTRACE_DATABASE_URL` unset, 3 skipped in `test_smoke_providers.py` without external provider API keys)  
- Live Neon PostgreSQL + DSN suite: **`11 passed, 1 failed`** in combined run (`test_live_pg_concurrent_quota_retries_tokens_and_isolation` hit a transient `408` remote WAN ingestion timeout on `r_tok_replay`; all 4 other live PG tests and 7 DSN tests passed), followed by **`1 passed`** on immediate isolated re-run of `test_live_pg_concurrent_quota_retries_tokens_and_isolation`  
- Dashboard JS validation (`node --check`): **PASS (`exit code 0`)** | `git diff --check`: **PASS (`exit code 0`)**

---

## 1. Original Findings & Root Causes

### 1.1 `AUD-04` — Analytics Contradictions Across `/api/v1/analytics`, `/api/v1/overview`, and `/api/v1/usage`
- **Symptoms:**
  - Ingesting SDK events via `/api/v1/ingest/events` or proxy requests via `/v1/chat/completions` showed `observed.total_requests > 0` on `/api/v1/overview`, while `/api/v1/analytics` reported `analytics.total_requests == 0` because the legacy `analytics` block was built strictly from `storage.get_traces()`.
  - `/api/v1/usage` parsed time filters with `_parse_and_validate_window` instead of `_resolve_time_window` (ignoring relative windows `1h`/`24h`/`7d`/`30d`), included `'pending'` proxy reservation rows in `logical_requests`, and hardcoded `total_cost_usd: None` even when event costs were recorded or estimable.
  - HTTP proxy retries in `ecotrace/platform/proxy.py` did not forward upstream attempt counts in `metadata["attempts"]`, causing `usage_ledger.provider_attempts` / `retry_attempts` to under-report proxy retries while leaving `logical_requests` at `1`.

### 1.2 `AUD-05` (+ `AUD-08`, `AUD-11`) — Missing Dashboard Metrics, Hardcoded Zeroes/`'-'`, UI Parity & Security Gaps
- **Symptoms:**
  - `CloudAnalyticsEngine` only computed `AVG(latency_ms)` (no `P50`, `P95`, `P99`, `min`, `max`, or sample-size gating), had no per-model/per-provider duplicate counts or latency percentiles, and did not track per-day/per-hour `unique_requests` vs `repeated_requests`.
  - Mixed reported + estimated cost bug (`AUD-08`): if a model had even one event with `reported_cost` (`total_cost IS NOT NULL`), `_compute_mixed_cost_from_agg` skipped cost estimation for remaining uncosted events of that same model.
  - Unhashed duplicate bug (`AUD-08`): `DashboardService._index_fingerprints()`, `DashboardService.get_request_details()`, and `SQLiteStorage.get_request_hash_occurrences()` grouped empty/`None` `request_hash` values under `"unhashed"`, misclassifying distinct unhashed requests as duplicates.
  - Cloud UI (`ecotrace/dashboard/static/dashboard.html`) hardcoded `repeated_requests: daily.map(() => 0)`, displayed `'-'` for `P50`/`P95`/`P99`/`Min`/`Max`, showed `0` for per-model duplicates, lacked custom date-range UI/error-retry/loading controls, had zero `@media` responsive breakpoints, and hid functional Cloud tabs (`models`, `providers`, `fingerprints`) inside `LOCAL_ONLY_PAGES`.
  - `escapeHtml()` omitted `'` (`&#39;`), with attribute escaping gaps (`AUD-11`).

---

## 2. Architecture & Data-Source Decisions

1. **Authoritative Source of Truth for Cloud Observability:**
   - **Primary telemetry store (`unified_events`):** Authoritative for SDK events (`/api/v1/ingest/events`, `/api/v1/ingest/batch`), HTTP proxy events (`/v1/chat/completions`, `/proxy/{provider}/v1/chat/completions`, `/api/v1/proxy/...`), requests, tokens, latencies, reported/estimated costs, model/provider breakdowns, trends, and duplicate prompt hashes.
   - **Quota & attempt accounting (`usage_ledger`):** Authoritative for logical request metering (`logical_requests = 1` per `(project_id, trace_id)`), retry/provider attempt counts (`provider_attempts`, `retry_attempts`, `fallback_attempts`), and advisory-locked quota enforcement (`status != 'pending'` for usage readback; `'pending'` retained during concurrent quota checks).
2. **Legacy `traces` Reconciliation Without Double-Counting (Phase 7.1 & 7.2 Hardened):**
   - `/api/v1/analytics`, `/api/v1/overview`, and `/api/v1/usage` load legacy `Trace` rows via paginated `_load_legacy_traces(scoped_proj, page_size=500, max_traces=50_000)`. In Phase 7.2, `_load_legacy_traces()` enforces the `len(traces) < total_count` completeness invariant across empty pages, unexpectedly short pages, pagination caps, and mid-pagination errors — preserving already-loaded traces while reporting `complete=False`, `status="partial"` or `"error"`, `data_complete=False`, and sanitized `warnings`.
   - `CloudAnalyticsEngine.get_reconciled_analytics(...)` filters legacy candidates by project/time window first and performs bounded chunked (`chunk_size=200`), indexed `IN (...)` lookups (`_find_matching_cloud_ids`) against `unified_events(event_id, trace_id)` (and `_find_recorded_ledger_ids` against `usage_ledger`), eliminating unbounded tenant-wide ID loads into memory.
   - When non-overlapping legacy traces contribute latency samples, `_merge_legacy_traces_into_cloud()` combines Cloud and legacy `(provider, model, latency_ms)` samples (`_fetch_cloud_latency_rows`) to recompute exact overall, per-model, and per-provider `avg`, `min`, `max`, `P50`, `P95`, `P99`, `latency_sample_count`, `p95_meaningful`, and `p99_meaningful`.
   - `_merge_legacy_traces_into_cloud()` reconciles `hourly_trends` and `daily_trends` (with weighted `avg_latency_ms` & `latency_sample_count`), and `_aggregate_weekly_trends()` aggregates ISO week boundaries (`YYYY-Www`) including weighted weekly `avg_latency_ms` and `latency_sample_count` while excluding missing-latency days (`None` when a week has zero valid samples).
   - Retry metrics (`_compute_retry_summary`) count distinct logical requests that experienced at least one retry (`SUM(CASE WHEN retry_attempts > 0 THEN 1 ELSE 0 END)` in `usage_ledger` + un-ledgered legacy traces with `is_retry=True`). In Phase 7.2, `_find_recorded_ledger_ids()` and `_fetch_ledger_retry_summary()` raise `StorageError` (sanitized) rather than returning empty retry state, and reconciliation/API handlers convert ledger failures into explicit incomplete-data reporting (`data_complete=False`, `retry_reconciliation.status="error"`, sanitized `warnings`, and `None` retry metrics on `/analytics` & `/overview`, or safe `503` on `/usage` when ledger read fails).
3. **Database Performance & SQL Dialect Strategy:**
   - **PostgreSQL (`psycopg`):** Uses native SQL `PERCENTILE_CONT(0.50 | 0.95 | 0.99) WITHIN GROUP (ORDER BY latency_ms)` verified per adapter instance inside a `SAVEPOINT sp_pg_pct` probe (`_supports_pg_percentile()`), keeping pooled connections healthy across real PostgreSQL and `_FakePGConn` SQLite test doubles.
   - **SQLite fallback:** Selects only `WHERE latency_ms IS NOT NULL AND latency_ms >= 0 ORDER BY latency_ms ASC` and computes linear-interpolated percentiles via `LatencyAnalyzer._percentile` without loading unrelated columns or uncosted row payloads.

---

## 3. Files Modified & Added

### Modified
- `ecotrace/storage/database.py` — Added Migration `104` (`analytics_and_usage_indexes`) creating composite indexes on `unified_events` and `usage_ledger`.
- `ecotrace/platform/usage.py` — Tracked `provider_attempts` / `retry_attempts` from `metadata["attempts"]` on unified and finalized proxy ledger entries while preserving `logical_requests = 1`; excluded `status = 'pending'` in `get_project_usage()`; added SQL `requests_with_retries` (`SUM(CASE WHEN retry_attempts > 0 THEN 1 ELSE 0 END)`) and bounded chunked `find_recorded_trace_ids()`.
- `ecotrace/platform/proxy.py` — Tracked actual retry attempt counters in both non-streaming (`attempts`) and streaming (`stream_attempts`) proxy paths and passed `"attempts"` in telemetry `metadata`.
- `ecotrace/platform/analytics.py` — Implemented `resolve_time_bounds()`, `compute_latency_distribution()`, `_supports_pg_percentile()`, `_fetch_latency_stats()`, `_fetch_cloud_latency_rows()`, `_compute_mixed_cost_from_agg()`, duplicate `ROW_NUMBER()` window analytics, bounded indexed `_find_matching_cloud_ids()` / `_find_recorded_ledger_ids()`, `_compute_retry_summary()`, `_aggregate_weekly_trends()`, combined Cloud + legacy latency percentile recomputation + hourly/daily/weekly trend merging in `_merge_legacy_traces_into_cloud()`, and `_build_compatible_analytics_report()`.
- `ecotrace/platform/api.py` — Replaced 5,000-trace silent `_load_legacy_traces()` with 500-trace paginated loading (50,000 safety limit) + explicit incomplete/error reporting (`data_complete`, `warnings`, `legacy_reconciliation`), added `interval` validation (`'minute'`, `'hour'`, `'day'`) on `/api/v1/analytics`, and reconciled `/api/v1/overview`, `/api/v1/analytics`, and `/api/v1/usage` (`requests_with_retries`, `retry_rate_pct`, `reported_cost_usd`, `estimated_cost_usd`, `total_cost_usd`, `duplicate_requests`, `duplicate_rate_pct`).
- `ecotrace/dashboard/service.py` — Fixed `_index_fingerprints()` and `get_request_details()` so empty/missing `request_hash` events are never grouped under `"unhashed"`.
- `ecotrace/storage/sqlite.py` — Fixed `get_request_hash_occurrences()` so unhashed events are excluded from duplicate occurrence grouping (`request_hash IS NOT NULL AND TRIM(request_hash) != ''`), and added bulk `_fetch_spans_map()` in `get_traces()` to eliminate N+1 queries during multi-page legacy trace loading.
- `ecotrace/dashboard/static/dashboard.html` — Applied ADOMO Lavender & Navy CSS tokens, `--font-display: "Moldie", ...` typography, responsive `@media` layouts (`1100px`, `768px`, `480px`), mobile drawer sidebar, restored Cloud `models`/`providers`/`fingerprints` tabs, real latency percentiles & duplicate charts/metrics, custom date-range bar, global loading bar, Retry action banner, useful empty states, and `escapeHtml()` single-quote + attribute hardening.
- `tests/test_cloud_phase1_phase2.py` — Updated expected migration version list to `[100, 101, 102, 103, 104]`.
- `tests/test_postgres_live.py` — Updated expected migration version list to `[100, 101, 102, 103, 104]`, added `ingestion_timeout_seconds` option on `_new_app()`, and added `test_live_pg_analytics_percentiles_duplicates_mixed_cost_and_consistency` verifying `requests_with_retries`, `retry_rate_pct`, percentiles, duplicates, mixed costs, and isolation.

### Added
- `tests/test_phase7_analytics_parity.py` — `16` comprehensive end-to-end integration tests (`test_01`–`test_16`) covering SDK/Proxy/Legacy reconciliation, combined Cloud + legacy latency percentiles, legacy hourly/daily trends, multiple requests with varying retry counts, `5,250`-trace pagination, legacy storage failures (start & mid-pagination), short-page and empty-page pagination completeness (`status="partial"` + preserved traces), weekly weighted latency across missing samples & ISO week boundaries, retry-ledger failure propagation & non-silent incomplete reporting, bounded indexed deduplication without full-table scans, `EcoTrace` client analytics, unhashed non-duplication, mixed/partial costs, date/project filtering, tenant isolation, and responsive dashboard HTML/JS checks.
- `PHASE_7_IMPLEMENTATION_REPORT.md` — This report.

---

## 4. Metrics Implemented & Exact Definitions

| Metric | Source & Definition | Null / Insufficient-Sample Behavior |
|---|---|---|
| `total_requests` (`observed`) / `logical_requests` (`/usage`) | Count of persisted non-pending logical requests in `unified_events` (+ non-overlapping legacy `traces`). Event-id replays and proxy upstream retries count as `1`. | `0` when no telemetry matches filter. |
| `total_attempts` / `retry_attempts` | Sum of `provider_attempts` (`>= 1` per executed event) and `retry_attempts` (`attempts - 1`) in `usage_ledger` (`status != 'pending'`) plus un-ledgered legacy trace attempts. | `0` when no finalized usage exists. |
| `requests_with_retries` / `retry_rate_pct` | Count of distinct logical requests that experienced `>= 1` retry (`SUM(CASE WHEN retry_attempts > 0 THEN 1 ELSE 0 END)` + un-ledgered legacy traces with `is_retry=True`); rate = `(requests_with_retries / total_requests) * 100`. | `0` / `None` when `total_requests == 0` (`0.0` rate when requests exist with `0` retries). |
| `total_input_tokens`, `total_output_tokens`, `total_tokens` | Sum of reported token fields across events (`usage_available = 1`). Estimated tokens are never fabricated into reported token totals. | `None` if zero events have reported usage; `usage_coverage_pct` reflects availability. |
| `reported_cost_usd` (`observed` & per model/provider) | Sum of provider-reported `total_cost` across events where `total_cost IS NOT NULL`. | `None` if no events report explicit cost. |
| `estimated_total_cost_usd` / `estimated_cost_usd` | `_compute_mixed_cost_from_agg()`: sums explicit `total_cost` for events reporting it **plus** `CostCalculator` rate-table estimate `(in/1000 * rate_in + out/1000 * rate_out)` for each uncosted event of that model that has token counts. | Returns `None` if neither reported cost nor known model pricing + tokens exist; reports `cost_completeness` (`"complete"`, `"partial"`, `"unavailable"`), `cost_coverage_pct`, `costed_events`, `uncosted_events`. |
| `avg_latency_ms`, `min_latency_ms`, `max_latency_ms`, `p50_latency_ms` | Aggregate stats over `latency_ms IS NOT NULL AND latency_ms >= 0` (`PERCENTILE_CONT` on PG; pre-sorted SQLite series). | `None` when `latency_sample_count == 0`. Missing/negative latencies are excluded cleanly. |
| `p95_latency_ms`, `p99_latency_ms` | Aggregate 95th/99th percentiles gated by sample-size thresholds (`P95_MIN_SAMPLES = 5`, `P99_MIN_SAMPLES = 20`) with explicit flags `p95_meaningful` and `p99_meaningful`. | `None` (never approximated or zeroed) when `sample_count < threshold`. |
| `duplicate_requests`, `duplicate_rate_pct` | Computed over effective prompt identity `_EFF_HASH_SQL = COALESCE(NULLIF(normalized_prompt_hash, ''), NULLIF(prompt_hash, ''))`: `hashed_events - COUNT(DISTINCT eff_hash)`; rate = `(duplicate_requests / total_requests) * 100`. | Events with null/empty hashes (`unhashed_events`) are **never** classified as duplicates (`0` when all unhashed). |
| Per-model & per-provider metrics | `requests`, `error_count`, `error_rate_pct`, token totals, `reported_cost_usd`, `estimated_cost_usd`, `costed_events`, `uncosted_events`, full latency stats (`avg`/`p50`/`p95`/`p99`/`min`/`max`), `duplicate_requests`, `duplicate_rate_pct`, `unique_prompt_hashes`. | Computed per `(provider, model)` / `provider` via `ROW_NUMBER()` partition CTES for exact attribution without cross-group leakage. |
| `daily_trends`, `hourly_trends`, `weekly_trends` | Per-period `requests`, `unique_requests` (`occ_rn == 1` or unhashed), `repeated_requests` (`occ_rn > 1`), tokens, `reported_cost_usd`, `estimated_cost_usd`, `avg_latency_ms`. | Bucketed by `(date_bucket, model)` / `(hour_bucket, model)` for exact mixed-cost computation without per-event N+1 queries. |
| `duplicate_groups` | Ranked repeating prompt-hash groups with `prompt_hash`, `provider`, `model`, `occurrences`, `duplicate_count`, `first_seen`, `last_seen`, `total_tokens`, `repeated_tokens`, `estimated_repeated_cost_usd`. | Never exposes raw prompts or API keys. |

---

## 5. API & Security Behavior

- **Backward-Compatible Extensions (no breaking removals):**
  - `GET /api/v1/analytics` now validates `interval` (`422` if not in `('minute', 'hour', 'day')`), accepts `time_range` (`1h`, `24h`, `7d`, `30d`, `all`, `custom`), `start_time`, `end_time`, `project_id`, and returns consistent reconciled metrics across `analytics.*`, `observed.*`, `latency_distribution.*`, `duplicates.*`, `estimated.*`, `model_usage`, `provider_usage`, `daily_trends`, `hourly_trends`, `weekly_trends`, and `duplicate_groups`.
  - `GET /api/v1/usage` resolves `1h`/`24h`/`7d`/`30d`/`custom` windows cleanly, excludes `'pending'` proxy reservations, reflects proxy retry `attempts`, and adds `reported_cost_usd`, `estimated_cost_usd`, `total_cost_usd`, `duplicate_requests`, and `duplicate_rate_pct`.
- **Security & Isolation Preserved:**
  - All analytics, overview, usage, and filter endpoints remain behind `_authenticate("dashboard")` + `_enforce_project_scope(auth, project_id)` and SQLite/PG parameterized queries.
  - Invalid `time_range`, `interval`, reversed timestamps (`end_time < start_time`), and invalid custom ISO timestamps return HTTP `422`.
  - Cross-tenant and non-admin sibling-project queries continue returning HTTP `403`.
  - No prompt contents or API keys are returned in any analytics/duplicate endpoint payload.

---

## 6. Dashboard Changes (`ecotrace/dashboard/static/dashboard.html`)

- **Visual Identity & Typography:** Applied ADOMO Navy (`#0f1633` / `#161f42`) and Lavender (`#7c6ae6` / `#9f8fef` / `#f3f1fe`) palette and `--font-display: "Moldie", "Inter", ...` while preserving existing compatibility markers (`EcoTrace AI`, `LLM Observability & Efficiency`, `RUNTIME_CONFIG`, single `<script>`).
- **Responsive Layout (`@media`):** Added `1100px`, `768px`, and `480px` media breakpoints, collapsible mobile drawer `#appSidebar` with `#mobileMenuBtn` and `#sidebarOverlay`, responsive wrapping top bar controls, KPI grid sizing, and scrollable tables.
- **Restored Cloud Tabs:** Removed `models`, `providers`, and `fingerprints` from `LOCAL_ONLY_PAGES` so Cloud users inspect live model usage/latencies/duplicates, provider breakdown, and privacy-safe duplicate prompt hash groups; intentionally kept unfinished/local-only tabs (`traces`, `intelligence`, `requests`, `recommendations`) hidden behind `LOCAL_ONLY_PAGES`.
- **Date Range & UI States:** Added `#customDateRangeBar` (`custom` preset with `start`/`end` pickers), `#globalLoadingBar`, `#cloudAuthErrorBanner` with `#cloudRetryBtn` (`retryCurrentPage()`), and `#cloudEmptyBanner` onboarding card when `total_requests === 0`.
- **Accurate Visualizations:** Wired `fetchOverview()`, `fetchAnalytics()`, `fetchModels()`, `fetchProviderAnalytics()`, and `fetchFingerprints()` to real backend latency percentiles (with sample-size subtitles `<5`/`<20`), real repeated-request volume series, cost completeness badges, and per-model/provider duplicate metrics.

---

## 7. Database & Index Changes (`Migration 104`)

Added Migration `104` (`analytics_and_usage_indexes`) in `ecotrace/storage/database.py`:
- `idx_ue_tenant_ts ON unified_events(tenant_id, timestamp DESC)` — accelerates tenant time-windowed analytics scans and percentile aggregations.
- `idx_ue_tenant_proj_model_ts ON unified_events(tenant_id, project_id, provider, model, timestamp DESC)` — accelerates project-filtered grouped model/provider aggregations.
- `idx_usage_ledger_proj_status_time ON usage_ledger(project_id, status, trace_started_at)` — accelerates filtered `get_project_usage()` lookups excluding `'pending'` rows.

---

## 8. Test & Verification Results

### 8.1 Full Local Regression Suite (Post-Final Edit)
- **Command:** `cd /home/joe/Projects/EcoTrace-AI && .venv/bin/pytest -v`
- **Result:** **`232 passed, 8 skipped`** (`0` failed, duration `42.32s`)
- **Skipped Breakdown (`8`):**
  - `5` in `tests/test_postgres_live.py` (skipped when `ECOTRACE_DATABASE_URL` is unset in default shell)
  - `3` in `tests/test_smoke_providers.py` (`test_gemini_smoke`, `test_groq_smoke`, `test_openrouter_smoke` — external LLM API keys / `ECOTRACE_RUN_REAL_TESTS` unset)

### 8.2 Live Neon PostgreSQL & DSN Suite (Post-Final Edit)
- **Combined Run Command:** `cd /home/joe/Projects/EcoTrace-AI && set -a && . ./.env && set +a && .venv/bin/pytest -v tests/test_postgres_live.py tests/test_postgres_dsn.py`
- **Target:** Neon PostgreSQL configured in `.env` (`ep-square-block-be0yedrk.c-9.us-east-2.aws.neon.tech/neondb`), isolated via `run_tag`-scoped tenant/project/trace identifiers and cleaned up by `tearDown()` without modifying existing database rows.
- **Combined Run Result:** **`11 passed, 1 failed`** (duration `25m21s`):
  - `test_live_pg_analytics_percentiles_duplicates_mixed_cost_and_consistency` — **PASSED** (verifies native `PERCENTILE_CONT`, `requests_with_retries`, `retry_rate_pct`, missing latency exclusion, exact duplicate exclusion of unhashed events, mixed reported + estimated cost, cross-endpoint consistency, and cross-tenant isolation on live PostgreSQL)
  - `test_live_pg_concurrent_migrations_and_repeated_startup` — **PASSED** (applied migrations `[100, 101, 102, 103, 104]`)
  - `test_live_pg_concurrent_proxy_quota_across_instances` — **PASSED**
  - `test_live_pg_concurrent_quota_retries_tokens_and_isolation` — **FAILED** on `r_tok_replay` with transient remote WAN HTTP `408` timeout (`408 != 200` at line 348)
  - `test_live_pg_shared_database_rate_limiter_across_instances` — **PASSED**
  - All `7` tests in `tests/test_postgres_dsn.py` — **PASSED**
- **Targeted Re-run of Transient Failure (No Code Edits):** `cd /home/joe/Projects/EcoTrace-AI && set -a && . ./.env && set +a && .venv/bin/pytest -v tests/test_postgres_live.py -k test_live_pg_concurrent_quota_retries_tokens_and_isolation`
  - **Result:** **`1 passed`** (`0` failed, `4` deselected, duration `3m55s`) — confirming the prior `408` was transient WAN latency.

### 8.3 Additional Verification Checks
- **Dashboard JS syntax:** Extracted `<script>` (`1` block) from `ecotrace/dashboard/static/dashboard.html` via `node --check`: **exit code `0`**.
- **Patch cleanliness:** `git diff --check`: **exit code `0`**.

---

## 9. Remaining Limitations & SaaS Readiness Assessment

### Remaining Limitations (Non-Phase-7 / Pre-Production)
1. **Batch Ingestion Latency over Remote DBs:** Synchronous per-event detection dispatch inside `POST /api/v1/ingest/batch` issues multiple serial SQL queries per event; under high-latency remote WAN links (e.g., Neon `us-east-2` over public internet), batches exceeding ~5–10 events can hit the default `10.0s` `ingestion_timeout_seconds` unless co-located in the same cloud region or dispatched asynchronously.
2. **Legacy Pagination Safety Cap (`50,000` Traces):** Projects exceeding `50,000` legacy traces trigger an explicit partial-data warning (`data_complete=False`, `legacy_reconciliation.status="partial"`) to prevent unbounded memory growth during synchronous API requests; archival/streaming rollups would require background summary tables in future phases.
3. **Unrelated Audit & Storage Findings Outside Phase 7 / 7.1 Scope:** Items outside analytics/dashboard parity (`AUD-06` proxy `gemini` default/`CancelledError`/`Cookie` stripping, `AUD-09` end-user login/RBAC/billing, `AUD-10` SDK `atexit` flush/`ADOMO_*` aliases, `AUD-12` dependency lockfile & stray root files) remain for subsequent phases.
4. **Headless Browser Execution:** Playwright/Chromium DOM rendering & CSP runtime checks remain unexecuted in this CLI environment (`dashboard.html` structure, styles, API wiring, and JS syntax were verified via pytest + `TestClient` + `node --check`).
5. **Live PG Neon Branch Isolation:** Tests ran against `.env`'s configured Neon `ECOTRACE_DATABASE_URL` with strict `run_tag` isolation and automatic teardown rather than creating a separate `phase-6-5-validation` Neon branch via Neon control-plane APIs.

### Updated SaaS Readiness Assessment
- **Analytics & Dashboard Parity (`AUD-04`, `AUD-05`):** **READY / VERIFIED** across SQLite and live PostgreSQL.
- **SDK, Proxy, Metering, Rate Limiting & Analytics Staging:** **STAGING READY** (provided app compute is deployed in the same region as Neon/PostgreSQL to keep batch round-trips fast).
- **General Multi-User Public SaaS Production Launch:** Pending Phase 8+ items (`AUD-09` end-user auth/billing, `AUD-06` proxy hardening, headless browser verification).
