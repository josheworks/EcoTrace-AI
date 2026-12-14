# ADOMO Cloud (EcoTrace-AI) — Complete Technical Audit

**Audit Date:** 2026-12-14  
**Repository:** `/home/joe/Projects/EcoTrace-AI` (`ecotrace-ai==0.1.2`)  
**Branch / Commit:** `main` @ `4988a3fb096506c6edbbc25da2103b89bf3b770c` (`"Update Adomo Cloud"`, 2026-12-10)  
**Audit Mode:** Strictly READ-ONLY (zero source files, dependencies, configurations, or git history modified)  
**Runtime Environment:** Linux, Python `3.12.3` (`.venv`), `pytest 9.2.0`, `fastapi 0.162.0`, `uvicorn 0.54.0`, `httpx 0.28.1`, `node` (`/usr/bin/node`)  
**Unavailable External Prerequisites:** Live PostgreSQL server, `psycopg`/`psycopg2` in `.venv`, `docker`/`docker-compose`, headless browser (`chromium`/`playwright`), live LLM provider API keys (`OPENROUTER_API_KEY`, `GROQ_API_KEY`, `GEMINI_API_KEY`)

**Final Verdict:** **`DEVELOPMENT READY`** *(Not Production Ready; not Beta Ready for PostgreSQL/multi-worker SaaS)*

---

## 1. Executive Summary

ADOMO Cloud (packaged and implemented as `ecotrace-ai==0.1.2` in `/home/joe/Projects/EcoTrace-AI`) is a FastAPI + SQLite/PostgreSQL LLM observability platform, OpenAI-compatible HTTP proxy, Python SDK, and single-file HTML/JS dashboard.

**What works well (verified in this audit):**
- The full non-external test suite passes without source modifications: **`209 passed, 4 skipped, 0 failed`** in `31.82s` (`213` collected).
- All Phase 6 security and reliability remediations (`F-01` through `F-11`) implemented in commit `4988a3f` are present in source and pass their automated regression suites (`test_phase6_remediation.py`, `test_f01_dashboard_auth.py`, `test_proxy_ssrf_security.py`, `test_multi_project_mutation_scope.py`), plus live `TestClient` probes and `node --check` JS syntax verification.
- Proxy SSRF hardening (`ecotrace/platform/proxy.py`) is substantial: literal/encoded path traversal rejection, private/loopback/link-local/IPv6-mapped IP blocking, DNS resolution validation with IP pinning and TLS `sni_hostname` verification (verified in `httpcore 1.0.9`), redirect blocking, and strict `ECOTRACE_PROXY_ALLOWED_UPSTREAMS` parsing.
- Tenant/project isolation on `/api/v1/*` and SHA-256 API key hashing (`et_live_*` / `eco_*`) with scope separation (`ingest`/`write` vs `dashboard`/`read` vs `admin`) work cleanly on SQLite.

**Why the verdict is `DEVELOPMENT READY` (not Beta or Production Ready):**
1. **Live PostgreSQL is completely unverified and `PostgresStorage` has production-breaking bugs:** `psycopg` is not installed in `.venv`, no PostgreSQL server is running, and all PG tests run against a SQLite-backed `_FakePGConn` double (`test_psycopg_conninfo_parses_normalized_dsn_as_tcp_host` was skipped). Code inspection of `ecotrace/storage/postgres.py` shows `_ensure_conn()` is only called in `init_schema()`, no CRUD methods reconnect or `rollback()` on errors (leaving connections permanently poisoned in `INERROR` state on any failed query), and `init_schema()` lacks an advisory lock for multi-worker startup.
2. **Cloud SDK & Proxy ingestion bypasses `PersistentUsageLedger` and `QuotaPolicy`:** Verified empirically via `TestClient`: ingesting via `POST /api/v1/ingest/events` updates `/api/v1/overview` (`total_requests: 1`), while `GET /api/v1/usage` returns `logical_requests: 0, sdk_events_recorded: 0`. `QuotaPolicy` / `check_quota()` is never enforced on any API or proxy route.
3. **Multi-worker (`ECOTRACE_WORKERS=2`) + Render deployment configuration flaws (`render.yaml`):** `RateLimiter` is process-local in-memory, `render.yaml` omits `ECOTRACE_TRUSTED_PROXIES` (causing `_safe_client_ip()` to bucket all unauthenticated callers behind Render's proxy into one shared `429` bucket), and `render.yaml` still uses `ecotrace-cloud` / `ECOTRACE_*` naming.
4. **Cloud Analytics & Dashboard parity gaps:** `/api/v1/analytics` returns `analytics.total_requests: 0` (from legacy `traces` table) alongside `observed.total_requests: 1` (from `unified_events`); `dashboard.html` hardcodes `repeated_requests: daily.map(() => 0)` in Cloud Analytics charts, displays `'-'` for Cloud latency percentiles, lacks responsive `@media` CSS, stores `et_live_*` keys in `localStorage`, and has never been executed in a headless browser (`playwright`/`chromium`).

---

## 2. Repository & Architecture Overview

### 2.1 Repository Layout
| Path | Purpose | Notes |
|---|---|---|
| `ecotrace/client.py`, `config.py`, `transport.py` | Public SDK (`EcoTrace`, `EcoTraceConfig`, `CloudEventExporter`) | Zero-dependency stdlib HTTP transport (`urllib.request`) |
| `ecotrace/tracking/*`, `capture/*`, `integrations/*` | `Trace`→`Span`→`ProviderAttempt`, `@track`, `instrument()` | Async `contextvars` isolation, sync/async stream wrapping |
| `ecotrace/providers/*` | Provider normalization (`openai`, `openrouter`, `groq`, `gemini`, `openai-compatible`, `generic`) | Plugin entry-point discovery (`ecotrace.providers`) |
| `ecotrace/analysis/*`, `detection/*`, `optimization/*`, `impact/*` | Token, latency, duplicate, lexical similarity, context, cost, EcoScore, recommendations | Optional `sentence-transformers`; defaults to TF-IDF/n-gram |
| `ecotrace/events/*` | `UnifiedEvent` v1.0 schema, validation, privacy redaction, proxy builder | Enforces `tenant_id`/`project_id` match & `capture_content` policy |
| `ecotrace/platform/*` | Multi-tenant SaaS API (`/api/v1/*`), HTTP proxy (`/v1/chat/completions`, `/proxy/*`), `PlatformStore`, `CloudTelemetryRepository`, `CloudAnalyticsEngine`, `EventProcessingPipeline`, `PersistentUsageLedger`, `DeploymentConfig`, `security.py` | Core Cloud SaaS backend |
| `ecotrace/storage/*` | `BaseStorage`, `MemoryStorage`, `SQLiteStorage`, `PostgresStorage`, `DatabaseAdapter` | Dual-dialect SQLite/PostgreSQL adapter + migrations `100–102` |
| `ecotrace/dashboard/*` | FastAPI app (`app.py`), `DashboardService` (`service.py`), `seed.py`, `static/dashboard.html` | Monolithic 4,297-line SPA serving both local & Cloud modes |
| `tests/`, `benchmarks/`, `docs/`, `website-prototype/` | 37 test files, 3 benchmarks, documentation, static marketing prototype | Standalone `website-prototype` is separate from FastAPI app |

### 2.2 Architecture Boundaries & Maintainability
- **Strengths:** Clean separation between SDK (`EcoTrace`, `CloudEventExporter`), provider adapters (`BaseProvider`), `UnifiedEvent` validation (`ecotrace/events/validation.py`), SQL repository (`CloudTelemetryRepository`), and FastAPI routers (`create_platform_router`, `create_proxy_router`).
- **Dual-Model Debt (Legacy vs. Cloud):** Two parallel telemetry pipelines coexist:
  1. Legacy/Local model: `traces` + `spans` + `provider_attempts` + `request_events` (`SQLiteStorage` / `PostgresStorage`, served via `/api/*` and `/api/v1/telemetry/traces`).
  2. Cloud SaaS model: `unified_events` + `detections` + `optimization_records` (`DatabaseAdapter` + `CloudTelemetryRepository`, served via `/api/v1/ingest/*`, `/v1/chat/completions`, `/api/v1/overview`, `/api/v1/events`, `/api/v1/detections`, `/api/v1/savings`).
  - Because SDK `CloudEventExporter` and the HTTP Proxy write only to `unified_events`, legacy-backed endpoints (`/api/v1/usage`, `/api/v1/analytics`'s `analytics` sub-object, and `dashboard.html`'s `LOCAL_ONLY_PAGES`) diverge from Cloud telemetry.
- **Monolithic Frontend & Service:** `ecotrace/dashboard/static/dashboard.html` is 4,297 lines (HTML + CSS + JS in one file) and `ecotrace/dashboard/service.py` is 1,671 lines.
- **Incomplete Rebrand:** Package (`ecotrace-ai`), module (`ecotrace`), env vars (`ECOTRACE_*`), UI titles, and `render.yaml` (`ecotrace-cloud`, `ecotrace-db`) use `EcoTrace`, while commit `4988a3f`, Phase 6/7 docs, and `X-Adomo-Key` / `x-adomo-provider` use `Adomo`.

---

## 3. Complete Audit Checklist

| # | Area | Sub-item | Status | Evidence / Notes |
|---|---|---|---|---|
| **1** | **Repository & Git** | Branch, commits, remote sync | **PASS** | `main` synced with `origin/main` at `4988a3f` (`0` ahead/`0` behind); `git diff --check` clean |
| | | Untracked files / working tree cleanliness | **FAIL** | 4 accidental shell-artifact untracked files in root (`"l \\"`, `la`, `requirements.txt setup.cfg`, `\|optional-dependencies\|postgres\|dev' pyproject.toml`) |
| | | Dependency health & pinning | **PARTIAL** | Clean editable install in `.venv`; however no lockfile, unpinned `>=` ranges in `pyproject.toml`, `psycopg` absent in `.venv`, `httpx` vs `httpx2` deprecation warning |
| **2** | **Architecture** | Backend, SDK, API, DB boundaries | **PARTIAL** | Modular backend routers/pipeline, but dual `traces` vs `unified_events` persistence causes cross-endpoint drift |
| | | Maintainability & code quality | **PARTIAL** | Clean Python typing & docstrings; monolithic 4,297-line `dashboard.html` and 1,671-line `service.py` |
| **3** | **Core Functionality** | LLM ingestion & event tracking | **PASS** | Verified `/api/v1/ingest/events`, `/api/v1/ingest/batch` (`207` partial), `eco.track()`, `start_trace()`, and proxy capture |
| | | Token, cost, latency & model attribution | **PARTIAL** | Preserves missing usage as `None`; however `CloudAnalyticsEngine` only computes avg latency (no P50/P95/P99) and mis-sums model cost when `reported_cost` is partially populated |
| | | Duplicate & semantic prompt detection | **PARTIAL** | Exact SHA-256 duplicates work; lexical TF-IDF similarity works when `capture_content=True`; `unhashed` events grouped together as duplicates in `DashboardService`/`SQLiteStorage`; context hash scan uses unindexed `LIKE` |
| | | Context waste & optimization recommendations | **PASS** | `ContextEfficiencyDetector`, `OptimizationAdvisor`, and `/api/v1/recommendations` parity verified (`209` tests pass) |
| | | Analytics, reporting & savings measurement | **PARTIAL** | Verified vs estimated savings separated; however `/api/v1/analytics` mixes `0` legacy `traces` with Cloud `unified_events`, and `/api/v1/usage` reports `0` for `/ingest/*` |
| **4** | **SDK Integration** | Install, init & API key auth | **PASS** | Editable install `0.1.2` verified; `EcoTraceConfig` validates URLs/bounds and masks `api_key` in `__repr__`; non-`proj_` labels moved to `metadata["sdk_project"]` |
| | | Event capture, batching, retries, error handling | **PASS** | `CloudEventExporter` bounded `queue.Queue`, exponential backoff + jitter, `207` partial handling, `flush()`/`close()` drain |
| | | Fail-open & minimal integration DX | **PARTIAL** | `fail_open=True` + `instrument()` sync/async streaming verified; **missing `atexit` flush hook** in `EcoTrace.__init__` and `from_env()` lacks `ADOMO_*` aliases |
| **5** | **API & Proxy** | Endpoint correctness, validation, auth & authz | **PARTIAL** | Scopes (`ingest`/`write`, `dashboard`/`read`, `admin`) & project isolation verified; `/api/v1/organizations` & `/projects` reject Bearer admin token (`403`) |
| | | Proxy functionality & provider compatibility | **PARTIAL** | `/v1/chat/completions` & `/proxy/{provider}/v1/chat/completions` non-stream & SSE streaming pass; omits `gemini` default upstream, `/v1/embeddings`, `/v1/responses`, `/v1/models`; `CancelledError` bypassed in `_stream_body` |
| | | SSRF, validation & rate limiting | **PARTIAL** | Proxy SSRF/path-traversal/DNS-pinning + `sni_hostname` + CORS `PATCH` + `trusted_proxies` XFF all verified; `RateLimiter` is in-memory per-worker only |
| **6** | **Database** | SQLite / PostgreSQL compatibility | **FAIL** | SQLite works; **live PG untested (`psycopg` missing)**; `PostgresStorage` never calls `_ensure_conn()` in CRUD, lacks `rollback()` on error, and lacks DDL locking |
| | | Schema, migrations, indexes, transactions | **PARTIAL** | `DatabaseAdapter` migrations `100–102` + PG advisory lock verified against `_FakePGConn`, unverified on real PG |
| | | Pooling, persistence & multi-tenant isolation | **PARTIAL** | Tenant isolation verified on SQLite; `_pg_pool` lacks idle `SELECT 1` liveness probe and allows unbounded overflow connections |
| **7** | **Security** | Auth, authorization & session security | **PARTIAL** | API key hashing (`SHA-256`), constant-time compare, rotation/expiry/revocation pass; no user login/session auth (`User.role` unused) |
| | | SQLi, XSS, CSRF, path traversal | **PARTIAL** | Parameterized SQL + proxy path-traversal hardened; `escapeHtml()` skips `'` and 4 local-mode HTML interpolations skip `escapeHtml()` |
| | | SSRF, secret exposure, data leakage | **PASS** | `proxy.py` SSRF & `sanitization.py` secret redaction verified; `Cookie`/`X-Forwarded-*` not stripped in `_build_upstream_headers()` |
| | | Dashboard access control & project isolation | **PASS** | F-01 & F-07/F-11 verified in pytest + `TestClient`; `et_live_*` stored in `localStorage` |
| **8** | **Dashboard & Frontend** | UI/UX, responsiveness & navigation | **PARTIAL** | `node --check` passes; 7/15 tabs hidden in Cloud mode; **zero `@media` responsive CSS**; headless browser DOM/CSP unverified |
| | | API connectivity, analytics accuracy & error states | **FAIL** | Cloud Analytics chart hardcodes `repeated_requests = 0`; Cloud Overview shows `'-'` for P50/P95/P99; 401/403 handling verified in static/pytest only |
| | | Auth & project-level data isolation | **PASS** | `clearCloudTenantData()`, `appendCloudProjectParam()`, and org-admin project selector verified in code & `test_phase6_remediation.py` |
| **9** | **Testing** | Existing test suite & Phase 6 remediation | **PASS** | **`209 passed, 4 skipped`** (`pytest -v`); all Phase 6 (`F-01`..`F-11`) tests pass; `85%` statement coverage (`1` timing test fails under `--cov` overhead) |
| | | Missing coverage & external tests | **PARTIAL** | `cli.py` (`0%`), `dashboard/__main__.py` (`0%`), real PG (`skipped`), real providers (`3 skipped`), headless browser (`NOT TESTED`) |
| **10** | **Deployment & DevOps** | Render readiness, env vars, startup, health, logging | **FAIL** | `render.yaml` sets `ECOTRACE_WORKERS=2` with in-memory `RateLimiter`, omits `ECOTRACE_TRUSTED_PROXIES`, uses `ecotrace-*` naming; `/api/v1/health` & structured JSON logging pass |
| | | Docker & build reliability | **NOT TESTED** | `Dockerfile` / `docker-compose.yml` inspected; `docker` unavailable in environment; `pyproject.toml` unpinned |
| **11** | **Performance & Reliability** | API latency, DB perf, concurrency, resource leaks | **PARTIAL** | Phase 7 SQLite benchmark logged `211–703 ev/s` (synchronous per-event detection bottleneck); N+1 `get_traces()` in `SQLiteStorage`/`PostgresStorage`; unindexed `LIKE` in context detector |
| | | Retries, timeouts & graceful failure | **PASS** | SDK backoff, proxy retries/timeouts, ingestion `asyncio.wait_for`, lifespan shutdown verified |
| **12** | **SaaS Production Readiness** | Multi-user/project, quotas, billing, onboarding | **FAIL** | Multi-project org-admin works, but no real user auth/RBAC, zero billing, `QuotaPolicy` not enforced, `/api/v1/usage` returns `0` for Cloud ingestion |
| **13** | **Phase 1–6 & 7 Readiness** | Phase 1–6 + PG + Security + Phase 7 live readiness | **PARTIAL** | Phase 1, 3, 4, 5, 6 SQLite remediations verified; **live PG blocked & `PostgresStorage` buggy**; ready for local/SQLite dev integration, **NOT ready for production SaaS** |

---

## 4. Test Execution Results (Exact Counts)

### 4.1 Primary Full Suite Run
- **Command:** `cd /home/joe/Projects/EcoTrace-AI && .venv/bin/pytest -v`
- **Exit Code:** `0`
- **Duration:** `31.82s`
- **Collected:** `213`
- **Passed:** **`209`**
- **Failed:** **`0`**
- **Skipped:** **`4`**
  1. `tests/test_postgres_dsn.py::TestPostgresDsnNormalization::test_psycopg_conninfo_parses_normalized_dsn_as_tcp_host` (`psycopg` not installed in `.venv`)
  2. `tests/test_smoke_providers.py::TestRealProviderSmoke::test_gemini_smoke` (`ECOTRACE_RUN_REAL_TESTS` / API key unset)
  3. `tests/test_smoke_providers.py::TestRealProviderSmoke::test_groq_smoke` (`ECOTRACE_RUN_REAL_TESTS` / API key unset)
  4. `tests/test_smoke_providers.py::TestRealProviderSmoke::test_openrouter_smoke` (`ECOTRACE_RUN_REAL_TESTS` / API key unset)
- **Warnings:** `1` (`StarletteDeprecationWarning: Using httpx with starlette.testclient is deprecated; install httpx2 instead.`)

### 4.2 Coverage Suite Run
- **Command:** `cd /home/joe/Projects/EcoTrace-AI && COVERAGE_FILE=/tmp/.coverage.audit .venv/bin/pytest --cov=ecotrace --cov-report=term-missing -q`
- **Exit Code:** `1`
- **Duration:** `69.58s`
- **Passed:** **`208`** | **Failed:** **`1`** | **Skipped:** **`4`**
- **Coverage:** **`85%`** total (`9,606` statements, `1,403` missed)
  - Notable low-coverage modules: `ecotrace/cli.py` (`0%`), `ecotrace/dashboard/__main__.py` (`0%`), `ecotrace/detection/similarity.py` (`65%`), `ecotrace/integrations/decorators.py` (`65%`), `ecotrace/capture/streaming.py` (`68%`), `ecotrace/integrations/openai.py` (`69%`), `ecotrace/providers/gemini.py` (`70%`), `ecotrace/analysis/similarity.py` (`73%`), `ecotrace/storage/sqlite.py` (`76%`), `ecotrace/storage/postgres.py` (`78%`).
- **Failed test under coverage:** `TestM11ScalabilityAndAnalytics.test_indexed_similarity_scales_to_10000_events_with_accurate_recall_and_honest_labeling` (`AssertionError: 12.371564631999945 not less than 3.5` due to coverage tracing overhead; passed in the uninstrumented run).

### 4.3 Additional Diagnostic Checks Executed
- **JS Syntax (`node --check`):**
  - `ecotrace/dashboard/static/dashboard.html` extracted `<script>` (1 inline script, 4,297 HTML lines): `exit code 0`.
  - `website-prototype/js/main.js`: `exit code 0`.
- **Live `TestClient` Security & API Probes (SaaS mode, `TestClient`):**
  - `OPTIONS /api/v1/projects/me` (`PATCH`, `Origin: https://app.example.com`): `200`.
  - `GET /ecotrace/`: `200`, `Content-Security-Policy` present, `X-Frame-Options: DENY`.
  - `GET /api/v1/health`: `200`, `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`.
  - `GET /api/v1/overview` (unauthenticated, varying `X-Forwarded-For`, `rate_limit_requests=3`): `[401, 401, 401, 429]` (verified untrusted `X-Forwarded-For` ignored).
  - `POST /api/v1/organizations` with `Authorization: Bearer <admin_token>`: `403` (vs `GET /api/overview` with `Bearer <admin_token>`: `200`).
  - `POST /api/v1/ingest/events` -> `GET /api/v1/overview` (`total_requests: 1`) vs `GET /api/v1/usage` (`logical_requests: 0, sdk_events_recorded: 0`) vs `GET /api/v1/analytics` (`analytics.total_requests: 0, observed.total_requests: 1`).
- **Not Executed (Environment Blocked):**
  - Real PostgreSQL server integration (`psycopg` absent in `.venv`, no PostgreSQL server).
  - Docker container build/run (`docker` unavailable).
  - Headless browser DOM/CSP/layout execution (`playwright`/`chromium` unavailable).
  - Real provider HTTP smoke tests (`ECOTRACE_RUN_REAL_TESTS` / API keys unset).

---

## 5. Findings by Severity

### Critical / High Findings

#### `AUD-01` [HIGH] — `PostgresStorage` Lacks Runtime Reconnect, Error Rollback, and Multi-Worker DDL Locking (Plus Untested Live PG)
- **Locations:** [postgres.py](file:///home/joe/Projects/EcoTrace-AI/ecotrace/storage/postgres.py#L128-L147), [postgres.py](file:///home/joe/Projects/EcoTrace-AI/ecotrace/storage/postgres.py#L148-L728), [app.py](file:///home/joe/Projects/EcoTrace-AI/ecotrace/dashboard/app.py#L90-L95), [tests/test_postgres_dsn.py](file:///home/joe/Projects/EcoTrace-AI/tests/test_postgres_dsn.py#L90-L103)
- **Evidence:**
  1. `_ensure_conn()` (`postgres.py:128-138`) is called **only** in `init_schema()` (`L142`). Every operational method (`save_event`, `get_event`, `get_events`, `count_events`, `save_trace`, `save_span`, `save_attempt`, `get_spans`, `get_trace`, `get_traces`, `count_traces`, `get_attempts`, `delete_traces_before`, `delete_project_data`, `clear`) accesses `self._conn.cursor()` directly.
  2. None of those methods wrap cursor execution in `try...except` with `self._conn.rollback()`. In real `psycopg`/`psycopg2`, a single SQL error aborts the connection transaction (`current transaction is aborted`), permanently poisoning `PostgresStorage` on that worker.
  3. `init_schema()` executes `CREATE TABLE IF NOT EXISTS` and `CREATE INDEX IF NOT EXISTS` on a single connection without a PostgreSQL advisory lock, risking DDL catalog race conditions when `ECOTRACE_WORKERS=2` (`render.yaml:26-27`).
  4. Live PostgreSQL is completely untested (`psycopg` is missing from `.venv`, `test_psycopg_conninfo_parses_normalized_dsn_as_tcp_host` skipped, and other PG tests run against `_FakePGConn` wrapping SQLite).

#### `AUD-02` [HIGH] — Cloud SDK & Proxy Ingestion Bypasses `PersistentUsageLedger` and `QuotaPolicy`
- **Locations:** [api.py](file:///home/joe/Projects/EcoTrace-AI/ecotrace/platform/api.py#L714-L846), [api.py](file:///home/joe/Projects/EcoTrace-AI/ecotrace/platform/api.py#L1082-L1083), [api.py](file:///home/joe/Projects/EcoTrace-AI/ecotrace/platform/api.py#L1176-L1205), [proxy.py](file:///home/joe/Projects/EcoTrace-AI/ecotrace/platform/proxy.py#L678-L702), [usage.py](file:///home/joe/Projects/EcoTrace-AI/ecotrace/platform/usage.py#L143-L284)
- **Evidence:** `POST /api/v1/ingest/events`, `POST /api/v1/ingest/batch`, and all HTTP proxy routes write only to `unified_events` via `EventProcessingPipeline` and never call `usage_ledger.record_sdk_events()` or `usage_ledger.record_trace_ingestion()`. Verified via `TestClient`: after ingesting an event with `POST /api/v1/ingest/events`, `GET /api/v1/overview` returned `observed.total_requests == 1`, while `GET /api/v1/usage` returned `logical_requests == 0` and `sdk_events_recorded == 0`. `QuotaPolicy` / `check_quota()` is never invoked on any endpoint.

#### `AUD-03` [HIGH] — Render Multi-Worker Rate-Limiter Split & Shared-Proxy IP DoS (`TRUSTED_PROXIES` Unset)
- **Locations:** [render.yaml](file:///home/joe/Projects/EcoTrace-AI/render.yaml#L26-L27), [security.py](file:///home/joe/Projects/EcoTrace-AI/ecotrace/platform/security.py#L23-L66), [security.py](file:///home/joe/Projects/EcoTrace-AI/ecotrace/platform/security.py#L118-L147)
- **Evidence:**
  1. `render.yaml` sets `ECOTRACE_WORKERS: "2"`, while `RateLimiter` keeps sliding-window state in process memory (`self._buckets`). Authenticated and unauthenticated limits double (`2x`) and vary non-deterministically across workers.
  2. `render.yaml` does not set `ECOTRACE_TRUSTED_PROXIES`. Because `_safe_client_ip()` only parses `X-Forwarded-For` when the TCP peer is in `trusted_networks`, every unauthenticated request behind Render's load balancer falls into a single `"ip:<render_proxy_ip>"` bucket. `120` failed auth/registration requests across all users in 60s triggers `429 Too Many Requests` globally for unauthenticated traffic on that worker.

### Medium Findings

#### `AUD-04` [MEDIUM] — `/api/v1/analytics` Returns Contradictory `0` Legacy Trace Counts Alongside Cloud Event Metrics
- **Locations:** [api.py](file:///home/joe/Projects/EcoTrace-AI/ecotrace/platform/api.py#L1130-L1174)
- **Evidence:** `GET /api/v1/analytics` builds `"analytics": report.to_dict()` from `storage.get_traces()` (which only contains legacy `/api/v1/telemetry/traces` rows) and merges `**cloud` from `CloudAnalyticsEngine` (`unified_events`). Verified via `TestClient`: after SDK ingestion, `analytics.total_requests` was `0` while `observed.total_requests` was `1`.

#### `AUD-05` [MEDIUM] — Cloud Dashboard UI Parity, Hardcoded Zeroes, Responsive CSS & `localStorage` Key Storage
- **Locations:** [dashboard.html](file:///home/joe/Projects/EcoTrace-AI/ecotrace/dashboard/static/dashboard.html#L62-L79), [dashboard.html](file:///home/joe/Projects/EcoTrace-AI/ecotrace/dashboard/static/dashboard.html#L1896-L1916), [dashboard.html](file:///home/joe/Projects/EcoTrace-AI/ecotrace/dashboard/static/dashboard.html#L2446-L2466), [dashboard.html](file:///home/joe/Projects/EcoTrace-AI/ecotrace/dashboard/static/dashboard.html#L2999-L3015)
- **Evidence:**
  1. `fetchAnalytics()` (`L3009`) hardcodes `repeated_requests: daily.map(() => 0)` in Cloud Mode, displaying zero duplicates in the Analytics Volume bar chart even when duplicates exist.
  2. `fetchOverview()` (`L2446-2451`, `L2465`) hardcodes `P50/P95/P99/Min/Max` latencies to `'-'` and per-model `duplicates` to `0` in Cloud Mode (`CloudAnalyticsEngine` only computes `AVG(latency_ms)`).
  3. `LOCAL_ONLY_PAGES` (`L1896-1904`) hides 7 of 15 navigation tabs in Cloud/SaaS mode (even though `/api/v1/telemetry/traces` exists).
  4. Zero `@media` responsive CSS breakpoints exist (`aside` fixed `250px`, `#app` `100vw`/`100vh` `overflow: hidden`).
  5. `localStorage.getItem('ecotrace_cloud_api_key')` persists plaintext `et_live_*` admin keys in browser storage.
  6. Headless browser verification of `_DASHBOARD_CSP` (`security.py:93-103`) + Chart.js CDN + Google Fonts has not been executed.

#### `AUD-06` [MEDIUM] — HTTP Proxy Edge Cases: Missing `gemini` Default, `Cookie` Forwarding, and `CancelledError` Accounting
- **Locations:** [proxy.py](file:///home/joe/Projects/EcoTrace-AI/ecotrace/platform/proxy.py#L29-L33), [proxy.py](file:///home/joe/Projects/EcoTrace-AI/ecotrace/platform/proxy.py#L480-L502), [proxy.py](file:///home/joe/Projects/EcoTrace-AI/ecotrace/platform/proxy.py#L1050-L1082), [proxy.py](file:///home/joe/Projects/EcoTrace-AI/ecotrace/platform/proxy.py#L1091-L1113)
- **Evidence:**
  1. `DEFAULT_PROVIDER_UPSTREAMS` supports `openai`, `openrouter`, and `groq`, omitting `gemini` despite `GeminiProvider` being built-in; only `/chat/completions` POST routes are exposed (no `/v1/embeddings`, `/v1/responses`, `/v1/models`).
  2. `_build_upstream_headers()` strips `authorization`, `x-ecotrace-*`, `x-adomo-*`, and hop-by-hop headers, but forwards `cookie` / `x-forwarded-*` if present on incoming requests.
  3. `_stream_body()` (`L1054`) catches `Exception` only; in Python 3.12 `asyncio.CancelledError` inherits from `BaseException`, so client-aborted SSE streams bypass `except` and log `response_status=200` with `error_type=None`.

#### `AUD-07` [MEDIUM] — `DatabaseAdapter` PostgreSQL Pool Lacks Liveness Validation and Connection Cap
- **Locations:** [database.py](file:///home/joe/Projects/EcoTrace-AI/ecotrace/storage/database.py#L196-L237)
- **Evidence:** `_pg_pool` checks `cand.closed` / `cand.broken` before checkout, but runs no `SELECT 1` probe on idle connections that may have been closed server-side by PostgreSQL/PgBouncer, and opens unbounded new connections when concurrent threads exceed `pool_size=5` (`queue.Empty`).

#### `AUD-08` [MEDIUM] — Analytics Cost Aggregation, Unindexed Context `LIKE`, and Unhashed Duplicate Grouping
- **Locations:** [analytics.py](file:///home/joe/Projects/EcoTrace-AI/ecotrace/platform/analytics.py#L196-L200), [pipeline.py](file:///home/joe/Projects/EcoTrace-AI/ecotrace/platform/pipeline.py#L336-L355), [service.py](file:///home/joe/Projects/EcoTrace-AI/ecotrace/dashboard/service.py#L158), [sqlite.py](file:///home/joe/Projects/EcoTrace-AI/ecotrace/storage/sqlite.py#L956-L969)
- **Evidence:**
  1. In `CloudAnalyticsEngine.get_analytics()` (`L196-200`), if any single event for a model reports `total_cost`, `rep_cost` is non-null and `est_cost` skips pricing estimation for all other events of that model that lacked `total_cost`.
  2. `CloudDetectionEngine._detect_context_efficiency()` (`pipeline.py:336-355`) runs `prompt_metadata_json LIKE '%<hash>%'` twice per event—an unindexed full-scan per ingested event.
  3. `DashboardService._index_fingerprints()` and `SQLiteStorage.get_request_hash_occurrences()` group missing/empty `request_hash` values under `"unhashed"`, marking distinct unhashed events as duplicates of one another.

#### `AUD-09` [MEDIUM] — No End-User Authentication, Role Enforcement, Self-Service Onboarding, or Billing
- **Locations:** [models.py](file:///home/joe/Projects/EcoTrace-AI/ecotrace/platform/models.py#L45-L64), [api.py](file:///home/joe/Projects/EcoTrace-AI/ecotrace/platform/api.py#L532-L578), [api.py](file:///home/joe/Projects/EcoTrace-AI/ecotrace/platform/api.py#L215-L228)
- **Evidence:** `User` (`owner`, `admin`, `member`, `viewer`) is directory metadata only—there is no password/OAuth/SSO login, session token, or role-based enforcement, and `_require_admin_registration` (`/api/v1/organizations`, `/api/v1/projects`) rejects `Authorization: Bearer <admin_token>` (`403` verified) even though `/api/*` accepts it.

### Low Findings

#### `AUD-10` [LOW] — Missing `atexit` Flush in SDK Client & Missing `ADOMO_*` Env/Sanitization Aliases
- **Locations:** [client.py](file:///home/joe/Projects/EcoTrace-AI/ecotrace/client.py#L134-L154), [config.py](file:///home/joe/Projects/EcoTrace-AI/ecotrace/config.py#L114-L145), [sanitization.py](file:///home/joe/Projects/EcoTrace-AI/ecotrace/utils/sanitization.py#L24-L31)
- **Evidence:** `EcoTrace.__init__()` starts daemon thread `CloudEventExporter` without registering an `atexit` flush/close handler; callers who omit `with EcoTrace(...)` or `.close()` risk dropping buffered events at exit. `EcoTraceConfig.from_env()` reads `ECOTRACE_*` only, and `_DEFAULT_SECRET_PATTERNS` does not explicitly list `ADOMO_API_KEY` / `ADOMO_ADMIN_TOKEN`.

#### `AUD-11` [LOW] — Local-Mode Dashboard `escapeHtml()` Single-Quote Gap & Unescaped Attribute Sinks
- **Locations:** [dashboard.html](file:///home/joe/Projects/EcoTrace-AI/ecotrace/dashboard/static/dashboard.html#L2716-L2721), [dashboard.html](file:///home/joe/Projects/EcoTrace-AI/ecotrace/dashboard/static/dashboard.html#L2845), [dashboard.html](file:///home/joe/Projects/EcoTrace-AI/ecotrace/dashboard/static/dashboard.html#L3871-L3878)
- **Evidence:** `escapeHtml()` does not escape `'` (`&#39;`), and local-mode `renderRequestsTable()` / `fetchFingerprints()` interpolate `r.request_id`, `r.request_hash`, and `f.fingerprint` into `onclick='...'` and `title="..."` without `escapeHtml()`.

#### `AUD-12` [LOW] — Packaging, Dependency Pinning, CLI Coverage & Untracked Junk Files
- **Locations:** [pyproject.toml](file:///home/joe/Projects/EcoTrace-AI/pyproject.toml#L32-L51), [cli.py](file:///home/joe/Projects/EcoTrace-AI/ecotrace/cli.py), [dashboard/__main__.py](file:///home/joe/Projects/EcoTrace-AI/ecotrace/dashboard/__main__.py), repo root
- **Evidence:** Unpinned `>=` dependencies with no lockfile; `cli.py` and `dashboard/__main__.py` at `0%` test coverage; 4 stray untracked shell-redirect files in repo root (`"l \\"`, `la`, `requirements.txt setup.cfg`, `|optional-dependencies|postgres|dev' pyproject.toml`); `render.yaml` / `README.md` still use `ecotrace` naming alongside ADOMO Cloud docs.

---

## 6. Security Vulnerabilities & Evidence Summary

| Area | Control Status | Evidence |
|---|---|---|
| **API Key Storage & Auth** | **STRONG** | SHA-256 hashed (`hash_api_key`), `hmac.compare_digest`, `key_hash` omitted in `to_public_dict()`, prefix allowlist (`et_live_`, `eco_`), expiry & immediate revocation (`test_m6_platform_api.py`, `test_f01_dashboard_auth.py`). |
| **Tenant / Project Isolation** | **STRONG (SQLite)** | `check_tenant_payload_mismatch` returns `403` on spoofed `tenant_id`/`project_id`; `207` partial batch rejection; org-admin cross-project scoping verified (`test_multi_project_mutation_scope.py`, `test_phase6_remediation.py`). Live PG isolation untested. |
| **Proxy SSRF & Path Traversal** | **STRONG** | Hardened `_is_blocked_ip()`, `_validate_safe_url_path()`, `_parse_allowlist_entry()`, `_resolve_and_validate_ips()`, `follow_redirects=False`, `trust_env=False`, and `extensions={"sni_hostname": ...}` verified in `httpcore 1.0.9` (`test_proxy_ssrf_security.py`: `14/14` passed). Residual: `cookie`/`x-forwarded-*` not stripped in `_build_upstream_headers()`. |
| **HTTP Security Headers & CORS** | **STRONG** | `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, `Cache-Control: no-store` on APIs, CSP on `/ecotrace/`, CORS `PATCH` allowed (`200` verified), wildcard+credentials rejected. |
| **Rate Limiting** | **WEAK IN PROD** | Untrusted `X-Forwarded-For` ignored (`[401,401,401,429]` verified), **but** in-memory per-worker limits split across `ECOTRACE_WORKERS=2` and unset `ECOTRACE_TRUSTED_PROXIES` behind Render proxy causes shared-IP DoS (`AUD-03`). |
| **SQL Injection** | **STRONG** | Parameterized `?` / `%s` queries throughout `DatabaseAdapter`, `PlatformStore`, `CloudTelemetryRepository`, `SQLiteStorage`, and `PostgresStorage`. |
| **XSS / Browser Secret Storage** | **PARTIAL** | Cloud views use `escapeHtml()`; local-mode `escapeHtml()` lacks `'` escaping + 4 unescaped attributes (`AUD-11`); `et_live_*` stored in `localStorage` (`AUD-05`). |

---

## 7. Phase 1–6 Verification & Phase 7 Readiness

- **Phase 1–5 (UnifiedEvent, Multi-tenant Store, Pipeline/Detections/Analytics, API/Security, SDK/Proxy):** Verified implemented and passing on SQLite (`tests/test_cloud_phase1_phase2.py`, `test_cloud_phase3.py`, `test_cloud_phase4_api_security.py`, `test_cloud_phase5_sdk_proxy.py`, `test_cloud_phase6_dashboard_deploy.py`).
- **Phase 6 Remediations (`F-01`..`F-11`):** Verified committed in `4988a3f` and passing automated tests (`test_f01_dashboard_auth.py` 5/5, `test_proxy_ssrf_security.py` 14/14, `test_phase6_remediation.py` 7/7, `test_multi_project_mutation_scope.py` 3/3) + live `TestClient` probes + `node --check`.
- **PostgreSQL Integration:** **BLOCKED / UNVERIFIED LIVE** (`psycopg` missing in `.venv`, no PostgreSQL server) + confirmed bugs in `PostgresStorage` (`AUD-01`) and pool validation (`AUD-07`).
- **Readiness for Phase 7 Live Integration:**
  - **Local / SQLite SDK + Proxy integration (e.g., `APEX-AI`):** **READY** (and Phase 7 SDK/proxy/e2e tests already pass: `8/8` across `test_phase7_*.py`).
  - **Live PostgreSQL / Render Cloud SaaS staging:** **NOT READY** until `AUD-01`, `AUD-02`, `AUD-03`, and `AUD-07` are resolved and executed against a real PostgreSQL 15/16 instance.

---

## 8. Prioritized Remediation Roadmap

### P0 — Production & PostgreSQL Blockers (Before Staging/Beta Cloud Launch)
1. **Fix `PostgresStorage` resilience (`AUD-01`):** Call `_ensure_conn()` and wrap transactions with `rollback()` on exceptions in every `PostgresStorage` method (or migrate `PostgresStorage` onto `DatabaseAdapter`'s pooled `connection()` context manager), add PG advisory locking to `init_schema()`, and eliminate N+1 `get_spans()` queries in `get_traces()`.
2. **Run live PostgreSQL integration suite (`AUD-01`, `AUD-07`):** Install `.[postgres]` (`psycopg[binary]`) and execute full migrations, multi-tenant isolation, concurrent writes, and `PostgresStorage` tests against a real PostgreSQL 15/16 server; add `SELECT 1` pre-ping / retry on stale pooled connections and bound max pool overflow in `DatabaseAdapter`.
3. **Wire `PersistentUsageLedger` and `QuotaPolicy` into `/api/v1/ingest/*` and Proxy (`AUD-02`):** Record ingested events/tokens into `usage_ledger` / `sdk_event_counters` and enforce per-project/org quota limits so `/api/v1/usage` and `/api/v1/usage/audit` reflect Cloud traffic accurately.
4. **Fix Render multi-worker & reverse-proxy rate limiting (`AUD-03`):** Configure `ECOTRACE_TRUSTED_PROXIES` for Render's proxy tier (or document `ECOTRACE_WORKERS=1` until Redis/DB-backed rate limiting is added).

### P1 — Functional Parity, Security Hardening & UX (Before Public Beta)
5. **Align `/api/v1/analytics` and Cloud Dashboard metrics (`AUD-04`, `AUD-05`):** Compute Cloud latency percentiles (`P50`, `P95`, `P99`, `min`, `max`), daily duplicate series (`repeated_requests`), and per-model duplicate counts in `CloudAnalyticsEngine`; unify `traces` vs `unified_events` in `/api/v1/analytics`.
6. **Harden Proxy & Auth consistency (`AUD-06`, `AUD-09`):** Strip `cookie` and `x-forwarded-*` in `_build_upstream_headers()`, handle `BaseException`/`asyncio.CancelledError` in `_stream_body()`, add `gemini` default upstream or `/v1/embeddings` if needed, and accept `Authorization: Bearer <admin_token>` on `_require_admin_registration`.
7. **Frontend XSS, Browser Testing & Responsive CSS (`AUD-05`, `AUD-11`):** Escape `'` in `escapeHtml()`, wrap local-mode table attributes in `escapeHtml()`, move Cloud session auth away from plaintext `localStorage` where feasible (e.g. `sessionStorage` or `HttpOnly` session cookies once user login is added), add responsive `@media` rules, and add Playwright/Chromium E2E tests verifying `_DASHBOARD_CSP` and all Cloud tabs.

### P2 — Performance, DX & Packaging Hygiene (Before GA SaaS)
8. **Optimize detection & cost accuracy (`AUD-08`):** Replace `prompt_metadata_json LIKE '%<hash>%'` with an indexed column or expression index; fix partial `reported_cost` vs `estimated_cost` aggregation per event; stop grouping empty `request_hash` rows as duplicates.
9. **SDK DX & CLI/Packaging cleanup (`AUD-10`, `AUD-12`):** Register `atexit` flush in `EcoTrace`, support `ADOMO_*` env aliases and secret patterns, pin dependency lockfile (`requirements.lock`/`uv.lock`), add CLI tests (`cli.py`), delete the 4 stray untracked shell-artifact files, and finalize EcoTrace vs. ADOMO Cloud naming across `render.yaml` and docs.
10. **Multi-user SaaS Identity & Billing (`AUD-09`):** Implement real user authentication (JWT/session/OAuth), `User.role` RBAC enforcement, self-service tenant signup, and billing/plan integration.

---

## 9. Recommended Next Development Phase

**Recommended Next Phase:** **Phase 6.5 / Live PostgreSQL & Cloud SaaS Hardening Gate** (prior to Phase 7 live Render/production deployment):
1. Fix `PostgresStorage` (`AUD-01`) + `DatabaseAdapter` pool liveness (`AUD-07`), and validate the full test suite against a live PostgreSQL 15/16 container.
2. Wire `PersistentUsageLedger` + `QuotaPolicy` into `/api/v1/ingest/*` and proxy (`AUD-02`), and add Redis/PostgreSQL-backed rate limiting or single-worker + `ECOTRACE_TRUSTED_PROXIES` config for Render (`AUD-03`).
3. Fix `/api/v1/analytics` and Cloud Dashboard hardcoded-zero charts (`AUD-04`, `AUD-05`) and run automated headless browser verification (Playwright) against `/ecotrace/` in `saas` mode.
