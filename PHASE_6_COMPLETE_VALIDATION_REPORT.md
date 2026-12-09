# Adomo (EcoTrace AI) — Phase 6 Complete Validation Report

**Audit Date:** 2026-12-09  
**Repository:** `/home/ronnie/EcoTrace-AI`  
**Branch:** `main` (clean working tree prior to writing this report; zero application source files modified)  
**Package Version:** `0.1.2` (`requires-python >= 3.10`)  
**Audit Execution Environment:** Linux (`antigravity-cli` snap sandbox), Python `3.14.4`, isolated temporary runtime `/tmp/ecotrace_audit_venv` (`pytest 9.2.0`, `fastapi 0.165.2`, `uvicorn 0.56.0`, `httpx 0.29.0`, `pydantic 2.14.4`).  
**Unavailable Prerequisites in Sandbox:** Host `/usr/bin/python3`, `psycopg`/`psycopg2`, live PostgreSQL server, `docker`/`docker-compose`, `node`, `chromium`/`playwright`, and live LLM provider API keys (`OPENROUTER_API_KEY`, `GROQ_API_KEY`, `GEMINI_API_KEY`).

---

## A. Executive Summary

- **Overall Phase 6 Status:** **FAIL (`PHASE 6 NEEDS FIXES`)**
- **Full Regression Suite Executed (`pytest -v`):**
  - **Collected:** `177` automated tests
  - **Passed:** `174`
  - **Failed:** `0` *(Note: an initial run using relative `PYTHONPATH=.` failed 1 test—`test_p7_07_live_subprocess_startup_graceful_shutdown_and_restart_persistence`—because its child `uvicorn` subprocess runs with `cwd=tmpdir`; re-running with `PYTHONPATH=/home/ronnie/EcoTrace-AI` resolved that invocation artifact and passed `174/174` non-skipped tests.)*
  - **Skipped:** `3` (`tests/test_smoke_providers.py` — live OpenRouter/Groq/Gemini API smoke tests gated on `ECOTRACE_RUN_REAL_TESTS=1` and API credentials)
- **Additional Audit Probe Runs Executed:** `3` isolated `TestClient` / static-verification probe scripts (`audit_probe.py`, `audit_probe_2.py`, `audit_probe_3.py` in conversation scratch space) covering full 26-endpoint × 5-scope RBAC matrices, SaaS frontend-backend auth compatibility, CORS preflight methods, `X-Forwarded-For` rate-limit bypass, proxy SSRF/allowlist prefix matching, `>1,000`-row pagination fast-paths, and response schema parity.
- **Blocked Infrastructure Checks:** Live PostgreSQL multi-tenant isolation (`psycopg` + PostgreSQL server unavailable), Docker Compose deployment validation (`docker` unavailable), and real browser JS/console/responsive rendering checks (`node`, `chromium`, `playwright` unavailable).
- **Critical / High Security & Functional Findings:**
  - **CRITICAL:** `0` confirmed in backend tenant/key primitives (when only `/api/v1/*` and `X-API-Key` are used).
  - **HIGH (`F-01`):** **Dashboard Frontend vs. SaaS Backend Authentication Mismatch & Silent Fallthrough (`ecotrace/dashboard/static/dashboard.html` vs `ecotrace/dashboard/app.py`).** In SaaS mode (`require_dashboard_auth=True`), `dashboard.html` has zero `X-Admin-Token` / `Authorization: Bearer` support, yet **7 of 15 dashboard views** (`traces`, `providers`, `intelligence`, `requests`, `fingerprints`, `models`, `recommendations`) plus `clearDatabase()` unconditionally call unauthenticated `/api/*` routes that return `401`/`403` even when the user supplies a valid `et_live_` Cloud Key. Worse, `fetchOverview()` silently falls through to `/api/overview` on `/api/v1/overview` auth failures (`401`/`403`), masking invalid/revoked/wrong-scope keys and leaking local/global data if `require_dashboard_auth=False`.
  - **HIGH (`F-02`):** **Proxy SSRF via Default Open Upstream Override & Allowlist Prefix Bypass (`ecotrace/platform/proxy.py`, `ecotrace/dashboard/app.py`).** When `ECOTRACE_PROXY_ALLOWED_UPSTREAMS` is unset (the default), any `ingest`-scoped key can supply `X-EcoTrace-Upstream-URL` or `X-Upstream-Base-URL` to force server-side `POST` requests to arbitrary internal/loopback/metadata targets (reproduced: `http://127.0.0.1:9/v1` attempted connection and returned `502`, not `403`). Furthermore, when `allowed_upstreams` *is* configured (e.g., `["https://api.openai.com"]`), `_resolve_upstream_target()` uses `base_url.lower().startswith(a.lower())` without a host boundary, allowing `"https://api.openai.com.attacker.test/v1"`.
- **Main Unresolved Issues (Medium / Low):**
  - `F-03` (**MEDIUM**): `CORSMiddleware` in `ecotrace/dashboard/app.py:153` omits `PATCH`, causing cross-origin preflight `OPTIONS /api/v1/projects/me` (`Access-Control-Request-Method: PATCH`) to fail with `400 Disallowed CORS method`.
  - `F-04` (**MEDIUM**): `RateLimiter` unauthenticated IP bucketing (`ecotrace/platform/security.py:90-96`) blindly trusts `X-Forwarded-For`, enabling trivial IP rate-limit bypass (`429` -> `401` on changing `X-Forwarded-For`).
  - `F-06` (**MEDIUM**): Missing standard HTTP security headers (`X-Content-Type-Options`, `X-Frame-Options`, `Content-Security-Policy`, `Cache-Control: no-store`) on UI and API responses.
  - `F-07` (**MEDIUM**): Cross-project `admin` visibility inconsistency (`/api/v1/projects` and `/api/v1/audit-logs` expose sibling org projects, while `/api/v1/events`, `/api/v1/overview`, `/api/v1/analytics`, `/api/v1/detections`, and `/api/v1/savings` reject sibling `project_id` with `403`), plus live PostgreSQL isolation remains blocked.
  - `F-08` (**MEDIUM**): `DashboardService.get_requests()` SQL fast-path (`>1,000` rows, `ecotrace/dashboard/service.py:390-448`) hardcodes `is_duplicate=False` on duplicate rows and truncates `filter_options` (`providers`, `models`) to the single 50-row slice.
  - `F-09` (**MEDIUM**): `#view-events` Next pagination button in `dashboard.html:1595` never disables at end-of-results; `/api/v1/audit-logs`, `/api/v1/usage/audit`, and `/api/v1/telemetry/traces` omit standard pagination fields; `CloudTelemetryRepository.query_events()` lacks a deterministic secondary sort tie-breaker (`ORDER BY timestamp DESC` only).
  - `F-10` (**MEDIUM**): `fetchOptimizationCenter()` in `dashboard.html:3348-3379` calls `/api/v1/recommendations` in Cloud Mode, which omits `observation_summary`, `analysis_status`, and `guidance`, causing the Cloud Optimization Center banner to claim `"No Telemetry Recorded Yet"` / `"0 request(s)"` when no rule triggers even if cloud events exist.
  - `F-11` (**MEDIUM**): Cloud project dropdown (`#projectFilterSelect`) lists sibling org projects from `/api/v1/projects`, but `/api/v1/*` dashboard fetches never pass `project_id` (and `_enforce_project_scope` would return `403`).

---

## B. Six Mission Results

*(Note on test counts: Counts reflect existing `pytest` test methods directly exercising each mission across the 177-test suite—several multi-phase integration tests cover more than one mission—plus our isolated verification probes. Skipped counts reflect external provider smoke tests where applicable; blocked infrastructure items are noted in Findings/Missing Coverage.)*

| Field | M01 Authentication | M02 Role & Scope Authorization | M03 API Security |
|---|---|---|---|
| **Mission** | M01 — Authentication | M02 — Role & Scope Authorization | M03 — API Security |
| **Status** | **FAIL** | **PASS** | **FAIL** |
| **Tests executed** | `15` pytest tests + `3` M01 probe checks | `6` pytest tests + `26`-endpoint × `5`-scope matrix + `DELETE /api/v1/data` probe | `19` pytest tests + `4` M03 probe checks |
| **Passed** | `15` pytest (backend passed; probe `M06_FRONTEND_ENDPOINTS` & `dashboard.html` inspection exposed frontend-backend mismatch) | `6` pytest + all scope matrix checks (`100%` expected `200`/`403`) | `19` pytest (`4` probes exposed CORS `PATCH`, SSRF, `X-Forwarded-For` bypass, missing headers) |
| **Failed** | `0` existing pytest; **1 HIGH frontend-backend auth defect reproduced (`F-01`)** | `0` | `0` existing pytest; **1 HIGH (`F-02`) + 3 MEDIUM (`F-03`, `F-04`, `F-06`) defects reproduced** |
| **Skipped** | `0` | `0` | `0` *(3 live provider smoke tests in `test_smoke_providers.py` skipped)* |
| **Evidence** | `test_m6_platform_api.py` (2), `test_m10_platform_security.py` (3), `test_cloud_phase1_phase2.py` (1), `test_cloud_phase4_api_security.py` (4), `test_cloud_phase6_dashboard_deploy.py` (1), `test_phase7_e2e_accuracy_and_reliability.py` (1), `test_phase7_proxy_live.py` (1), `test_phase7_sdk_live.py` (2); `audit_probe.py` (`M01_SAAS_NO_ADMIN`, `M01_ADMIN_AUTH`, `M01_KEY_STATES`, `M06_FRONTEND_ENDPOINTS`) | `test_m6_platform_api.py::test_strict_cross_project_isolation_and_scope_enforcement`, `test_cloud_phase1_phase2.py::test_org_user_project_key_lifecycle_rotation_expiry_and_scopes`, `test_cloud_phase4_api_security.py` (`test_security_scopes_...`, `test_f3_02_...`, `test_f3_04_...`), `test_phase7_proxy_live.py::test_tool_calling_errors_auth_timeouts_retries_and_concurrency`; `audit_probe.py` (`M02_SCOPE_MATRIX`, `M02_DELETE_DATA_NON_ADMIN`) & `audit_probe_2.py` (`M02_M03_ADMIN_AND_PROXY`) | `test_cloud_phase4_api_security.py` (9), `test_m10_platform_security.py` (3), `test_m8_security_and_readiness.py::test_input_validation_guards`, `test_m9_privacy_and_sanitization.py` (4), `test_sanitization.py` (4), `test_cloud_phase1_phase2.py` (2), `test_phase7_proxy_live.py` (1); `audit_probe.py` (`M03_API_SECURITY`, `M03_XFF_RATE_LIMIT`), `audit_probe_2.py` (`M02_M03_ADMIN_AND_PROXY`), `audit_probe_3.py` (`proxy_prefix_bypass`) |
| **Findings** | `F-01` (**HIGH**): `dashboard.html` cannot send `X-Admin-Token`/`Bearer` in SaaS mode; 7 views + `clearDatabase()` hit `/api/*` (`401`/`403`); `fetchOverview()` falls through on auth failure. `F-05` (**LOW**): `/api/v1/organizations` & `/api/v1/projects` reject `Authorization: Bearer <admin_token>` and return `403` instead of `401`. | None on API-key scope enforcement (`ingest`/`write`, `dashboard`/`read`, `admin` strictly enforced). `F-12` (**INFO**): `User.role` (`owner`, `admin`, `member`, `viewer`) is directory metadata only; no user login or role-based request enforcement exists. | `F-02` (**HIGH**): Proxy upstream URL override open by default (SSRF) + prefix bypass when `allowed_upstreams` lacks trailing `/`. `F-03` (**MEDIUM**): `PATCH` omitted from CORS `allow_methods`. `F-04` (**MEDIUM**): `X-Forwarded-For` trusted unconditionally in rate limiter. `F-06` (**MEDIUM**): Missing browser/API security headers. |
| **Missing coverage** | Automated tests for SaaS UI authentication flow, invalid/expired key behavior in `dashboard.html`, and admin Bearer parity on `/api/v1/organizations`. | Tests asserting `User.role` enforcement (if user-level auth is planned) and explicit `write`-only scope negative checks on all read/admin endpoints. | Automated tests for CORS `PATCH` preflight, proxy SSRF/internal-IP blocking, `allowed_upstreams` host-boundary enforcement, `X-Forwarded-For` trust boundaries, and security response headers. |

| Field | M04 Tenant & Project Isolation | M05 Pagination & Filtering | M06 Dashboard Reliability |
|---|---|---|---|
| **Mission** | M04 — Tenant & Project Isolation | M05 — Pagination & Filtering | M06 — Dashboard Reliability |
| **Status** | **PARTIAL** | **FAIL** | **FAIL** |
| **Tests executed** | `11` pytest tests + `M04_ISOLATION` probe *(Live PG blocked)* | `8` pytest tests + `M05_PAGINATION_FILTERING`, `M05_FASTPATH_1002`, `PROBE3_RESULTS` | `18` pytest tests + `FETCH_INVENTORY` & `PROBE3_RESULTS` *(Live browser blocked)* |
| **Passed** | `11` pytest (SQLite + `_FakePGConn` DBAPI test double) + `M04_ISOLATION` | `8` pytest + `M05_PAGINATION_FILTERING` (`M05_FASTPATH_1002` & `PROBE3_RESULTS` exposed defects) | `18` pytest (`FETCH_INVENTORY` & `PROBE3_RESULTS` exposed SaaS UI & Cloud schema defects) |
| **Failed** | `0` on SQLite (1 inconsistency finding `F-07`; live PG blocked) | `0` existing pytest; **2 MEDIUM defects reproduced (`F-08`, `F-09`)** | `0` existing pytest; **1 HIGH (`F-01`) + 2 MEDIUM (`F-10`, `F-11`) defects reproduced** |
| **Skipped** | `0` *(Live PostgreSQL server tests unavailable/blocked)* | `0` | `0` *(Browser JS syntax/DOM/console check blocked: no `node`/`chromium`/`playwright`)* |
| **Evidence** | `test_m6_platform_api.py::test_strict_cross_project_isolation_and_scope_enforcement`, `test_m10_platform_security.py::test_full_multitenant_isolation_across_all_endpoints`, `test_cloud_phase3.py::test_idempotency_exact_duplicates_and_tenant_isolation`, `test_cloud_phase4_api_security.py` (3 tests), `test_cloud_phase1_phase2.py` (2 PG double tests), `test_phase7_e2e_accuracy_and_reliability.py`, `test_phase7_proxy_live.py`, `test_phase7_sdk_live.py`; `audit_probe.py` (`M04_ISOLATION`) | `test_m11_scalability_and_analytics.py::test_dashboard_trace_summary_and_sql_fast_path_pagination`, `test_cloud_phase3.py` (`test_case_insensitive_search_and_detection_lookup_filters`, `test_f5_non_utc_filters_to_trace_and_invalid_windows`), `test_cloud_phase4_api_security.py` (`test_org_projects_users_policy_...`, `test_f5_timezone_windows_...`), `test_dashboard_intelligence_and_refresh.py` (2), `test_m5_dashboard.py::test_traces_list_and_detail_endpoints`; `audit_probe.py` (`M05_PAGINATION_FILTERING`), `audit_probe_2.py` (`M05_FASTPATH_1002`), `audit_probe_3.py` (`PROBE3_RESULTS`) | `test_dashboard.py` (3), `test_dashboard_api.py` (3), `test_dashboard_intelligence_and_refresh.py` (5), `test_m5_dashboard.py` (3), `test_cloud_phase6_dashboard_deploy.py` (3), `test_phase7_e2e_accuracy_and_reliability.py::test_p7_07_...` (1); `audit_probe_2.py` (`FETCH_INVENTORY`), `audit_probe_3.py` (`PROBE3_RESULTS`) |
| **Findings** | `F-07` (**MEDIUM**): Org-level vs project-level semantic mismatch for `admin` keys (`/projects` & `/audit-logs` return sibling project data, while `/events`, `/overview`, `/analytics`, `/detections`, `/savings` return `403` for sibling `project_id`). Live PostgreSQL multi-tenant RLS/isolation untested (`psycopg` & PostgreSQL server missing). | `F-08` (**MEDIUM**): `DashboardService.get_requests()` `>1,000`-row fast-path marks all rows `is_duplicate=False` and builds `filter_options` from a single 50-row page. `F-09` (**MEDIUM**): `#view-events` Next button never disables; `/api/v1/audit-logs`, `/api/v1/usage/audit`, `/api/v1/telemetry/traces` omit `total`/`limit`/`offset`; `/api/v1/events` lacks deterministic tie-breaker in `ORDER BY`. | `F-01` (**HIGH**): 7 sidebar tabs + `clearDatabase()` fail in SaaS mode (`401`/`403`); `fetchOverview()` falls through on auth failure; `fetchAnalytics()`/`fetchSettings()` fail silently. `F-10` (**MEDIUM**): Cloud Optimization Center calls `/api/v1/recommendations` which lacks `observation_summary`/`analysis_status`/`guidance`. `F-11` (**MEDIUM**): Cloud project selector does not filter `/api/v1/*` requests. |
| **Missing coverage** | Live PostgreSQL integration suite executing concurrent multi-tenant queries/migrations; tests verifying org-admin multi-project behavior vs strict project-scoped keys. | Multi-page traversal consistency tests with identical timestamps across pages; `/api/requests` `>1,000`-row duplicate & filter-option preservation tests; UI pagination boundary tests. | Headless browser (Playwright) E2E tests verifying JS runtime, console errors = 0, responsive CSS layout, SaaS login/auth error UI, Cloud Mode tab navigation across all 15 views, and `PATCH /api/v1/projects/me` via browser. |

---

## C. Detailed Test Evidence

### C.1 Full Regression Suite Run

- **Command:** `cd /home/ronnie/EcoTrace-AI && PYTHONPATH=/home/ronnie/EcoTrace-AI /tmp/ecotrace_audit_venv/bin/python3 -m pytest -v`
- **Actual Result:** **`174 passed, 3 skipped, 1 warning in 17.78s`** (`exit code 0`, `177 collected`).
- **Sanitized Output Summary:** All 174 local unit and integration tests passed across SDK, providers, sanitization, detection, analytics, storage, platform API, proxy, and dashboard backend; 3 tests in `tests/test_smoke_providers.py` skipped (`ECOTRACE_RUN_REAL_TESTS` / live keys unset); 1 Starlette deprecation warning (`httpx` vs `httpx2`).
- **Initial Invocation Note:** Running with relative `PYTHONPATH=.` produced **`1 failed, 173 passed, 3 skipped in 27.61s`** because `test_p7_07_live_subprocess_startup_graceful_shutdown_and_restart_persistence` launches `uvicorn` with `cwd=tmpdir`, where relative `.` cannot resolve `ecotrace` unless the package is installed in `site-packages` or `PYTHONPATH` is absolute. Verified as an environment invocation artifact (`1 passed in 2.92s` when run with `PYTHONPATH=/home/ronnie/EcoTrace-AI`).

### C.2 Executed Test Files & Functions Relevant to Missions 01–06

**Targeted M01–M06 Command:**
```bash
cd /home/ronnie/EcoTrace-AI && PYTHONPATH=/home/ronnie/EcoTrace-AI /tmp/ecotrace_audit_venv/bin/python3 -m pytest -v \
  tests/test_m6_platform_api.py tests/test_m10_platform_security.py tests/test_cloud_phase1_phase2.py \
  tests/test_cloud_phase3.py tests/test_cloud_phase4_api_security.py tests/test_cloud_phase6_dashboard_deploy.py \
  tests/test_dashboard.py tests/test_dashboard_api.py tests/test_dashboard_intelligence_and_refresh.py \
  tests/test_m5_dashboard.py tests/test_m11_scalability_and_analytics.py
```
**Actual Result:** **`48 passed, 1 warning in 6.68s`** (`exit code 0`).

| Test File | Test Function | Actual Result | What It Proves | What It Does Not Prove |
|---|---|---|---|---|
| `tests/test_m6_platform_api.py` | `TestM6PlatformAPI::test_project_registration_requires_admin_token_and_hashes_keys` | **PASSED** | `POST /api/v1/projects` rejects missing `X-Admin-Token` (`403`), issues `eco_` keys, omits `key_hash` in responses and `GET /api/v1/projects/keys`. | Does not test `Authorization: Bearer <admin_token>` on `/api/v1/projects` or `/api/v1/organizations`. |
| `tests/test_m6_platform_api.py` | `TestM6PlatformAPI::test_strict_cross_project_isolation_and_scope_enforcement` | **PASSED** | Cross-project `POST /api/v1/telemetry/traces` (`403`), cross-project trace detail (`403`), `read` scope blocked on write (`403`), immediate `401` after revoke, `DELETE /api/v1/data` isolated. | Does not test `/api/v1/events`, `/api/v1/analytics`, `/api/v1/detections`, or same-tenant multi-project behavior. |
| `tests/test_m10_platform_security.py` | `TestM10PlatformSecurity::test_registration_fails_closed_without_admin_token` | **PASSED** | `POST /api/v1/projects` returns `403` when `admin_token=None` and `allow_open_registration=False`. | Does not test `POST /api/v1/organizations` or `/api/*` when `admin_token=None` in SaaS mode. |
| `tests/test_m10_platform_security.py` | `TestM10PlatformSecurity::test_saas_mode_blocks_unauthenticated_dashboard_api_and_restricts_cors` | **PASSED** | `DeploymentConfig` rejects `cors_origins=["*"]` + `cors_allow_credentials=True`; SaaS `/api/traces` & `/api/clear` return `401` without `X-Admin-Token` and `200` with it; `OPTIONS` rejects untrusted origin. | Only tests `Access-Control-Request-Method: GET`, missing the `PATCH` CORS failure (`F-03`), and does not test `dashboard.html` in SaaS mode. |
| `tests/test_m10_platform_security.py` | `TestM10PlatformSecurity::test_full_multitenant_isolation_across_all_endpoints` | **PASSED** | Tenant A vs B isolation on `/api/v1/usage`, `/api/v1/analytics`, `DELETE /api/v1/projects/keys/{id}` (`404`), and invalid `eco_invalid` (`401`). | Uses legacy trace endpoint only, not `unified_events` or PostgreSQL. |
| `tests/test_cloud_phase1_phase2.py` | `TestPhase1UnifiedEventAndPrivacy::test_content_capture_opt_in_and_redaction` | **PASSED** | Strips auth headers and redacts secrets when `capture_content_allowed=True` and drops content when `False`. | Does not test raw HTTP middleware error leaks. |
| `tests/test_cloud_phase1_phase2.py` | `TestPhase1UnifiedEventAndPrivacy::test_rejects_malformed_events_and_tenant_mismatch` | **PASSED** | `validate_and_normalize_event` and `check_tenant_payload_mismatch` reject invalid payloads and spoofed `tenant_id`/`project_id`. | Unit-level validation only (HTTP batch partial failure tested elsewhere). |
| `tests/test_cloud_phase1_phase2.py` | `TestPhase2MultiTenantAuthAndDatabase::test_org_user_project_key_lifecycle_rotation_expiry_and_scopes` | **PASSED** | `PlatformStore` org/user/project/key CRUD, `hash_api_key`, `verify_api_key`, rotation, expiry, revocation, and `has_scope`. | Store-level only; does not test `User.role` HTTP enforcement. |
| `tests/test_cloud_phase1_phase2.py` | `TestPhase2MultiTenantAuthAndDatabase::test_postgres_dialect_migrations_and_pooling` & `test_postgres_pool_discards_broken_connections_and_checks_current_schema` | **PASSED** | SQL `?` -> `%s` translation, PG migrations, pooling/connection discard against `_FakePGConn` SQLite double. | Does **not** prove compatibility or isolation against a live PostgreSQL server. |
| `tests/test_cloud_phase3.py` | `test_idempotency_exact_duplicates_and_tenant_isolation`, `test_case_insensitive_search_and_detection_lookup_filters`, `test_f5_non_utc_filters_to_trace_and_invalid_windows`, `test_semantic_similarity_and_context_efficiency_detections`, `test_verified_savings_vs_estimated_opportunities`, `test_daily_and_weekly_trends_include_input_output_tokens` | **PASSED** (6/6) | Repository idempotency, tenant-isolated detections, case-insensitive search, `+05:30` timezone bounds, invalid window rejection, separated estimated vs verified savings. | Does not test multi-page pagination stability on tied timestamps or HTTP query validation. |
| `tests/test_cloud_phase4_api_security.py` | `test_health_and_end_to_end_ingestion_analytics_detections_savings` | **PASSED** | `/api/v1/health`, org provisioning, ingestion, overview, analytics, detections, and verified savings measurement. | Single-tenant happy path only. |
| `tests/test_cloud_phase4_api_security.py` | `test_security_scopes_idor_rotation_oversized_and_rate_limit` | **PASSED** | `ingest` vs `dashboard` scope separation (`403`), cross-tenant IDOR (`403`), rotation (`401`/`200`), audit logs, `413` oversized payload and batch limit. | Only tests `ingest` vs `dashboard` on 2 routes, not full 26-endpoint × 5-scope matrix. |
| `tests/test_cloud_phase4_api_security.py` | `test_rate_limiting_and_safe_internal_error_handling` | **PASSED** | Sliding-window `429` + `Retry-After` on 3rd request, `503` degraded `/api/v1/health` without `sqlite3` trace leak. | Does not test `X-Forwarded-For` spoofing (`F-04`) or `500` unhandled handler directly. |
| `tests/test_cloud_phase4_api_security.py` | `test_org_projects_users_policy_retention_detection_filters_and_settings` | **PASSED** | Org projects/users isolation (`403`/`409`), `PATCH /api/v1/projects/me`, isolated retention delete, `/api/v1/detections` filters, `/api/v1/settings` without `db_path`. | Tests `PATCH` directly via `TestClient`, missing CORS `PATCH` preflight failure (`F-03`). |
| `tests/test_cloud_phase4_api_security.py` | `test_f3_01_...`, `test_f3_02_...`, `test_f3_03_...`, `test_f3_04_...`, `test_f5_timezone_...` | **PASSED** (5/5) | Key prefix allowlist (`et_live_`, `eco_`), scope allowlist, rotation preserves old key on invalid expiry, org/project audit log isolation (`403` cross-tenant), timezone/measure validation. | Exposes `/api/v1/audit-logs?project_id=alpha_p2` `200` while `/api/v1/events?project_id=alpha_p2` is `403` (`F-07`). |
| `tests/test_cloud_phase5_sdk_proxy.py` | `5` tests (`test_sdk_to_cloud_...`, `test_proxy_compatible_...`, `test_retry_backoff_...`, `test_partial_batch_...`, `test_shutdown_drains_...`) | **PASSED** (5/5) | SDK `CloudEventExporter` batching/retries/207 partial rejection/shutdown drain and proxy `UnifiedEvent` ingestion. | Uses mocked/in-process handlers; covered in full suite (`PYTHONPATH=/home/ronnie/EcoTrace-AI pytest -v`). |
| `tests/test_cloud_phase6_dashboard_deploy.py` | `test_dashboard_ui_contains_all_required_cloud_sections` | **PASSED** | Checks presence of HTML IDs and `/api/v1/*` string literals in `GET /ecotrace/`. | **String-matching only** — does not verify that all 15 views avoid `/api/*`, nor execute JS, nor check SaaS mode behavior (`F-01`, `F-10`, `F-11`). |
| `tests/test_cloud_phase6_dashboard_deploy.py` | `test_create_app_with_postgres_backend_end_to_end`, `test_env_configuration_for_sdk_and_deployment` | **PASSED** (2/2) | `create_app` PG backend wiring with `_FakePGConn` and `ECOTRACE_*` env loading. | Uses `_FakePGConn`, not real PostgreSQL. |
| `tests/test_dashboard.py` & `tests/test_dashboard_api.py` | `6` tests (`test_dashboard_service_*`, `test_fastapi_endpoints`, `test_all_six_endpoints_*`, `test_none_cost_...`) | **PASSED** (6/6) | Legacy `/api/overview`, `/api/requests`, `/api/fingerprints`, `/api/models`, `/api/analytics`, `/api/recommendations`, `/api/settings` in unauthenticated local mode. | Does not test SaaS mode or `>1,000`-row fast-path accuracy (`F-08`). |
| `tests/test_dashboard_intelligence_and_refresh.py` | `5` tests (empty/low-data/populated/live-status/HTML markers) | **PASSED** (5/5) | Empty/low-data honesty, project filter on local `/api/*`, `/api/live-status`, HTML markers. | `node --check` sub-check inside `test_dashboard_html_...` **silently skipped** because `node` is not installed; no headless browser execution. |
| `tests/test_m5_dashboard.py` | `3` tests (`test_dashboard_html_contains_m5_sections`, `test_traces_list_and_detail_endpoints`, `test_providers_intelligence_...`) | **PASSED** (3/3) | `/api/traces`, `/api/traces/{id}`, `/api/providers`, `/api/intelligence`, `/api/optimizations`, `/api/optimizations/compare` in local mode. | Does not test these tabs in SaaS/Cloud mode (`F-01`). |
| `tests/test_m11_scalability_and_analytics.py` | `test_dashboard_trace_summary_and_sql_fast_path_pagination` (+ 3 scale/label tests) | **PASSED** (4/4) | `get_requests()` returns `total=1100` & 50 rows fast on 1,100 rows; 10k similarity scale; honest labels. | Only checks `len(page["requests"]) == 50`, missing that `is_duplicate` is hardcoded `False` and `filter_options` is incomplete (`F-08`). |
| `tests/test_m7_deployment_and_saas.py`, `test_m8_security_and_readiness.py`, `test_m9_privacy_and_sanitization.py`, `test_m10_usage_and_reliability.py`, `test_sanitization.py` | `20` tests total | **PASSED** (20/20) | `DeploymentConfig` validation, batching/metering/retention deletion, async contextvar isolation, SQLite concurrency, input guards, secret redaction. | Covered in full suite (`174 passed, 3 skipped`). |
| `tests/test_phase7_e2e_accuracy_and_reliability.py` | `test_p7_05_...`, `test_p7_06_...`, `test_p7_07_live_subprocess_startup_graceful_shutdown_and_restart_persistence` | **PASSED** (3/3) | Live `uvicorn` SaaS startup, `/health`, `/api/v1/health`, `/ecotrace/` `200`, `/api/overview` `401`, org/ingest, DB failure recovery, `SIGTERM` shutdown without secret log leaks, post-restart persistence. | Requires `PYTHONPATH=/home/ronnie/EcoTrace-AI` when package is not installed; tests `/api/overview` returning `401` rather than verifying the browser UI works in SaaS mode. |
| `tests/test_phase7_proxy_live.py` & `tests/test_phase7_sdk_live.py` | `5` live HTTP integration tests | **PASSED** (5/5) | Live proxy forwarding/streaming/error codes/auth separation (`401`/`403` before upstream)/concurrency and live SDK batching/fail-open. | Uses `X-EcoTrace-Upstream-URL` to local mock upstream without `ECOTRACE_PROXY_ALLOWED_UPSTREAMS` enabled. |
| `tests/test_smoke_providers.py` | `test_gemini_smoke`, `test_groq_smoke`, `test_openrouter_smoke` | **SKIPPED** (3/3) | — | Blocked by missing `ECOTRACE_RUN_REAL_TESTS=1` and live provider API keys. |

### C.3 Isolated Audit Probe Evidence (Custom Verification Runs)

- **Probe 1 (`audit_probe.py`):**
  - Command: `/tmp/ecotrace_audit_venv/bin/python3 .../scratch/audit_probe.py` (`exit code 0`)
  - Sanitized Key Outputs:
    - `M01_SAAS_NO_ADMIN`: `{"ui_status": 200, "api_overview": 403, "api_traces": 403, "reg_project": 403, "reg_org": 403}`
    - `M01_ADMIN_AUTH`: `{"legacy_no_hdr": 401, "legacy_x_admin_token": 200, "legacy_bearer": 200, "legacy_bad_token": 401, "v1_org_with_bearer_admin": 403}`
    - `M01_KEY_STATES`: `{"missing": 401, "bad_prefix": 401, "unknown_valid_prefix": 401, "expired": 401, "revoked": 401, "bearer_valid": 200}`
    - `M02_SCOPE_MATRIX` + `M02_DELETE_DATA_NON_ADMIN`: Confirmed `ingest`/`write` return `403` on all 17 dashboard/admin read/mutation routes and `200` on `/api/v1/ingest/events`, `/api/v1/ingest/batch`, `/api/v1/telemetry/traces`; confirmed `dashboard`/`read` return `403` on all ingestion, proxy, and admin routes and `200` on all 12 dashboard read routes; confirmed `admin` returns `200` across admin/ingest/read routes (and `422` on intentionally incomplete `/api/v1/savings/measure` payload).
    - `M03_API_SECURITY`: `cors_patch_status: 400` (`"Disallowed CORS method"`), `security_headers_present` all `null`, `malformed_json_status: 422` (clean JSON error), SQLi payloads returned `200` (`total: 0`) safely.
    - `M03_XFF_RATE_LIMIT`: `{"r1": 401, "r2": 401, "r3_same_ip": 429, "r4_spoofed_xff": 401}`.
    - `M04_ISOLATION`: `a1_list_projects` listed 2 Alpha projects, `a1_query_a2_events: 403`, `a1_query_a2_overview: 403`, `a1_query_b1_events: 403`, `a1_audit_log_project_ids_seen` included both Alpha projects, `mixed_batch_status: 207` (`accepted_count: 1`, `rejected_count: 1`, error `forbidden`).
    - `M05_PAGINATION_FILTERING`: `limit=0`, `limit=201`, `offset=-1`, `time_range=99d`, `end_time < start_time` all `422`; 8 events across 3 pages yielded `8` unique IDs and `beyond_end_len: 0`.
- **Probe 2 (`audit_probe_2.py`):**
  - Command: `/tmp/ecotrace_audit_venv/bin/python3 .../scratch/audit_probe_2.py` (`exit code 0`)
  - Sanitized Key Outputs:
    - `FETCH_INVENTORY`: Enumerated all `37` `fetch(...)` calls in `dashboard.html`; confirmed `17` target `/api/*` without auth headers (with `7` sidebar sections + `clearDatabase()` having no `/api/v1/*` path at all).
    - `M05_FASTPATH_1002`: `{"total": 1002, "returned": 50, "is_duplicate_values": [false], "filter_options_providers": ["groq"], "filter_options_models": ["llama-3.3-70b"]}` (with 1,002 identical-hash rows across `openai` and `groq`).
    - `M02_M03_ADMIN_AND_PROXY`: `create_org_proj_status: 200`, `create_org_user_status: 200`, `list_org_users_status: 200`, `proxy_default_upstream_override_status: 502` (server attempted connection to `http://127.0.0.1:9/v1`).
- **Probe 3 (`audit_probe_3.py`):**
  - Command: `/tmp/ecotrace_audit_venv/bin/python3 .../scratch/audit_probe_3.py` (`exit code 0`)
  - Sanitized Key Outputs:
    - `proxy_prefix_bypass`: `{"allowed": true, "resolved": "https://api.openai.com.attacker.test/v1/chat/completions"}` when `allowed_upstreams=["https://api.openai.com"]`.
    - `rec_v1_keys`: `["project_id", "recommendations", "total"]` vs `opt_legacy_keys`: `["analysis_status", "guidance", "observation_summary", "recommendations", "total"]`.
    - `audit_logs_keys`: `["audit_logs", "project_id", "tenant_id"]`; `usage_audit_keys`: `["entries", "project_id"]`; `telemetry_traces_keys`: `["project_id", "total", "traces"]`.

---

## D. Security Findings

### Finding `F-01` — **HIGH**: Dashboard Frontend–Backend Auth Mismatch & Silent Fallthrough in SaaS Mode
- **Affected Component:** [ecotrace/dashboard/static/dashboard.html](file:///home/ronnie/EcoTrace-AI/ecotrace/dashboard/static/dashboard.html) (lines `1953`, `2050`, `2079`, `2162-2218`, `2427`, `2502`, `2569`, `2626`, `2754`, `2940`, `3036`, `3091`, `3134`, `3223`, `3459`, `3493`, `3505`) and [ecotrace/dashboard/app.py](file:///home/ronnie/EcoTrace-AI/ecotrace/dashboard/app.py#L198-L216).
- **Technical Explanation:**
  1. In SaaS mode (`DeploymentConfig(mode="saas")` sets `require_dashboard_auth=True`), `api_router` (`/api/*`) requires `X-Admin-Token` or `Authorization: Bearer <admin_token>`, returning `401` (or `403` if `ECOTRACE_ADMIN_TOKEN` is unset). `dashboard.html` serves unauthenticated (`200`), has no admin-token input or login flow, and never sends `X-Admin-Token` or `Authorization`.
  2. Even when a user provides a valid `et_live_` Cloud API Key (`state.cloudApiKey`), 7 sidebar views (`Trace Explorer` -> `/api/traces`, `Provider Analytics` -> `/api/providers`, `Workload Intelligence` -> `/api/intelligence`, `Requests` -> `/api/requests`, `Fingerprints` -> `/api/fingerprints`, `Models` -> `/api/models`, `Recommendations` -> `/api/recommendations`) plus `clearDatabase()` (`/api/clear`) unconditionally call unauthenticated `/api/*` endpoints.
  3. In `fetchOverview()` (`dashboard.html:2161-2218`), if `/api/v1/overview` returns non-2xx (`401` invalid/revoked/expired key or `403` `ingest`-only key), execution falls through to unauthenticated `fetch('/api/overview')` instead of displaying an error.
- **Reproduction Evidence:** `audit_probe.py` (`M01_SAAS_NO_ADMIN`, `M01_ADMIN_AUTH`, `M06_FRONTEND_ENDPOINTS`: `has_x_admin_token_in_html: false`, `has_authorization_bearer_in_html: false`); `audit_probe_2.py` (`FETCH_INVENTORY`: 17 unauthenticated `/api/*` `fetch()` calls).
- **Potential Impact:** Complete breakdown of 7 dashboard tabs in SaaS mode (`401`/`403` errors and `TypeError`s on error JSON), silent fallback to global local data when `require_dashboard_auth=False` with a bad Cloud Key, and inability for users to tell why authentication failed.
- **Recommended Remediation:**
  1. Hide/disable local-only `/api/*` navigation tabs when in Cloud/SaaS mode (or implement equivalent tenant-isolated `/api/v1/*` endpoints for Traces, Providers, Intelligence, Requests, Fingerprints, Models, Recommendations).
  2. Remove the silent fallthrough in `fetchOverview()`; handle `401`/`403` explicitly across all Cloud fetchers with a visible authentication/scope error banner.
  3. If SaaS operators should use `/api/*` via browser, add explicit admin-token/session auth or remove global `/api/*` routes in `saas` mode.

### Finding `F-02` — **HIGH**: Proxy Server-Side Request Forgery (SSRF) via Default Open Upstream Override & Allowlist Prefix Bypass
- **Affected Component:** [ecotrace/platform/proxy.py](file:///home/ronnie/EcoTrace-AI/ecotrace/platform/proxy.py#L104-L148) (`_resolve_upstream_target`) and [ecotrace/dashboard/app.py](file:///home/ronnie/EcoTrace-AI/ecotrace/dashboard/app.py#L415).
- **Technical Explanation:**
  1. `DeploymentConfig.proxy_allowed_upstreams` defaults to `[]`, which `create_app()` converts to `allowed_upstreams=None` (`app.py:415`). When `allowed_upstreams` is `None`/empty, `_resolve_upstream_target()` permits ANY `http://` or `https://` URL supplied in `X-EcoTrace-Upstream-URL` or `X-Upstream-Base-URL` by any caller holding an `ingest`-scoped key—including loopback (`127.0.0.1`), private RFC-1918 networks, and cloud metadata endpoints (`169.254.169.254`).
  2. Even when `ECOTRACE_PROXY_ALLOWED_UPSTREAMS` is set (e.g., `["https://api.openai.com"]`), line `134` checks `base_url.lower().startswith(a.lower())` without enforcing a path/port/host boundary.
- **Reproduction Evidence:**
  - `audit_probe_2.py` (`M02_M03_ADMIN_AND_PROXY`): `POST /v1/chat/completions` with `X-EcoTrace-Upstream-URL: http://127.0.0.1:9/v1` returned `502` (meaning the server actually attempted the outbound TCP connection to `127.0.0.1:9`) rather than `403`.
  - `audit_probe_3.py` (`PROBE3_RESULTS`): `_resolve_upstream_target(..., headers={"x-ecotrace-upstream-url": "https://api.openai.com.attacker.test/v1"}, allowed_upstreams=["https://api.openai.com"])` succeeded and resolved to `"https://api.openai.com.attacker.test/v1/chat/completions"`.
- **Potential Impact:** Any project `ingest` key holder can pivot through the Adomo proxy to probe internal services, cloud instance metadata endpoints, or attacker-controlled lookalike domains when `startswith` is used.
- **Recommended Remediation:**
  1. In `saas` mode, disallow arbitrary `X-EcoTrace-Upstream-URL` / `X-Upstream-Base-URL` unless `ECOTRACE_PROXY_ALLOWED_UPSTREAMS` is explicitly configured, and block loopback, link-local (`169.254.0.0/16`), and private IP ranges (including DNS resolution checks) by default.
  2. Replace `base_url.lower().startswith(a.lower())` with strict parsed `(scheme, hostname, port)` and path-prefix boundary matching.

### Finding `F-03` — **MEDIUM**: CORS `allow_methods` Omits `PATCH`, Breaking Cross-Origin Project Policy Updates
- **Affected Component:** [ecotrace/dashboard/app.py](file:///home/ronnie/EcoTrace-AI/ecotrace/dashboard/app.py#L149-L162), [ecotrace/platform/api.py](file:///home/ronnie/EcoTrace-AI/ecotrace/platform/api.py#L386), [ecotrace/dashboard/static/dashboard.html](file:///home/ronnie/EcoTrace-AI/ecotrace/dashboard/static/dashboard.html#L3641).
- **Technical Explanation:** `CORSMiddleware` sets `allow_methods=["GET", "POST", "DELETE", "OPTIONS"]`, omitting `PATCH` even though `PATCH /api/v1/projects/me` is an active endpoint called by `updateCloudProjectPolicy()` in `dashboard.html`.
- **Reproduction Evidence:** `audit_probe.py` (`M03_API_SECURITY`): `OPTIONS /api/v1/projects/me` with `Origin: https://app.ecotrace.example` and `Access-Control-Request-Method: PATCH` returned **`400` (`"Disallowed CORS method"`)**.
- **Potential Impact:** Cross-origin deployments (separate frontend origin + API origin) cannot save project retention or content-capture policies.
- **Recommended Remediation:** Add `"PATCH"` (and `"PUT"` if needed) to `allow_methods` in `CORSMiddleware` (`app.py:153`), and add a regression test in `test_m10_platform_security.py`.

### Finding `F-04` — **MEDIUM**: Rate-Limiter `X-Forwarded-For` Spoofing Bypass on Unauthenticated Endpoints
- **Affected Component:** [ecotrace/platform/security.py](file:///home/ronnie/EcoTrace-AI/ecotrace/platform/security.py#L90-L96) (`_safe_client_ip`).
- **Technical Explanation:** `_safe_client_ip()` unconditionally trusts the first entry of `X-Forwarded-For`. For requests without an API key, `RateLimiter` keys on `"ip:" + _safe_client_ip(request)`.
- **Reproduction Evidence:** `audit_probe.py` (`M03_XFF_RATE_LIMIT`): with `limit=2`, requests 1 & 2 with `X-Forwarded-For: 1.1.1.1` returned `401`, request 3 returned `429`, and request 4 with `X-Forwarded-For: 2.2.2.2` immediately bypassed the limit and returned `401`.
- **Potential Impact:** Unauthenticated attackers can bypass IP rate limiting on `/api/v1/*` and `/v1/*` to brute-force or flood the server.
- **Recommended Remediation:** Only trust `X-Forwarded-For` when configured behind a trusted proxy (`trusted_proxies` / rightmost non-trusted hop) and default to `request.client.host`.

### Finding `F-06` — **MEDIUM**: Missing Standard HTTP Security Headers
- **Affected Component:** [ecotrace/platform/security.py](file:///home/ronnie/EcoTrace-AI/ecotrace/platform/security.py#L207-L213) and [ecotrace/dashboard/app.py](file:///home/ronnie/EcoTrace-AI/ecotrace/dashboard/app.py#L188-L195).
- **Technical Explanation:** Neither `request_guard_middleware` nor the `/ecotrace/` route sets defensive headers (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Content-Security-Policy`, or `Cache-Control: no-store` on `/api*` responses).
- **Reproduction Evidence:** `audit_probe.py` (`M03_API_SECURITY`): `x-content-type-options`, `x-frame-options`, `strict-transport-security`, `content-security-policy`, and `cache-control` were all `null` on `/health`.
- **Potential Impact:** Reduced defense-in-depth against clickjacking, MIME-sniffing, and browser caching of sensitive API payloads.
- **Recommended Remediation:** Add `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and `Cache-Control: no-store` for `/api/*` & `/api/v1/*` (plus CSP on `/ecotrace/`).

### Finding `F-07` — **MEDIUM**: Org-Admin Cross-Project Visibility Inconsistency & Blocked Live PostgreSQL Isolation
- **Affected Component:** [ecotrace/platform/api.py](file:///home/ronnie/EcoTrace-AI/ecotrace/platform/api.py#L236-L242, #L364-L373, #L625-L646) and [ecotrace/storage/database.py](file:///home/ronnie/EcoTrace-AI/ecotrace/storage/database.py).
- **Technical Explanation:** `GET /api/v1/projects` returns all organization projects to an `admin`-scoped key and `GET /api/v1/audit-logs` returns audit logs across all organization projects (and accepts `?project_id=<sibling>`), yet `_enforce_project_scope()` rejects `?project_id=<sibling>` with `403` on `/api/v1/overview`, `/api/v1/events`, `/api/v1/analytics`, `/api/v1/detections`, and `/api/v1/savings`. Additionally, live PostgreSQL isolation has not been tested against a real PostgreSQL instance.
- **Reproduction Evidence:** `audit_probe.py` (`M04_ISOLATION`): `a1_list_projects` returned 2 projects and `a1_audit_log_project_ids_seen` contained both project IDs, while `a1_query_a2_events` and `a1_query_a2_overview` returned `403`.
- **Potential Impact:** Confusing/broken multi-project org-admin UX (`F-11`) and unverified live PostgreSQL multi-tenant behavior.
- **Recommended Remediation:** Decide explicitly whether `admin` keys are project-scoped or org-scoped and align `/projects`, `/audit-logs`, and `_enforce_project_scope` accordingly; run the full Phase 6/7 isolation suite against live PostgreSQL 15/16.

### Finding `F-08` — **MEDIUM**: `DashboardService.get_requests()` SQL Fast-Path (`>1,000` Rows) Fabricates `is_duplicate=False` & Truncates Filter Options
- **Affected Component:** [ecotrace/dashboard/service.py](file:///home/ronnie/EcoTrace-AI/ecotrace/dashboard/service.py#L390-L448).
- **Technical Explanation:** When `total_stored > 1000` and default filters/sort are active, `get_requests()` switches to `storage.get_events(..., limit=limit, offset=offset)` and hardcodes `"is_duplicate": False`, `"occurrence_number": 1`, `"total_occurrences": 1` for every row, while deriving `filter_options` solely from the 50-row slice.
- **Reproduction Evidence:** `audit_probe_2.py` (`M05_FASTPATH_1002`): 1,002 identical-hash events across `openai` and `groq` returned `is_duplicate_values: [false]` and `filter_options_providers: ["groq"]` (omitting `"openai"`).
- **Potential Impact:** On any local deployment exceeding 1,000 events, the Requests table silently loses duplicate indicators and hides providers/models from filter dropdowns.
- **Recommended Remediation:** Compute duplicate occurrence counts and distinct `provider`/`model` filter options via SQL (`GROUP BY request_hash` / `SELECT DISTINCT`) in the fast-path.

### Finding `F-09` — **MEDIUM**: Incomplete Pagination Controls, Missing Pagination Metadata, & Unstable Tie-Breaking
- **Affected Component:** [ecotrace/dashboard/static/dashboard.html](file:///home/ronnie/EcoTrace-AI/ecotrace/dashboard/static/dashboard.html#L1593-L1596), [ecotrace/platform/api.py](file:///home/ronnie/EcoTrace-AI/ecotrace/platform/api.py#L642-L646, #L1033-L1037, #L1152), [ecotrace/platform/event_store.py](file:///home/ronnie/EcoTrace-AI/ecotrace/platform/event_store.py#L258).
- **Technical Explanation:**
  1. `#view-events` Next button unconditionally increments `state.cloudEventPage` and never disables when `end >= total`.
  2. `/api/v1/audit-logs`, `/api/v1/usage/audit`, and `/api/v1/telemetry/traces` omit standard `total`/`limit`/`offset` metadata.
  3. `CloudTelemetryRepository.query_events()` orders strictly by `ORDER BY timestamp DESC` with no secondary unique tie-breaker (`id DESC`).
- **Reproduction Evidence:** `dashboard.html:1595`; `audit_probe_3.py` (`PROBE3_RESULTS`: `audit_logs_keys: ["audit_logs", "project_id", "tenant_id"]`, `usage_audit_keys: ["entries", "project_id"]`, `telemetry_traces_keys: ["project_id", "total", "traces"]`); `event_store.py:258`.
- **Potential Impact:** Users can paginate past the end of Cloud Events into empty tables; API clients cannot compute total pages for audit logs; identical-timestamp rows can duplicate/skip across pages on PostgreSQL.
- **Recommended Remediation:** Disable `#view-events` Next/Prev buttons using `total`, include `total`/`limit`/`offset` consistently, and change `ORDER BY timestamp DESC` to `ORDER BY timestamp DESC, id DESC` (and `created_at DESC, audit_id DESC`).

### Finding `F-10` — **MEDIUM**: Cloud Optimization Center Response Schema Mismatch
- **Affected Component:** [ecotrace/dashboard/static/dashboard.html](file:///home/ronnie/EcoTrace-AI/ecotrace/dashboard/static/dashboard.html#L3348-L3379) vs [ecotrace/platform/api.py](file:///home/ronnie/EcoTrace-AI/ecotrace/platform/api.py#L1155-L1170).
- **Technical Explanation:** In Cloud Mode, `fetchOptimizationCenter()` fetches `/api/v1/recommendations` instead of `/api/optimizations`, expecting `observation_summary`, `analysis_status`, and `guidance`. `/api/v1/recommendations` only returns `project_id`, `total`, and `recommendations`, causing `status` to default to `'empty'` and `obs.total_requests` to `0`.
- **Reproduction Evidence:** `audit_probe_3.py` (`PROBE3_RESULTS`: `rec_v1_keys: ["project_id", "recommendations", "total"]` vs `opt_legacy_keys: ["analysis_status", "guidance", "observation_summary", "recommendations", "total"]`).
- **Potential Impact:** Cloud users see `"No Telemetry Recorded Yet"` / `"Current observations: 0 request(s)"` in Optimization Center whenever no recommendations trigger, even with ingested cloud events.
- **Recommended Remediation:** Return `observation_summary`, `analysis_status`, and `guidance` from `/api/v1/recommendations` (backed by `unified_events` when legacy `traces` are absent).

### Finding `F-11` — **MEDIUM**: Cloud Project Dropdown (`#projectFilterSelect`) Does Not Filter Cloud Data
- **Affected Component:** [ecotrace/dashboard/static/dashboard.html](file:///home/ronnie/EcoTrace-AI/ecotrace/dashboard/static/dashboard.html#L1943-L1952, #L2044, #L2074, #L2162, #L2719, #L3674, #L3716).
- **Technical Explanation:** `fetchProjectsList()` populates `#projectFilterSelect` from `/api/v1/projects` (which lists all org projects for `admin` keys), yet Cloud fetchers never append `project_id=${state.project}`—and `_enforce_project_scope()` would return `403` for any sibling `project_id`.
- **Reproduction Evidence:** `dashboard.html` lines `1944-1951`, `2162`, `2719`, `3674`, `3716`; `audit_probe.py` (`M04_ISOLATION`).
- **Potential Impact:** Selecting another project in the Cloud UI header dropdown refreshes the dashboard with the original project's data, misleading operators.
- **Recommended Remediation:** Either keep `#projectFilterSelect` locked to the authenticated key's project in Cloud Mode or support org-admin project switching cleanly on `/api/v1/*`.

### Finding `F-05` — **LOW**: Admin Registration Header & Status Inconsistency (`/api/v1/organizations`, `/api/v1/projects`)
- **Affected Component:** [ecotrace/platform/api.py](file:///home/ronnie/EcoTrace-AI/ecotrace/platform/api.py#L215-L228) vs [ecotrace/dashboard/app.py](file:///home/ronnie/EcoTrace-AI/ecotrace/dashboard/app.py#L198-L214).
- **Technical Explanation:** `_require_admin_registration` only checks `X-Admin-Token` (ignoring `Authorization: Bearer`) and returns `403` even when the token is simply missing/invalid, whereas `_require_dashboard_access` accepts both headers and returns `401` when `ECOTRACE_ADMIN_TOKEN` is configured.
- **Reproduction Evidence:** `audit_probe.py` (`M01_ADMIN_AUTH`): `legacy_bearer: 200` vs `v1_org_with_bearer_admin: 403`.
- **Potential Impact:** Minor API inconsistency for automated provisioning clients expecting `Authorization: Bearer` or `401` on bad credentials.
- **Recommended Remediation:** Accept `Authorization: Bearer` as fallback in `_require_admin_registration` and return `401` when `effective_admin_token` is configured but missing/invalid.

### Finding `F-12` — **INFORMATIONAL**: `User.role` (`owner`/`admin`/`member`/`viewer`) Is Metadata-Only
- **Affected Component:** [ecotrace/platform/models.py](file:///home/ronnie/EcoTrace-AI/ecotrace/platform/models.py#L45-L64), [ecotrace/platform/api.py](file:///home/ronnie/EcoTrace-AI/ecotrace/platform/api.py#L484-L530).
- **Technical Explanation:** Organization users have a `role` field (`owner`, `admin`, `member`, `viewer`), but there is no user login/session/JWT authentication; all runtime authorization uses API-key `scopes` (`ingest`/`write`, `dashboard`/`read`, `admin`).
- **Potential Impact:** None today if API keys are the sole auth mechanism; must not be mistaken for user-session RBAC.

---

## E. Missing Coverage

1. **Live PostgreSQL Multi-Tenant & Schema Suite (Blocked):** Real PostgreSQL 15/16 execution of `DatabaseAdapter`, `PostgresStorage`, concurrent `ON CONFLICT` idempotency, SQL pagination, and tenant isolation (`psycopg` + Postgres server unavailable here).
2. **Real Browser E2E & Frontend Integration Tests (Blocked / Missing):** Playwright/Chromium tests verifying JS syntax, zero console errors, responsive layout, SaaS UI auth error states, Cloud Mode tab navigation across all 15 views, `#view-events` pagination bounds, and cross-origin `PATCH /api/v1/projects/me`.
3. **CORS `PATCH` Preflight & Security Header Tests:** No existing test sends `OPTIONS` with `Access-Control-Request-Method: PATCH` or asserts `X-Content-Type-Options` / `X-Frame-Options` / `Cache-Control`.
4. **Proxy SSRF & Host-Boundary Tests:** No test verifies `ECOTRACE_PROXY_ALLOWED_UPSTREAMS` prefix-bypass protection or private/loopback IP rejection.
5. **Rate-Limiter `X-Forwarded-For` Spoofing Tests:** No test checks unauthenticated IP rate-limit resilience against forged `X-Forwarded-For` headers.
6. **Dashboard `>1,000`-Row Duplicate & Filter-Option Accuracy Tests:** `test_m11_scalability_and_analytics.py` checks row count only, not duplicate detection or filter-dropdown completeness on `>1,000` events.
7. **Live Provider Smoke Tests (`3` skipped):** `tests/test_smoke_providers.py` requires `ECOTRACE_RUN_REAL_TESTS=1` and live provider keys.

---

## F. Recommended Fixes (Prioritized — Proposed Only, Not Implemented)

- **P0 — Critical Security / Data Integrity:**
  1. **Fix Proxy SSRF & Allowlist Matching (`F-02`):** Block private/loopback/link-local targets by default when `X-EcoTrace-Upstream-URL` / `X-Upstream-Base-URL` is supplied (or require explicit `ECOTRACE_PROXY_ALLOWED_UPSTREAMS` in `saas` mode), and replace `startswith()` with parsed scheme/host/port boundary checks.
  2. **Fix SaaS Frontend–Backend Auth Mismatch (`F-01`):** Remove unauthenticated `/api/*` calls from Cloud Mode in `dashboard.html` (route to tenant-isolated `/api/v1/*` endpoints or hide local-only views when in Cloud/SaaS mode), remove the `fetchOverview()` fallthrough to `/api/overview`, and render clear `401`/`403` authentication banners.

- **P1 — High Priority:**
  3. **Add `PATCH` to `CORSMiddleware` `allow_methods` (`F-03`):** Update `ecotrace/dashboard/app.py:153` to `["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]`.
  4. **Harden Rate-Limiter Client IP Extraction (`F-04`):** Ignore `X-Forwarded-For` unless `trusted_proxies` is configured; fall back to `request.client.host`.
  5. **Add Standard HTTP Security Headers (`F-06`):** Set `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and `Cache-Control: no-store` on API responses.
  6. **Execute Live PostgreSQL & Browser E2E Validation (`M04`, `M06`):** Run the full test suite against a real PostgreSQL 15/16 container and add Playwright frontend verification.

- **P2 — Medium Priority:**
  7. **Fix `DashboardService.get_requests()` `>1,000`-Row Fast-Path (`F-08`):** Compute duplicate occurrence metadata and full `distinct_providers` / `distinct_models` via SQL instead of hardcoding `is_duplicate=False` and slicing 50 rows.
  8. **Fix Cloud Optimization Center Schema & Project Selector (`F-10`, `F-11`, `F-07`):** Return `observation_summary`, `analysis_status`, and `guidance` from `/api/v1/recommendations`, align org-admin multi-project semantics across `/api/v1/*`, and wire `#projectFilterSelect` consistently.
  9. **Fix Cloud Events Pagination UI & API Pagination Metadata (`F-09`):** Disable `#view-events` Next/Prev buttons based on `total`, add deterministic tie-breaker `, id DESC` in `query_events()`, and standardize `total`/`limit`/`offset` on `/api/v1/audit-logs`, `/api/v1/usage/audit`, and `/api/v1/telemetry/traces`.

- **P3 — Low Priority:**
  10. **Align `_require_admin_registration` Auth Header & `401` Status (`F-05`):** Accept `Authorization: Bearer` as fallback and return `401` on invalid/missing `X-Admin-Token` when `ECOTRACE_ADMIN_TOKEN` is configured.
  11. **Clarify `User.role` Status (`F-12`):** Document clearly in `API_REFERENCE.md` that `User.role` is currently organization directory metadata until user-session auth is added.

---

## G. Final Phase 6 Gate

| Mission | Status |
|---|---|
| M01 Authentication | **FAIL** |
| M02 Roles & Permissions | **PASS** |
| M03 API Security | **FAIL** |
| M04 Tenant & Project Isolation | **PARTIAL** |
| M05 Pagination & Filtering | **FAIL** |
| M06 Dashboard Reliability | **FAIL** |
| OVERALL PHASE 6 | **FAIL** |

---

## H. Final Recommendation

**`PHASE 6 NEEDS FIXES`**

**Reason:** Although core backend `/api/v1/*` API-key hashing, scope enforcement (`ingest`/`write` vs `dashboard`/`read` vs `admin`), and SQLite multi-tenant data isolation are solid (`174/174` non-skipped `pytest` tests passed), independent security and integration probing reproduced **2 High** (`F-01` SaaS dashboard frontend–backend auth mismatch + silent fallthrough; `F-02` proxy SSRF / allowlist prefix bypass) and **7 Medium** (`F-03` CORS `PATCH` block, `F-04` `X-Forwarded-For` rate-limit spoofing, `F-06` missing security headers, `F-07` org-admin project-scope inconsistency, `F-08` `>1,000`-row duplicate/filter truncation, `F-09` pagination UI/tie-breaker/metadata gaps, `F-10` & `F-11` Cloud Optimization Center & project dropdown mismatches) defects, while live PostgreSQL and real browser runtime validation remain blocked pending environment prerequisites. Phase 6 cannot be closed until the `P0`/`P1` fixes are implemented and re-verified alongside live PostgreSQL and browser E2E tests.
