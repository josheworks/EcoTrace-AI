# EcoTrace AI — Production Validation & QA Report

**Repository:** `/home/joe/Projects/EcoTrace-AI`  
**Package Version:** `0.1.2`  
**Python Runtime:** `3.12.3`  
**Updated:** `2026-12-07`

---

## Phase 1 — Local Environment (PASS — 7/7 Passed After P1-02 Fix)

| Test ID | Test | Expected result | Actual result | Status | Test type | Evidence | Notes |
|---|---|---|---|---|---|---|---|
| P1-01 | Clean virtual environment installation (`python3 -m venv` + `pip install .`) | Builds wheel and installs `ecotrace-ai` and core dependencies cleanly with zero conflicts | Built `ecotrace_ai-0.1.2-py3-none-any.whl` and installed `ecotrace-ai==0.1.2`, `fastapi==0.165.2`, `uvicorn==0.55.0`, `starlette==1.10.0`, `pydantic==2.14.4` | PASS | Integration | Wheel build & install output (`pip check`: `No broken requirements found.`) | Non-blocking `setuptools` `BuildBackendWarning` on `project.license` table & license classifier in `pyproject.toml` |
| P1-02 | Dependency & packaging manifest verification (`pip install -r requirements.txt`, `pip check`, `ecotrace --help`, `psycopg` import) | `requirements.txt` installs current local `ecotrace-ai==0.1.2` (not a stale git commit), matches `pyproject.toml`, and provides working PostgreSQL driver import | **After fix:** installed `ecotrace-ai==0.1.2` into site-packages (`fastapi==0.165.2`, `uvicorn==0.56.0`, `psycopg==3.3.9` + `psycopg-binary==3.3.9`), `pip check` clean, `import psycopg` (`pq_impl: binary`) succeeded, `ecotrace --help` succeeded | PASS | Integration | Clean-venv install & `python -c "import ecotrace, psycopg"` from `/tmp`; `pytest tests/test_m9_packaging_and_docs.py tests/test_cloud_phase6_dashboard_deploy.py` (`6 passed`) | **Original failure & fix documented below** |
| P1-03 | Environment variable validation (`DeploymentConfig.from_env()`, `EcoTraceConfig.from_env()`, invalid configs) | Valid env vars load cleanly; invalid mode/backend/CORS/URL fail closed with `ConfigurationError`; secrets masked in `repr()` | All valid & 4 invalid cases behaved as expected; API key absent from `repr(EcoTraceConfig)` | PASS | Unit / Integration | `ENV_VALIDATION: PASS` in clean venv | — |
| P1-04 | Live application startup (`ecotrace serve` & `uvicorn ecotrace.dashboard.app:create_asgi_app --factory` in `saas` mode) | Starts cleanly on isolated SQLite DB without errors and shuts down cleanly on `SIGTERM` | Started cleanly on ephemeral localhost port; `Application startup complete.` and `Application shutdown complete.` observed | PASS | Live (Local) | Subprocess stdout/stderr logs (`SIGTERM` exit) | Used isolated `/tmp` SQLite DB; existing repo `ecotrace.db` untouched |
| P1-05 | Live API health checks (`GET /health`, `GET /api/v1/health`) | Returns HTTP `200`, DB connectivity `"ok"`, `X-Request-ID` & `X-Trace-ID` headers | `GET /health` -> `200 {"status":"healthy"}`; `GET /api/v1/health` -> `200 {"status":"healthy","database":"ok","dialect":"sqlite","version":"0.1.2"}` with `X-Request-ID` & `X-Trace-ID` | PASS | Live (Local) | Live HTTP responses from `uvicorn` process | — |
| P1-06 | Live Dashboard UI accessibility & SaaS auth gating (`GET /ecotrace/`, `GET /api/overview`, `POST /api/v1/organizations`) | `/ecotrace/` serves `dashboard.html` (`200`); `/api/overview` returns `401` in `saas` mode; `/api/v1/organizations` fails closed (`403`) without `ECOTRACE_ADMIN_TOKEN` | `GET /ecotrace/` -> `200` (`175,782` bytes, `view-overview` present); `GET /api/overview` -> `401`; `POST /api/v1/organizations` without admin token -> `403` | PASS | Live (Local) | Live HTTP responses | `dashboard.html` loads `chart.js@4.4.1` and Google Fonts from external CDNs (falls back if offline) |
| P1-07 | Application log inspection | Structured JSON `http_request` logs emitted; zero tracebacks; zero admin token / secret leakage | Structured JSON logs present for all requests; `qa-phase1-admin-secret` absent from logs (`SECRET_LEAKED_IN_LOGS: False`) | PASS | Live (Local) | Captured `uvicorn` + `ecotrace.api` logs | — |

### P1-02 Remediation Record
- **Original Failure:** `requirements.txt` contained a stale `pip freeze` editable VCS reference (`-e git+https://github.com/josheworks/EcoTrace-AI@f9c8ec4526e93754349715518e35bcf228fefcba#egg=ecotrace_ai`), pinned older dependency versions (`fastapi==0.162.0`), and omitted PostgreSQL driver support. Additionally, during regression validation of `.[postgres]` in a clean environment without system `libpq-dev`, installing `psycopg>=3.1.0` failed on `import psycopg` with `ImportError: no pq wrapper available` because `psycopg_binary` was not included.
- **Root Cause:** `requirements.txt` was generated via an outdated local `pip freeze` instead of deferring to `pyproject.toml`, and `pyproject.toml` `[project.optional-dependencies].postgres` specified `"psycopg>=3.1.0"` rather than `"psycopg[binary]>=3.1.0"`.
- **Files Modified:**
  - `requirements.txt` — removed the stale editable VCS pin and pinned freeze list; replaced with `.[postgres]` so `pyproject.toml` remains the single authoritative dependency source.
  - `pyproject.toml` — updated `[project.optional-dependencies].postgres` from `"psycopg>=3.1.0"` to `"psycopg[binary]>=3.1.0"` so slim Linux containers and Render environments without system `libpq` can import `psycopg` cleanly.
  - `docs/DEPLOYMENT.md` — documented that `requirements.txt` defers to `.[postgres]` in `pyproject.toml`.
- **Regression Results (Fresh Temporary Venv `/tmp/ecotrace_qa_p102_venv`):**
  - `pip install -r requirements.txt`: installed `ecotrace-ai==0.1.2` from local workspace into site-packages with `fastapi==0.165.2`, `uvicorn==0.56.0`, `psycopg==3.3.9`, `psycopg-binary==3.3.9`.
  - `pip check`: `No broken requirements found.`
  - `import psycopg`: succeeded (`3.3.9`, `pq_impl: binary`).
  - `ecotrace --help`: exited `0` showing `dashboard` and `serve`.
  - `pytest tests/test_m9_packaging_and_docs.py tests/test_cloud_phase6_dashboard_deploy.py -v`: `6 passed` in `1.67s`.

---

## Phase 2 — PostgreSQL Availability Assessment

| Check | Command / Probe | Observed Result | Impact |
|---|---|---|---|
| PostgreSQL client CLI (`psql`) | `command -v psql` | `NOT_FOUND` | Cannot inspect live DB via `psql` locally |
| PostgreSQL readiness CLI (`pg_isready`) | `command -v pg_isready` | `NOT_FOUND` | No local PG tools |
| PostgreSQL server binary (`postgres`, `initdb`) | `command -v postgres initdb` | `NOT_FOUND` | No local PostgreSQL server installation |
| Docker / Compose (`docker`, `docker-compose`) | `command -v docker docker-compose` | `NOT_FOUND` | Cannot spin up ephemeral PostgreSQL container locally |
| Listening port 5432 / Unix socket | `ss -lnt \| grep 5432`, `/var/run/postgresql` | `NO_PORT_5432_LISTENING`, `NO_VAR_RUN_POSTGRESQL` | No local PostgreSQL daemon running |
| Target DSN env var | `printenv ECOTRACE_DATABASE_URL` | `ECOTRACE_DATABASE_URL_UNSET` | No external test PostgreSQL DSN configured |
| `psycopg` driver in repo `.venv` | `.venv/bin/python -c "import psycopg"` | `ModuleNotFoundError` | Repo dev `.venv` does not have `[postgres]` extra installed |
| `psycopg` driver via `.[postgres]` / `requirements.txt` | `/tmp/ecotrace_qa_p102_venv/bin/python -c "import psycopg"` | `3.3.9 binary` | Driver packaging works cleanly via `psycopg[binary]>=3.1.0` |

### Phase 2 Live Test Status (Pre-Execution Gate)

| Test ID | Test | Expected result | Actual result | Status | Test type | Evidence | Notes |
|---|---|---|---|---|---|---|---|
| P2-01 | Connect to a real PostgreSQL instance | Establish live TCP/Unix connection via `DatabaseAdapter(backend="postgres")` | No PostgreSQL server, container runtime, or `ECOTRACE_DATABASE_URL` available in environment | BLOCKED | Live | Availability probes above (`NOT_FOUND`, `NO_PORT_5432_LISTENING`) | Mocked `_FakePGConn` tests are NOT counted as live PostgreSQL validation |
| P2-02 | Verify `psycopg` driver installation & import via `.[postgres]` | `psycopg` imports and loads `binary` / `c` / `libpq` wrapper cleanly | `psycopg==3.3.9` (`pq_impl: binary`) verified in clean temporary venv | PASS | Integration | Clean-venv import test (`3.3.9 binary`) | Repo `.venv` still lacks `[postgres]` unless installed |
| P2-03 | Execute migrations `100`, `101`, `102` against real PostgreSQL | All tables, constraints, and indexes created idempotently | Blocked by absence of real PostgreSQL server | BLOCKED | Live | — | Requires live PostgreSQL DSN |
| P2-04 | Verify tables, constraints, indexes, restart persistence, connection failure/recovery & pool behavior on real PostgreSQL | Data persists across server restarts; pool recovers cleanly from severed PG connections | Blocked by absence of real PostgreSQL server | BLOCKED | Live | — | Requires live PostgreSQL DSN |

---

## Phase 3 — Authentication & Tenant Isolation (PASS — 8/8 Passed After F3-01 to F3-04 Remediation)

> Tested via live HTTP (`uvicorn ecotrace.dashboard.app:create_asgi_app --factory` in `saas` mode) against an isolated `/tmp` SQLite database (does not represent PostgreSQL validation; repo `ecotrace.db` untouched).

| Test ID | Test | Expected result | Actual result | Status | Test type | Evidence | Notes |
|---|---|---|---|---|---|---|---|
| P3-01 | Unauthorized administration requests (`POST /api/v1/organizations`, `POST /api/v1/projects`, legacy `/api/*` in `saas` mode) | Missing/invalid `X-Admin-Token` or org API key rejected with `403`; unauthenticated `/api/*` returns `401` | `POST /api/v1/organizations` (missing/wrong/org-key) -> `403`; `POST /api/v1/projects` (no token) -> `403`; `GET /api/overview` -> `401` | PASS | Live HTTP / SQLite | Live `uvicorn` HTTP status codes | — |
| P3-02 | API key hashing & non-disclosure (`api_keys` table, `GET /api/v1/projects/keys`) | Only SHA-256 `key_hash` and short `key_prefix` persisted; plaintext keys and `key_hash` absent from API responses | Direct SQLite inspection confirmed `sha256(raw_key)` stored; plaintext keys & `key_hash` absent from `GET /api/v1/projects/keys` | PASS | Live HTTP / SQLite | SQLite `api_keys` query + HTTP `200` JSON inspection | — |
| P3-03 | Authentication headers & invalid/malformed keys (`X-API-Key`, `Authorization: Bearer`, missing/invalid/SQLi on `GET /api/v1/projects/me`) | Valid `X-API-Key` and `Bearer` return `200`; all invalid/malformed tokens return `401` without DB/stack error leakage | `X-API-Key` -> `200`; `Bearer` -> `200`; missing, `et_live_invalid`, SQLi string -> `401` | PASS | Live HTTP / SQLite | Live HTTP responses (`200`, `401`) | — |
| P3-04 | Scoped API keys, prefix validation & scope allowlist (`F3-01`, `F3-02`) | Scope boundaries enforced (`403`); invalid `key_prefix` and unknown/empty scopes rejected with `422` across `/projects/keys`, `/projects`, and `/organizations/projects` | `ingest` blocked on dashboard (`403`); `dashboard` blocked on ingest (`403`); invalid `key_prefix="bad_"` -> `[422, 422, 422]`; unknown/empty scopes -> `[422, 422, 422, 422]`; zero `500` or server tracebacks | PASS | Live HTTP / SQLite + Automated `TestClient` | Live HTTP revalidation + `test_f3_01_*` / `test_f3_02_*` | Remediated from original FAIL (`500` / `200`) |
| P3-05 | Key rotation, revocation & expiry validation (`F3-03`) | Invalid `expires_in_days` (`-5`, `0`, `1.5`, `"30"`, `null`) rejected with `422` BEFORE any mutation; active key remains valid; positive expiry rotates and invalidates old key | All 5 invalid expiry payloads returned `[422, 422, 422, 422, 422]`; original key stayed `200` active; `expires_in_days=10` rotated (`200`), old key -> `401`, new key -> `200`; revoked & DB-expired keys -> `401` | PASS | Live HTTP / SQLite + Automated `TestClient` | Live HTTP revalidation + `test_f3_03_*` | Remediated from original FAIL (`200` self-lockout) |
| P3-06 | Cross-tenant isolation, IDOR & tenant/project mismatch (`Org Alpha` vs `Org Beta`) | Cross-tenant queries/ingestion/org-mutations fail closed with `403`; cross-tenant key rotation/revocation return `404`; `DELETE /api/v1/data` isolated | All 11 IDOR/mismatch probes returned `403`; cross-tenant rotate/delete returned `404`; Org Beta deletion left Org Alpha events intact | PASS | Live HTTP / SQLite | Live HTTP responses across Org Alpha & Org Beta | Verified in initial Phase 3 run + `TestClient` suite |
| P3-07 | Multi-project organization isolation (`POST /api/v1/organizations/projects`, `GET /api/v1/projects`, `GET /api/v1/events?project_id=...`) | Org admin creates second project in same org; admin lists 2 projects, `dashboard`-only lists 1; project-scoped key cannot query sibling project (`403`) | `create_org_proj=200`; admin listed `2` projects; `dashboard` listed `1`; sibling `proj_a2` query returned `403` | PASS | Live HTTP / SQLite + Automated `TestClient` | Live HTTP + `test_f3_04_*` | — |
| P3-08 | Organization & project audit-log visibility & secret non-leakage (`F3-04`) | Admin sees org + both Alpha projects' audit events (`organization.created`, `project.created`, `api_key.*`, `user.created`, `project.policy_updated`); cross-tenant Beta audit query returns `403`; non-admin denied (`403`); zero secrets/tracebacks in logs | `actions_a` included all expected actions and `project.created` for both Alpha projects; `?project_id=proj_a1` & `proj_a2` -> `200`; `?project_id=proj_b1` -> `403`; project-scoped & dashboard keys -> `403` on `/audit-logs`; `SECRET_LEAKED_IN_LOGS: False`, `HAS_TRACEBACK_IN_LOGS: False` | PASS | Live HTTP / SQLite + Automated `TestClient` | Live HTTP revalidation + `test_f3_04_*` | Remediated from original FAIL |

### Phase 3 Remediation Record (`F3-01` – `F3-04`)

1. **F3-01 (Medium — Invalid `key_prefix` caused HTTP `500`)**
   - **Original Behaviour:** `POST /api/v1/projects/keys` with `key_prefix="bad_"` raised unhandled `StorageError` (`500` + traceback).
   - **Root Cause:** `key_prefix` was passed to `PlatformStore.issue_api_key` without FastAPI-boundary validation in `create_key`, `register_project`, and `create_org_project`.
   - **Files Modified:** `ecotrace/platform/api.py`, `ecotrace/platform/store.py`, `tests/test_cloud_phase4_api_security.py`.
   - **Remediation Implemented:** Added `_validate_key_prefix()` using `ACCEPTED_KEY_PREFIXES` (`("et_live_", "eco_")`) across `create_key`, `register_project`, `create_org_project`, and `rotate_key`, validating before project creation or key mutation and returning `422`. Also guarded `rotate_api_key` in `store.py`.
   - **Regression Tests & Evidence:** `test_f3_01_key_prefix_validation_across_all_key_creation_endpoints` (`TestClient`: PASS) and Live HTTP `/ SQLite` probe (`[422, 422, 422]`: PASS).

2. **F3-02 (Medium — Unknown API key scopes accepted)**
   - **Original Behaviour:** `POST /api/v1/projects/keys` with `scopes=["superadmin"]` returned `200 OK` and issued an active key.
   - **Root Cause:** No central allowlist existed; endpoints only checked `isinstance(scopes, list)` of strings.
   - **Files Modified:** `ecotrace/platform/store.py`, `ecotrace/platform/api.py`, `tests/test_cloud_phase4_api_security.py`.
   - **Remediation Implemented:** Defined `ALLOWED_SCOPES = frozenset({"ingest", "write", "dashboard", "read", "admin"})` in `store.py` and enforced `_validate_scopes()` consistently across `create_key`, `register_project`, and `create_org_project` (returning `422` on unknown, empty, or malformed scopes).
   - **Regression Tests & Evidence:** `test_f3_02_scope_allowlist_enforced_across_all_key_creation_endpoints` (`TestClient`: PASS) and Live HTTP `/ SQLite` probe (`[422, 422, 422, 422]`: PASS).

3. **F3-03 (Medium — Invalid rotation expiry caused self-lockout)**
   - **Original Behaviour:** `POST /api/v1/projects/keys/{kid}/rotate` with `expires_in_days=-5` returned `200`, revoked the working key, and issued an already-expired (`active=False`) replacement.
   - **Root Cause:** `rotate_key` skipped positive-integer validation on `expires_in_days` and mutated state via `rotate_api_key`.
   - **Files Modified:** `ecotrace/platform/api.py`, `ecotrace/platform/store.py`, `tests/test_cloud_phase4_api_security.py`.
   - **Remediation Implemented:** Added `_validate_positive_expiry(body, reject_explicit_null=True)` in `rotate_key` (and `isinstance`/`bool`/`<= 0` guard in `PlatformStore.rotate_api_key`) executed strictly before any revocation or key issuance, returning `422` for `<= 0`, floats, strings, booleans, arrays/objects, or explicit `null` (while preserving omitted `expires_in_days` as non-expiring).
   - **Regression Tests & Evidence:** `test_f3_03_rotation_rejects_invalid_expiry_without_revoking_active_key` (`TestClient`: PASS) and Live HTTP `/ SQLite` probe (`bad_exp=[422, 422, 422, 422, 422]`, `still_active=True`, valid `expires_in_days=10` -> `200`, old `401`, new `200`: PASS).

4. **F3-04 (Low — Organization audit events hidden from org admins)**
   - **Original Behaviour:** `GET /api/v1/audit-logs` filtered strictly by `auth.project_id`, hiding `project.created` for secondary org projects, and `POST /api/v1/organizations` omitted `project.created` for the initial project.
   - **Root Cause:** Hardcoded `project_id=auth.project_id` in `get_audit_logs` and missing initial `project.created` audit record in `create_organization`.
   - **Files Modified:** `ecotrace/platform/api.py`, `tests/test_cloud_phase4_api_security.py`.
   - **Remediation Implemented:** Recorded `project.created` on initial org provisioning; updated `GET /api/v1/audit-logs` (`admin` scope required) to query across `auth.tenant_id` when `project_id` is omitted, or verify `platform_store.get_project(project_id, tenant_id=auth.tenant_id)` (failing closed with `403` on cross-tenant `project_id`) when provided. Project-scoped keys retain strict project-level restrictions on `/events` and `403` on `/audit-logs`.
   - **Regression Tests & Evidence:** `test_f3_04_org_and_project_audit_log_visibility_and_isolation` (`TestClient`: PASS) and Live HTTP `/ SQLite` probe (`actions_a` + both `proj_created_ids` present, cross-tenant `403`, non-admin `403`: PASS).

---

## Phase 4 — SDK & Cloud Ingestion (PASS — 10/10 Live HTTP / Isolated SQLite After T8 Shutdown-Retry Fix)

- **Environment & SDK Configuration:** Isolated outside-repo venv `/tmp/ecotrace_p4_app_venv` (`ecotrace-ai==0.1.2` installed from local wheel build into `site-packages/ecotrace/__init__.py`, Python `3.12.3`), executing from `/tmp`.
- **Server & Database Configuration:** Live `uvicorn ecotrace.dashboard.app:create_asgi_app --factory` in `saas` mode (`ECOTRACE_HOST=127.0.0.1`, `ECOTRACE_STORAGE_BACKEND=sqlite`, isolated `/tmp/ecotrace_p4_*.db`, `ECOTRACE_RATE_LIMIT_REQUESTS=500`, `ECOTRACE_ADMIN_TOKEN` configured). Transport used SDK's `_default_http_post` (`urllib.request`) over live TCP HTTP (zero mocked `send_fn` or `TestClient`). Existing repo `ecotrace.db` remained untouched.

| Test ID | Requirement | Status | Test method | Evidence | Root cause (if failed initially) | Remediation | Regression |
|---|---|---|---|---|---|---|---|
| P4-01 | Isolated SDK installation | PASS | Clean venv outside repo (`/tmp/ecotrace_p4_app_venv`), `pip install /home/joe/Projects/EcoTrace-AI`, imported from `/tmp`, ran `EcoTrace(storage='memory')`, `track()`, `start_trace()`, `close()` | `ecotrace.__file__` resolved to `/tmp/ecotrace_p4_app_venv/lib/python3.12/site-packages/ecotrace/__init__.py` (`0.1.2`) | — | — | `test_package_imports` |
| P4-02 | Live SDK-to-Cloud connectivity | PASS | `EcoTrace(api_key=..., endpoint="http://127.0.0.1:<port>")` using `_default_http_post` against live `uvicorn` | Connected over HTTP, `flush()` returned `True`, `sent_count=2`, `failed_count=0` | — | — | Live HTTP |
| P4-03 | Actual usage event ingestion (`track()`, `start_trace()`) | PASS | Sent 1 `eco.track(...)` (with OpenAI usage dict) and 1 `eco.start_trace(...)` span attempt; queried `GET /api/v1/events` | Both `request_id` and `trace_id` persisted in `unified_events` (`total=2`) with matching `tenant_id`, `project_id`, `environment="staging"`, and timestamps | — | — | `test_sdk_to_cloud_end_to_end_track_and_trace` |
| P4-04 | Live batch ingestion | PASS | Configured `batch_size=3`, sent 5 events via `track()`, flushed and queried `GET /api/v1/events` | `POST /api/v1/ingest/batch` accepted all 5 events (`sent_count=5`, `total=7`) | — | — | Live HTTP |
| P4-05 | Automatic interval flushing | PASS | Configured `batch_size=10`, `flush_interval_seconds=0.15`, sent 1 event without calling `flush()`, waited `0.55s` | `sent_count=1`, `GET /api/v1/events` `total=8` | — | — | Live HTTP |
| P4-06 | Live retry behaviour (`429`, `500`, `503`) | PASS | Live TCP fault-injecting HTTP relay in front of `uvicorn` returned `429`, `500`, `503`, then forwarded to `uvicorn` (`200 OK`) | `retried_count=3`, `proxy_reqs=4`, `sent_count=1`, `failed_count=0`, `total=9` | — | — | `test_retry_backoff_cloud_outage_and_bounded_buffer` |
| P4-07 | Network failure recovery | PASS | Tested connection refused (closed port), socket timeout (`timeout_seconds=0.15` vs `0.5s` delay), and server `SIGTERM` + restart on same port/DB | `fail_open=True` kept app running; refused `failed_count=1` (`telemetry_error_count>=1`); timeout `failed_count=1` (`telemetry_error_count>=1`); post-restart `sent_count=1`, `total=10` | — | — | Live HTTP + `test_retry_backoff_cloud_outage_and_bounded_buffer` |
| P4-08 | Graceful shutdown draining (`eco.close()`) | PASS | Sent event with `flush_interval_seconds=5.0` and immediate `eco.close()` against live HTTP relay injecting transient `503` on attempt 0; also tested `backoff_base=8.0` persistent `503` with `close(timeout=1.0)` | **After fix:** transient `503` retried and delivered (`sent_count=1`, `retried_count=1`, `failed_count=0`, `db_total=11`); persistent outage with `backoff_base=8.0` exited bounded (`elapsed=0.0s < 1.0s`, `failed_count=1`). Server logs: `SECRET_LEAKED_IN_LOGS=False`, `TRACEBACK_IN_UVICORN_LOGS=False` | **Initial FAIL:** `close()` set `_stop_event` immediately before draining, causing `_post_batch()`'s `self._stop_event.wait(timeout=delay)` to abort retry backoff on attempt 1 (`sent=0, failed=1, last_err='Cloud exporter stopped during retry backoff'`) | Added `_wake_event`, `_abort_event`, and bounded `_shutdown_deadline = time.monotonic() + eff_timeout` in `ecotrace/transport.py` so `close()` permits retries that fit within remaining `timeout` budget while still aborting retries that exceed the deadline | `test_shutdown_drains_and_retries_transient_failure_within_budget` & `test_partial_batch_rejection_records_error_and_close_interrupts_backoff` (`16 passed` targeted; full `pytest -q` PASS) |
| P4-09 | Live partial batch rejection (`HTTP 207`) | PASS | Enqueued 1 valid event + 1 invalid event (`provider=""`) with `batch_size=2` to live `uvicorn` `POST /api/v1/ingest/batch` | Server returned `HTTP 207`; `sent_count=1`, `failed_count=1`, `on_error` + `telemetry_error_count>=1` recorded `'Partial batch rejection: 1 event(s) rejected by EcoTrace Cloud'`, `db_total=12` | — | — | `test_partial_batch_rejection_records_error_and_close_interrupts_backoff` |
| P4-10 | Live duplicate `event_id` idempotency | PASS | Sent identical `event_id="evt_p4_idem_1"` twice over live HTTP and checked `/api/v1/events` & `/api/v1/overview` | `sent_count=1`, `duplicate_count=1`, `ev_total=13`, `ov_requests=13` (no duplicate row or double-counting) | — | — | Live HTTP |

---

## Phase 5 — Detection & Analytics (PASS — 8/8 Live HTTP / Isolated SQLite After F5-01..F5-04 Fixes)

- **Server & Database Configuration:** Live `uvicorn ecotrace.dashboard.app:create_asgi_app --factory` in `saas` mode (`ECOTRACE_HOST=127.0.0.1`, `ECOTRACE_STORAGE_BACKEND=sqlite`, isolated `/tmp/ecotrace_p5_live_*/*.db`, `ECOTRACE_SIMILARITY_THRESHOLD=0.65`, `ECOTRACE_CAPTURE_CONTENT=true`, `ECOTRACE_ADMIN_TOKEN` configured). Used live TCP HTTP (`urllib.request`) + direct SQLite ground-truth verification queries; existing repo `ecotrace.db` remained untouched (`276K`, `Dec 3 02:29`). Zero PostgreSQL validation is implied from these SQLite results (Phase 2 remains `BLOCKED`).
- **Architectural & Capability Notes Verified During Testing:**
  - `ECOTRACE_MAX_BATCH_SIZE` defaults to `100` (`413` returned cleanly for `102`-event batch).
  - Prompt/response capture fails closed unless both `project.capture_content_allowed=True` and event `capture_content=True` are set.
  - `GET /api/v1/events?search=...` searches privacy-safe metadata (`event_id`, `model`, `provider`, `trace_id`, `endpoint`), not raw prompt text, and `/analytics` / `/overview` aggregate by model, provider, project, day, and ISO week (without a separate `environment` aggregation breakdown in `/analytics`).
  - `detections` store `status='open'` initially; no `/api/v1/detections/{detection_id}` status-mutation endpoint currently exists in the platform router.
  - `EmbeddingSimilarityProvider` requires optional `sentence-transformers` (absent in `.venv`, raises `ModuleNotFoundError`); default cloud pipeline uses `LexicalSimilarityProvider` (`lexical_tfidf_ngram`).

| Test ID | Requirement | Status | Test method | Evidence | Root cause (if failed initially) | Remediation | Regression |
|---|---|---|---|---|---|---|---|
| P5-01 | Event ingestion & validation pipeline | PASS | Live HTTP single valid event (`+05:30` timestamp, `trace_id`, `request_id`), empty batch, malformed JSON, 10 invalid payloads (empty `provider`/`model`, negative/bool/float/string tokens, negative cost/latency, cross-tenant/project IDs), `102`-event batch, and `100`-event mixed batch (`98` valid + `1` replay + `1` invalid) | Single -> `200`; empty/malformed -> `422`; invalid types -> `422`; cross-tenant/project mismatch -> `403`; `102` batch -> `413`; mixed `100` -> `207` (`accepted_count=98`, `duplicate_count=1`, `rejected_count=1`, `events.total=99`) | — | — | `test_f5_non_utc_filters_to_trace_and_invalid_windows` |
| P5-02 | Exact duplicate detection | PASS | Sent 3 same-meaning prompts (varying case/whitespace) with distinct `request_id`s to Alpha Prod, distinct prompt to Alpha Prod, and identical prompt to Alpha Staging + Org Beta Prod | Alpha Prod `exact_duplicate` `total=1`, `occurrence_count=3`, `repeated_tokens=560`, `estimated_cost_impact=0.0056`, `similarity_score=1.0`, `affected_event_ids=["evt_dup_a1_1","evt_dup_a1_2","evt_dup_a1_3"]`; Alpha Staging `0`, Beta `0` | — | — | `test_idempotency_exact_duplicates_and_tenant_isolation` |
| P5-03 | Semantic similarity & privacy controls | PASS | Sent high-similarity prompt pair with `capture_content=True` (Alpha Prod) and repeated similarity test on isolated project with `capture_content_allowed=False`; probed `EmbeddingSimilarityProvider` without `sentence-transformers` | Alpha Prod `semantic_similarity` `total=1`, `similarity_score=0.8999`, `lexical_tfidf_ngram`; privacy-disabled project stored `prompt=[None, None]` with `0` similarity detections; `EmbeddingSimilarityProvider()` raises `ModuleNotFoundError` cleanly when uninstalled | — | — | `test_semantic_similarity_and_context_efficiency_detections` |
| P5-04 | Context efficiency detection | PASS | Sent 3 events (`gpt-4o`, `input_tokens=2500/3000/3500`) with shared system message in OpenAI chat format + 1 empty/zero-token context event | `empty_ctx` -> `200`; triggered `large_ctx_gpt-4o` (`occurrence_count=3`, `max_input_tokens=3500`, `high_io_ratio=True`, all 3 `affected_event_ids`) and `sys_prefix_334e91ffd23bee037738aa1c` (`occurrence_count=3`) | — | — | `test_semantic_similarity_and_context_efficiency_detections` |
| P5-05 | Detection persistence & replay idempotency | PASS | Queried `/api/v1/detections` before & after live `uvicorn` `SIGTERM` restart on same SQLite DB; replayed `evt_dup_a1_3`; probed cross-tenant `project_id` | Pre/post restart `total=4`, `occurrence_count=3`; replay -> `200 duplicate_ignored` (`duplicate_replay=True`, `occurrence_count=3` unchanged); cross-tenant -> `403` | — | — | Live HTTP restart + `test_idempotency_exact_duplicates_and_tenant_isolation` |
| P5-06 | Analytics & cost/token aggregation accuracy | PASS | Deterministic 3-event dataset (`+05:30` offsets crossing UTC midnight & ISO week boundary) cross-checked against direct `sqlite3` SQL; tested empty dataset, non-UTC window queries, inverted window, invalid `time_range` | Exact match vs SQLite `(3, 500, 140, 640, 0.0114, 300.0)`; `daily_trends` (`2026-11-29`: 2 reqs/$0.0064; `2026-11-30`: 1 req/$0.005); `weekly_trends` (`2026-W48`, `2026-W49`); `duplicate_rate_pct=33.33`; `+05:30` query -> `1` event & `1` overview req; invalid `time_range` / inverted range -> `422` | **F5-01 & F5-03:** Non-UTC offset filters (`+05:30`) compared un-normalized strings against UTC DB values (`0` matches); invalid `time_range` silently returned `all` (`200`) | Normalized query datetimes via `to_utc_iso` / `to_utc_datetime` in `event_store.py`, `analytics.py`, `api.py`; validated `time_range` & `end_time >= start_time` (`422`) | `test_f5_non_utc_filters_to_trace_and_invalid_windows` & `test_f5_timezone_windows_measure_validation_and_recommendations` |
| P5-07 | Optimization records, savings & recommendations | PASS | Tested `POST /api/v1/savings/measure` (valid, empty window, inverted window, cross-project payload), `GET /api/v1/savings`, and `GET /api/v1/recommendations` | Valid measure -> `tokens_saved=1400`, `cost_saved_usd=0.024`, `latency_delta_ms=200.0`; insufficient -> `status="insufficient_data"`; inverted -> `422` (`0` persisted); cross-project -> `403`; `estimated` (`$0.03`) separated from `verified` (`$0.024`); `/recommendations` -> `200` (`total=2`) | **F5-02 & F5-04:** Inverted `baseline_end < baseline_start` returned `200` and persisted bogus record; `UnifiedEvent.to_trace()` crashed with `NameError: name 'Span' is not defined` causing `500` on `/api/v1/recommendations` | Rejected `baseline_end <= baseline_start` & `optimized_end <= optimized_start` (`422`), enforced `_enforce_project_scope` on `/savings/measure`, and imported `Span` in `ecotrace/events/schema.py` | `test_f5_timezone_windows_measure_validation_and_recommendations` |
| P5-08 | Endpoint auth, filtering, pagination & timing | PASS | Tested `ingest`-only vs `dashboard`-only keys, pagination (`limit=5`), invalid `limit` (`-1`, `999`) and `start_time`, metadata search (`TR_P5_01`), and `200`-event batch (`2x100`) + query latency | Scope blocks all `403`; pagination non-overlapping `5`; `-1`/`999`/bad ISO -> `422`; search matched `["evt_p5_01_single"]`; `200` events ingested in `276.03ms`; `/overview` `4.74ms`, `/analytics` `4.28ms`, `/detections` `4.24ms` (`40` detections) | **F5-01 / F5-03** (same query/filter normalization fixes) | Same as `P5-06` | `test_f5_timezone_windows_measure_validation_and_recommendations` |

### Phase 5 Remediation Records
1. **F5-01 (Medium — Non-UTC timezone filters missed UTC-normalized events):**
   - **Original Behaviour:** `GET /api/v1/events` and `/api/v1/overview` querying with `start_time=2026-11-29T23:45:00+05:30&end_time=2026-11-29T23:45:00+05:30` returned `0` events even when `evt_m1` matched that exact instant (`2026-11-29T18:15:00+00:00` in DB).
   - **Root Cause:** `insert_event_idempotent()` stored UTC-normalized strings (`.astimezone(timezone.utc).isoformat()`), whereas `_parse_iso_dt()` (`api.py`), `_build_time_filter()` / `_query_window_stats()` (`analytics.py`), and `query_events()` / `list_detections()` (`event_store.py`) formatted timezone-aware `start_time`/`end_time` without converting to UTC first.
   - **Remediation:** Added `to_utc_datetime()` / `to_utc_iso()` in `ecotrace/platform/event_store.py` and applied them consistently across `event_store.py`, `analytics.py`, and `api.py`.
2. **F5-02 (Medium — Inverted measurement windows persisted bogus optimization records & skipped cross-project check):**
   - **Original Behaviour:** `POST /api/v1/savings/measure` with `baseline_end < baseline_start` returned `200` and wrote an `insufficient_data` record into `optimization_records`; an explicit cross-tenant `project_id` in the body was silently ignored.
   - **Remediation:** Validated `baseline_end > baseline_start` and `optimized_end > optimized_start` (returning `422` in `api.py` and raising `ValidationError` in `analytics.py`) and enforced `_enforce_project_scope(auth, payload.get("project_id"))`.
3. **F5-03 (Low — Invalid `time_range` and inverted `start_time > end_time` silently accepted):**
   - **Remediation:** Validated `time_range` against `VALID_TIME_RANGES = ("1h", "24h", "7d", "30d", "all", "custom")` and rejected `end_time < start_time` with `422` across `/overview`, `/events`, `/detections`, `/analytics`, `/usage`, and `CloudAnalyticsEngine`.
4. **F5-04 (High — `GET /api/v1/recommendations` returned `HTTP 500` on cloud-ingested events):**
   - **Original Behaviour:** Invoking `GET /api/v1/recommendations` on projects with events in `unified_events` and empty legacy trace tables raised `NameError: name 'Span' is not defined` inside `UnifiedEvent.to_trace()` (`ecotrace/events/schema.py:318`), producing `HTTP 500`.
   - **Remediation:** Imported `Span` in `ecotrace/events/schema.py` and verified `GET /api/v1/recommendations` live (`200 OK`, `total=2`).

---

## Pending Phases
- Phase 6 — Cloud Dashboard (validated against SQLite / `TestClient` in `tests/test_cloud_phase6_dashboard_deploy.py`)
- Phase 7 — Integration & Production Validation (**BLOCKED on live PostgreSQL P7-01**; P7-02 SDK, P7-03 HTTP Proxy, P7-04 APEX Integration, P7-05 Data Accuracy, P7-06 Benchmarks & Reliability, P7-07 Deployment validated — see [PHASE_7_IMPLEMENTATION_REPORT.md](PHASE_7_IMPLEMENTATION_REPORT.md) and [PHASE_7_TEST_RESULTS.md](PHASE_7_TEST_RESULTS.md))
- Phase 8 — Render Deployment (hold pending live PostgreSQL validation)
- Phase 9 — Real-world End-to-End Testing (pending)
- Phase 10 — Operational Readiness (pending)
