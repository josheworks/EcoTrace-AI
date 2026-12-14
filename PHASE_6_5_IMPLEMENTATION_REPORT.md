# ADOMO Cloud (EcoTrace-AI) — Phase 6.5 Cloud SaaS Hardening Implementation Report

**Date:** 2026-12-14  
**Repository:** `/home/joe/Projects/EcoTrace-AI` (`ecotrace-ai==0.1.2`)  
**Scope:** Remediation of Audit Findings `AUD-01`, `AUD-02`, `AUD-03`, and `AUD-07` with gated live-PostgreSQL validation  
**Phase 6.5 Validation Status:** **PARTIAL / LIVE POSTGRESQL BLOCKED** (SQLite, DBAPI contract, usage metering, quota enforcement, and shared rate-limiter tests **PASS**; real PostgreSQL execution **BLOCKED / NOT RUN**)  
**Deployment Readiness Verdict:** **STAGING / SQLITE BETA READY — NOT PRODUCTION READY** *(Production readiness cannot be claimed until live PostgreSQL integration tests in `tests/test_postgres_live.py` pass against a real PostgreSQL 15/16 instance.)*

---

## 1. Fixes Implemented

### 1.1 PostgreSQL Reliability & Connection Pooling (`AUD-01`, `AUD-07`)
- **`PostgresStorage` Runtime Reconnect, Rollback & Advisory Locking (`ecotrace/storage/postgres.py`):**
  - Added `_transaction()` context manager (`L151-L176`) used across **all** CRUD methods (`save_event`, `get_event`, `get_events`, `count_events`, `save_trace`, `save_span`, `save_attempt`, `get_spans`, `get_trace`, `get_traces`, `count_traces`, `get_attempts`, `delete_traces_before`, `delete_project_data`, `clear`).
  - Every operation now invokes `_ensure_conn()`, commits on success, executes `rollback()` on SQL errors (avoiding permanently aborted PostgreSQL transactions), and resets `self._conn = None` on connection/operational errors for automatic reconnect on the next call.
  - Added PostgreSQL transaction-scoped advisory lock (`SAVEPOINT sp_pg_storage_init; SELECT pg_advisory_xact_lock(84291043);`) in `init_schema()` (`L178-L190`) to serialize multi-worker DDL startup safely.
  - Eliminated N+1 queries in `PostgresStorage.get_traces()` via bulk `_fetch_spans_map()` (`L580-L619`), fetching spans and attempts in 2 `IN (...)` queries.
  - Made `close()` idempotent (`L749-L756`).
- **`DatabaseAdapter` Pool Liveness, Bounded Overflow & Migration `103` (`ecotrace/storage/database.py`):**
  - Added `max_overflow` (`default=10`), `pool_timeout` (`default=10.0s`), `pool_pre_ping_interval` (`default=30.0s`), and `pool_max_age_seconds` (`default=1800.0s`) with a `threading.BoundedSemaphore` capping total open/checked-out PG connections (`pool_size + max_overflow`) and raising `StorageError("PostgreSQL connection pool exhausted")` on timeout.
  - Added idle pre-ping validation (`_ping_pg_conn` executing `SELECT 1` + `rollback()`) when a pooled connection has been idle `>= pool_pre_ping_interval`, and max-age connection recycling.
  - Added Migration `103` (`quotas_and_shared_rate_limit_buckets`): adds `max_logical_requests` and `max_reported_tokens` columns to `projects` and creates `rate_limit_buckets` + `idx_rl_buckets_updated`.

### 1.2 Usage Metering & Quota Enforcement (`AUD-02`)
- **Per-Project Quota Persistence (`ecotrace/platform/models.py`, `ecotrace/platform/store.py`, `ecotrace/platform/api.py`):**
  - Added optional `max_logical_requests` and `max_reported_tokens` fields to `Project`, `PlatformStore.create_project()`, `PlatformStore.update_project_policy()`, `POST /api/v1/organizations`, `POST /api/v1/projects`, `POST /api/v1/organizations/projects`, and `PATCH /api/v1/projects/me`.
- **Idempotent Ledger Recording across All Ingestion Paths (`ecotrace/platform/usage.py`, `ecotrace/platform/pipeline.py`, `ecotrace/dashboard/app.py`):**
  - Added `PersistentUsageLedger.record_unified_event()` using `(project_id, event_id)` uniqueness (`ON CONFLICT (project_id, trace_id) DO NOTHING`) and atomically incrementing `sdk_event_counters` only when newly inserted and `integration_source == "sdk"` so retries never double-count.
  - Wired `usage_ledger` into `EventProcessingPipeline`, covering `POST /api/v1/ingest/events`, `POST /api/v1/ingest/batch`, and all HTTP proxy routes (`/v1/chat/completions`, `/proxy/{provider}/v1/chat/completions`, `/api/v1/proxy/...`), in addition to `/api/v1/telemetry/traces`.
- **Atomic `QuotaPolicy.check_quota()` Enforcement (`ecotrace/platform/usage.py`, `ecotrace/platform/api.py`, `ecotrace/platform/proxy.py`, `ecotrace/platform/deployment.py`):**
  - Added deployment-wide defaults `ECOTRACE_DEFAULT_MAX_LOGICAL_REQUESTS` and `ECOTRACE_DEFAULT_MAX_REPORTED_TOKENS` (`DeploymentConfig`) combined with per-project limits via `PersistentUsageLedger.resolve_effective_quota()`.
  - Added per-project `PersistentUsageLedger.project_guard()` serializing quota checks and event persistence per project to prevent concurrent TOCTOU over-admission races.
  - Enforced `check_quota()` **before** accepting new billable events on `/api/v1/ingest/events`, `/api/v1/ingest/batch` (supporting `207` partial batches and `429 quota_exceeded`), `/api/v1/telemetry/traces`, and HTTP proxy routes (blocking upstream LLM calls with `429 quota_exceeded` before dialing upstream).
  - Allowed idempotent replays of already-recorded `event_id`s at the quota boundary (`has_event_recorded()`), and mapped `StorageError` failures during quota/ingestion checks to safe `503` responses without leaking database internals.

### 1.3 Multi-Worker Rate Limiting & Render Infrastructure (`AUD-03`)
- **Database-Backed Shared Rate Limiter (`ecotrace/platform/security.py`, `ecotrace/platform/deployment.py`, `ecotrace/dashboard/app.py`):**
  - Implemented `DatabaseRateLimiter` backed by `rate_limit_buckets` (`INSERT ... ON CONFLICT DO UPDATE ... RETURNING request_count`) with automatic stale-window pruning and fail-safe memory fallback on transient DB errors.
  - Added `ECOTRACE_RATE_LIMIT_BACKEND` (`auto`, `memory`, `database`): `auto` automatically selects `DatabaseRateLimiter` when `workers > 1`.
- **Render Blueprint & Trusted Proxy Hardening (`render.yaml`, `docs/DEPLOYMENT.md`):**
  - Updated `render.yaml` to set `ECOTRACE_RATE_LIMIT_BACKEND: database` and `ECOTRACE_TRUSTED_PROXIES: "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,100.64.0.0/10"`.
  - Because `_safe_client_ip()` walks `X-Forwarded-For` right-to-left stopping at the first untrusted hop, client-spoofed headers from arbitrary untrusted peers remain ignored while Render's internal reverse proxy passes the true client IP.
  - Documented in `docs/DEPLOYMENT.md` that `ECOTRACE_WORKERS=1` must be used whenever `ECOTRACE_RATE_LIMIT_BACKEND=memory` or `ECOTRACE_STORAGE_BACKEND=sqlite` is configured.

---

## 2. Files Modified & Added

### Modified
- `ecotrace/storage/postgres.py` — `_transaction()` error rollback/reconnect, advisory lock in `init_schema()`, bulk `_fetch_spans_map()`, idempotent `close()`.
- `ecotrace/storage/database.py` — `BoundedSemaphore` pool cap, idle pre-ping, max-age recycling, Migration `103`.
- `ecotrace/platform/models.py` — `Project.max_logical_requests` and `Project.max_reported_tokens`.
- `ecotrace/platform/store.py` — persistence and validation of project quota columns.
- `ecotrace/platform/usage.py` — `record_unified_event()`, `has_event_recorded()`, `resolve_effective_quota()`, `project_guard()`, UTC timestamp normalization, `StorageError` wrapping in `check_quota()`.
- `ecotrace/platform/pipeline.py` — `usage_ledger` integration in `EventProcessingPipeline`.
- `ecotrace/platform/api.py` — quota validation on project creation/PATCH, per-project guarded `QuotaPolicy` enforcement on `/ingest/events`, `/ingest/batch`, and `/telemetry/traces`, safe `503` on `StorageError`.
- `ecotrace/platform/proxy.py` — `QuotaPolicy` enforcement prior to upstream forwarding (`429 quota_exceeded` / `503`).
- `ecotrace/platform/security.py` — `DatabaseRateLimiter` for multi-worker shared rate limiting.
- `ecotrace/platform/deployment.py` — `rate_limit_backend`, `default_max_logical_requests`, `default_max_reported_tokens`.
- `ecotrace/platform/__init__.py` — export `RateLimiter`, `DatabaseRateLimiter`.
- `ecotrace/dashboard/app.py` — wire `usage_ledger`, `default_quota_policy`, and `DatabaseRateLimiter`.
- `render.yaml` — `ECOTRACE_RATE_LIMIT_BACKEND=database` and `ECOTRACE_TRUSTED_PROXIES`.
- `docs/DEPLOYMENT.md` — environment variables, Migration `103`, trusted-proxy behavior, and single-worker limitation notes.
- `tests/test_cloud_phase1_phase2.py` — updated expected applied migration list to `[100, 101, 102, 103]`.
- `tests/test_phase6_remediation.py` — updated `test_f09` `/api/v1/usage/audit` total assertion from `2` to `8` (reflecting the 6 `/api/v1/ingest/events` + 2 `/api/v1/telemetry/traces` entries now properly recorded).

### Added
- `tests/test_phase6_5_hardening.py` — 6 automated unit/integration/concurrency/security tests covering PG DBAPI recovery/pooling, SDK/batch/proxy usage & quotas, retry idempotency, concurrent quota guard, `503` DB error safety, and multi-worker `DatabaseRateLimiter` + `render.yaml`.
- `tests/test_postgres_live.py` — 2 real PostgreSQL integration tests strictly gated on `ECOTRACE_DATABASE_URL` + `psycopg`/`psycopg2` (never backed by SQLite fakes).
- `PHASE_6_5_IMPLEMENTATION_REPORT.md` — this report.

---

## 3. Test Execution Results (Before vs. After)

| Run | Command | Collected | Passed | Failed | Skipped | Warnings |
|---|---|---:|---:|---:|---:|---:|
| **Baseline (Pre-Phase 6.5)** | `.venv/bin/pytest -v` | 213 | 209 | 0 | 4 | 1 |
| **Post-Phase 6.5 (Final)** | `.venv/bin/pytest -v` | **221** | **215** | **0** | **6** | 1 |

- **Diff Cleanliness:** `git diff --check` exited with code `0`.

### 3.1 Tests Passed (`215`)
All `209` baseline tests passed plus `6` new tests in `tests/test_phase6_5_hardening.py`:
1. `test_postgres_storage_runtime_reconnect_rollback_and_bulk_get_traces` *(DBAPI mock/SQLite-file double — verifies Python contract, NOT live PG)*
2. `test_database_adapter_pool_pre_ping_and_bounded_overflow` *(DBAPI double — verifies pooling logic, NOT live PG)*
3. `test_usage_ledger_and_quotas_for_sdk_and_batch_with_retry_idempotency`
4. `test_proxy_usage_tracking_and_quota_enforcement_blocks_upstream`
5. `test_concurrent_ingestion_and_db_failure_safety`
6. `test_database_rate_limiter_shared_across_workers_and_render_config`

### 3.2 Tests Skipped (`6`)
1. `tests/test_postgres_dsn.py::TestPostgresDsnNormalization::test_psycopg_conninfo_parses_normalized_dsn_as_tcp_host` — `psycopg` not installed in `.venv`.
2. `tests/test_postgres_live.py::TestLivePostgresIntegration::test_live_pg_migrations_advisory_lock_and_postgres_storage_recovery` — `ECOTRACE_DATABASE_URL` and `psycopg`/`psycopg2` unavailable.
3. `tests/test_postgres_live.py::TestLivePostgresIntegration::test_live_pg_multitenant_concurrent_ingestion_quotas_and_shared_rate_limit` — `ECOTRACE_DATABASE_URL` and `psycopg`/`psycopg2` unavailable.
4. `tests/test_smoke_providers.py::TestRealProviderSmoke::test_gemini_smoke` — `ECOTRACE_RUN_REAL_TESTS=1` / `GEMINI_API_KEY` unset.
5. `tests/test_smoke_providers.py::TestRealProviderSmoke::test_groq_smoke` — `ECOTRACE_RUN_REAL_TESTS=1` / `GROQ_API_KEY` unset.
6. `tests/test_smoke_providers.py::TestRealProviderSmoke::test_openrouter_smoke` — `ECOTRACE_RUN_REAL_TESTS=1` / `OPENROUTER_API_KEY` unset.

---

## 4. Live PostgreSQL Validation Status & Blockers

- **Status:** **`BLOCKED / NOT RUN`**
- **Blockers in Current Host Environment:**
  1. Neither `psycopg` nor `psycopg2` is installed in `/home/joe/Projects/EcoTrace-AI/.venv`.
  2. No PostgreSQL server (`psql`, `postgres`, `/usr/lib/postgresql`, `docker`) or `ECOTRACE_DATABASE_URL` is available on port `5432`.
- **Important Note:** All SQLite-backed `_FakePGConn` / `_ResilientFakePGConn` tests validate Python control flow only and **are not treated as live PostgreSQL compatibility evidence**.

### Commands to Execute Live PostgreSQL Validation Later
Provision a disposable PostgreSQL 15/16 instance and run:
```bash
cd /home/joe/Projects/EcoTrace-AI
.venv/bin/pip install ".[postgres]"
docker run -d --name adomo-pg-test -e POSTGRES_PASSWORD=postgres -e POSTGRES_DB=adomo_test -p 5432:5432 postgres:16
export ECOTRACE_DATABASE_URL="postgresql://postgres:postgres@127.0.0.1:5432/adomo_test"
.venv/bin/pytest -v tests/test_postgres_live.py tests/test_postgres_dsn.py
```

---

## 5. Security Implications

- **Quota Exhaustion & Billing Protection:** `QuotaPolicy` is now enforced *before* upstream LLM proxy calls and *before* persisting new SDK/batch/trace events, preventing unbounded upstream provider spend or storage exhaustion by a single project while isolating tenants (`429 quota_exceeded` on tenant A does not affect tenant B).
- **Concurrency Safety:** `PersistentUsageLedger.project_guard()` eliminates in-process check-then-act races under concurrent burst ingestion. *(Note: across multiple OS worker processes on PostgreSQL, minor boundary race of at most `workers - 1` requests remains possible without a distributed `pg_advisory_xact_lock` spanning quota check + insert; documented below.)*
- **Reverse-Proxy IP Spoofing:** Setting `ECOTRACE_TRUSTED_PROXIES` in `render.yaml` to private/CGNAT ranges leverages right-to-left `X-Forwarded-For` traversal in `_safe_client_ip()`, preventing unauthenticated rate-limit bypass from external clients while fixing the shared-LB-IP DoS vector (`AUD-03`). Untrusted external peers remain unable to spoof `X-Forwarded-For`.
- **Database Error Non-Disclosure:** `StorageError` during quota checks or ingestion returns `503` without exposing SQL queries, stack traces, or DSNs.

---

## 6. Remaining Risks, Unresolved Issues & Deployment Readiness

1. **Unverified Real PostgreSQL Runtime (Blocker for Production):** `tests/test_postgres_live.py` and `test_psycopg_conninfo_parses_normalized_dsn_as_tcp_host` remain `SKIPPED`. Real `psycopg` type handling (`TIMESTAMPTZ`, `JSONB`, `ON CONFLICT ... RETURNING`, `pg_advisory_xact_lock`) must be executed against PostgreSQL 15/16 before production rollout.
2. **Multi-Worker Cross-Process Quota Boundary:** `project_guard()` is an in-process `RLock`; across `ECOTRACE_WORKERS=2` in PostgreSQL, two simultaneous workers could each observe `used = limit - 1` and admit one extra request unless serialized in PostgreSQL (`pg_advisory_xact_lock` / `SELECT ... FOR UPDATE`).
3. **Batch Token Overshoot Within Single Request:** A single request carrying `N` tokens when remaining token quota is `< N` (but `> 0`) is permitted once (`used < max_reported_tokens`) and subsequent requests are blocked (`used >= max_reported_tokens`), matching `PersistentUsageLedger.check_quota()` semantics.
4. **Non-Phase-6.5 Audit Items Unchanged (per scope):** Dashboard Cloud UI parity gaps (`AUD-04`, `AUD-05` hardcoded-zero charts / missing `@media` CSS / headless browser E2E), proxy minor items (`AUD-06` `gemini` default / `Cookie` strip / `CancelledError`), end-user auth/billing (`AUD-09`), and stray untracked root files (`AUD-12`).

**Verdict:** Phase 6.5 fixes are implemented and verified across **215 passing automated tests** on SQLite/DBAPI doubles, but **Phase 6.5 is NOT fully validated and NOT production ready until `tests/test_postgres_live.py` passes against a live PostgreSQL 15/16 instance.**
