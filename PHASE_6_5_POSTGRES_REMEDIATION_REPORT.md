# ADOMO Cloud — Phase 6.5 PostgreSQL Live Failure Remediation Report

**Date:** 2026-12-14  
**Repository:** `/home/joe/Projects/EcoTrace-AI` (`ecotrace-ai==0.1.2`)  
**Database Target:** Live Neon PostgreSQL (`ECOTRACE_DATABASE_URL` configured via `.env`, `psycopg 3.3.10`)  
**Phase 6.5 Live PG Remediation Status:** **RESOLVED & VERIFIED** (`4 passed` live Neon PostgreSQL tests; `216 passed, 7 skipped` full regression suite)

---

## 1. Root Cause of Each Live Failure

### 1.1 Concurrent Migration Initialization Failure (`psycopg.errors.UniqueViolation`)
- **Symptom:** Concurrent startup of independent workers/connections against an uninitialized PostgreSQL database raised `UniqueViolation` on `schema_migrations`.
- **Root Cause:** `DatabaseAdapter.run_migrations()` executed `CREATE TABLE IF NOT EXISTS schema_migrations` *before* acquiring `pg_advisory_xact_lock(84291042)`. When multiple PostgreSQL connections initialized concurrently, PostgreSQL's `CREATE TABLE IF NOT EXISTS` could still race on `pg_type`/`pg_class` catalog creation before the advisory lock serialized them. Meanwhile, `PostgresStorage.init_schema()` used a savepoint block around `pg_advisory_xact_lock(84291043)` that caught broad exceptions indiscriminately.

### 1.2 Cross-Instance Quota Enforcement Failure (`4` accepted vs `3` expected)
- **Symptom:** Running `6` concurrent ingestion requests against a project with `max_logical_requests=3` across two separate `FastAPI` app instances admitted `4` requests instead of `3`.
- **Root Cause:**
  1. `PersistentUsageLedger.project_guard()` was only an in-process `threading.RLock`, so separate `app` instances (or OS worker processes) did not serialize against each other.
  2. Quota checking (`_check_project_quota_or_error`), event insertion (`insert_event_idempotent`), and ledger recording (`record_unified_event` / `record_trace_ingestion`) executed across separate DB connections/transactions, creating a cross-instance TOCTOU race at quota boundaries.
  3. On `POST /v1/chat/completions`, `usage_ledger.check_quota()` ran before body validation/upstream SSRF checks and without a durable atomic slot reservation prior to dialing the upstream LLM.

### 1.3 Live Test Teardown Failure (`psycopg.errors.UndefinedTable: relation "traces" does not exist`)
- **Symptom:** When a test failed prior to schema initialization, `TestLivePostgresIntegration.tearDown()` unconditionally executed `DELETE FROM traces ...` (and assumed all schema tables existed), masking the underlying error with `UndefinedTable`.
- **Root Cause:** `tearDown()` did not check table existence via `information_schema.tables` / `to_regclass`, did not guard individual cleanup deletes from masking failures, and did not track/clean up `api_keys`, `rate_limit_buckets`, or trace child tables (`provider_attempts`, `spans`, `request_events`).

---

## 2. Files and Functions Changed

### Production Code
- **`ecotrace/storage/database.py`**
  - Added `DatabaseAdapter.advisory_lock_key(namespace, identifier)` for deterministic 63-bit PostgreSQL advisory lock keys.
  - Added `DatabaseAdapter.acquire_pg_xact_lock(conn, lock_key)` acquiring `SELECT pg_advisory_xact_lock(?)` inside the active transaction on PostgreSQL (only suppressing `"no such function"` for SQLite-backed DBAPI test doubles).
  - Updated `DatabaseAdapter.run_migrations()` so `acquire_pg_xact_lock(conn, 84291042)` is acquired *before* `CREATE TABLE IF NOT EXISTS schema_migrations`.
- **`ecotrace/storage/postgres.py`**
  - Tightened `PostgresStorage.init_schema()` around `pg_advisory_xact_lock(84291043)` so only `"no such function"` (SQLite test double) is ignored while real PostgreSQL errors roll back and raise cleanly.
- **`ecotrace/platform/event_store.py`**
  - Updated `CloudTelemetryRepository.insert_event_idempotent(..., conn=None)` so callers can participate in an enclosing transaction on the same connection (`conn.cursor()` with `_translate_placeholders`).
- **`ecotrace/platform/usage.py`**
  - Added `conn: Any = None` transactional support via `_fetchone_on_conn`, `_record_trace_on_conn`, `_record_unified_event_on_conn`, `record_trace_ingestion`, `record_unified_event`, `has_event_recorded`, `get_project_usage`, and `check_quota` (preserving existing `check_quota` mock behavior via `_precomputed`).
  - Added `PersistentUsageLedger.atomic_project_transaction(project_id)` combining `project_guard(project_id)` with `self._db.connection()` and `self._db.acquire_pg_xact_lock(conn, advisory_lock_key("quota", project_id))`.
  - Added `check_quota_and_replay_on_conn(conn, project_id, trace_key, policy)` combining replay detection and quota aggregation into a single SQL roundtrip inside the locked transaction.
  - Added atomic proxy slot helpers `reserve_quota_slot()`, `finalize_proxy_event_on_conn()`, and `release_quota_slot()`.
- **`ecotrace/platform/pipeline.py`**
  - Added `quota_exceeded`, `quota_reason`, and `quota_status` fields to `IngestionResult` and extracted `_dispatch_detections()`.
  - Updated `process_unified_event()` to commit `unified_events` + `usage_ledger` atomically on one connection and dispatch `CloudDetectionEngine` after commit.
  - Added `process_unified_event_with_quota()`, `process_raw_event_with_quota()`, and `finalize_proxy_event()` executing quota/replay checks, `unified_events` insertion, and `usage_ledger` writes inside `atomic_project_transaction`.
- **`ecotrace/platform/api.py`**
  - Updated `POST /api/v1/ingest/events` and `POST /api/v1/ingest/batch` to use `eff_pipeline.process_raw_event_with_quota(...)` so quota check, event insert, and ledger write share one PostgreSQL advisory-locked transaction.
  - Updated `POST /api/v1/telemetry/traces` to execute `has_event_recorded`, `check_quota`, `storage.save_trace`, and `record_trace_ingestion(..., conn=conn)` inside `usage_ledger.atomic_project_transaction`.
- **`ecotrace/events/proxy.py` & `ecotrace/platform/proxy.py`**
  - Added optional `event_id` parameter to `build_proxy_unified_event()`.
  - Updated `_handle_chat_completions` and `_record_proxy_event_safe` to validate upstream URLs/SSRF first, atomically call `usage_ledger.reserve_quota_slot(...)` before dialing upstream, and finalize via `pipeline.finalize_proxy_event(event)` sharing the reserved `event_id`.

### Tests
- **`tests/test_postgres_live.py`**
  - Hardened `tearDown()` to query `information_schema.tables` for `current_schema()`, delete only `run_tag`-scoped records (including `api_keys`, `rate_limit_buckets`, `provider_attempts`, `spans`, `request_events`, `traces`, `unified_events`, `detections`, `optimization_records`, `usage_ledger`, `sdk_event_counters`, `audit_logs`, `projects`, `organizations`), and never mask original test failures.
  - Expanded live PostgreSQL test coverage to 4 comprehensive integration tests (detailed in Section 4).

---

## 3. Test Results Before vs. After

| Suite | Timing | Command | Collected | Passed | Failed | Skipped |
|---|---|---|---:|---:|---:|---:|
| **Phase 6.5 Baseline (pre-remediation)** | Before | `.venv/bin/pytest -v` | 221 | 215 | 0 | 6 |
| **Full Regression Suite (post-remediation)** | After final edit | `.venv/bin/pytest -v` | **223** | **216** | **0** | **7** |
| **Live Neon PostgreSQL Suite (post-remediation)** | After final edit | `.venv/bin/pytest -v tests/test_postgres_live.py` *(with `.env` loaded)* | **4** | **4** | **0** | **0** |

- **Whitespace / Patch Cleanliness:** `git diff --check` exited with code `0`.
- **Tests Skipped in Unconfigured Full Suite (`7`):**
  - `4` live PostgreSQL tests in `tests/test_postgres_live.py` (skipped when `ECOTRACE_DATABASE_URL` is unset in env; all `4` executed and passed when sourced from `.env`).
  - `3` real LLM provider smoke tests in `tests/test_smoke_providers.py` (`test_gemini_smoke`, `test_groq_smoke`, `test_openrouter_smoke`; require `ECOTRACE_RUN_REAL_TESTS=1` and external provider keys).
- Notice `tests/test_postgres_dsn.py::TestPostgresDsnNormalization::test_psycopg_conninfo_parses_normalized_dsn_as_tcp_host` now runs and passes (`psycopg 3.3.10` present in `.venv`).

---

## 4. Live PostgreSQL Test Results (Neon PostgreSQL)

All 4 tests in `tests/test_postgres_live.py` passed (`4 passed, 1 warning in 367.75s`) against the live Neon PostgreSQL instance configured in `.env`:

1. **`test_live_pg_concurrent_migrations_and_repeated_startup` — PASSED**
   - Round 1: `4` concurrent `DatabaseAdapter(backend="postgres")` initializations racing on independent connections returned `[100, 101, 102, 103]` without `UniqueViolation`.
   - Round 2: `4` concurrent repeated startups against the already-migrated schema idempotently returned `[100, 101, 102, 103]`.
   - Verified `PostgresStorage` CRUD, transaction handling, and automatic reconnect after forced `_conn.close()`.
2. **`test_live_pg_concurrent_quota_retries_tokens_and_isolation` — PASSED**
   - **6 concurrent `/api/v1/ingest/events` across 2 app instances (`max_logical_requests=3`):** exactly `3` HTTP `200` accepted and `3` HTTP `429` rejected; `GET /api/v1/usage` reported `logical_requests == 3`; `GET /api/v1/events` reported `total == 3` (no partial telemetry or quota overshoot).
   - **Idempotent retry at quota boundary:** re-sending an accepted `event_id` to instance 2 returned `200` (`duplicate_replay=True`), leaving `logical_requests == 3`.
   - **Token quota boundaries (`max_reported_tokens=100`):** first `100`-token event succeeded (`200`), subsequent `1`-token event rejected (`429`), replay of the `100`-token event succeeded (`200`, `duplicate_replay=True`) with `usage["tokens"]["total_tokens"] == 100`.
   - **Tenant isolation:** tenant B retained `logical_requests == 0` and received `403` when querying tenant A's project.
3. **`test_live_pg_concurrent_proxy_quota_across_instances` — PASSED**
   - With `httpx.AsyncClient.send` and `_resolve_and_validate_ips` mocked at the HTTP upstream boundary while all database operations ran on live Neon PostgreSQL, `5` concurrent `POST /v1/chat/completions` requests across 2 app instances with `max_logical_requests=2` yielded exact `2` `200`s and `3` `429`s, `logical_requests == 2`, `tokens.total_tokens == 30`, and `events.total == 2`.
4. **`test_live_pg_shared_database_rate_limiter_across_instances` — PASSED**
   - `6` concurrent requests alternating across 2 app instances sharing `rate_limit_backend="database"` (`limit=3`, `window_seconds=60`) yielded exact `3` HTTP `200`s and `3` HTTP `429`s.

---

## 5. Remaining Blockers & Operational Notes

1. **WAN Advisory Lock Serialization Latency vs. `ingestion_timeout_seconds`:** Each project quota transaction serializes behind `pg_advisory_xact_lock`. Over high-latency cross-region WAN links (~200–300ms RTT per SQL roundtrip), deep per-project concurrent bursts wait in queue for prior holders. Production deployments should collocate the app and PostgreSQL in the same region/VPC and tune `ECOTRACE_INGESTION_TIMEOUT_SECONDS` appropriately for expected burst depth.
2. **Single-Request Token Overshoot Semantics:** Consistent with existing Phase 6.5 contracts, quota evaluation rejects once `reported_tokens_used >= max_reported_tokens`; a single request arriving while `used < max_reported_tokens` whose own token count crosses the limit succeeds once and subsequent requests are blocked.
3. **Proxy Pre-Finalization Cancellation Edge Case:** Non-streaming and streaming upstream error branches finalize reserved `pending` slots with status `"error"`. If a coroutine is externally cancelled (`asyncio.CancelledError`) before reaching `_record_proxy_event_safe`, `release_quota_slot()` exists on `PersistentUsageLedger` but is not yet invoked from a pre-dial `BaseException` cleanup handler in `proxy.py`.
4. **Out-of-Scope Audit Items Unchanged:** Previously audited Phase 7 / UI / root-hygiene findings (`AUD-04`, `AUD-05`, `AUD-06` minor proxy hardening, `AUD-09` end-user billing/auth, and stray untracked root scratch files) remain outside this Phase 6.5 remediation scope.

---

## 6. Production Readiness Verdict

- **PostgreSQL & Multi-Worker Quota/Rate-Limit Infrastructure:** **LIVE-VERIFIED (READY FOR STAGING / CONTROLLED BETA MULTI-WORKER POSTGRESQL DEPLOYMENT)**
- **Full Commercial SaaS Production Verdict:** **STAGING / BETA READY — NOT YET FULL COMMERCIAL PRODUCTION READY** *(All live PostgreSQL concurrency, migration locking, cross-instance quota enforcement, rate-limiting, and teardown failures are resolved and verified against Neon PostgreSQL; commercial SaaS launch remains gated on downstream Phase 7+ items outside this remediation scope.)*
