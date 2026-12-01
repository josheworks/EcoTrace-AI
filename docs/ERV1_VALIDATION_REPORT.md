# EcoTrace AI — ERV-1 Independent Engineering Validation Report

**Date:** 2026-12-01  
**Target Repository:** `/home/joe/Projects/EcoTrace-AI`  
**Package Version:** `0.1.2` (unchanged)  
**Production Readiness Verdict:** **NOT READY FOR PRODUCTION** (Real provider integrations, real PostgreSQL server, and Docker deployment were not validated in live environments, and 6 engineering/security defects were confirmed.)

---

## 1. Summary Matrix (14 Checks)

| # | Validation Check | Result | Summary |
|---|---|---|---|
| 1 | Inspect repository & Git diff | **PASS** | Inspected `git status --short` and modified/added modules across M0–M8 |
| 2 | Verify M0–M8 features exist & connect to public SDK | **FAIL** | M0–M6 connected; M7 `PostgresStorage` missing read/span/attempt methods & `DeploymentConfig` unwired |
| 3 | Run complete existing test suite | **PASS** | `pytest -v`: **104 passed, 3 skipped** in `1.95s` |
| 4 | Inspect test coverage & untested paths | **PASS** | `78.5%` main-thread stmt coverage via `trace.Trace`; uncovered CLI/Postgres/streaming error paths identified |
| 5 | Validate pipeline with deterministic synthetic workloads | **PASS** | Core pipeline accurate (`3` logical traces, `4` attempts, `50%` usage coverage, `None` unpriced cost); D3 & D4 noted |
| 6 | Validate real provider integration | **NOT TESTED** | `OPENROUTER_API_KEY`, `GROQ_API_KEY`, `GEMINI_API_KEY` are UNSET; 3 smoke tests skipped |
| 7 | Validate PostgreSQL against a real server | **BLOCKED** | `psql`/`pg_isready`/`postgres`/`psycopg`/`psycopg2` unavailable; `ECOTRACE_DATABASE_URL` UNSET |
| 8 | Build and start Docker deployment | **BLOCKED** | `docker` and `docker-compose` binaries not installed in environment |
| 9 | Test persistence across restarts | **PASS** | SQLite WAL restart recovery & legacy DB migration passed |
| 10 | Test concurrent requests & project/tenant isolation | **PASS** | 8-thread SQLite + 15-way async isolation + M6 `/api/v1` tenant isolation passed (see D2 for `/api/*`) |
| 11 | Inspect privacy, redaction, hashing, scopes, fail-open | **PASS** | Metadata-only defaults, SHA-256 + `hmac.compare_digest`, scope enforcement & fail-open verified (see D2) |
| 12 | Verify recommendation traceability & estimated vs. measured separation | **PASS** | `OptimizationAdvisor` maps findings to recommendations; `OptimizationMeasurer` refuses unmeasured savings |
| 13 | Identify false positives, false negatives, missing data, incorrect analytics | **PASS** | Confirmed D3 (metadata-only duplicate false negative), D4 (`/api/overview` missing traces), D6 (hash mismatch) |
| 14 | Check package installation & API compatibility in clean Python env | **FAIL** | Fresh venv editable build failed without `setuptools`; `dist/*.whl` is stale pre-M0; `PYTHONPATH=.` stdlib import passed |

---

## 2. Confirmed Defects

### D1 (Critical) — `PostgresStorage` Missing Core `BaseStorage` Trace/Span/Attempt Methods & Partial Upserts
- **Location:** `ecotrace/storage/postgres.py`
- **Details:** `PostgresStorage` only implements `save_event`, `get_event`, `get_events`, `count_events`, `save_trace`, `delete_project_data`, `clear`, and `close`. It does **not** implement `get_trace`, `get_traces`, `count_traces`, `save_span`, `get_spans`, `save_attempt`, or `get_attempts` (all raise `NotImplementedError`). In addition, `save_trace()`'s `ON CONFLICT` clauses do not update `error_type`, `error_message`, `request_event_ids`, `reported_*_tokens`, or `usage_available` when a running trace/attempt is finalized.
- **Reproduction:**
  ```python
  pg = PostgresStorage("postgresql://...", connect_fn=..., initialize_schema=False)
  pg.get_trace("any-id")  # Raises NotImplementedError
  ```

### D2 (High) — Unauthenticated Dashboard `/api/*` Exposure & Unwired `ECOTRACE_ADMIN_TOKEN` / `DeploymentConfig`
- **Location:** `ecotrace/dashboard/app.py`, `ecotrace/cli.py`, `ecotrace/platform/deployment.py`, `docker-compose.yml`
- **Details:**
  1. `create_app()` mounts the unauthenticated dashboard `/api/*` router (including `GET /api/traces`, `POST /api/clear`, `POST /api/seed`) on the same FastAPI app as the authenticated `/api/v1/*` Platform API.
  2. `create_app()` defaults `admin_token=None`, and neither `ecotrace/cli.py` nor `create_app()` reads `ECOTRACE_ADMIN_TOKEN` or `DeploymentConfig.from_env()`. Therefore, `docker-compose.yml` passes `ECOTRACE_ADMIN_TOKEN`, but `POST /api/v1/projects` remains unauthenticated in CLI/Docker runs, and `ECOTRACE_STORAGE_BACKEND=postgres` is ignored.
  3. `enforce_retention()` in `ecotrace/platform/deployment.py` only counts expired traces (`return len(expired)`) and performs no deletion.

### D3 (Medium) — False Negative in Metadata-Only Exact Duplicate Normalization
- **Location:** `ecotrace/tracking/lifecycle.py` (`ActiveAttempt.set_prompt`), `ecotrace/detection/duplicates.py` (`ExactDuplicateDetector._fingerprint_trace`)
- **Details:** Under the default `capture_content=False`, `ActiveAttempt.set_prompt()` computes `request_hash` from the raw unnormalized prompt string. `ExactDuplicateDetector(DuplicateNormalizationConfig(lowercase=True, collapse_whitespace=True))` falls back to `att.request_hash` when `content_captured=False`, so `"Hello   world"` and `"hello world"` are **not** matched as duplicates.
- **Reproduction:** Track two traces with `capture_content=False` and prompts `"Hello   world"` and `"hello world"` on the same model/provider, then call `eco.detect_inefficiencies()`; no duplicate finding is emitted for that pair.

### D4 (Medium) — `/api/overview` Reports `0` Requests When Only `start_trace()` Is Used
- **Location:** `ecotrace/dashboard/service.py` (`DashboardService.get_overview`)
- **Details:** `get_overview()` queries `request_events` (`self._get_all_events()`) only. Applications using `eco.start_trace()` exclusively show `total_requests: 0` on `/api/overview` while `/api/traces` and `/api/providers` show the recorded traces.

### D5 (Low) — Timing-Sensitive Benchmark Assertion & Stale Wheel Artifact
- **Location:** `tests/test_m8_security_and_readiness.py` (`test_sdk_overhead_benchmark_runs_within_bounds`), `dist/ecotrace_ai-0.1.2-py3-none-any.whl`
- **Details:** `test_sdk_overhead_benchmark_runs_within_bounds` asserts `metrics["memory_trace_per_op_ms"] < 5.0`. Under Python `trace.Trace` instrumentation, it measured `18.082 ms` and failed. Also, `dist/ecotrace_ai-0.1.2-py3-none-any.whl` predates M0–M8 edits and does not contain M0–M8 modules.

### D6 (Low) — `request_hash` Normalization Mismatch Between `eco.track()` and `record_attempt()`
- **Location:** `ecotrace/client.py`, `ecotrace/tracking/lifecycle.py`
- **Details:** `eco.track(provider="openrouter", prompt="hi")` normalizes `"hi"` to `[{"role": "user", "content": "hi"}]` before hashing, whereas `span.record_attempt(provider="openrouter", prompt="hi")` hashes `"hi"` directly, producing different `request_hash` values for the same logical prompt.

---

## 3. Evidence for Passed Checks

- **Check 1 (Repo & Git Diff):** Verified via `git status --short` (`ecotrace/` modifications and M0–M8 additions intact; no unintended commits or version bumps).
- **Check 3 (Test Suite):** `pytest -v` returned `104 passed, 3 skipped in 1.95s` across all 24 test modules (`tests/test_*.py`).
- **Check 4 (Coverage & Untested Paths):** `trace.Trace` run of `pytest.main(['-q'])` measured `3523/4486` (`78.5%`) main-thread statement coverage (note: FastAPI ASGI worker thread lines inside `TestClient` are under-counted by single-thread `trace.Trace`). Genuine low/zero-coverage paths confirmed: `ecotrace/cli.py` (`0%`), `ecotrace/dashboard/__main__.py` (`0%`), `PostgresStorage` query methods (`NotImplementedError`), `ecotrace/platform/deployment.py` (`50.8%`), `ecotrace/capture/streaming.py` (`64.6%`), `ecotrace/providers/generic.py` (`36.8%`), and optional `sentence-transformers` embedding branch.
- **Check 5 (Synthetic Pipeline):** Ran deterministic 3-trace, 4-attempt workload (`groq` error + `openai` success, duplicate `openai` success, unpriced `openrouter` missing usage): `total_requests=3`, `total_attempts=4`, `reported_usage_coverage_pct=50.0`, `cost_by_provider={'openrouter': None, 'openai': 9e-05, 'groq': None}`, `total_cost_usd=None`, duplicate finding (`confidence=1.0`), and `duplicate_request_caching` recommendation.
- **Check 9 & 10 (Restarts, Concurrency & Isolation):** Verified via `test_10_sqlite_persistence_and_safe_migration`, `test_concurrent_sqlite_writes_and_restart_recovery` (40 concurrent traces across 8 threads recovered after DB close/reopen), `test_concurrent_async_traces_isolated_via_contextvars` (15 concurrent tasks), `test_exact_duplicate_project_isolation_and_windowing`, and `test_strict_cross_project_isolation_and_scope_enforcement` (`401`/`403` enforcement).
- **Check 11 (Privacy, Redaction, Hashing, Fail-Open):** Verified via `test_14_privacy_metadata_only_default_and_opt_in`, `test_15_sensitive_data_redaction_preserves_token_counts`, `test_16_fail_open_behavior`, and `test_project_registration_requires_admin_token_and_hashes_keys`.
- **Check 12 (Recommendation Traceability & Measurement):** Verified via `test_advisor_generates_complete_structured_recommendations`, `test_measurement_rejects_missing_baseline_or_optimized`, and `test_measurement_computes_exact_before_after_deltas`.

---

## 4. Remaining Production Blockers

1. **Real-Provider Verification (Blocked by Missing Credentials):** Live OpenRouter, Groq, and Gemini smoke tests (`tests/test_smoke_providers.py`) have never executed against real APIs in this environment.
2. **Real PostgreSQL Verification & `PostgresStorage` Completion (Blocked + D1):** Live PostgreSQL server & `psycopg`/`psycopg2` driver are absent, and `PostgresStorage` lacks `get_trace`/`get_traces`/`count_traces`/`save_span`/`get_spans`/`save_attempt`/`get_attempts` + full `ON CONFLICT` updates.
3. **Docker Build & Runtime Verification (Blocked):** `docker` and `docker-compose` are not installed in this environment.
4. **Platform Auth Hardening (D2):** `/api/*` dashboard endpoints must be separated or gated behind authentication in multi-tenant/SaaS deployments, and `DeploymentConfig` / `ECOTRACE_ADMIN_TOKEN` must be wired into `cli.py` and `create_app()`.
5. **Clean Package Build & Distribution Refresh (D5):** Rebuild `dist/` wheel/sdist only when authorized after resolving blockers.
