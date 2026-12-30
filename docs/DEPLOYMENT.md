# EcoTrace AI — Self-Hosted & Cloud SaaS Deployment Guide

## Production Cloud Deployment (Render + PostgreSQL)

EcoTrace includes a ready-to-use `render.yaml` blueprint for Render:
1. Connect the repository to Render Blueprints (or create a Web Service + Managed PostgreSQL database). Runtime is pinned to **Python 3.12** via `.python-version` (consistent with `Dockerfile` `python:3.12-slim` and `pyproject.toml` `requires-python = ">=3.10"`).
2. Build command: `pip install ".[postgres]"` (the repository `requirements.txt` also defers to `.[postgres]` in `pyproject.toml` so `psycopg[binary]` is installed without duplicating dependencies).
3. Set `ECOTRACE_MODE=saas`, `ECOTRACE_STORAGE_BACKEND=postgres`, `ECOTRACE_DATABASE_URL` (from Render PostgreSQL), and a strong `ECOTRACE_ADMIN_TOKEN`.
4. Production startup command:
   ```bash
   uvicorn ecotrace.dashboard.app:create_asgi_app --factory --host 0.0.0.0 --port $PORT --workers ${ECOTRACE_WORKERS:-2}
   ```
   Or via CLI:
   ```bash
   ecotrace serve --host 0.0.0.0 --port 8000 --workers 2
   ```
5. Health & readiness endpoints:
   - `GET /api/v1/health`: verifies primary database (`ping`), legacy storage, and `DatabaseRateLimiter` degradation state (`200` when healthy/degraded, `503` when DB/storage unavailable).
   - `GET /api/v1/ready`: production readiness probe (configured as `healthCheckPath` in `render.yaml`), verifying database connectivity, legacy storage, and that schema migrations up through version `110` are applied (`200` or `503`).
6. Migrations run automatically and idempotently on startup (`schema_migrations` versions `100`, `101`, `102`, `103`, `104`, `105`, `106`, `107`, `108`, `109`, `110`). Before upgrading legacy databases past `108`, ensure no duplicate non-empty `(tenant_id, slug)` rows exist in `projects` (required by Migration `109`'s partial unique index `idx_projects_tenant_slug`).
7. All `ECOTRACE_*` settings and SDK variables also accept matching `ADOMO_*` environment variable aliases (`ECOTRACE_*` takes precedence when both are set).
8. Multi-worker rate limiting & trusted proxy headers:
   - **When in-memory limiting (`memory`, or `auto` with `workers == 1`) is appropriate:** Only single-worker processes (`ECOTRACE_WORKERS=1`) such as local development or low-cardinality single-node deployments. Each `RateLimiter` keeps an in-process sliding window per process and **does not share quotas across multiple workers**. To keep memory bounded without silently evicting and resetting active buckets before window expiry, once `max_buckets=10_000` active identities are tracked, additional unseen identities share a conservative overflow bucket (which can temporarily over-limit excess distinct identities within that window).
   - **When database-backed limiting (`database`, or `auto` with `workers > 1`) is required:** All multi-worker deployments (`ECOTRACE_WORKERS > 1`) and production SaaS/PostgreSQL deployments. `render.yaml` configures `ECOTRACE_RATE_LIMIT_BACKEND=database` (using `rate_limit_buckets` in PostgreSQL with atomic fixed-window counters) so quotas are shared across workers. Note that `POST /api/v1/auth/session` with a JSON-body `api_key` (instead of an API-key header) is rate-limited on `ip:<client_ip>` because rate limiting executes prior to body buffering.
   - **Database degradation fallback:** If the database becomes unavailable, `DatabaseRateLimiter` degrades per-worker to an internal in-process `RateLimiter` fallback, emits a `rate_limiter_degraded` log, marks `/api/v1/health` degraded, and automatically recovers once database operations succeed again. While degraded in multi-worker deployments, limits are enforced independently per worker (not globally across workers).
   - **Trusted proxies:** `ECOTRACE_TRUSTED_PROXIES` is configured in `render.yaml` for Render's internal reverse-proxy CIDRs (`10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,100.64.0.0/10`); narrow this list to your exact ingress load balancer CIDRs where known. `_safe_client_ip()` concatenates repeated `X-Forwarded-For` header lines, walks right-to-left stopping at the first untrusted hop, and falls back to the direct peer IP on untrusted peers or malformed chains.
9. PostgreSQL connection-pool sizing, workers, & resource requirements:
   - **Connection pool capacity formula:** Pool sizing per worker is configurable via `ECOTRACE_DB_POOL_SIZE` (default `5`, positive integer) and `ECOTRACE_DB_MAX_OVERFLOW` (default `10`, non-negative integer), with matching `ADOMO_*` aliases:
     `maximum application connections = ECOTRACE_WORKERS * (ECOTRACE_DB_POOL_SIZE + ECOTRACE_DB_MAX_OVERFLOW)`
   - **Maintenance headroom & `max_connections` verification:** Budget additional PostgreSQL connections beyond `maximum application connections` for startup migrations, ad-hoc maintenance, monitoring, and any other database clients (for example, `+ 5` headroom means `>= 35` connections when `ECOTRACE_WORKERS=2`, `ECOTRACE_DB_POOL_SIZE=5`, `ECOTRACE_DB_MAX_OVERFLOW=10`). **Always inspect actual target PostgreSQL `max_connections` (`SHOW max_connections;`) before choosing production `ECOTRACE_WORKERS`, `ECOTRACE_DB_POOL_SIZE`, and `ECOTRACE_DB_MAX_OVERFLOW` settings** — do not assume Render `starter` or any managed tier supports a specific connection limit without verifying the provisioned instance directly. Increase `max_connections` proportionally when scaling workers, or place PgBouncer in transaction mode (note: `pg_advisory_xact_lock` requires transaction-scoped locks to stay on a single backend connection per transaction).
   - **Worker count & memory (deployment-specific estimate):** Each Uvicorn worker runs FastAPI, the detection/ingestion pipeline, and a `RetentionScheduler` thread (coordinated across workers via PostgreSQL advisory locks). As a deployment-specific starting point, budget ~150–250 MB RAM baseline per worker depending on batch size and active detection workload (`ECOTRACE_WORKERS=1` is safer on constrained containers or when using SQLite).

## Self-Hosted (Docker)
1. Set `ECOTRACE_ADMIN_TOKEN` to protect organization and project registration (`/api/v1/organizations`, `/api/v1/projects`).
2. Self-hosted registration policy (`H7`): in `self_hosted` mode, customer self-service signup (`POST /api/v1/auth/signup`) and unauthenticated project registration are **disabled by default (`403`)** unless `ECOTRACE_ALLOW_OPEN_REGISTRATION=true` (recommended for local dev/testing only). Keep `ECOTRACE_ALLOW_OPEN_REGISTRATION=false` in production and provision organizations/projects via `X-Admin-Token`.
3. Start EcoTrace:
   ```bash
   docker compose up -d --build
   ```
4. Dashboard UI: `http://localhost:8000/ecotrace/`
5. Health & readiness checks: `http://localhost:8000/health`, `http://localhost:8000/api/v1/health`, and `http://localhost:8000/api/v1/ready`

## Environment Variable Reference

| Variable | Default | Description |
|---|---|---|
| `ECOTRACE_MODE` | `self_hosted` | `self_hosted` or `saas` |
| `ECOTRACE_HOST` | `127.0.0.1` | Bind host (`0.0.0.0` in Docker/cloud) |
| `ECOTRACE_PORT` | `8000` | HTTP server port |
| `ECOTRACE_WORKERS` | `1` | Uvicorn worker count |
| `ECOTRACE_LOG_LEVEL` | `INFO` | Logging level (`DEBUG`, `INFO`, `WARNING`, `ERROR`) |
| `ECOTRACE_STORAGE_BACKEND` | `sqlite` | `sqlite` or `postgres` |
| `ECOTRACE_DB_PATH` | `ecotrace.db` | SQLite database file path |
| `ECOTRACE_DATABASE_URL` | — | PostgreSQL DSN (required when `postgres` selected) |
| `ECOTRACE_DB_POOL_SIZE` | `5` | Primary PostgreSQL connection pool size per worker (positive integer; SQLite unaffected) |
| `ECOTRACE_DB_MAX_OVERFLOW` | `10` | Max burst PostgreSQL connections above `pool_size` per worker (non-negative integer) |
| `ECOTRACE_ADMIN_TOKEN` | — | Admin token guarding org/project registration & SaaS global API |
| `ECOTRACE_REQUIRE_DASHBOARD_AUTH` | `false` on loopback (`true` in `saas`, containers, or non-loopback `host`) | Require admin token for legacy `/api/*` endpoints (always fails closed on non-loopback binds such as `0.0.0.0`) |
| `ECOTRACE_ALLOW_OPEN_REGISTRATION` | `false` | In `self_hosted` mode, gates `/api/v1/auth/signup` and unauthenticated project registration (keep `false` in production) |
| `ECOTRACE_CORS_ORIGINS` | localhost (self-hosted) | Comma-separated allowed CORS origins |
| `ECOTRACE_CORS_ALLOW_CREDENTIALS` | `false` | Never combine `true` with wildcard `*` |
| `ECOTRACE_MAX_REQUEST_BYTES` | `1048576` | Max request payload size in bytes (1 MB) |
| `ECOTRACE_MAX_BATCH_SIZE` | `100` | Maximum events per `/api/v1/ingest/batch` request |
| `ECOTRACE_RATE_LIMIT_REQUESTS` | `120` | Request limit per key/session/IP (`memory`: sliding window; `database`: fixed window) |
| `ECOTRACE_RATE_LIMIT_WINDOW_SECONDS` | `60` | Rate limit window in seconds |
| `ECOTRACE_RATE_LIMIT_BACKEND` | `auto` | `auto` (`database` when `workers > 1`), `memory` (single-worker only), or `database` (required for multi-worker shared quotas) |
| `ECOTRACE_TRUSTED_PROXIES` | — | Comma-separated proxy CIDRs/IPs trusted for right-to-left `X-Forwarded-For` |
| `ECOTRACE_DEFAULT_MAX_LOGICAL_REQUESTS` | — | Optional default per-project logical request quota |
| `ECOTRACE_DEFAULT_MAX_REPORTED_TOKENS` | — | Optional default per-project reported token quota |
| `ECOTRACE_INGESTION_TIMEOUT_SECONDS` | `10.0` | Timeout per ingestion request in seconds |
| `ECOTRACE_SIMILARITY_THRESHOLD` | `0.65` | Cosine similarity threshold for `semantic_similarity` |
| `ECOTRACE_RETENTION_DAYS` | — | Optional retention window in days |
| `ECOTRACE_API_KEY` | — | SDK customer API key (`et_live_...`) |
| `ECOTRACE_ENDPOINT` | — | SDK EcoTrace Cloud base URL (`https://api.example.com`) |
| `ECOTRACE_ENVIRONMENT` | — | SDK default environment tag (e.g. `production`) |
| `ECOTRACE_CAPTURE_CONTENT` | `false` | Metadata-only default (`false`) |
| `ECOTRACE_FAIL_OPEN` | `true` | Isolate SDK telemetry errors from host apps |
| `ECOTRACE_BATCH_SIZE` | `20` | SDK cloud export batch size |
| `ECOTRACE_FLUSH_INTERVAL` | `1.0` | SDK cloud flush interval in seconds |
| `ECOTRACE_MAX_BUFFER_SIZE` | `1000` | SDK bounded in-memory buffer capacity |
| `ECOTRACE_TIMEOUT_SECONDS` | `5.0` | SDK cloud HTTP timeout |
| `ECOTRACE_MAX_RETRIES` | `3` | SDK cloud exponential-backoff retries |
| `ECOTRACE_PROXY_UPSTREAM_URL` | — | Optional default upstream base URL for `/v1/chat/completions` |
| `ECOTRACE_PROXY_TIMEOUT_SECONDS` | `60.0` | Upstream timeout for HTTP proxy forwarding |
| `ECOTRACE_PROXY_MAX_RETRIES` | `0` | Transient upstream retries before response streaming |
| `ECOTRACE_PROXY_CAPTURE_CONTENT` | `false` | Opt-in proxy content capture (still gated by project policy) |
| `ECOTRACE_PROXY_ALLOWED_UPSTREAMS` | — | Optional comma-separated allowlist of upstream hosts/URLs |

## Data Retention & Privacy Policy
- Content capture is **disabled by default** (`capture_content=False` in SDK, `capture_content_allowed=False` on projects), and `GET /api/v1/events` and `GET /api/v1/export` omit captured prompt/response payloads unless `include_content=true` is explicitly requested.
- Provider authorization headers, `Cookie`, `Forwarded`, `X-Forwarded-*`, API keys (`et_live_*`, `eco_*`, `sk-*`, `gsk_*`, `AIzaSy*`), and bearer tokens are stripped or redacted prior to persistence and upstream proxy forwarding.
- Tenant telemetry deletion (`DELETE /api/v1/data`) and scheduled retention (`RetentionScheduler` / `POST /api/v1/retention/enforce`) purge expired cloud/legacy telemetry strictly within `(tenant_id, project_id)` while preserving billing/quota (`usage_ledger`), verified optimization records, and `audit_logs`.
