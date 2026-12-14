# EcoTrace AI — Self-Hosted & Cloud SaaS Deployment Guide

## Production Cloud Deployment (Render + PostgreSQL)

EcoTrace includes a ready-to-use `render.yaml` blueprint for Render:
1. Connect the repository to Render Blueprints (or create a Web Service + Managed PostgreSQL database).
2. Build command: `pip install ".[postgres]"` (the repository `requirements.txt` also defers to `.[postgres]` in `pyproject.toml` so `psycopg[binary]` is installed without duplicating dependencies).
3. Set `ECOTRACE_MODE=saas`, `ECOTRACE_STORAGE_BACKEND=postgres`, `ECOTRACE_DATABASE_URL` (from Render PostgreSQL), and a strong `ECOTRACE_ADMIN_TOKEN`.
3. Production startup command:
   ```bash
   uvicorn ecotrace.dashboard.app:create_asgi_app --factory --host 0.0.0.0 --port $PORT --workers ${ECOTRACE_WORKERS:-2}
   ```
   Or via CLI:
   ```bash
   ecotrace serve --host 0.0.0.0 --port 8000 --workers 2
   ```
4. Health & readiness endpoints: `GET /api/v1/health` (DB, legacy storage, rate-limiter degradation check) and `GET /api/v1/ready` (adds applied schema migration verification, returns `200` or `503`).
5. Migrations run automatically and idempotently on startup (`schema_migrations` versions `100`, `101`, `102`, `103`, `104`, `105`, `106`, `107`).
6. All `ECOTRACE_*` settings and SDK variables also accept matching `ADOMO_*` environment variable aliases (`ECOTRACE_*` takes precedence when both are set).
7. Multi-worker rate limiting & proxy headers:
   - `render.yaml` configures `ECOTRACE_RATE_LIMIT_BACKEND=database` (using `rate_limit_buckets` in PostgreSQL) so `ECOTRACE_WORKERS=2` shares rate-limit counters across workers.
   - `ECOTRACE_TRUSTED_PROXIES` is configured for Render's internal reverse-proxy CIDRs (`10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,100.64.0.0/10`); `_safe_client_ip()` walks `X-Forwarded-For` right-to-left and ignores spoofed client headers.
   - **Single-worker limitation:** If you set `ECOTRACE_RATE_LIMIT_BACKEND=memory` or use `ECOTRACE_STORAGE_BACKEND=sqlite`, run with `ECOTRACE_WORKERS=1` to avoid per-process rate-limit splitting and SQLite write contention.

## Self-Hosted (Docker)
1. Set `ECOTRACE_ADMIN_TOKEN` to protect organization and project registration (`/api/v1/organizations`, `/api/v1/projects`).
2. Start EcoTrace:
   ```bash
   docker compose up -d --build
   ```
3. Dashboard UI: `http://localhost:8000/ecotrace/`
4. Health checks: `http://localhost:8000/health` and `http://localhost:8000/api/v1/health`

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
| `ECOTRACE_ADMIN_TOKEN` | — | Admin token guarding org/project registration & SaaS global API |
| `ECOTRACE_REQUIRE_DASHBOARD_AUTH` | `false` (`true` in `saas`) | Require admin token for legacy `/api/*` endpoints |
| `ECOTRACE_ALLOW_OPEN_REGISTRATION` | `false` | Allow unauthenticated project registration (dev only) |
| `ECOTRACE_CORS_ORIGINS` | localhost (self-hosted) | Comma-separated allowed CORS origins |
| `ECOTRACE_CORS_ALLOW_CREDENTIALS` | `false` | Never combine `true` with wildcard `*` |
| `ECOTRACE_MAX_REQUEST_BYTES` | `1048576` | Max request payload size in bytes (1 MB) |
| `ECOTRACE_MAX_BATCH_SIZE` | `100` | Maximum events per `/api/v1/ingest/batch` request |
| `ECOTRACE_RATE_LIMIT_REQUESTS` | `120` | Sliding-window request limit per key/IP |
| `ECOTRACE_RATE_LIMIT_WINDOW_SECONDS` | `60` | Rate limit window in seconds |
| `ECOTRACE_RATE_LIMIT_BACKEND` | `auto` | `auto` (`database` when `workers > 1`), `memory`, or `database` |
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
