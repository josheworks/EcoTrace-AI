# EcoTrace AI — Self-Hosted & SaaS Deployment Guide

## Self-Hosted (Docker)
1. Optionally set `ECOTRACE_ADMIN_TOKEN` to protect project registration (`/api/v1/projects`).
2. Start EcoTrace with persistent SQLite storage:
   ```bash
   docker compose up -d --build
   ```
3. Dashboard UI: `http://localhost:8000/ecotrace/`
4. Health check: `http://localhost:8000/health`

## Environment Variables
| Variable | Default | Description |
|---|---|---|
| `ECOTRACE_MODE` | `self_hosted` | `self_hosted` or `saas` |
| `ECOTRACE_HOST` | `127.0.0.1` | Bind host (`0.0.0.0` in Docker) |
| `ECOTRACE_PORT` | `8000` | HTTP server port |
| `ECOTRACE_STORAGE_BACKEND` | `sqlite` | `sqlite` or `postgres` |
| `ECOTRACE_DB_PATH` | `ecotrace.db` | SQLite database file path |
| `ECOTRACE_DATABASE_URL` | — | PostgreSQL DSN (when `postgres` selected) |
| `ECOTRACE_ADMIN_TOKEN` | — | Optional admin token guarding `/api/v1/projects` |
| `ECOTRACE_CAPTURE_CONTENT` | `false` | Metadata-only default (`false`) |
| `ECOTRACE_FAIL_OPEN` | `true` | Isolate internal telemetry errors |
| `ECOTRACE_RETENTION_DAYS` | — | Retention window in days |

## SaaS-Ready Deployment Notes
- Use `PostgresStorage(dsn)` with `POSTGRES_SCHEMA_SQL` (`ecotrace/storage/postgres.py`) and `psycopg` / `psycopg2`.
- Use `TelemetryBatchProcessor` + `UsageMeter` (`ecotrace/platform/deployment.py`) for bounded non-blocking ingestion and per-project usage metering.
- Always set `ECOTRACE_ADMIN_TOKEN` in multi-tenant environments and enforce TLS at the reverse proxy.
