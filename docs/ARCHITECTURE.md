# EcoTrace AI — System Architecture

## Cloud & Self-Hosted Overview

EcoTrace AI follows the `OBSERVE -> DETECT -> ANALYZE -> OPTIMIZE -> MEASURE` pipeline across both local SDK mode and multi-tenant Cloud SaaS mode:

```text
  Python SDK (Cloud Mode) ──────┐
                                ├──▶ POST /api/v1/ingest/{events,batch}
  Future OpenAI Proxy ──────────┘              │
                                               ▼
                         Security Middleware (Size, Rate Limit, X-Request-ID)
                                               │
                                               ▼
                         API Key Auth (SHA-256) + Scope Check (ingest vs dashboard)
                                               │
                                               ▼
                         Tenant & Project Isolation (org_id / project_id)
                                               │
                                               ▼
                         UnifiedEvent v1.0 Validation, Normalization & Redaction
                                               │
                                               ▼
                         Idempotent Persistence (UNIQUE tenant_id, project_id, event_id)
                                     ┌─────────┴─────────┐
                                     ▼                   ▼
                         CloudDetectionEngine    CloudAnalyticsEngine (SQL)
                         (Exact / Semantic /     (Observed vs Estimated vs
                          Context Efficiency)     Verified Savings)
                                     └─────────┬─────────┘
                                               ▼
                         DatabaseAdapter (SQLite dev / PostgreSQL pooled prod)
                                               │
                                               ▼
                         Dashboard API (/api/v1/*) & EcoTrace Cloud UI (/ecotrace/)
```

## Core Design Invariants

1. **Multi-Tenant Hierarchy & Isolation:**
   - `Organization (tenant_id) -> Users / Projects (project_id) -> API Keys -> UnifiedEvents / Detections / OptimizationRecords`.
   - `tenant_id` and `project_id` are resolved strictly from the authenticated SHA-256 hashed API key; client-supplied mismatches fail closed with `403 Forbidden`.
   - Ingestion scopes (`ingest`/`write`) are strictly separated from dashboard/read scopes (`dashboard`/`read`) and management scopes (`admin`).
2. **Metric Provenance & Truthfulness:**
   - **Observed metrics**: directly recorded requests, provider-reported tokens, measured latencies, error rates. Missing token or cost fields remain `null` (`None`), never fabricated or coerced to zero.
   - **Estimated metrics**: duplicate/similarity/context opportunities and unverified cost projections are explicitly labeled `estimated`.
   - **Verified metrics**: `actual_tokens_saved` and `actual_cost_saved_usd` are computed solely from verified before/after `OptimizationRecord` measurements.
3. **Privacy by Default:**
   - `capture_content=False` by default on both SDK and Project policies.
   - Prompts are hashed in memory (`prompt_hash` and `normalized_prompt_hash`) so exact duplicate detection works without storing raw prompt text.
   - Provider authorization headers (`Authorization`, `X-API-Key`, cookies) and API secret patterns (`et_live_*`, `eco_*`, `sk-*`, etc.) are stripped or redacted prior to persistence and excluded from logs.
4. **Storage & Migrations:**
   - `DatabaseAdapter` (`ecotrace/storage/database.py`) provides ordered idempotent migrations (`schema_migrations` 100–102) across SQLite (WAL) and pooled PostgreSQL (`psycopg` / `psycopg2`).
   - `BaseStorage` (`MemoryStorage`, `SQLiteStorage`, `PostgresStorage`) remains intact for local SDK and trace-level workflows.
