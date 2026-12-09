"""Unified database abstraction, connection pooling, and ordered migrations (SQLite & PostgreSQL)."""

from __future__ import annotations

import os
import queue
import re
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence, Tuple

from ecotrace.exceptions import StorageError


def _translate_placeholders(sql: str, dialect: str) -> str:
    """Convert `?` parameter markers to `%s` for PostgreSQL outside quoted literals."""
    if dialect != "postgres" or "?" not in sql:
        return sql
    out: List[str] = []
    in_single = False
    i = 0
    n = len(sql)
    while i < n:
        ch = sql[i]
        if ch == "'":
            if in_single and i + 1 < n and sql[i + 1] == "'":
                out.append("''")
                i += 2
                continue
            in_single = not in_single
            out.append(ch)
        elif ch == "?" and not in_single:
            out.append("%s")
        else:
            out.append(ch)
        i += 1
    return "".join(out)


def normalize_postgres_dsn(dsn: str) -> str:
    """Normalize PostgreSQL URI DSNs by percent-encoding literal `@` in userinfo.

    Python's ``urllib.parse.urlsplit`` splits URI authority at the last ``@``,
    whereas libpq (used by psycopg) splits at the first ``@``. A literal ``@``
    in a URI password causes libpq to treat ``@host`` as an abstract Unix socket
    on Linux. Key=value libpq DSNs and already percent-encoded URIs are returned
    unchanged.
    """
    cleaned = dsn.strip()
    if not cleaned:
        return cleaned

    lowered = cleaned.lower()
    if not (lowered.startswith("postgresql://") or lowered.startswith("postgres://")):
        return cleaned

    scheme_end = cleaned.find("://") + 3
    scheme_prefix = cleaned[:scheme_end]
    rest = cleaned[scheme_end:]

    split_idx = len(rest)
    for delim in ("/", "?", "#"):
        idx = rest.find(delim)
        if idx != -1 and idx < split_idx:
            split_idx = idx

    authority = rest[:split_idx]
    suffix = rest[split_idx:]

    if "@" not in authority:
        return cleaned

    userinfo, hostport = authority.rsplit("@", 1)
    if "@" not in userinfo:
        return cleaned

    # Encode only literal '@' in userinfo so existing %XX escapes are never double-encoded.
    normalized_userinfo = userinfo.replace("@", "%40")
    return f"{scheme_prefix}{normalized_userinfo}@{hostport}{suffix}"


def _default_pg_connect(dsn: str) -> Any:
    normalized_dsn = normalize_postgres_dsn(dsn)
    for mod_name in ("psycopg", "psycopg2"):
        try:
            mod = __import__(mod_name)
            return mod.connect(normalized_dsn)
        except ImportError:
            continue
    raise StorageError(
        "PostgreSQL backend requires 'psycopg' or 'psycopg2' installed."
    )


class _DictRowWrapper(dict):
    """Row mapping supporting both dict key lookup (`row['col']`) and index lookup (`row[0]`)."""

    def __init__(self, columns: Sequence[str], values: Sequence[Any]) -> None:
        super().__init__(zip(columns, values))
        self._values = tuple(values)

    def __getitem__(self, key: Any) -> Any:
        if isinstance(key, int):
            return self._values[key]
        return super().__getitem__(key)


def _wrap_row(cursor: Any, row: Any) -> Any:
    if row is None:
        return None
    if isinstance(row, sqlite3.Row):
        return row
    if isinstance(row, dict):
        return row
    desc = getattr(cursor, "description", None)
    if desc:
        cols = [col[0] for col in desc]
        return _DictRowWrapper(cols, row)
    return row


class DatabaseAdapter:
    """Thread-safe SQLite/PostgreSQL database adapter with pooling and ordered migrations."""

    def __init__(
        self,
        *,
        backend: str = "sqlite",
        db_path: str = "ecotrace.db",
        dsn: Optional[str] = None,
        connect_fn: Optional[Callable[[str], Any]] = None,
        pool_size: int = 5,
        run_migrations: bool = True,
    ) -> None:
        self.dialect = backend.strip().lower()
        if self.dialect not in ("sqlite", "postgres"):
            raise StorageError(f"Unsupported database backend: {backend!r}")

        self._db_path = db_path
        self._dsn = normalize_postgres_dsn(dsn) if (self.dialect == "postgres" and dsn) else dsn
        self._connect_fn = connect_fn or _default_pg_connect
        self._pool_size = max(1, pool_size)
        self._lock = threading.RLock()
        self._closed = False
        self._sqlite_conn: Optional[sqlite3.Connection] = None
        self._pg_pool: Optional[queue.LifoQueue[Any]] = None

        if self.dialect == "sqlite":
            try:
                if db_path != ":memory:" and not db_path.startswith("file:"):
                    parent = os.path.dirname(os.path.abspath(db_path))
                    if parent:
                        os.makedirs(parent, exist_ok=True)
                conn = sqlite3.connect(db_path, check_same_thread=False)
                conn.row_factory = sqlite3.Row
                conn.execute("PRAGMA journal_mode=WAL;")
                conn.execute("PRAGMA foreign_keys=ON;")
                self._sqlite_conn = conn
            except sqlite3.Error as exc:
                raise StorageError(f"Failed to initialize SQLite database: {exc}") from exc
        else:
            if not self._dsn:
                raise StorageError("PostgreSQL DSN is required when backend='postgres'")
            self._pg_pool = queue.LifoQueue(maxsize=self._pool_size)
            try:
                # Warm at least one connection immediately to fail fast on bad DSN
                conn = self._connect_fn(self._dsn)
                self._pg_pool.put(conn)
            except Exception as exc:
                raise StorageError(f"Failed to connect to PostgreSQL: {exc}") from exc

        if run_migrations:
            self.run_migrations()

    @contextmanager
    def connection(self) -> Iterator[Any]:
        """Acquire a connection inside a transaction; commits on exit, rolls back on error."""
        if self._closed:
            raise StorageError("DatabaseAdapter is closed")

        if self.dialect == "sqlite":
            with self._lock:
                assert self._sqlite_conn is not None
                try:
                    yield self._sqlite_conn
                    self._sqlite_conn.commit()
                except Exception:
                    try:
                        self._sqlite_conn.rollback()
                    except Exception:
                        pass
                    raise
        else:
            assert self._pg_pool is not None
            assert self._dsn is not None
            conn = None
            while True:
                try:
                    cand = self._pg_pool.get_nowait()
                except queue.Empty:
                    conn = self._connect_fn(self._dsn)
                    break
                if getattr(cand, "closed", False) or getattr(cand, "broken", False):
                    try:
                        cand.close()
                    except Exception:
                        pass
                    continue
                conn = cand
                break
            healthy = False
            try:
                yield conn
                conn.commit()
                healthy = True
            except Exception:
                try:
                    conn.rollback()
                except Exception:
                    pass
                raise
            finally:
                if healthy and not getattr(conn, "closed", False):
                    try:
                        self._pg_pool.put_nowait(conn)
                    except queue.Full:
                        try:
                            conn.close()
                        except Exception:
                            pass
                else:
                    try:
                        conn.close()
                    except Exception:
                        pass

    def execute(self, sql: str, params: Sequence[Any] = ()) -> int:
        translated = _translate_placeholders(sql, self.dialect)
        with self.connection() as conn:
            cur = conn.cursor()
            cur.execute(translated, tuple(params))
            rc = getattr(cur, "rowcount", 0)
            return max(0, int(rc)) if rc is not None else 0

    def fetchone(self, sql: str, params: Sequence[Any] = ()) -> Any:
        translated = _translate_placeholders(sql, self.dialect)
        with self.connection() as conn:
            cur = conn.cursor()
            cur.execute(translated, tuple(params))
            row = cur.fetchone()
            return _wrap_row(cur, row)

    def fetchall(self, sql: str, params: Sequence[Any] = ()) -> List[Any]:
        translated = _translate_placeholders(sql, self.dialect)
        with self.connection() as conn:
            cur = conn.cursor()
            cur.execute(translated, tuple(params))
            rows = cur.fetchall()
            return [_wrap_row(cur, r) for r in rows]

    def ping(self) -> bool:
        try:
            row = self.fetchone("SELECT 1 AS ok")
            return row is not None and int(row[0]) == 1
        except Exception:
            return False

    def _column_exists(self, conn: Any, table: str, column: str) -> bool:
        cur = conn.cursor()
        if self.dialect == "sqlite":
            rows = cur.execute(f"PRAGMA table_info({table})").fetchall()
            return any(r[1] == column for r in rows)
        cur.execute(
            _translate_placeholders(
                "SELECT column_name FROM information_schema.columns "
                "WHERE table_schema = current_schema() AND table_name = ? AND column_name = ?",
                self.dialect,
            ),
            (table, column),
        )
        return cur.fetchone() is not None

    def _safe_add_column(self, conn: Any, table: str, column: str, col_def: str) -> None:
        if not self._column_exists(conn, table, column):
            cur = conn.cursor()
            cur.execute(f"ALTER TABLE {table} ADD COLUMN {column} {col_def};")

    def run_migrations(self) -> None:
        """Apply ordered, idempotent SaaS & observability migrations for SQLite and PostgreSQL."""
        now_iso = datetime.now(timezone.utc).isoformat()
        with self.connection() as conn:
            cur = conn.cursor()
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version    INTEGER PRIMARY KEY,
                    name       TEXT NOT NULL,
                    applied_at TEXT NOT NULL
                );
                """
            )
            if self.dialect == "postgres":
                try:
                    cur.execute("SAVEPOINT sp_mig_lock")
                    cur.execute("SELECT pg_advisory_xact_lock(84291042)")
                    cur.execute("RELEASE SAVEPOINT sp_mig_lock")
                except Exception:
                    try:
                        cur.execute("ROLLBACK TO SAVEPOINT sp_mig_lock")
                    except Exception:
                        pass
            cur.execute("SELECT version FROM schema_migrations")
            applied = {int(r[0]) for r in cur.fetchall()}

            # Migration 100: Multi-tenant Organizations, Users, Projects, API Keys, Audit Logs
            if 100 not in applied:
                for stmt in _PLATFORM_MIGRATION_STMTS:
                    cur.execute(_translate_placeholders(stmt, self.dialect))

                # Upgrade pre-existing projects / api_keys tables if created by legacy PlatformStore
                self._safe_add_column(conn, "projects", "tenant_id", "TEXT DEFAULT 'org_default'")
                self._safe_add_column(conn, "projects", "environment", "TEXT DEFAULT 'production'")
                self._safe_add_column(conn, "api_keys", "tenant_id", "TEXT DEFAULT 'org_default'")
                self._safe_add_column(conn, "api_keys", "expires_at", "TEXT")
                self._safe_add_column(conn, "api_keys", "rotated_from_key_id", "TEXT")
                self._safe_add_column(conn, "api_keys", "revoked_at", "TEXT")

                # Ensure default organization exists for legacy project rows
                cur.execute(
                    _translate_placeholders(
                        """
                        INSERT INTO organizations (org_id, name, slug, created_at, metadata)
                        VALUES (?, ?, ?, ?, ?)
                        ON CONFLICT (org_id) DO NOTHING
                        """,
                        self.dialect,
                    ),
                    ("org_default", "Default Organization", "default", now_iso, "{}"),
                )
                cur.execute(
                    _translate_placeholders(
                        "UPDATE projects SET tenant_id = 'org_default' WHERE tenant_id IS NULL OR tenant_id = ''",
                        self.dialect,
                    )
                )
                cur.execute(
                    _translate_placeholders(
                        "UPDATE api_keys SET tenant_id = 'org_default' WHERE tenant_id IS NULL OR tenant_id = ''",
                        self.dialect,
                    )
                )
                for idx_stmt in _PLATFORM_INDEX_STMTS:
                    cur.execute(idx_stmt)
                cur.execute(
                    _translate_placeholders(
                        "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?) ON CONFLICT (version) DO NOTHING",
                        self.dialect,
                    ),
                    (100, "multitenant_orgs_users_keys_audit", now_iso),
                )

            # Migration 101: Unified Events, Detections, Optimization Records
            if 101 not in applied:
                stmts = (
                    _UNIFIED_EVENTS_PG_STMTS
                    if self.dialect == "postgres"
                    else _UNIFIED_EVENTS_SQLITE_STMTS
                )
                for stmt in stmts:
                    cur.execute(stmt)
                for idx_stmt in _UNIFIED_INDEX_STMTS:
                    cur.execute(idx_stmt)
                cur.execute(
                    _translate_placeholders(
                        "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?) ON CONFLICT (version) DO NOTHING",
                        self.dialect,
                    ),
                    (101, "unified_events_detections_optimizations", now_iso),
                )

            # Migration 102: Usage Ledger & SDK Event Counters
            if 102 not in applied:
                for stmt in _USAGE_LEDGER_STMTS:
                    cur.execute(stmt)
                cur.execute(
                    _translate_placeholders(
                        "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?) ON CONFLICT (version) DO NOTHING",
                        self.dialect,
                    ),
                    (102, "usage_ledger_tables", now_iso),
                )

    def get_applied_versions(self) -> List[int]:
        rows = self.fetchall("SELECT version FROM schema_migrations ORDER BY version ASC")
        return [int(r[0]) for r in rows]

    def close(self) -> None:
        self._closed = True
        with self._lock:
            if self._sqlite_conn is not None:
                try:
                    self._sqlite_conn.close()
                except Exception:
                    pass
                self._sqlite_conn = None
            if self._pg_pool is not None:
                while True:
                    try:
                        conn = self._pg_pool.get_nowait()
                        try:
                            conn.close()
                        except Exception:
                            pass
                    except queue.Empty:
                        break


_PLATFORM_MIGRATION_STMTS: List[str] = [
    """
    CREATE TABLE IF NOT EXISTS organizations (
        org_id     TEXT PRIMARY KEY,
        name       TEXT NOT NULL,
        slug       TEXT NOT NULL UNIQUE,
        created_at TEXT NOT NULL,
        metadata   TEXT DEFAULT '{}'
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS users (
        user_id    TEXT PRIMARY KEY,
        org_id     TEXT NOT NULL REFERENCES organizations(org_id) ON DELETE CASCADE,
        email      TEXT NOT NULL UNIQUE,
        name       TEXT NOT NULL DEFAULT '',
        role       TEXT NOT NULL DEFAULT 'member',
        created_at TEXT NOT NULL
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS projects (
        project_id              TEXT PRIMARY KEY,
        tenant_id               TEXT NOT NULL DEFAULT 'org_default',
        name                    TEXT NOT NULL,
        slug                    TEXT NOT NULL,
        owner_id                TEXT,
        environment             TEXT NOT NULL DEFAULT 'production',
        retention_days          INTEGER,
        capture_content_allowed INTEGER NOT NULL DEFAULT 0,
        created_at              TEXT NOT NULL,
        metadata                TEXT DEFAULT '{}'
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS api_keys (
        key_id              TEXT PRIMARY KEY,
        tenant_id           TEXT NOT NULL DEFAULT 'org_default',
        project_id          TEXT NOT NULL REFERENCES projects(project_id) ON DELETE CASCADE,
        name                TEXT NOT NULL,
        key_prefix          TEXT NOT NULL,
        key_hash            TEXT NOT NULL UNIQUE,
        scopes              TEXT NOT NULL,
        revoked             INTEGER NOT NULL DEFAULT 0,
        expires_at          TEXT,
        rotated_from_key_id TEXT,
        revoked_at          TEXT,
        created_at          TEXT NOT NULL,
        last_used_at        TEXT
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS audit_logs (
        audit_id      TEXT PRIMARY KEY,
        tenant_id     TEXT NOT NULL,
        project_id    TEXT,
        actor_key_id  TEXT,
        action        TEXT NOT NULL,
        resource_type TEXT NOT NULL,
        resource_id   TEXT,
        request_id    TEXT,
        details_json  TEXT NOT NULL DEFAULT '{}',
        created_at    TEXT NOT NULL
    );
    """,
]

_PLATFORM_INDEX_STMTS: List[str] = [
    "CREATE INDEX IF NOT EXISTS idx_users_org ON users(org_id);",
    "CREATE INDEX IF NOT EXISTS idx_projects_tenant ON projects(tenant_id);",
    "CREATE INDEX IF NOT EXISTS idx_api_keys_project ON api_keys(project_id);",
    "CREATE INDEX IF NOT EXISTS idx_api_keys_tenant ON api_keys(tenant_id);",
    "CREATE INDEX IF NOT EXISTS idx_api_keys_hash ON api_keys(key_hash);",
    "CREATE INDEX IF NOT EXISTS idx_audit_tenant_created ON audit_logs(tenant_id, created_at DESC);",
]

_UNIFIED_EVENTS_SQLITE_STMTS: List[str] = [
    """
    CREATE TABLE IF NOT EXISTS unified_events (
        id                     TEXT PRIMARY KEY,
        event_id               TEXT NOT NULL,
        schema_version         TEXT NOT NULL DEFAULT '1.0',
        tenant_id              TEXT NOT NULL,
        project_id             TEXT NOT NULL,
        trace_id               TEXT,
        request_id             TEXT,
        provider               TEXT NOT NULL,
        model                  TEXT NOT NULL,
        integration_source     TEXT NOT NULL DEFAULT 'sdk',
        timestamp              TEXT NOT NULL,
        endpoint               TEXT,
        http_method            TEXT,
        request_status         TEXT NOT NULL DEFAULT 'success',
        latency_ms             REAL,
        input_tokens           INTEGER,
        output_tokens          INTEGER,
        total_tokens           INTEGER,
        input_cost             REAL,
        output_cost            REAL,
        total_cost             REAL,
        currency               TEXT NOT NULL DEFAULT 'USD',
        prompt_hash            TEXT,
        normalized_prompt_hash TEXT,
        prompt_metadata_json   TEXT NOT NULL DEFAULT '{}',
        response_status        INTEGER,
        error_type             TEXT,
        finish_reason          TEXT,
        environment            TEXT,
        tags_json              TEXT NOT NULL DEFAULT '[]',
        metadata_json          TEXT NOT NULL DEFAULT '{}',
        content_captured       INTEGER NOT NULL DEFAULT 0,
        prompt_json            TEXT,
        response_text          TEXT,
        created_at             TEXT NOT NULL,
        UNIQUE (tenant_id, project_id, event_id)
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS detections (
        detection_id           TEXT PRIMARY KEY,
        tenant_id              TEXT NOT NULL,
        project_id             TEXT NOT NULL,
        detection_type         TEXT NOT NULL,
        fingerprint_hash       TEXT NOT NULL,
        severity               TEXT NOT NULL DEFAULT 'low',
        title                  TEXT NOT NULL,
        description            TEXT NOT NULL,
        occurrence_count       INTEGER NOT NULL DEFAULT 1,
        repeated_tokens        INTEGER,
        estimated_cost_impact  REAL,
        similarity_score       REAL,
        affected_event_ids_json TEXT NOT NULL DEFAULT '[]',
        evidence_json          TEXT NOT NULL DEFAULT '{}',
        status                 TEXT NOT NULL DEFAULT 'open',
        created_at             TEXT NOT NULL,
        updated_at             TEXT NOT NULL,
        UNIQUE (tenant_id, project_id, detection_type, fingerprint_hash)
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS optimization_records (
        optimization_id     TEXT PRIMARY KEY,
        tenant_id           TEXT NOT NULL,
        project_id          TEXT NOT NULL,
        title               TEXT NOT NULL,
        category            TEXT NOT NULL,
        baseline_start      TEXT,
        baseline_end        TEXT,
        optimized_start     TEXT,
        optimized_end       TEXT,
        baseline_requests   INTEGER NOT NULL DEFAULT 0,
        optimized_requests  INTEGER NOT NULL DEFAULT 0,
        tokens_saved        INTEGER,
        cost_saved_usd      REAL,
        latency_delta_ms    REAL,
        verified            INTEGER NOT NULL DEFAULT 0,
        status              TEXT NOT NULL DEFAULT 'proposed',
        notes               TEXT,
        created_at          TEXT NOT NULL
    );
    """,
]

_UNIFIED_EVENTS_PG_STMTS: List[str] = [
    """
    CREATE TABLE IF NOT EXISTS unified_events (
        id                     TEXT PRIMARY KEY,
        event_id               TEXT NOT NULL,
        schema_version         TEXT NOT NULL DEFAULT '1.0',
        tenant_id              TEXT NOT NULL,
        project_id             TEXT NOT NULL,
        trace_id               TEXT,
        request_id             TEXT,
        provider               TEXT NOT NULL,
        model                  TEXT NOT NULL,
        integration_source     TEXT NOT NULL DEFAULT 'sdk',
        timestamp              TEXT NOT NULL,
        endpoint               TEXT,
        http_method            TEXT,
        request_status         TEXT NOT NULL DEFAULT 'success',
        latency_ms             DOUBLE PRECISION,
        input_tokens           INTEGER,
        output_tokens          INTEGER,
        total_tokens           INTEGER,
        input_cost             DOUBLE PRECISION,
        output_cost            DOUBLE PRECISION,
        total_cost             DOUBLE PRECISION,
        currency               TEXT NOT NULL DEFAULT 'USD',
        prompt_hash            TEXT,
        normalized_prompt_hash TEXT,
        prompt_metadata_json   TEXT NOT NULL DEFAULT '{}',
        response_status        INTEGER,
        error_type             TEXT,
        finish_reason          TEXT,
        environment            TEXT,
        tags_json              TEXT NOT NULL DEFAULT '[]',
        metadata_json          TEXT NOT NULL DEFAULT '{}',
        content_captured       INTEGER NOT NULL DEFAULT 0,
        prompt_json            TEXT,
        response_text          TEXT,
        created_at             TEXT NOT NULL,
        UNIQUE (tenant_id, project_id, event_id)
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS detections (
        detection_id           TEXT PRIMARY KEY,
        tenant_id              TEXT NOT NULL,
        project_id             TEXT NOT NULL,
        detection_type         TEXT NOT NULL,
        fingerprint_hash       TEXT NOT NULL,
        severity               TEXT NOT NULL DEFAULT 'low',
        title                  TEXT NOT NULL,
        description            TEXT NOT NULL,
        occurrence_count       INTEGER NOT NULL DEFAULT 1,
        repeated_tokens        INTEGER,
        estimated_cost_impact  DOUBLE PRECISION,
        similarity_score       DOUBLE PRECISION,
        affected_event_ids_json TEXT NOT NULL DEFAULT '[]',
        evidence_json          TEXT NOT NULL DEFAULT '{}',
        status                 TEXT NOT NULL DEFAULT 'open',
        created_at             TEXT NOT NULL,
        updated_at             TEXT NOT NULL,
        UNIQUE (tenant_id, project_id, detection_type, fingerprint_hash)
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS optimization_records (
        optimization_id     TEXT PRIMARY KEY,
        tenant_id           TEXT NOT NULL,
        project_id          TEXT NOT NULL,
        title               TEXT NOT NULL,
        category            TEXT NOT NULL,
        baseline_start      TEXT,
        baseline_end        TEXT,
        optimized_start     TEXT,
        optimized_end       TEXT,
        baseline_requests   INTEGER NOT NULL DEFAULT 0,
        optimized_requests  INTEGER NOT NULL DEFAULT 0,
        tokens_saved        INTEGER,
        cost_saved_usd      DOUBLE PRECISION,
        latency_delta_ms    DOUBLE PRECISION,
        verified            INTEGER NOT NULL DEFAULT 0,
        status              TEXT NOT NULL DEFAULT 'proposed',
        notes               TEXT,
        created_at          TEXT NOT NULL
    );
    """,
]

_UNIFIED_INDEX_STMTS: List[str] = [
    "CREATE INDEX IF NOT EXISTS idx_ue_tenant_proj_ts ON unified_events(tenant_id, project_id, timestamp DESC);",
    "CREATE INDEX IF NOT EXISTS idx_ue_tenant_event ON unified_events(tenant_id, event_id);",
    "CREATE INDEX IF NOT EXISTS idx_ue_tenant_norm_hash ON unified_events(tenant_id, project_id, normalized_prompt_hash);",
    "CREATE INDEX IF NOT EXISTS idx_ue_tenant_prov_model ON unified_events(tenant_id, provider, model);",
    "CREATE INDEX IF NOT EXISTS idx_ue_trace ON unified_events(tenant_id, trace_id);",
    "CREATE INDEX IF NOT EXISTS idx_det_tenant_proj ON detections(tenant_id, project_id, detection_type);",
    "CREATE INDEX IF NOT EXISTS idx_opt_tenant_proj ON optimization_records(tenant_id, project_id);",
]

_USAGE_LEDGER_STMTS: List[str] = [
    """
    CREATE TABLE IF NOT EXISTS usage_ledger (
        entry_id                 TEXT PRIMARY KEY,
        project_id               TEXT NOT NULL,
        trace_id                 TEXT NOT NULL,
        recorded_at              TEXT NOT NULL,
        trace_started_at         TEXT NOT NULL,
        logical_requests         INTEGER NOT NULL DEFAULT 1,
        provider_attempts        INTEGER NOT NULL DEFAULT 0,
        retry_attempts           INTEGER NOT NULL DEFAULT 0,
        fallback_attempts        INTEGER NOT NULL DEFAULT 0,
        reported_input_tokens    INTEGER,
        reported_output_tokens   INTEGER,
        reported_total_tokens    INTEGER,
        usage_available          INTEGER NOT NULL DEFAULT 0,
        status                   TEXT NOT NULL,
        metadata                 TEXT DEFAULT '{}',
        UNIQUE(project_id, trace_id)
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS sdk_event_counters (
        project_id  TEXT PRIMARY KEY,
        event_count INTEGER NOT NULL DEFAULT 0,
        updated_at  TEXT NOT NULL
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_usage_ledger_proj_time ON usage_ledger(project_id, trace_started_at);",
]
