"""SQLite storage backend with relational trace persistence and safe migrations."""

from __future__ import annotations

import json
import os
import sqlite3
import threading
from collections import defaultdict
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple

from ecotrace.exceptions import StorageError, TenantConflictError
from ecotrace.storage.base import BaseStorage
from ecotrace.storage.models import (
    ProviderAttempt,
    RequestEvent,
    Span,
    TelemetryStatus,
    Trace,
    UsageSource,
)

_CREATE_REQUEST_EVENTS = """
CREATE TABLE IF NOT EXISTS request_events (
    request_id   TEXT PRIMARY KEY,
    session_id   TEXT,
    timestamp    TEXT NOT NULL,
    provider     TEXT NOT NULL,
    model        TEXT NOT NULL,
    prompt       TEXT NOT NULL,
    response     TEXT,
    input_tokens  INTEGER DEFAULT 0,
    output_tokens INTEGER DEFAULT 0,
    total_tokens  INTEGER DEFAULT 0,
    latency_ms   REAL DEFAULT 0.0,
    request_hash TEXT,
    metadata     TEXT DEFAULT '{}'
);
"""

_CREATE_MIGRATIONS = """
CREATE TABLE IF NOT EXISTS schema_migrations (
    version    INTEGER PRIMARY KEY,
    name       TEXT NOT NULL,
    applied_at TEXT NOT NULL
);
"""

_REQUEST_EVENT_EXTENSION_COLUMNS: List[Tuple[str, str]] = [
    ("trace_id", "TEXT"),
    ("span_id", "TEXT"),
    ("attempt_id", "TEXT"),
    ("project", "TEXT"),
    ("status", "TEXT DEFAULT 'success'"),
    ("error_type", "TEXT"),
    ("error_message", "TEXT"),
    ("usage_available", "INTEGER DEFAULT 0"),
    ("usage_source", "TEXT DEFAULT 'unavailable'"),
    ("reported_input_tokens", "INTEGER"),
    ("reported_output_tokens", "INTEGER"),
    ("reported_total_tokens", "INTEGER"),
    ("content_captured", "INTEGER DEFAULT 1"),
]

_CREATE_TRACES = """
CREATE TABLE IF NOT EXISTS traces (
    trace_id          TEXT PRIMARY KEY,
    session_id        TEXT,
    project           TEXT,
    name              TEXT NOT NULL,
    started_at        TEXT NOT NULL,
    ended_at          TEXT,
    duration_ms       REAL,
    status            TEXT NOT NULL,
    error_type        TEXT,
    error_message     TEXT,
    metadata          TEXT DEFAULT '{}',
    request_event_ids TEXT DEFAULT '[]'
);
"""

_CREATE_SPANS = """
CREATE TABLE IF NOT EXISTS spans (
    span_id        TEXT PRIMARY KEY,
    trace_id       TEXT NOT NULL,
    parent_span_id TEXT,
    name           TEXT NOT NULL,
    kind           TEXT NOT NULL DEFAULT 'custom',
    started_at     TEXT NOT NULL,
    ended_at       TEXT,
    duration_ms    REAL,
    status         TEXT NOT NULL,
    error_type     TEXT,
    error_message  TEXT,
    metadata       TEXT DEFAULT '{}',
    FOREIGN KEY (trace_id) REFERENCES traces(trace_id) ON DELETE CASCADE
);
"""

_CREATE_ATTEMPTS = """
CREATE TABLE IF NOT EXISTS provider_attempts (
    attempt_id               TEXT PRIMARY KEY,
    trace_id                 TEXT NOT NULL,
    span_id                  TEXT NOT NULL,
    provider                 TEXT NOT NULL,
    model                    TEXT NOT NULL,
    attempt_number           INTEGER NOT NULL DEFAULT 1,
    started_at               TEXT NOT NULL,
    ended_at                 TEXT,
    latency_ms               REAL,
    ttft_ms                  REAL,
    status                   TEXT NOT NULL,
    error_type               TEXT,
    error_message            TEXT,
    is_retry                 INTEGER NOT NULL DEFAULT 0,
    is_fallback              INTEGER NOT NULL DEFAULT 0,
    is_streaming             INTEGER NOT NULL DEFAULT 0,
    reported_input_tokens    INTEGER,
    reported_output_tokens   INTEGER,
    reported_total_tokens    INTEGER,
    usage_available          INTEGER NOT NULL DEFAULT 0,
    usage_source             TEXT NOT NULL DEFAULT 'unavailable',
    estimated_input_tokens   INTEGER,
    estimated_output_tokens  INTEGER,
    estimated_total_tokens   INTEGER,
    estimated_cost_usd       REAL,
    request_hash             TEXT,
    prompt                   TEXT,
    response                 TEXT,
    content_captured         INTEGER NOT NULL DEFAULT 0,
    metadata                 TEXT DEFAULT '{}',
    FOREIGN KEY (trace_id) REFERENCES traces(trace_id) ON DELETE CASCADE,
    FOREIGN KEY (span_id) REFERENCES spans(span_id) ON DELETE CASCADE
);
"""

_INDEX_STATEMENTS = [
    "CREATE INDEX IF NOT EXISTS idx_session_id ON request_events(session_id);",
    "CREATE INDEX IF NOT EXISTS idx_provider ON request_events(provider);",
    "CREATE INDEX IF NOT EXISTS idx_request_events_timestamp ON request_events(timestamp);",
    "CREATE INDEX IF NOT EXISTS idx_request_events_model ON request_events(model);",
    "CREATE INDEX IF NOT EXISTS idx_request_events_hash ON request_events(request_hash);",
    "CREATE INDEX IF NOT EXISTS idx_request_events_trace_id ON request_events(trace_id);",
    "CREATE INDEX IF NOT EXISTS idx_request_events_project ON request_events(project);",
    "CREATE INDEX IF NOT EXISTS idx_request_events_project_ts ON request_events(project, timestamp DESC);",
    "CREATE INDEX IF NOT EXISTS idx_request_events_provider_ts ON request_events(provider, timestamp DESC);",
    "CREATE INDEX IF NOT EXISTS idx_request_events_status ON request_events(status);",
    "CREATE INDEX IF NOT EXISTS idx_traces_session_started ON traces(session_id, started_at);",
    "CREATE INDEX IF NOT EXISTS idx_traces_project_started ON traces(project, started_at);",
    "CREATE INDEX IF NOT EXISTS idx_traces_status ON traces(status);",
    "CREATE INDEX IF NOT EXISTS idx_spans_trace_started ON spans(trace_id, started_at);",
    "CREATE INDEX IF NOT EXISTS idx_attempts_trace_num ON provider_attempts(trace_id, attempt_number);",
    "CREATE INDEX IF NOT EXISTS idx_attempts_span_num ON provider_attempts(span_id, attempt_number);",
    "CREATE INDEX IF NOT EXISTS idx_attempts_provider_status ON provider_attempts(provider, status);",
]


def _parse_dt(value: Optional[str], fallback_now: bool = False) -> Optional[datetime]:
    if not value:
        return datetime.now(timezone.utc) if fallback_now else None
    dt = datetime.fromisoformat(value)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def _parse_json(value: Any, default: Any) -> Any:
    if value is None:
        return default
    if not isinstance(value, str):
        return value
    try:
        return json.loads(value)
    except (json.JSONDecodeError, TypeError):
        return default


class SQLiteStorage(BaseStorage):
    """Thread-safe SQLite-backed persistent storage for events, traces, spans, and attempts."""

    def __init__(
        self,
        db_path: str = "ecotrace.db",
        *,
        db: Optional[Any] = None,
    ) -> None:
        if not isinstance(db_path, str) or not db_path.strip():
            raise StorageError("SQLite db_path must be a non-empty path or ':memory:'.")
        db_path = db_path.strip()
        self._db_path = db_path
        self._db: Optional[Any] = None
        self._owns_conn = True
        if (
            db is not None
            and getattr(db, "dialect", None) == "sqlite"
            and getattr(db, "_sqlite_conn", None) is not None
        ):
            self._db = db
            self._conn = db._sqlite_conn
            self._lock = db._lock
            self._owns_conn = False
            try:
                self._run_migrations()
            except sqlite3.Error as exc:
                raise StorageError(f"Failed to initialize SQLite storage: {exc}") from exc
            return

        self._lock = threading.RLock()
        try:
            if db_path != ":memory:" and not db_path.startswith("file:"):
                parent_dir = os.path.dirname(os.path.abspath(db_path))
                if parent_dir:
                    os.makedirs(parent_dir, exist_ok=True)
            self._conn = sqlite3.connect(db_path, check_same_thread=False)
            self._conn.row_factory = sqlite3.Row
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA foreign_keys=ON;")
            self._run_migrations()
        except sqlite3.Error as exc:
            raise StorageError(f"Failed to initialize SQLite storage: {exc}") from exc

    @contextmanager
    def _transaction(self, external_conn: Optional[Any] = None) -> Iterator[Any]:
        """Run on caller's connection (no commit/rollback) or manage our own SQLite transaction."""
        if external_conn is not None:
            yield external_conn
            return
        if self._db is not None:
            with self._db.connection() as conn:
                yield conn
            return
        with self._lock:
            try:
                yield self._conn
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise

    def _run_migrations(self) -> None:
        """Apply ordered, idempotent schema migrations safely on new or existing DBs."""
        with self._lock:
            self._conn.execute(_CREATE_REQUEST_EVENTS)
            self._conn.execute(_CREATE_MIGRATIONS)

            applied = {
                row["version"]
                for row in self._conn.execute("SELECT version FROM schema_migrations").fetchall()
            }

            if 1 not in applied:
                existing_cols = {
                    row["name"]
                    for row in self._conn.execute("PRAGMA table_info(request_events)").fetchall()
                }
                for col_name, col_def in _REQUEST_EVENT_EXTENSION_COLUMNS:
                    if col_name not in existing_cols:
                        self._conn.execute(
                            f"ALTER TABLE request_events ADD COLUMN {col_name} {col_def};"
                        )
                self._conn.execute(
                    "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)",
                    (1, "extend_request_events_for_traces", datetime.now(timezone.utc).isoformat()),
                )

            if 2 not in applied:
                self._conn.execute(_CREATE_TRACES)
                self._conn.execute(_CREATE_SPANS)
                self._conn.execute(_CREATE_ATTEMPTS)
                for stmt in _INDEX_STATEMENTS:
                    self._conn.execute(stmt)
                self._conn.execute(
                    "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)",
                    (2, "create_traces_spans_attempts", datetime.now(timezone.utc).isoformat()),
                )
            else:
                for stmt in _INDEX_STATEMENTS:
                    self._conn.execute(stmt)

            self._conn.commit()

    def get_schema_version(self) -> int:
        """Return the highest applied schema migration version."""
        with self._lock:
            row = self._conn.execute("SELECT MAX(version) FROM schema_migrations").fetchone()
            return int(row[0]) if row and row[0] is not None else 0

    # --- Legacy RequestEvent CRUD ---

    def save_event(self, event: RequestEvent) -> None:
        """Insert or replace an event in the database."""
        with self._lock:
            try:
                self._conn.execute(
                    """
                    INSERT OR REPLACE INTO request_events
                        (request_id, session_id, timestamp, provider, model,
                         prompt, response, input_tokens, output_tokens,
                         total_tokens, latency_ms, request_hash, metadata,
                         trace_id, span_id, attempt_id, project, status,
                         error_type, error_message, usage_available, usage_source,
                         reported_input_tokens, reported_output_tokens,
                         reported_total_tokens, content_captured)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        event.request_id,
                        event.session_id,
                        event.timestamp.isoformat() if event.timestamp else datetime.now(timezone.utc).isoformat(),
                        event.provider,
                        event.model,
                        json.dumps(event.prompt, default=str),
                        event.response,
                        event.input_tokens,
                        event.output_tokens,
                        event.total_tokens,
                        event.latency_ms,
                        event.request_hash,
                        json.dumps(event.metadata, default=str),
                        event.trace_id,
                        event.span_id,
                        event.attempt_id,
                        event.project,
                        event.status,
                        event.error_type,
                        event.error_message,
                        1 if event.usage_available else 0,
                        event.usage_source,
                        event.reported_input_tokens,
                        event.reported_output_tokens,
                        event.reported_total_tokens,
                        1 if event.content_captured else 0,
                    ),
                )
                self._conn.commit()
            except sqlite3.Error as exc:
                raise StorageError(f"Failed to save event: {exc}") from exc

    def _row_to_event(self, row: sqlite3.Row) -> RequestEvent:
        """Convert a database row to a RequestEvent."""
        prompt_raw = row["prompt"]
        try:
            prompt = json.loads(prompt_raw)
        except (json.JSONDecodeError, TypeError):
            prompt = prompt_raw

        metadata = _parse_json(row["metadata"], {})
        if not isinstance(metadata, dict):
            metadata = {}

        timestamp = _parse_dt(row["timestamp"], fallback_now=True)
        keys = set(row.keys())

        return RequestEvent(
            request_id=row["request_id"],
            session_id=row["session_id"],
            timestamp=timestamp or datetime.now(timezone.utc),
            provider=row["provider"],
            model=row["model"],
            prompt=prompt,
            response=row["response"],
            input_tokens=row["input_tokens"],
            output_tokens=row["output_tokens"],
            total_tokens=row["total_tokens"],
            latency_ms=row["latency_ms"],
            request_hash=row["request_hash"],
            metadata=metadata,
            trace_id=row["trace_id"] if "trace_id" in keys else None,
            span_id=row["span_id"] if "span_id" in keys else None,
            attempt_id=row["attempt_id"] if "attempt_id" in keys else None,
            project=row["project"] if "project" in keys else None,
            status=(row["status"] or TelemetryStatus.SUCCESS.value) if "status" in keys else TelemetryStatus.SUCCESS.value,
            error_type=row["error_type"] if "error_type" in keys else None,
            error_message=row["error_message"] if "error_message" in keys else None,
            usage_available=bool(row["usage_available"]) if "usage_available" in keys else False,
            usage_source=(row["usage_source"] or UsageSource.UNAVAILABLE.value) if "usage_source" in keys else UsageSource.UNAVAILABLE.value,
            reported_input_tokens=row["reported_input_tokens"] if "reported_input_tokens" in keys else None,
            reported_output_tokens=row["reported_output_tokens"] if "reported_output_tokens" in keys else None,
            reported_total_tokens=row["reported_total_tokens"] if "reported_total_tokens" in keys else None,
            content_captured=bool(row["content_captured"]) if "content_captured" in keys else True,
        )

    def get_event(self, request_id: str) -> Optional[RequestEvent]:
        """Retrieve an event by request ID."""
        with self._lock:
            try:
                row = self._conn.execute(
                    "SELECT * FROM request_events WHERE request_id = ?",
                    (request_id,),
                ).fetchone()
                if row is None:
                    return None
                return self._row_to_event(row)
            except sqlite3.Error as exc:
                raise StorageError(f"Failed to get event: {exc}") from exc

    def get_events(
        self,
        session_id: Optional[str] = None,
        provider: Optional[str] = None,
        model: Optional[str] = None,
        limit: int = 100,
        offset: int = 0,
        project: Optional[str] = None,
    ) -> List[RequestEvent]:
        """Query events with optional filters."""
        clauses = []
        params: list = []
        if session_id is not None:
            clauses.append("session_id = ?")
            params.append(session_id)
        if project is not None:
            clauses.append("project = ?")
            params.append(project)
        if provider is not None:
            clauses.append("provider = ?")
            params.append(provider)
        if model is not None:
            clauses.append("model = ?")
            params.append(model)

        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        query = f"SELECT * FROM request_events {where} ORDER BY timestamp DESC, request_id DESC LIMIT ? OFFSET ?"
        params.extend([limit, offset])

        with self._lock:
            try:
                rows = self._conn.execute(query, params).fetchall()
                return [self._row_to_event(r) for r in rows]
            except sqlite3.Error as exc:
                raise StorageError(f"Failed to query events: {exc}") from exc

    def count_events(
        self,
        session_id: Optional[str] = None,
        provider: Optional[str] = None,
        model: Optional[str] = None,
        project: Optional[str] = None,
    ) -> int:
        """Count events matching filters."""
        clauses = []
        params: list = []
        if session_id is not None:
            clauses.append("session_id = ?")
            params.append(session_id)
        if project is not None:
            clauses.append("project = ?")
            params.append(project)
        if provider is not None:
            clauses.append("provider = ?")
            params.append(provider)
        if model is not None:
            clauses.append("model = ?")
            params.append(model)

        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        query = f"SELECT COUNT(*) FROM request_events {where}"

        with self._lock:
            try:
                row = self._conn.execute(query, params).fetchone()
                return row[0] if row else 0
            except sqlite3.Error as exc:
                raise StorageError(f"Failed to count events: {exc}") from exc

    # --- Trace / Span / ProviderAttempt CRUD ---

    def _verify_trace_write_ownership(self, trace: Trace, *, conn: Optional[Any] = None) -> None:
        c = conn or self._conn
        target_proj = trace.project or "default"
        row = c.execute(
            "SELECT project FROM traces WHERE trace_id = ?",
            (trace.trace_id,),
        ).fetchone()
        if row is not None and (row["project"] or "default") != target_proj:
            raise TenantConflictError(
                f"Trace {trace.trace_id!r} belongs to another project"
            )
        for span in trace.spans:
            s_row = c.execute(
                """
                SELECT s.trace_id, t.project
                FROM spans s
                LEFT JOIN traces t ON t.trace_id = s.trace_id
                WHERE s.span_id = ?
                """,
                (span.span_id,),
            ).fetchone()
            if s_row is not None:
                owner_proj = s_row["project"] or "default"
                if owner_proj != target_proj or s_row["trace_id"] != trace.trace_id:
                    raise TenantConflictError(
                        f"Span {span.span_id!r} conflicts with another trace or project"
                    )
            for attempt in span.attempts:
                a_row = c.execute(
                    """
                    SELECT a.trace_id, t.project
                    FROM provider_attempts a
                    LEFT JOIN traces t ON t.trace_id = a.trace_id
                    WHERE a.attempt_id = ?
                    """,
                    (attempt.attempt_id,),
                ).fetchone()
                if a_row is not None:
                    owner_proj = a_row["project"] or "default"
                    if owner_proj != target_proj or a_row["trace_id"] != trace.trace_id:
                        raise TenantConflictError(
                            f"Attempt {attempt.attempt_id!r} conflicts with another trace or project"
                        )

    def _verify_span_write_ownership(self, span: Span, *, conn: Optional[Any] = None) -> None:
        c = conn or self._conn
        t_row = c.execute(
            "SELECT project FROM traces WHERE trace_id = ?",
            (span.trace_id,),
        ).fetchone()
        target_proj = (t_row["project"] or "default") if t_row is not None else None
        s_row = c.execute(
            """
            SELECT s.trace_id, t.project
            FROM spans s
            LEFT JOIN traces t ON t.trace_id = s.trace_id
            WHERE s.span_id = ?
            """,
            (span.span_id,),
        ).fetchone()
        if s_row is not None:
            existing_proj = s_row["project"] or "default"
            if s_row["trace_id"] != span.trace_id or (target_proj is not None and existing_proj != target_proj):
                raise TenantConflictError(
                    f"Span {span.span_id!r} conflicts with another trace or project"
                )
        for attempt in span.attempts:
            self._verify_attempt_write_ownership(
                attempt,
                expected_project=target_proj,
                expected_trace_id=span.trace_id,
                conn=c,
            )

    def _verify_attempt_write_ownership(
        self,
        attempt: ProviderAttempt,
        *,
        expected_project: Optional[str] = None,
        expected_trace_id: Optional[str] = None,
        conn: Optional[Any] = None,
    ) -> None:
        c = conn or self._conn
        trace_id = expected_trace_id or attempt.trace_id
        target_proj = expected_project
        if target_proj is None:
            t_row = c.execute(
                "SELECT project FROM traces WHERE trace_id = ?",
                (trace_id,),
            ).fetchone()
            target_proj = (t_row["project"] or "default") if t_row is not None else None
        a_row = c.execute(
            """
            SELECT a.trace_id, t.project
            FROM provider_attempts a
            LEFT JOIN traces t ON t.trace_id = a.trace_id
            WHERE a.attempt_id = ?
            """,
            (attempt.attempt_id,),
        ).fetchone()
        if a_row is not None:
            existing_proj = a_row["project"] or "default"
            if a_row["trace_id"] != trace_id or (target_proj is not None and existing_proj != target_proj):
                raise TenantConflictError(
                    f"Attempt {attempt.attempt_id!r} conflicts with another trace or project"
                )

    def _upsert_trace_row(self, trace: Trace, *, conn: Optional[Any] = None) -> None:
        (conn or self._conn).execute(
            """
            INSERT INTO traces
                (trace_id, session_id, project, name, started_at, ended_at,
                 duration_ms, status, error_type, error_message, metadata,
                 request_event_ids)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(trace_id) DO UPDATE SET
                session_id = excluded.session_id,
                name = excluded.name,
                started_at = excluded.started_at,
                ended_at = excluded.ended_at,
                duration_ms = excluded.duration_ms,
                status = excluded.status,
                error_type = excluded.error_type,
                error_message = excluded.error_message,
                metadata = excluded.metadata,
                request_event_ids = excluded.request_event_ids
            """,
            (
                trace.trace_id,
                trace.session_id,
                trace.project,
                trace.name,
                trace.started_at.isoformat() if trace.started_at else datetime.now(timezone.utc).isoformat(),
                trace.ended_at.isoformat() if trace.ended_at else None,
                trace.duration_ms,
                trace.status,
                trace.error_type,
                trace.error_message,
                json.dumps(trace.metadata, default=str),
                json.dumps(trace.request_event_ids, default=str),
            ),
        )

    def _upsert_span_row(self, span: Span, *, conn: Optional[Any] = None) -> None:
        (conn or self._conn).execute(
            """
            INSERT INTO spans
                (span_id, trace_id, parent_span_id, name, kind, started_at,
                 ended_at, duration_ms, status, error_type, error_message, metadata)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(span_id) DO UPDATE SET
                parent_span_id = excluded.parent_span_id,
                name = excluded.name,
                kind = excluded.kind,
                started_at = excluded.started_at,
                ended_at = excluded.ended_at,
                duration_ms = excluded.duration_ms,
                status = excluded.status,
                error_type = excluded.error_type,
                error_message = excluded.error_message,
                metadata = excluded.metadata
            """,
            (
                span.span_id,
                span.trace_id,
                span.parent_span_id,
                span.name,
                span.kind,
                span.started_at.isoformat() if span.started_at else datetime.now(timezone.utc).isoformat(),
                span.ended_at.isoformat() if span.ended_at else None,
                span.duration_ms,
                span.status,
                span.error_type,
                span.error_message,
                json.dumps(span.metadata, default=str),
            ),
        )

    def _upsert_attempt_row(self, attempt: ProviderAttempt, *, conn: Optional[Any] = None) -> None:
        prompt_serialized = (
            json.dumps(attempt.prompt, default=str)
            if attempt.prompt is not None
            else None
        )
        (conn or self._conn).execute(
            """
            INSERT INTO provider_attempts
                (attempt_id, trace_id, span_id, provider, model, attempt_number,
                 started_at, ended_at, latency_ms, ttft_ms, status, error_type,
                 error_message, is_retry, is_fallback, is_streaming,
                 reported_input_tokens, reported_output_tokens, reported_total_tokens,
                 usage_available, usage_source, estimated_input_tokens,
                 estimated_output_tokens, estimated_total_tokens, estimated_cost_usd,
                 request_hash, prompt, response, content_captured, metadata)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(attempt_id) DO UPDATE SET
                provider = excluded.provider,
                model = excluded.model,
                attempt_number = excluded.attempt_number,
                started_at = excluded.started_at,
                ended_at = excluded.ended_at,
                latency_ms = excluded.latency_ms,
                ttft_ms = excluded.ttft_ms,
                status = excluded.status,
                error_type = excluded.error_type,
                error_message = excluded.error_message,
                is_retry = excluded.is_retry,
                is_fallback = excluded.is_fallback,
                is_streaming = excluded.is_streaming,
                reported_input_tokens = excluded.reported_input_tokens,
                reported_output_tokens = excluded.reported_output_tokens,
                reported_total_tokens = excluded.reported_total_tokens,
                usage_available = excluded.usage_available,
                usage_source = excluded.usage_source,
                estimated_input_tokens = excluded.estimated_input_tokens,
                estimated_output_tokens = excluded.estimated_output_tokens,
                estimated_total_tokens = excluded.estimated_total_tokens,
                estimated_cost_usd = excluded.estimated_cost_usd,
                request_hash = excluded.request_hash,
                prompt = excluded.prompt,
                response = excluded.response,
                content_captured = excluded.content_captured,
                metadata = excluded.metadata
            """,
            (
                attempt.attempt_id,
                attempt.trace_id,
                attempt.span_id,
                attempt.provider,
                attempt.model,
                attempt.attempt_number,
                attempt.started_at.isoformat() if attempt.started_at else datetime.now(timezone.utc).isoformat(),
                attempt.ended_at.isoformat() if attempt.ended_at else None,
                attempt.latency_ms,
                attempt.ttft_ms,
                attempt.status,
                attempt.error_type,
                attempt.error_message,
                1 if attempt.is_retry else 0,
                1 if attempt.is_fallback else 0,
                1 if attempt.is_streaming else 0,
                attempt.reported_input_tokens,
                attempt.reported_output_tokens,
                attempt.reported_total_tokens,
                1 if attempt.usage_available else 0,
                attempt.usage_source,
                attempt.estimated_input_tokens,
                attempt.estimated_output_tokens,
                attempt.estimated_total_tokens,
                attempt.estimated_cost_usd,
                attempt.request_hash,
                prompt_serialized,
                attempt.response,
                1 if attempt.content_captured else 0,
                json.dumps(attempt.metadata, default=str),
            ),
        )

    def save_trace(self, trace: Trace, *, conn: Optional[Any] = None) -> None:
        """Persist a trace and all its spans and provider attempts atomically."""
        try:
            with self._transaction(conn) as tx_conn:
                self._verify_trace_write_ownership(trace, conn=tx_conn)
                self._upsert_trace_row(trace, conn=tx_conn)
                if trace.spans:
                    keep_span_ids = [s.span_id for s in trace.spans]
                    ph_sp = ", ".join(["?"] * len(keep_span_ids))
                    tx_conn.execute(
                        f"DELETE FROM spans WHERE trace_id = ? AND span_id NOT IN ({ph_sp})",
                        (trace.trace_id, *keep_span_ids),
                    )
                for span in trace.spans:
                    span.trace_id = trace.trace_id
                    self._upsert_span_row(span, conn=tx_conn)
                    if span.attempts:
                        keep_att_ids = [a.attempt_id for a in span.attempts]
                        ph_att = ", ".join(["?"] * len(keep_att_ids))
                        tx_conn.execute(
                            f"DELETE FROM provider_attempts WHERE span_id = ? AND attempt_id NOT IN ({ph_att})",
                            (span.span_id, *keep_att_ids),
                        )
                    for attempt in span.attempts:
                        attempt.trace_id = trace.trace_id
                        attempt.span_id = span.span_id
                        self._upsert_attempt_row(attempt, conn=tx_conn)
        except TenantConflictError:
            raise
        except sqlite3.Error as exc:
            raise StorageError(f"Failed to save trace: {exc}") from exc

    def save_span(self, span: Span, *, conn: Optional[Any] = None) -> None:
        """Persist a span and its attempts."""
        try:
            with self._transaction(conn) as tx_conn:
                self._verify_span_write_ownership(span, conn=tx_conn)
                self._upsert_span_row(span, conn=tx_conn)
                for attempt in span.attempts:
                    attempt.trace_id = span.trace_id
                    attempt.span_id = span.span_id
                    self._upsert_attempt_row(attempt, conn=tx_conn)
        except TenantConflictError:
            raise
        except sqlite3.Error as exc:
            raise StorageError(f"Failed to save span: {exc}") from exc

    def save_attempt(self, attempt: ProviderAttempt, *, conn: Optional[Any] = None) -> None:
        """Persist a single provider attempt."""
        try:
            with self._transaction(conn) as tx_conn:
                self._verify_attempt_write_ownership(attempt, conn=tx_conn)
                self._upsert_attempt_row(attempt, conn=tx_conn)
        except TenantConflictError:
            raise
        except sqlite3.Error as exc:
            raise StorageError(f"Failed to save attempt: {exc}") from exc

    def _row_to_attempt(self, row: sqlite3.Row) -> ProviderAttempt:
        prompt_raw = row["prompt"]
        prompt = _parse_json(prompt_raw, prompt_raw) if prompt_raw is not None else None
        metadata = _parse_json(row["metadata"], {})
        if not isinstance(metadata, dict):
            metadata = {}

        return ProviderAttempt(
            attempt_id=row["attempt_id"],
            trace_id=row["trace_id"],
            span_id=row["span_id"],
            provider=row["provider"],
            model=row["model"],
            attempt_number=row["attempt_number"],
            started_at=_parse_dt(row["started_at"], fallback_now=True) or datetime.now(timezone.utc),
            ended_at=_parse_dt(row["ended_at"]),
            latency_ms=row["latency_ms"],
            ttft_ms=row["ttft_ms"],
            status=row["status"],
            error_type=row["error_type"],
            error_message=row["error_message"],
            is_retry=bool(row["is_retry"]),
            is_fallback=bool(row["is_fallback"]),
            is_streaming=bool(row["is_streaming"]),
            reported_input_tokens=row["reported_input_tokens"],
            reported_output_tokens=row["reported_output_tokens"],
            reported_total_tokens=row["reported_total_tokens"],
            usage_available=bool(row["usage_available"]),
            usage_source=row["usage_source"],
            estimated_input_tokens=row["estimated_input_tokens"],
            estimated_output_tokens=row["estimated_output_tokens"],
            estimated_total_tokens=row["estimated_total_tokens"],
            estimated_cost_usd=row["estimated_cost_usd"],
            request_hash=row["request_hash"],
            prompt=prompt,
            response=row["response"],
            content_captured=bool(row["content_captured"]),
            metadata=metadata,
        )

    def _row_to_span(
        self, row: sqlite3.Row, attempts: Optional[List[ProviderAttempt]] = None
    ) -> Span:
        metadata = _parse_json(row["metadata"], {})
        if not isinstance(metadata, dict):
            metadata = {}
        return Span(
            span_id=row["span_id"],
            trace_id=row["trace_id"],
            parent_span_id=row["parent_span_id"],
            name=row["name"],
            kind=row["kind"],
            started_at=_parse_dt(row["started_at"], fallback_now=True) or datetime.now(timezone.utc),
            ended_at=_parse_dt(row["ended_at"]),
            duration_ms=row["duration_ms"],
            status=row["status"],
            error_type=row["error_type"],
            error_message=row["error_message"],
            metadata=metadata,
            attempts=attempts or [],
        )

    def _row_to_trace(self, row: sqlite3.Row, spans: List[Span]) -> Trace:
        metadata = _parse_json(row["metadata"], {})
        if not isinstance(metadata, dict):
            metadata = {}
        event_ids = _parse_json(row["request_event_ids"], [])
        if not isinstance(event_ids, list):
            event_ids = []
        return Trace(
            trace_id=row["trace_id"],
            session_id=row["session_id"],
            project=row["project"],
            name=row["name"],
            started_at=_parse_dt(row["started_at"], fallback_now=True) or datetime.now(timezone.utc),
            ended_at=_parse_dt(row["ended_at"]),
            duration_ms=row["duration_ms"],
            status=row["status"],
            error_type=row["error_type"],
            error_message=row["error_message"],
            metadata=metadata,
            spans=spans,
            request_event_ids=event_ids,
        )

    def get_spans(self, trace_id: str) -> List[Span]:
        """Retrieve spans (and nested attempts) for a trace."""
        with self._lock:
            try:
                span_rows = self._conn.execute(
                    "SELECT * FROM spans WHERE trace_id = ? ORDER BY started_at ASC",
                    (trace_id,),
                ).fetchall()
                attempt_rows = self._conn.execute(
                    "SELECT * FROM provider_attempts WHERE trace_id = ? ORDER BY attempt_number ASC, started_at ASC",
                    (trace_id,),
                ).fetchall()
                attempts_by_span: Dict[str, List[ProviderAttempt]] = {}
                for ar in attempt_rows:
                    att = self._row_to_attempt(ar)
                    attempts_by_span.setdefault(att.span_id, []).append(att)
                return [
                    self._row_to_span(sr, attempts_by_span.get(sr["span_id"], []))
                    for sr in span_rows
                ]
            except sqlite3.Error as exc:
                raise StorageError(f"Failed to get spans: {exc}") from exc

    def get_trace(self, trace_id: str) -> Optional[Trace]:
        """Retrieve a full trace with nested spans and attempts."""
        with self._lock:
            try:
                row = self._conn.execute(
                    "SELECT * FROM traces WHERE trace_id = ?",
                    (trace_id,),
                ).fetchone()
                if row is None:
                    return None
                spans = self.get_spans(trace_id)
                return self._row_to_trace(row, spans)
            except sqlite3.Error as exc:
                raise StorageError(f"Failed to get trace: {exc}") from exc

    def _fetch_spans_map(self, trace_ids: List[str]) -> Dict[str, List[Span]]:
        """Bulk-fetch spans and attempts for `trace_ids` in bounded chunks to avoid N+1 queries."""
        if not trace_ids:
            return {}
        spans_by_trace: Dict[str, List[Span]] = {tid: [] for tid in trace_ids}
        for idx in range(0, len(trace_ids), 400):
            chunk = trace_ids[idx : idx + 400]
            ph = ", ".join(["?"] * len(chunk))
            span_rows = self._conn.execute(
                f"SELECT * FROM spans WHERE trace_id IN ({ph}) ORDER BY started_at ASC",
                tuple(chunk),
            ).fetchall()
            attempt_rows = self._conn.execute(
                f"SELECT * FROM provider_attempts WHERE trace_id IN ({ph}) ORDER BY attempt_number ASC, started_at ASC",
                tuple(chunk),
            ).fetchall()
            attempts_by_span: Dict[str, List[ProviderAttempt]] = {}
            for ar in attempt_rows:
                att = self._row_to_attempt(ar)
                attempts_by_span.setdefault(att.span_id, []).append(att)
            for sr in span_rows:
                sp = self._row_to_span(sr, attempts_by_span.get(sr["span_id"], []))
                spans_by_trace.setdefault(sp.trace_id, []).append(sp)
        return spans_by_trace

    def get_traces(
        self,
        session_id: Optional[str] = None,
        project: Optional[str] = None,
        status: Optional[str] = None,
        limit: int = 100,
        offset: int = 0,
    ) -> List[Trace]:
        """Query traces with optional filters."""
        clauses = []
        params: list = []
        if session_id is not None:
            clauses.append("session_id = ?")
            params.append(session_id)
        if project is not None:
            clauses.append("project = ?")
            params.append(project)
        if status is not None:
            clauses.append("status = ?")
            params.append(status)

        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        query = f"SELECT * FROM traces {where} ORDER BY started_at DESC, trace_id DESC LIMIT ? OFFSET ?"
        params.extend([limit, offset])

        with self._lock:
            try:
                rows = self._conn.execute(query, params).fetchall()
                if not rows:
                    return []
                spans_map = self._fetch_spans_map([str(r["trace_id"]) for r in rows])
                return [self._row_to_trace(r, spans_map.get(str(r["trace_id"]), [])) for r in rows]
            except sqlite3.Error as exc:
                raise StorageError(f"Failed to query traces: {exc}") from exc

    def count_traces(
        self,
        session_id: Optional[str] = None,
        project: Optional[str] = None,
        status: Optional[str] = None,
    ) -> int:
        """Count traces matching optional filters."""
        clauses = []
        params: list = []
        if session_id is not None:
            clauses.append("session_id = ?")
            params.append(session_id)
        if project is not None:
            clauses.append("project = ?")
            params.append(project)
        if status is not None:
            clauses.append("status = ?")
            params.append(status)

        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        query = f"SELECT COUNT(*) FROM traces {where}"

        with self._lock:
            try:
                row = self._conn.execute(query, params).fetchone()
                return row[0] if row else 0
            except sqlite3.Error as exc:
                raise StorageError(f"Failed to count traces: {exc}") from exc

    def get_attempts(
        self,
        trace_id: Optional[str] = None,
        span_id: Optional[str] = None,
        provider: Optional[str] = None,
        limit: int = 100,
        offset: int = 0,
    ) -> List[ProviderAttempt]:
        """Query provider attempts with optional filters."""
        clauses = []
        params: list = []
        if trace_id is not None:
            clauses.append("trace_id = ?")
            params.append(trace_id)
        if span_id is not None:
            clauses.append("span_id = ?")
            params.append(span_id)
        if provider is not None:
            clauses.append("provider = ?")
            params.append(provider)

        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        query = f"SELECT * FROM provider_attempts {where} ORDER BY started_at ASC, attempt_number ASC LIMIT ? OFFSET ?"
        params.extend([limit, offset])

        with self._lock:
            try:
                rows = self._conn.execute(query, params).fetchall()
                return [self._row_to_attempt(r) for r in rows]
            except sqlite3.Error as exc:
                raise StorageError(f"Failed to query attempts: {exc}") from exc

    def clear(self) -> None:
        """Delete all stored telemetry records."""
        with self._lock:
            try:
                self._conn.execute("DELETE FROM provider_attempts")
                self._conn.execute("DELETE FROM spans")
                self._conn.execute("DELETE FROM traces")
                self._conn.execute("DELETE FROM request_events")
                self._conn.commit()
            except sqlite3.Error as exc:
                raise StorageError(f"Failed to clear storage: {exc}") from exc

    def delete_project_data(self, project: str, *, conn: Optional[Any] = None) -> int:
        """Delete all telemetry records (`traces`, `spans`, `provider_attempts`, `request_events`) for `project`."""
        try:
            with self._transaction(conn) as tx_conn:
                tx_conn.execute(
                    "DELETE FROM provider_attempts WHERE trace_id IN (SELECT trace_id FROM traces WHERE project = ?)",
                    (project,),
                )
                tx_conn.execute(
                    "DELETE FROM spans WHERE trace_id IN (SELECT trace_id FROM traces WHERE project = ?)",
                    (project,),
                )
                cur_t = tx_conn.execute("DELETE FROM traces WHERE project = ?", (project,))
                cur_e = tx_conn.execute("DELETE FROM request_events WHERE project = ?", (project,))
                return (cur_t.rowcount or 0) + (cur_e.rowcount or 0)
        except sqlite3.Error as exc:
            raise StorageError(f"Failed to delete project telemetry: {exc}") from exc

    def delete_traces_before(self, project: str, cutoff: datetime) -> int:
        """Delete traces older than `cutoff` for `project`."""
        with self._lock:
            try:
                c_iso = (
                    cutoff.replace(tzinfo=timezone.utc)
                    if cutoff.tzinfo is None
                    else cutoff.astimezone(timezone.utc)
                ).isoformat()
                cur = self._conn.execute(
                    "DELETE FROM traces WHERE project = ? AND started_at < ?",
                    (project, c_iso),
                )
                cur_e = self._conn.execute(
                    "DELETE FROM request_events WHERE project = ? AND timestamp < ?",
                    (project, c_iso),
                )
                self._conn.commit()
                return (cur.rowcount or 0) + (cur_e.rowcount or 0)
            except sqlite3.Error as exc:
                self._conn.rollback()
                raise StorageError(f"Failed to delete expired traces: {exc}") from exc

    def get_trace_aggregate_stats(self, project: Optional[str] = None) -> Dict[str, Any]:
        """Compute fast SQL-level trace summary counts without hydrating full spans/attempts."""
        clauses: List[str] = []
        params: List[Any] = []
        if project is not None:
            clauses.append("project = ?")
            params.append(project)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock:
            try:
                t_row = self._conn.execute(
                    f"""
                    SELECT
                        COUNT(*) AS total_traces,
                        COALESCE(SUM(CASE WHEN status = 'success' THEN 1 ELSE 0 END), 0) AS successful_traces,
                        COALESCE(SUM(CASE WHEN status = 'error' THEN 1 ELSE 0 END), 0) AS failed_traces,
                        AVG(duration_ms) AS avg_duration_ms
                    FROM traces {where}
                    """,
                    params,
                ).fetchone()
                att_sql = (
                    "SELECT COUNT(*) AS total_attempts, "
                    "COALESCE(SUM(pa.usage_available), 0) AS attempts_with_usage, "
                    "SUM(pa.reported_total_tokens) AS reported_total_tokens "
                    "FROM provider_attempts pa"
                )
                att_params: List[Any] = []
                if project is not None:
                    att_sql += " JOIN traces t ON t.trace_id = pa.trace_id WHERE t.project = ?"
                    att_params.append(project)
                a_row = self._conn.execute(att_sql, att_params).fetchone()
                has_usage = bool(a_row and (a_row["attempts_with_usage"] or 0) > 0)
                return {
                    "total_traces": int(t_row["total_traces"]) if t_row else 0,
                    "successful_traces": int(t_row["successful_traces"]) if t_row else 0,
                    "failed_traces": int(t_row["failed_traces"]) if t_row else 0,
                    "avg_duration_ms": (
                        round(float(t_row["avg_duration_ms"]), 2)
                        if t_row and t_row["avg_duration_ms"] is not None
                        else None
                    ),
                    "total_attempts": int(a_row["total_attempts"]) if a_row else 0,
                    "attempts_with_usage": int(a_row["attempts_with_usage"]) if a_row else 0,
                    "reported_total_tokens": (
                        int(a_row["reported_total_tokens"])
                        if has_usage and a_row["reported_total_tokens"] is not None
                        else None
                    ),
                }
            except sqlite3.Error as exc:
                raise StorageError(f"Failed to aggregate trace stats: {exc}") from exc

    def get_distinct_projects(self) -> List[str]:
        """Return sorted list of distinct non-empty project identifiers."""
        with self._lock:
            try:
                rows = self._conn.execute(
                    """
                    SELECT DISTINCT project FROM request_events
                    WHERE project IS NOT NULL AND TRIM(project) != ''
                    UNION
                    SELECT DISTINCT project FROM traces
                    WHERE project IS NOT NULL AND TRIM(project) != ''
                    ORDER BY project ASC
                    """
                ).fetchall()
                return [str(r[0]) for r in rows if r[0]]
            except sqlite3.Error as exc:
                raise StorageError(f"Failed to list projects: {exc}") from exc

    def get_request_filter_options(self, project: Optional[str] = None) -> Dict[str, List[str]]:
        """Return distinct sorted provider and model values across request_events."""
        clauses: List[str] = []
        params: List[Any] = []
        if project is not None:
            clauses.append("project = ?")
            params.append(project)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock:
            try:
                prov_rows = self._conn.execute(
                    f"SELECT DISTINCT provider FROM request_events {where} ORDER BY provider ASC",
                    params,
                ).fetchall()
                model_rows = self._conn.execute(
                    f"SELECT DISTINCT model FROM request_events {where} ORDER BY model ASC",
                    params,
                ).fetchall()
                return {
                    "providers": sorted({str(r[0]) for r in prov_rows if r[0]}),
                    "models": sorted({str(r[0]) for r in model_rows if r[0]}),
                }
            except sqlite3.Error as exc:
                raise StorageError(f"Failed to load request filter options: {exc}") from exc

    def get_request_hash_occurrences(
        self,
        request_hashes: Sequence[Optional[str]],
        project: Optional[str] = None,
    ) -> Dict[str, Dict[str, Any]]:
        """Compute chronological duplicate occurrence metadata for `request_hashes` via indexed SQL."""
        non_empty = sorted({str(h) for h in request_hashes if h})
        groups: Dict[str, List[Tuple[str, Optional[str]]]] = defaultdict(list)

        if not non_empty:
            return {}

        with self._lock:
            try:
                placeholders = ", ".join("?" for _ in non_empty)
                clauses = [f"request_hash IN ({placeholders})"]
                params: List[Any] = list(non_empty)
                if project is not None:
                    clauses.append("project = ?")
                    params.append(project)
                where = " AND ".join(clauses)
                rows = self._conn.execute(
                    f"SELECT request_id, request_hash, timestamp FROM request_events "
                    f"WHERE {where} ORDER BY timestamp ASC, request_id ASC",
                    params,
                ).fetchall()
                for r in rows:
                    groups[str(r["request_hash"])].append(
                        (str(r["request_id"]), r["timestamp"])
                    )
            except sqlite3.Error as exc:
                raise StorageError(f"Failed to compute request duplicate occurrences: {exc}") from exc

        info: Dict[str, Dict[str, Any]] = {}
        for group in groups.values():
            first_ts = group[0][1] if group else None
            last_ts = group[-1][1] if group else None
            tot = len(group)
            for idx, (req_id, _) in enumerate(group):
                info[req_id] = {
                    "is_duplicate": idx > 0,
                    "occurrence_number": idx + 1,
                    "total_occurrences": tot,
                    "first_seen": first_ts,
                    "last_seen": last_ts,
                }
        return info

    def get_live_signature(self, project: Optional[str] = None) -> Dict[str, Any]:
        """Return lightweight counts and latest timestamps for polling change detection."""
        with self._lock:
            try:
                if project is not None:
                    ev_row = self._conn.execute(
                        "SELECT COUNT(*) AS cnt, MAX(timestamp) AS latest FROM request_events WHERE project = ?",
                        (project,),
                    ).fetchone()
                    tr_row = self._conn.execute(
                        "SELECT COUNT(*) AS cnt, MAX(started_at) AS latest FROM traces WHERE project = ?",
                        (project,),
                    ).fetchone()
                else:
                    ev_row = self._conn.execute(
                        "SELECT COUNT(*) AS cnt, MAX(timestamp) AS latest FROM request_events"
                    ).fetchone()
                    tr_row = self._conn.execute(
                        "SELECT COUNT(*) AS cnt, MAX(started_at) AS latest FROM traces"
                    ).fetchone()
                ev_cnt = int(ev_row["cnt"]) if ev_row else 0
                tr_cnt = int(tr_row["cnt"]) if tr_row else 0
                ev_latest = str(ev_row["latest"]) if ev_row and ev_row["latest"] else ""
                tr_latest = str(tr_row["latest"]) if tr_row and tr_row["latest"] else ""
                return {
                    "event_count": ev_cnt,
                    "trace_count": tr_cnt,
                    "latest_event_at": ev_latest or None,
                    "latest_trace_at": tr_latest or None,
                    "signature": f"{ev_cnt}:{ev_latest}|{tr_cnt}:{tr_latest}",
                }
            except sqlite3.Error as exc:
                raise StorageError(f"Failed to compute live signature: {exc}") from exc

    def close(self) -> None:
        """Close the owned database connection."""
        with self._lock:
            if self._owns_conn and self._conn is not None:
                self._conn.close()
