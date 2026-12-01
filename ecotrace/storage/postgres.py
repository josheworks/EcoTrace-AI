"""PostgreSQL SaaS-ready storage adapter and schema DDL (Milestone M7).

Uses a pluggable DBAPI connection factory (e.g. `psycopg.connect(dsn)` or
`psycopg2.connect(dsn)`) so the core SDK has zero mandatory Postgres dependencies.
"""

from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional

from ecotrace.exceptions import StorageError
from ecotrace.storage.base import BaseStorage
from ecotrace.storage.models import ProviderAttempt, RequestEvent, Span, Trace

POSTGRES_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS traces (
    trace_id          TEXT PRIMARY KEY,
    session_id        TEXT,
    project           TEXT NOT NULL DEFAULT 'default',
    name              TEXT NOT NULL,
    started_at        TIMESTAMPTZ NOT NULL,
    ended_at          TIMESTAMPTZ,
    duration_ms       DOUBLE PRECISION,
    status            TEXT NOT NULL,
    error_type        TEXT,
    error_message     TEXT,
    metadata          JSONB NOT NULL DEFAULT '{}'::jsonb,
    request_event_ids JSONB NOT NULL DEFAULT '[]'::jsonb
);
CREATE INDEX IF NOT EXISTS idx_pg_traces_project_started ON traces(project, started_at DESC);
CREATE INDEX IF NOT EXISTS idx_pg_traces_status ON traces(status);

CREATE TABLE IF NOT EXISTS spans (
    span_id        TEXT PRIMARY KEY,
    trace_id       TEXT NOT NULL REFERENCES traces(trace_id) ON DELETE CASCADE,
    parent_span_id TEXT,
    name           TEXT NOT NULL,
    kind           TEXT NOT NULL DEFAULT 'custom',
    started_at     TIMESTAMPTZ NOT NULL,
    ended_at       TIMESTAMPTZ,
    duration_ms    DOUBLE PRECISION,
    status         TEXT NOT NULL,
    error_type     TEXT,
    error_message  TEXT,
    metadata       JSONB NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX IF NOT EXISTS idx_pg_spans_trace ON spans(trace_id, started_at);

CREATE TABLE IF NOT EXISTS provider_attempts (
    attempt_id               TEXT PRIMARY KEY,
    trace_id                 TEXT NOT NULL REFERENCES traces(trace_id) ON DELETE CASCADE,
    span_id                  TEXT NOT NULL REFERENCES spans(span_id) ON DELETE CASCADE,
    provider                 TEXT NOT NULL,
    model                    TEXT NOT NULL,
    attempt_number           INTEGER NOT NULL DEFAULT 1,
    started_at               TIMESTAMPTZ NOT NULL,
    ended_at                 TIMESTAMPTZ,
    latency_ms               DOUBLE PRECISION,
    ttft_ms                  DOUBLE PRECISION,
    status                   TEXT NOT NULL,
    error_type               TEXT,
    error_message            TEXT,
    is_retry                 BOOLEAN NOT NULL DEFAULT FALSE,
    is_fallback              BOOLEAN NOT NULL DEFAULT FALSE,
    is_streaming             BOOLEAN NOT NULL DEFAULT FALSE,
    reported_input_tokens    INTEGER,
    reported_output_tokens   INTEGER,
    reported_total_tokens    INTEGER,
    usage_available          BOOLEAN NOT NULL DEFAULT FALSE,
    usage_source             TEXT NOT NULL DEFAULT 'unavailable',
    estimated_input_tokens   INTEGER,
    estimated_output_tokens  INTEGER,
    estimated_total_tokens   INTEGER,
    estimated_cost_usd       DOUBLE PRECISION,
    request_hash             TEXT,
    prompt                   JSONB,
    response                 TEXT,
    content_captured         BOOLEAN NOT NULL DEFAULT FALSE,
    metadata                 JSONB NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX IF NOT EXISTS idx_pg_attempts_trace ON provider_attempts(trace_id, attempt_number);
CREATE INDEX IF NOT EXISTS idx_pg_attempts_provider_status ON provider_attempts(provider, status);

CREATE TABLE IF NOT EXISTS request_events (
    request_id   TEXT PRIMARY KEY,
    session_id   TEXT,
    project      TEXT,
    timestamp    TIMESTAMPTZ NOT NULL,
    provider     TEXT NOT NULL,
    model        TEXT NOT NULL,
    prompt       JSONB NOT NULL,
    response     TEXT,
    input_tokens INTEGER DEFAULT 0,
    output_tokens INTEGER DEFAULT 0,
    total_tokens INTEGER DEFAULT 0,
    latency_ms   DOUBLE PRECISION DEFAULT 0.0,
    request_hash TEXT,
    metadata     JSONB NOT NULL DEFAULT '{}'::jsonb,
    trace_id     TEXT,
    span_id      TEXT,
    attempt_id   TEXT
);
CREATE INDEX IF NOT EXISTS idx_pg_events_project ON request_events(project);
"""


def _default_pg_connect(dsn: str) -> Any:
    for mod_name in ("psycopg", "psycopg2"):
        try:
            mod = __import__(mod_name)
            return mod.connect(dsn)
        except ImportError:
            continue
    raise StorageError(
        "PostgreSQL backend requires 'psycopg' or 'psycopg2' installed."
    )


class PostgresStorage(BaseStorage):
    """SaaS-ready PostgreSQL storage adapter using standard DBAPI connections."""

    def __init__(
        self,
        dsn: str,
        *,
        connect_fn: Optional[Callable[[str], Any]] = None,
        initialize_schema: bool = True,
    ) -> None:
        self._dsn = dsn
        self._lock = threading.RLock()
        connector = connect_fn or _default_pg_connect
        self._conn = connector(dsn)
        if initialize_schema:
            self.init_schema()

    def init_schema(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            for stmt in [s.strip() for s in POSTGRES_SCHEMA_SQL.split(";") if s.strip()]:
                cur.execute(stmt)
            self._conn.commit()

    def save_event(self, event: RequestEvent) -> None:
        with self._lock:
            cur = self._conn.cursor()
            cur.execute(
                """
                INSERT INTO request_events
                    (request_id, session_id, project, timestamp, provider, model,
                     prompt, response, input_tokens, output_tokens, total_tokens,
                     latency_ms, request_hash, metadata, trace_id, span_id, attempt_id)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (request_id) DO UPDATE SET
                    response = EXCLUDED.response,
                    latency_ms = EXCLUDED.latency_ms,
                    metadata = EXCLUDED.metadata
                """,
                (
                    event.request_id,
                    event.session_id,
                    event.project,
                    event.timestamp.isoformat(),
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
                ),
            )
            self._conn.commit()

    def get_event(self, request_id: str) -> Optional[RequestEvent]:
        with self._lock:
            cur = self._conn.cursor()
            cur.execute(
                "SELECT request_id, session_id, project, timestamp, provider, model, "
                "prompt, response, input_tokens, output_tokens, total_tokens, latency_ms, "
                "request_hash, metadata, trace_id, span_id, attempt_id "
                "FROM request_events WHERE request_id = %s",
                (request_id,),
            )
            row = cur.fetchone()
            if row is None:
                return None
            return self._tuple_to_event(row)

    @staticmethod
    def _tuple_to_event(row: Any) -> RequestEvent:
        prompt = json.loads(row[6]) if isinstance(row[6], str) else row[6]
        meta = json.loads(row[13]) if isinstance(row[13], str) else (row[13] or {})
        ts = row[3] if isinstance(row[3], datetime) else datetime.fromisoformat(str(row[3]))
        return RequestEvent(
            request_id=row[0],
            session_id=row[1],
            project=row[2],
            timestamp=ts,
            provider=row[4],
            model=row[5],
            prompt=prompt,
            response=row[7],
            input_tokens=row[8],
            output_tokens=row[9],
            total_tokens=row[10],
            latency_ms=row[11],
            request_hash=row[12],
            metadata=meta,
            trace_id=row[14],
            span_id=row[15],
            attempt_id=row[16],
        )

    def get_events(
        self,
        session_id: Optional[str] = None,
        provider: Optional[str] = None,
        model: Optional[str] = None,
        limit: int = 100,
        offset: int = 0,
    ) -> List[RequestEvent]:
        clauses: List[str] = []
        params: List[Any] = []
        if session_id is not None:
            clauses.append("session_id = %s")
            params.append(session_id)
        if provider is not None:
            clauses.append("provider = %s")
            params.append(provider)
        if model is not None:
            clauses.append("model = %s")
            params.append(model)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.extend([limit, offset])
        with self._lock:
            cur = self._conn.cursor()
            cur.execute(
                f"SELECT request_id, session_id, project, timestamp, provider, model, "
                f"prompt, response, input_tokens, output_tokens, total_tokens, latency_ms, "
                f"request_hash, metadata, trace_id, span_id, attempt_id "
                f"FROM request_events {where} ORDER BY timestamp DESC LIMIT %s OFFSET %s",
                tuple(params),
            )
            return [self._tuple_to_event(r) for r in cur.fetchall()]

    def count_events(
        self,
        session_id: Optional[str] = None,
        provider: Optional[str] = None,
        model: Optional[str] = None,
    ) -> int:
        clauses: List[str] = []
        params: List[Any] = []
        if session_id is not None:
            clauses.append("session_id = %s")
            params.append(session_id)
        if provider is not None:
            clauses.append("provider = %s")
            params.append(provider)
        if model is not None:
            clauses.append("model = %s")
            params.append(model)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock:
            cur = self._conn.cursor()
            cur.execute(f"SELECT COUNT(*) FROM request_events {where}", tuple(params))
            row = cur.fetchone()
            return int(row[0]) if row else 0

    def save_trace(self, trace: Trace) -> None:
        with self._lock:
            cur = self._conn.cursor()
            cur.execute(
                """
                INSERT INTO traces
                    (trace_id, session_id, project, name, started_at, ended_at,
                     duration_ms, status, error_type, error_message, metadata, request_event_ids)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (trace_id) DO UPDATE SET
                    ended_at = EXCLUDED.ended_at,
                    duration_ms = EXCLUDED.duration_ms,
                    status = EXCLUDED.status,
                    metadata = EXCLUDED.metadata
                """,
                (
                    trace.trace_id,
                    trace.session_id,
                    trace.project or "default",
                    trace.name,
                    trace.started_at.isoformat(),
                    trace.ended_at.isoformat() if trace.ended_at else None,
                    trace.duration_ms,
                    trace.status,
                    trace.error_type,
                    trace.error_message,
                    json.dumps(trace.metadata, default=str),
                    json.dumps(trace.request_event_ids, default=str),
                ),
            )
            for span in trace.spans:
                cur.execute(
                    """
                    INSERT INTO spans
                        (span_id, trace_id, parent_span_id, name, kind, started_at,
                         ended_at, duration_ms, status, error_type, error_message, metadata)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT (span_id) DO UPDATE SET
                        ended_at = EXCLUDED.ended_at,
                        duration_ms = EXCLUDED.duration_ms,
                        status = EXCLUDED.status
                    """,
                    (
                        span.span_id,
                        trace.trace_id,
                        span.parent_span_id,
                        span.name,
                        span.kind,
                        span.started_at.isoformat(),
                        span.ended_at.isoformat() if span.ended_at else None,
                        span.duration_ms,
                        span.status,
                        span.error_type,
                        span.error_message,
                        json.dumps(span.metadata, default=str),
                    ),
                )
                for att in span.attempts:
                    cur.execute(
                        """
                        INSERT INTO provider_attempts
                            (attempt_id, trace_id, span_id, provider, model, attempt_number,
                             started_at, ended_at, latency_ms, ttft_ms, status, error_type,
                             error_message, is_retry, is_fallback, is_streaming,
                             reported_input_tokens, reported_output_tokens, reported_total_tokens,
                             usage_available, usage_source, request_hash, prompt, response,
                             content_captured, metadata)
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                        ON CONFLICT (attempt_id) DO UPDATE SET
                            ended_at = EXCLUDED.ended_at,
                            latency_ms = EXCLUDED.latency_ms,
                            status = EXCLUDED.status
                        """,
                        (
                            att.attempt_id,
                            trace.trace_id,
                            span.span_id,
                            att.provider,
                            att.model,
                            att.attempt_number,
                            att.started_at.isoformat(),
                            att.ended_at.isoformat() if att.ended_at else None,
                            att.latency_ms,
                            att.ttft_ms,
                            att.status,
                            att.error_type,
                            att.error_message,
                            att.is_retry,
                            att.is_fallback,
                            att.is_streaming,
                            att.reported_input_tokens,
                            att.reported_output_tokens,
                            att.reported_total_tokens,
                            att.usage_available,
                            att.usage_source,
                            att.request_hash,
                            json.dumps(att.prompt, default=str) if att.prompt is not None else None,
                            att.response,
                            att.content_captured,
                            json.dumps(att.metadata, default=str),
                        ),
                    )
            self._conn.commit()

    def delete_project_data(self, project: str) -> int:
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("DELETE FROM traces WHERE project = %s", (project,))
            deleted_t = cur.rowcount or 0
            cur.execute("DELETE FROM request_events WHERE project = %s", (project,))
            deleted_e = cur.rowcount or 0
            self._conn.commit()
            return deleted_t + deleted_e

    def clear(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("DELETE FROM provider_attempts")
            cur.execute("DELETE FROM spans")
            cur.execute("DELETE FROM traces")
            cur.execute("DELETE FROM request_events")
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()
