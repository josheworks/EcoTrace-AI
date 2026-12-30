"""PostgreSQL SaaS-ready storage adapter and schema DDL (Milestone M7).

Uses a pluggable DBAPI connection factory (e.g. `psycopg.connect(dsn)` or
`psycopg2.connect(dsn)`) so the core SDK has zero mandatory Postgres dependencies.
"""

from __future__ import annotations

import json
import threading
from contextlib import contextmanager, nullcontext
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Iterator, List, Optional

from ecotrace.exceptions import StorageError, TenantConflictError
from ecotrace.storage.base import BaseStorage
from ecotrace.storage.database import DatabaseAdapter, _default_pg_connect, normalize_postgres_dsn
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


class PostgresStorage(BaseStorage):
    """SaaS-ready PostgreSQL storage adapter using standard DBAPI connections."""

    def __init__(
        self,
        dsn: str,
        *,
        connect_fn: Optional[Callable[[str], Any]] = None,
        initialize_schema: bool = True,
        db: Optional[DatabaseAdapter] = None,
    ) -> None:
        self._dsn = normalize_postgres_dsn(dsn)
        self._lock = threading.RLock()
        self._connect_fn = connect_fn or _default_pg_connect
        self._db: Optional[DatabaseAdapter] = db
        self._conn = None if db is not None else self._connect_fn(self._dsn)
        if initialize_schema:
            self.init_schema()

    def _ensure_conn(self) -> Any:
        """Return an open PostgreSQL connection, reconnecting automatically if closed/broken."""
        conn = self._conn
        if conn is None or getattr(conn, "closed", False) or getattr(conn, "broken", False):
            try:
                if conn is not None:
                    conn.close()
            except Exception:
                pass
            self._conn = self._connect_fn(self._dsn)
        return self._conn

    @staticmethod
    def _is_connection_error(exc: BaseException) -> bool:
        if isinstance(exc, (OSError, ConnectionError, BrokenPipeError, TimeoutError)):
            return True
        name = type(exc).__name__.lower()
        return any(tok in name for tok in ("operational", "interface", "connection", "disconnect"))

    @contextmanager
    def _transaction(
        self, external_conn: Optional[Any] = None, *, force_ping: bool = False
    ) -> Iterator[Any]:
        """Acquire connection under lock or shared DatabaseAdapter pool; commit on success, rollback on error."""
        if external_conn is not None:
            with nullcontext(external_conn) as c:
                yield c
            return
        if self._db is not None:
            with self._db.connection(_force_ping=force_ping) as conn:
                yield conn
            return
        with self._lock:
            conn = self._ensure_conn()
            try:
                yield conn
                conn.commit()
            except Exception as exc:
                rollback_fn = getattr(conn, "rollback", None)
                if callable(rollback_fn):
                    try:
                        rollback_fn()
                    except Exception:
                        pass
                if (
                    getattr(conn, "closed", False)
                    or getattr(conn, "broken", False)
                    or self._is_connection_error(exc)
                ):
                    try:
                        conn.close()
                    except Exception:
                        pass
                    if self._conn is conn:
                        self._conn = None
                raise

    def init_schema(self) -> None:
        with self._transaction() as conn:
            cur = conn.cursor()
            try:
                cur.execute("SAVEPOINT sp_pg_storage_init")
                cur.execute("SELECT pg_advisory_xact_lock(84291043)")
                cur.execute("RELEASE SAVEPOINT sp_pg_storage_init")
            except Exception as exc:
                try:
                    cur.execute("ROLLBACK TO SAVEPOINT sp_pg_storage_init")
                except Exception:
                    pass
                if "no such function" not in str(exc).lower():
                    raise
            for stmt in [s.strip() for s in POSTGRES_SCHEMA_SQL.split(";") if s.strip()]:
                cur.execute(stmt)

    def save_event(self, event: RequestEvent) -> None:
        with self._transaction() as conn:
            cur = conn.cursor()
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

    def get_event(self, request_id: str) -> Optional[RequestEvent]:
        with self._transaction() as conn:
            cur = conn.cursor()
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
        project: Optional[str] = None,
    ) -> List[RequestEvent]:
        clauses: List[str] = []
        params: List[Any] = []
        if session_id is not None:
            clauses.append("session_id = %s")
            params.append(session_id)
        if project is not None:
            clauses.append("project = %s")
            params.append(project)
        if provider is not None:
            clauses.append("provider = %s")
            params.append(provider)
        if model is not None:
            clauses.append("model = %s")
            params.append(model)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.extend([limit, offset])
        with self._transaction() as conn:
            cur = conn.cursor()
            cur.execute(
                f"SELECT request_id, session_id, project, timestamp, provider, model, "
                f"prompt, response, input_tokens, output_tokens, total_tokens, latency_ms, "
                f"request_hash, metadata, trace_id, span_id, attempt_id "
                f"FROM request_events {where} ORDER BY timestamp DESC, request_id DESC LIMIT %s OFFSET %s",
                tuple(params),
            )
            return [self._tuple_to_event(r) for r in cur.fetchall()]

    def count_events(
        self,
        session_id: Optional[str] = None,
        provider: Optional[str] = None,
        model: Optional[str] = None,
        project: Optional[str] = None,
    ) -> int:
        clauses: List[str] = []
        params: List[Any] = []
        if session_id is not None:
            clauses.append("session_id = %s")
            params.append(session_id)
        if project is not None:
            clauses.append("project = %s")
            params.append(project)
        if provider is not None:
            clauses.append("provider = %s")
            params.append(provider)
        if model is not None:
            clauses.append("model = %s")
            params.append(model)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._transaction() as conn:
            cur = conn.cursor()
            cur.execute(f"SELECT COUNT(*) FROM request_events {where}", tuple(params))
            row = cur.fetchone()
            return int(row[0]) if row else 0

    @staticmethod
    def _parse_json(raw: Any, default: Any) -> Any:
        if raw is None:
            return default
        if isinstance(raw, (dict, list)):
            return raw
        try:
            return json.loads(raw)
        except (TypeError, ValueError):
            return default

    @staticmethod
    def _parse_dt(raw: Any) -> Optional[datetime]:
        if raw is None:
            return None
        if isinstance(raw, datetime):
            return raw if raw.tzinfo else raw.replace(tzinfo=timezone.utc)
        return datetime.fromisoformat(str(raw))

    @staticmethod
    def _tuple_to_attempt(row: Any) -> ProviderAttempt:
        prompt_raw = row[26]
        prompt = PostgresStorage._parse_json(prompt_raw, prompt_raw) if prompt_raw is not None else None
        meta = PostgresStorage._parse_json(row[29], {})
        if not isinstance(meta, dict):
            meta = {}
        return ProviderAttempt(
            attempt_id=row[0],
            trace_id=row[1],
            span_id=row[2],
            provider=row[3],
            model=row[4],
            attempt_number=row[5],
            started_at=PostgresStorage._parse_dt(row[6]) or datetime.now(timezone.utc),
            ended_at=PostgresStorage._parse_dt(row[7]),
            latency_ms=row[8],
            ttft_ms=row[9],
            status=row[10],
            error_type=row[11],
            error_message=row[12],
            is_retry=bool(row[13]),
            is_fallback=bool(row[14]),
            is_streaming=bool(row[15]),
            reported_input_tokens=row[16],
            reported_output_tokens=row[17],
            reported_total_tokens=row[18],
            usage_available=bool(row[19]),
            usage_source=row[20],
            estimated_input_tokens=row[21],
            estimated_output_tokens=row[22],
            estimated_total_tokens=row[23],
            estimated_cost_usd=row[24],
            request_hash=row[25],
            prompt=prompt,
            response=row[27],
            content_captured=bool(row[28]),
            metadata=meta,
        )

    @staticmethod
    def _tuple_to_span(
        row: Any, attempts: Optional[List[ProviderAttempt]] = None
    ) -> Span:
        meta = PostgresStorage._parse_json(row[11], {})
        if not isinstance(meta, dict):
            meta = {}
        return Span(
            span_id=row[0],
            trace_id=row[1],
            parent_span_id=row[2],
            name=row[3],
            kind=row[4],
            started_at=PostgresStorage._parse_dt(row[5]) or datetime.now(timezone.utc),
            ended_at=PostgresStorage._parse_dt(row[6]),
            duration_ms=row[7],
            status=row[8],
            error_type=row[9],
            error_message=row[10],
            metadata=meta,
            attempts=attempts or [],
        )

    @staticmethod
    def _tuple_to_trace(row: Any, spans: List[Span]) -> Trace:
        meta = PostgresStorage._parse_json(row[10], {})
        if not isinstance(meta, dict):
            meta = {}
        event_ids = PostgresStorage._parse_json(row[11], [])
        if not isinstance(event_ids, list):
            event_ids = []
        return Trace(
            trace_id=row[0],
            session_id=row[1],
            project=row[2],
            name=row[3],
            started_at=PostgresStorage._parse_dt(row[4]) or datetime.now(timezone.utc),
            ended_at=PostgresStorage._parse_dt(row[5]),
            duration_ms=row[6],
            status=row[7],
            error_type=row[8],
            error_message=row[9],
            metadata=meta,
            spans=spans,
            request_event_ids=event_ids,
        )

    def _upsert_span(self, cur: Any, span: Span, trace_id: Optional[str] = None) -> None:
        cur.execute(
            """
            INSERT INTO spans
                (span_id, trace_id, parent_span_id, name, kind, started_at,
                 ended_at, duration_ms, status, error_type, error_message, metadata)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            ON CONFLICT (span_id) DO UPDATE SET
                ended_at = EXCLUDED.ended_at,
                duration_ms = EXCLUDED.duration_ms,
                status = EXCLUDED.status,
                error_type = EXCLUDED.error_type,
                error_message = EXCLUDED.error_message,
                metadata = EXCLUDED.metadata
            """,
            (
                span.span_id,
                trace_id or span.trace_id,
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

    def _upsert_attempt(
        self,
        cur: Any,
        att: ProviderAttempt,
        trace_id: Optional[str] = None,
        span_id: Optional[str] = None,
    ) -> None:
        cur.execute(
            """
            INSERT INTO provider_attempts
                (attempt_id, trace_id, span_id, provider, model, attempt_number,
                 started_at, ended_at, latency_ms, ttft_ms, status, error_type,
                 error_message, is_retry, is_fallback, is_streaming,
                 reported_input_tokens, reported_output_tokens, reported_total_tokens,
                 usage_available, usage_source, estimated_input_tokens,
                 estimated_output_tokens, estimated_total_tokens, estimated_cost_usd,
                 request_hash, prompt, response, content_captured, metadata)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            ON CONFLICT (attempt_id) DO UPDATE SET
                ended_at = EXCLUDED.ended_at,
                latency_ms = EXCLUDED.latency_ms,
                ttft_ms = EXCLUDED.ttft_ms,
                status = EXCLUDED.status,
                error_type = EXCLUDED.error_type,
                error_message = EXCLUDED.error_message,
                reported_input_tokens = EXCLUDED.reported_input_tokens,
                reported_output_tokens = EXCLUDED.reported_output_tokens,
                reported_total_tokens = EXCLUDED.reported_total_tokens,
                usage_available = EXCLUDED.usage_available,
                usage_source = EXCLUDED.usage_source,
                estimated_cost_usd = EXCLUDED.estimated_cost_usd,
                response = EXCLUDED.response,
                content_captured = EXCLUDED.content_captured,
                metadata = EXCLUDED.metadata
            """,
            (
                att.attempt_id,
                trace_id or att.trace_id,
                span_id or att.span_id,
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
                att.estimated_input_tokens,
                att.estimated_output_tokens,
                att.estimated_total_tokens,
                att.estimated_cost_usd,
                att.request_hash,
                json.dumps(att.prompt, default=str) if att.prompt is not None else None,
                att.response,
                att.content_captured,
                json.dumps(att.metadata, default=str),
            ),
        )

    def _verify_trace_write_ownership(self, cur: Any, trace: Trace) -> None:
        target_proj = trace.project or "default"
        cur.execute("SELECT project FROM traces WHERE trace_id = %s", (trace.trace_id,))
        row = cur.fetchone()
        if row is not None and ((row[0] or "default") != target_proj):
            raise TenantConflictError(
                f"Trace {trace.trace_id!r} belongs to another project"
            )
        for span in trace.spans:
            cur.execute(
                "SELECT s.trace_id, t.project FROM spans s "
                "LEFT JOIN traces t ON t.trace_id = s.trace_id WHERE s.span_id = %s",
                (span.span_id,),
            )
            s_row = cur.fetchone()
            if s_row is not None:
                owner_proj = s_row[1] or "default"
                if owner_proj != target_proj or s_row[0] != trace.trace_id:
                    raise TenantConflictError(
                        f"Span {span.span_id!r} conflicts with another trace or project"
                    )
            for att in span.attempts:
                cur.execute(
                    "SELECT a.trace_id, t.project FROM provider_attempts a "
                    "LEFT JOIN traces t ON t.trace_id = a.trace_id WHERE a.attempt_id = %s",
                    (att.attempt_id,),
                )
                a_row = cur.fetchone()
                if a_row is not None:
                    owner_proj = a_row[1] or "default"
                    if owner_proj != target_proj or a_row[0] != trace.trace_id:
                        raise TenantConflictError(
                            f"Attempt {att.attempt_id!r} conflicts with another trace or project"
                        )

    def _verify_span_write_ownership(self, cur: Any, span: Span) -> None:
        cur.execute("SELECT project FROM traces WHERE trace_id = %s", (span.trace_id,))
        t_row = cur.fetchone()
        target_proj = (t_row[0] or "default") if t_row is not None else None
        cur.execute(
            "SELECT s.trace_id, t.project FROM spans s "
            "LEFT JOIN traces t ON t.trace_id = s.trace_id WHERE s.span_id = %s",
            (span.span_id,),
        )
        s_row = cur.fetchone()
        if s_row is not None:
            owner_proj = s_row[1] or "default"
            if s_row[0] != span.trace_id or (target_proj is not None and owner_proj != target_proj):
                raise TenantConflictError(
                    f"Span {span.span_id!r} conflicts with another trace or project"
                )
        for att in span.attempts:
            self._verify_attempt_write_ownership(
                cur, att, expected_project=target_proj, expected_trace_id=span.trace_id
            )

    def _verify_attempt_write_ownership(
        self,
        cur: Any,
        att: ProviderAttempt,
        *,
        expected_project: Optional[str] = None,
        expected_trace_id: Optional[str] = None,
    ) -> None:
        trace_id = expected_trace_id or att.trace_id
        target_proj = expected_project
        if target_proj is None:
            cur.execute("SELECT project FROM traces WHERE trace_id = %s", (trace_id,))
            t_row = cur.fetchone()
            target_proj = (t_row[0] or "default") if t_row is not None else None
        cur.execute(
            "SELECT a.trace_id, t.project FROM provider_attempts a "
            "LEFT JOIN traces t ON t.trace_id = a.trace_id WHERE a.attempt_id = %s",
            (att.attempt_id,),
        )
        a_row = cur.fetchone()
        if a_row is not None:
            owner_proj = a_row[1] or "default"
            if a_row[0] != trace_id or (target_proj is not None and owner_proj != target_proj):
                raise TenantConflictError(
                    f"Attempt {att.attempt_id!r} conflicts with another trace or project"
                )

    def save_trace(self, trace: Trace, *, conn: Optional[Any] = None) -> None:
        with self._transaction(conn) as tx_conn:
            cur = tx_conn.cursor()
            self._verify_trace_write_ownership(cur, trace)
            cur.execute(
                """
                INSERT INTO traces
                    (trace_id, session_id, project, name, started_at, ended_at,
                     duration_ms, status, error_type, error_message, metadata, request_event_ids)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (trace_id) DO UPDATE SET
                    ended_at = excluded.ended_at,
                    duration_ms = excluded.duration_ms,
                    status = excluded.status,
                    error_type = excluded.error_type,
                    error_message = excluded.error_message,
                    metadata = excluded.metadata,
                    request_event_ids = excluded.request_event_ids
                WHERE traces.project = excluded.project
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
            if trace.spans:
                keep_span_ids = [s.span_id for s in trace.spans]
                ph_sp = ", ".join(["%s"] * len(keep_span_ids))
                cur.execute(
                    f"DELETE FROM spans WHERE trace_id = %s AND span_id NOT IN ({ph_sp})",
                    (trace.trace_id, *keep_span_ids),
                )
            for span in trace.spans:
                self._upsert_span(cur, span, trace_id=trace.trace_id)
                if span.attempts:
                    keep_att_ids = [a.attempt_id for a in span.attempts]
                    ph_att = ", ".join(["%s"] * len(keep_att_ids))
                    cur.execute(
                        f"DELETE FROM provider_attempts WHERE span_id = %s AND attempt_id NOT IN ({ph_att})",
                        (span.span_id, *keep_att_ids),
                    )
                for att in span.attempts:
                    self._upsert_attempt(cur, att, trace_id=trace.trace_id, span_id=span.span_id)

    def save_span(self, span: Span, *, conn: Optional[Any] = None) -> None:
        with self._transaction(conn) as tx_conn:
            cur = tx_conn.cursor()
            self._verify_span_write_ownership(cur, span)
            self._upsert_span(cur, span)
            for att in span.attempts:
                self._upsert_attempt(cur, att, trace_id=span.trace_id, span_id=span.span_id)

    def save_attempt(self, attempt: ProviderAttempt, *, conn: Optional[Any] = None) -> None:
        with self._transaction(conn) as tx_conn:
            cur = tx_conn.cursor()
            self._verify_attempt_write_ownership(cur, attempt)
            self._upsert_attempt(cur, attempt)

    def _fetch_spans_map(self, cur: Any, trace_ids: List[str]) -> Dict[str, List[Span]]:
        if not trace_ids:
            return {}
        placeholders = ", ".join(["%s"] * len(trace_ids))
        cur.execute(
            "SELECT span_id, trace_id, parent_span_id, name, kind, started_at, "
            "ended_at, duration_ms, status, error_type, error_message, metadata "
            f"FROM spans WHERE trace_id IN ({placeholders}) ORDER BY started_at ASC",
            tuple(trace_ids),
        )
        span_rows = cur.fetchall()
        cur.execute(
            "SELECT attempt_id, trace_id, span_id, provider, model, attempt_number, "
            "started_at, ended_at, latency_ms, ttft_ms, status, error_type, "
            "error_message, is_retry, is_fallback, is_streaming, "
            "reported_input_tokens, reported_output_tokens, reported_total_tokens, "
            "usage_available, usage_source, estimated_input_tokens, "
            "estimated_output_tokens, estimated_total_tokens, estimated_cost_usd, "
            "request_hash, prompt, response, content_captured, metadata "
            f"FROM provider_attempts WHERE trace_id IN ({placeholders}) "
            "ORDER BY attempt_number ASC, started_at ASC",
            tuple(trace_ids),
        )
        attempt_rows = cur.fetchall()
        attempts_by_span: Dict[str, List[ProviderAttempt]] = {}
        for ar in attempt_rows:
            att = self._tuple_to_attempt(ar)
            attempts_by_span.setdefault(att.span_id, []).append(att)
        spans_by_trace: Dict[str, List[Span]] = {tid: [] for tid in trace_ids}
        for sr in span_rows:
            sp = self._tuple_to_span(sr, attempts_by_span.get(sr[0], []))
            spans_by_trace.setdefault(sp.trace_id, []).append(sp)
        return spans_by_trace

    def _run_readonly(self, fn: Callable[[Any], Any]) -> Any:
        """Run a pure read-only storage operation with a single safe retry on pooled connection drop."""
        attempts = 2 if self._db is not None else 1
        for attempt in range(attempts):
            try:
                with self._transaction(force_ping=(attempt > 0)) as conn:
                    return fn(conn)
            except Exception as exc:
                if attempt == 0 and self._db is not None and self._is_connection_error(exc):
                    continue
                raise

    def get_spans(self, trace_id: str) -> List[Span]:
        return self._run_readonly(lambda conn: self._fetch_spans_map(conn.cursor(), [trace_id]).get(trace_id, []))

    def get_trace(self, trace_id: str) -> Optional[Trace]:
        def _op(conn: Any) -> Optional[Trace]:
            cur = conn.cursor()
            cur.execute(
                "SELECT trace_id, session_id, project, name, started_at, ended_at, "
                "duration_ms, status, error_type, error_message, metadata, request_event_ids "
                "FROM traces WHERE trace_id = %s",
                (trace_id,),
            )
            row = cur.fetchone()
            if row is None:
                return None
            spans = self._fetch_spans_map(cur, [trace_id]).get(trace_id, [])
            return self._tuple_to_trace(row, spans)

        return self._run_readonly(_op)

    def get_traces(
        self,
        session_id: Optional[str] = None,
        project: Optional[str] = None,
        status: Optional[str] = None,
        limit: int = 100,
        offset: int = 0,
    ) -> List[Trace]:
        clauses: List[str] = []
        params: List[Any] = []
        if session_id is not None:
            clauses.append("session_id = %s")
            params.append(session_id)
        if project is not None:
            clauses.append("project = %s")
            params.append(project)
        if status is not None:
            clauses.append("status = %s")
            params.append(status)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.extend([limit, offset])

        def _op(conn: Any) -> List[Trace]:
            cur = conn.cursor()
            cur.execute(
                "SELECT trace_id, session_id, project, name, started_at, ended_at, "
                f"duration_ms, status, error_type, error_message, metadata, request_event_ids "
                f"FROM traces {where} ORDER BY started_at DESC, trace_id DESC LIMIT %s OFFSET %s",
                tuple(params),
            )
            rows = cur.fetchall()
            if not rows:
                return []
            spans_map = self._fetch_spans_map(cur, [str(r[0]) for r in rows])
            return [self._tuple_to_trace(r, spans_map.get(str(r[0]), [])) for r in rows]

        return self._run_readonly(_op)

    def count_traces(
        self,
        session_id: Optional[str] = None,
        project: Optional[str] = None,
        status: Optional[str] = None,
    ) -> int:
        clauses: List[str] = []
        params: List[Any] = []
        if session_id is not None:
            clauses.append("session_id = %s")
            params.append(session_id)
        if project is not None:
            clauses.append("project = %s")
            params.append(project)
        if status is not None:
            clauses.append("status = %s")
            params.append(status)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""

        def _op(conn: Any) -> int:
            cur = conn.cursor()
            cur.execute(f"SELECT COUNT(*) FROM traces {where}", tuple(params))
            row = cur.fetchone()
            return int(row[0]) if row else 0

        return self._run_readonly(_op)

    def get_attempts(
        self,
        trace_id: Optional[str] = None,
        span_id: Optional[str] = None,
        provider: Optional[str] = None,
        limit: int = 100,
        offset: int = 0,
    ) -> List[ProviderAttempt]:
        clauses: List[str] = []
        params: List[Any] = []
        if trace_id is not None:
            clauses.append("trace_id = %s")
            params.append(trace_id)
        if span_id is not None:
            clauses.append("span_id = %s")
            params.append(span_id)
        if provider is not None:
            clauses.append("provider = %s")
            params.append(provider)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.extend([limit, offset])
        with self._transaction() as conn:
            cur = conn.cursor()
            cur.execute(
                "SELECT attempt_id, trace_id, span_id, provider, model, attempt_number, "
                "started_at, ended_at, latency_ms, ttft_ms, status, error_type, "
                "error_message, is_retry, is_fallback, is_streaming, "
                "reported_input_tokens, reported_output_tokens, reported_total_tokens, "
                "usage_available, usage_source, estimated_input_tokens, "
                "estimated_output_tokens, estimated_total_tokens, estimated_cost_usd, "
                "request_hash, prompt, response, content_captured, metadata "
                f"FROM provider_attempts {where} "
                "ORDER BY started_at DESC, attempt_number ASC LIMIT %s OFFSET %s",
                tuple(params),
            )
            return [self._tuple_to_attempt(r) for r in cur.fetchall()]

    def delete_traces_before(self, project: str, cutoff: datetime) -> int:
        cutoff_iso = (
            cutoff.astimezone(timezone.utc) if cutoff.tzinfo else cutoff.replace(tzinfo=timezone.utc)
        ).isoformat()
        with self._transaction() as conn:
            cur = conn.cursor()
            cur.execute(
                "DELETE FROM traces WHERE project = %s AND started_at < %s",
                (project, cutoff_iso),
            )
            deleted_t = cur.rowcount or 0
            cur.execute(
                "DELETE FROM request_events WHERE project = %s AND timestamp < %s",
                (project, cutoff_iso),
            )
            deleted_e = cur.rowcount or 0
            return deleted_t + deleted_e

    def delete_project_data(self, project: str, *, conn: Optional[Any] = None) -> int:
        """Delete all telemetry records (`traces`, `spans`, `provider_attempts`, `request_events`) for `project`."""
        with self._transaction(conn) as tx_conn:
            cur = tx_conn.cursor()
            cur.execute(
                "DELETE FROM provider_attempts WHERE trace_id IN (SELECT trace_id FROM traces WHERE project = %s)",
                (project,),
            )
            cur.execute(
                "DELETE FROM spans WHERE trace_id IN (SELECT trace_id FROM traces WHERE project = %s)",
                (project,),
            )
            cur.execute("DELETE FROM traces WHERE project = %s", (project,))
            deleted_t = cur.rowcount or 0
            cur.execute("DELETE FROM request_events WHERE project = %s", (project,))
            deleted_e = cur.rowcount or 0
            return deleted_t + deleted_e

    def clear(self) -> None:
        with self._transaction() as conn:
            cur = conn.cursor()
            cur.execute("DELETE FROM provider_attempts")
            cur.execute("DELETE FROM spans")
            cur.execute("DELETE FROM traces")
            cur.execute("DELETE FROM request_events")

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                try:
                    self._conn.close()
                except Exception:
                    pass
                self._conn = None
