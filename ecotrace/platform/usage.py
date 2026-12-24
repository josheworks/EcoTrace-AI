"""Persistent SQLite-backed Usage Ledger for SaaS & self-hosted metering (M10)."""

from __future__ import annotations

import json
import threading
import uuid
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterator, List, Optional

from ecotrace.events.schema import IntegrationSource, UnifiedEvent
from ecotrace.exceptions import StorageError
from ecotrace.platform.event_store import to_utc_iso
from ecotrace.platform.models import Project
from ecotrace.storage.database import (
    DatabaseAdapter,
    _translate_placeholders,
    _wrap_row,
)
from ecotrace.storage.models import Trace

_CREATE_USAGE_LEDGER = """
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
"""

_CREATE_SDK_EVENT_COUNTERS = """
CREATE TABLE IF NOT EXISTS sdk_event_counters (
    project_id  TEXT PRIMARY KEY,
    event_count INTEGER NOT NULL DEFAULT 0,
    updated_at  TEXT NOT NULL
);
"""

_INDEX_USAGE = [
    "CREATE INDEX IF NOT EXISTS idx_usage_ledger_proj_time ON usage_ledger(project_id, trace_started_at);",
]


@dataclass
class QuotaPolicy:
    """Optional quota thresholds (no billing/payment logic)."""

    max_logical_requests: Optional[int] = None
    max_reported_tokens: Optional[int] = None


@dataclass
class QuotaStatus:
    allowed: bool
    logical_requests_used: int
    reported_tokens_used: int
    reason: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "allowed": self.allowed,
            "logical_requests_used": self.logical_requests_used,
            "reported_tokens_used": self.reported_tokens_used,
            "reason": self.reason,
        }


class PersistentUsageLedger:
    """Durable, idempotent per-project usage ledger backed by SQLite or PostgreSQL."""

    def __init__(
        self,
        db_path: str = "ecotrace.db",
        *,
        db: Optional[DatabaseAdapter] = None,
    ) -> None:
        self._db_path = db_path
        self._lock = threading.RLock()
        self._project_locks: Dict[str, threading.RLock] = {}
        self._owns_db = db is None
        try:
            self._db = db or DatabaseAdapter(backend="sqlite", db_path=db_path)
        except Exception as exc:
            raise StorageError(f"Failed to initialize PersistentUsageLedger: {exc}") from exc

    def _record_trace_on_conn(self, conn: Any, trace: Trace) -> bool:
        project_id = trace.project or "default"
        attempts = trace.all_attempts
        retry_count = sum(1 for a in attempts if a.is_retry)
        fallback_count = sum(1 for a in attempts if a.is_fallback)
        usage = trace.usage_summary
        usage_avail = 1 if usage.get("usage_available") else 0

        entry_id = f"ldg_{uuid.uuid4().hex[:16]}"
        now_iso = datetime.now(timezone.utc).isoformat()
        started_iso = (
            to_utc_iso(trace.started_at)
            if trace.started_at
            else now_iso
        )
        cur = conn.cursor()
        cur.execute(
            _translate_placeholders(
                """
                INSERT INTO usage_ledger
                    (entry_id, project_id, trace_id, recorded_at, trace_started_at,
                     logical_requests, provider_attempts, retry_attempts, fallback_attempts,
                     reported_input_tokens, reported_output_tokens, reported_total_tokens,
                     usage_available, status, metadata)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT (project_id, trace_id) DO NOTHING
                """,
                self._db.dialect,
            ),
            (
                entry_id,
                project_id,
                trace.trace_id,
                now_iso,
                started_iso,
                1,
                len(attempts),
                retry_count,
                fallback_count,
                usage.get("reported_input_tokens"),
                usage.get("reported_output_tokens"),
                usage.get("reported_total_tokens"),
                usage_avail,
                trace.status,
                json.dumps({"final_provider": trace.final_provider, "final_model": trace.final_model}),
            ),
        )
        rc = getattr(cur, "rowcount", 0)
        return (int(rc) if rc is not None else 0) > 0

    def record_trace_ingestion(self, trace: Trace, *, conn: Any = None) -> bool:
        """Record a trace idempotently; returns True if newly inserted, False if duplicate."""
        try:
            if conn is not None:
                return self._record_trace_on_conn(conn, trace)
            with self._lock:
                with self._db.connection() as c:
                    return self._record_trace_on_conn(c, trace)
        except StorageError:
            raise
        except Exception as exc:
            raise StorageError(f"Failed to record trace in usage ledger: {exc}") from exc

    def _record_unified_event_on_conn(self, conn: Any, event: UnifiedEvent) -> bool:
        project_id = event.project_id or "default"
        trace_key = event.event_id
        usage_avail = 1 if event.usage_available else 0
        entry_id = f"ldg_{uuid.uuid4().hex[:16]}"
        now_iso = datetime.now(timezone.utc).isoformat()
        started_iso = to_utc_iso(event.timestamp) if event.timestamp else now_iso
        meta_json = json.dumps(
            {
                "final_provider": event.provider,
                "final_model": event.model,
                "integration_source": event.integration_source,
                "event_id": event.event_id,
                "trace_id": event.trace_id,
            }
        )
        attempts_val = 1
        if isinstance(event.metadata, dict) and event.metadata.get("attempts") is not None:
            try:
                attempts_val = max(1, int(event.metadata["attempts"]))
            except (TypeError, ValueError):
                attempts_val = 1
        retry_val = max(0, attempts_val - 1)

        cur = conn.cursor()
        cur.execute(
            _translate_placeholders(
                """
                INSERT INTO usage_ledger
                    (entry_id, project_id, trace_id, recorded_at, trace_started_at,
                     logical_requests, provider_attempts, retry_attempts, fallback_attempts,
                     reported_input_tokens, reported_output_tokens, reported_total_tokens,
                     usage_available, status, metadata)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT (project_id, trace_id) DO NOTHING
                """,
                self._db.dialect,
            ),
            (
                entry_id,
                project_id,
                trace_key,
                now_iso,
                started_iso,
                1,
                attempts_val,
                retry_val,
                0,
                event.input_tokens,
                event.output_tokens,
                event.total_tokens,
                usage_avail,
                event.request_status,
                meta_json,
            ),
        )
        rc = getattr(cur, "rowcount", 0)
        inserted = (int(rc) if rc is not None else 0) > 0
        if inserted and event.integration_source == IntegrationSource.SDK.value:
            cur.execute(
                _translate_placeholders(
                    """
                    INSERT INTO sdk_event_counters (project_id, event_count, updated_at)
                    VALUES (?, ?, ?)
                    ON CONFLICT(project_id) DO UPDATE SET
                        event_count = sdk_event_counters.event_count + excluded.event_count,
                        updated_at = excluded.updated_at
                    """,
                    self._db.dialect,
                ),
                (project_id, 1, now_iso),
            )
        return inserted

    def record_unified_event(self, event: UnifiedEvent, *, conn: Any = None) -> bool:
        """Record an ingested SDK/Proxy UnifiedEvent idempotently in usage_ledger.

        Uses `(project_id, event_id)` as the unique ledger key so network retries
        or duplicate batch replays never double-count usage or SDK event counters.
        """
        try:
            if conn is not None:
                return self._record_unified_event_on_conn(conn, event)
            with self._lock:
                with self._db.connection() as c:
                    return self._record_unified_event_on_conn(c, event)
        except StorageError:
            raise
        except Exception as exc:
            raise StorageError(f"Failed to record unified event in usage ledger: {exc}") from exc

    def _fetchone_on_conn(
        self, conn: Optional[Any], sql: str, params: Any = ()
    ) -> Optional[Any]:
        if conn is None:
            return self._db.fetchone(sql, params)
        cur = conn.cursor()
        cur.execute(_translate_placeholders(sql, self._db.dialect), params)
        row = cur.fetchone()
        return _wrap_row(cur, row) if row is not None else None

    def has_event_recorded(
        self,
        project_id: str,
        trace_key: str,
        *,
        conn: Any = None,
    ) -> bool:
        """Return True if `trace_key` (event_id or trace_id) is already recorded for `project_id`."""
        if not trace_key:
            return False
        sql = "SELECT 1 AS ok FROM usage_ledger WHERE project_id = ? AND trace_id = ? LIMIT 1"
        params = (project_id or "default", trace_key)
        try:
            if conn is not None:
                return self._fetchone_on_conn(conn, sql, params) is not None
            with self._lock:
                return self._db.fetchone(sql, params) is not None
        except StorageError:
            raise
        except Exception as exc:
            raise StorageError(f"Failed to check recorded usage entry: {exc}") from exc

    @contextmanager
    def project_guard(self, project_id: str) -> Iterator[None]:
        """Serialize quota-check + usage-recording per project within this process."""
        key = project_id or "default"
        with self._lock:
            p_lock = self._project_locks.get(key)
            if p_lock is None:
                p_lock = threading.RLock()
                self._project_locks[key] = p_lock
        with p_lock:
            yield

    @contextmanager
    def atomic_project_transaction(
        self, project_id: str, *, statement_timeout_ms: Optional[int] = None
    ) -> Iterator[Any]:
        """Serialize cross-worker quota checks and writes in a single DB transaction.

        Holds an in-process project RLock for thread safety AND a transaction-scoped
        PostgreSQL advisory lock (`pg_advisory_xact_lock`) for cross-instance/worker
        serialization on PostgreSQL.
        """
        key = project_id or "default"
        lock_key = DatabaseAdapter.advisory_lock_key("quota", key)
        with self.project_guard(key):
            with self._db.connection() as conn:
                self._db.acquire_pg_xact_lock(conn, lock_key)
                if statement_timeout_ms is not None:
                    self._db.set_pg_statement_timeout(conn, statement_timeout_ms)
                yield conn

    @staticmethod
    def resolve_effective_quota(
        project: Project,
        default_policy: Optional[QuotaPolicy] = None,
    ) -> Optional[QuotaPolicy]:
        """Combine per-project quota overrides with deployment-wide default policy."""
        max_req = (
            project.max_logical_requests
            if project.max_logical_requests is not None
            else (default_policy.max_logical_requests if default_policy else None)
        )
        max_tok = (
            project.max_reported_tokens
            if project.max_reported_tokens is not None
            else (default_policy.max_reported_tokens if default_policy else None)
        )
        if max_req is None and max_tok is None:
            return None
        return QuotaPolicy(
            max_logical_requests=max_req,
            max_reported_tokens=max_tok,
        )

    def record_sdk_events(self, project_id: str, count: int = 1) -> None:
        """Separately track raw SDK event counts without mixing with logical trace ledger."""
        if count <= 0:
            return
        now_iso = datetime.now(timezone.utc).isoformat()
        with self._lock:
            self._db.execute(
                """
                INSERT INTO sdk_event_counters (project_id, event_count, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(project_id) DO UPDATE SET
                    event_count = sdk_event_counters.event_count + excluded.event_count,
                    updated_at = excluded.updated_at
                """,
                (project_id or "default", count, now_iso),
            )

    def get_project_usage(
        self,
        project_id: str,
        *,
        start_time: Optional[datetime] = None,
        end_time: Optional[datetime] = None,
        conn: Any = None,
    ) -> Dict[str, Any]:
        """Query persisted usage metrics for a project with optional time bounds."""
        clauses = [
            "project_id = ?",
            "status != 'pending'",
            "NOT (status = 'cancelled' AND (metadata LIKE ? OR metadata LIKE ?))",
        ]
        params: List[Any] = [project_id, '%"reaped": true%', '%"reserved": true%']
        if start_time is not None:
            clauses.append("trace_started_at >= ?")
            params.append(to_utc_iso(start_time))
        if end_time is not None:
            clauses.append("trace_started_at <= ?")
            params.append(to_utc_iso(end_time))

        where = " AND ".join(clauses)
        usage_sql = f"""
            SELECT
                COUNT(*) AS entries,
                COALESCE(SUM(logical_requests), 0) AS logical_requests,
                COALESCE(SUM(provider_attempts), 0) AS provider_attempts,
                COALESCE(SUM(retry_attempts), 0) AS retry_attempts,
                COALESCE(SUM(fallback_attempts), 0) AS fallback_attempts,
                COALESCE(SUM(CASE WHEN retry_attempts > 0 THEN 1 ELSE 0 END), 0) AS requests_with_retries,
                COALESCE(SUM(usage_available), 0) AS traces_with_usage,
                SUM(reported_input_tokens) AS reported_input_tokens,
                SUM(reported_output_tokens) AS reported_output_tokens,
                SUM(reported_total_tokens) AS reported_total_tokens
            FROM usage_ledger
            WHERE {where}
        """
        sdk_sql = "SELECT event_count FROM sdk_event_counters WHERE project_id = ?"
        if conn is not None:
            row = self._fetchone_on_conn(conn, usage_sql, params)
            sdk_row = self._fetchone_on_conn(conn, sdk_sql, (project_id,))
        else:
            with self._lock:
                row = self._db.fetchone(usage_sql, params)
                sdk_row = self._db.fetchone(sdk_sql, (project_id,))

        has_usage = bool(row and row["traces_with_usage"] > 0)
        return {
            "project_id": project_id,
            "logical_requests": int(row["logical_requests"]) if row else 0,
            "provider_attempts": int(row["provider_attempts"]) if row else 0,
            "retry_attempts": int(row["retry_attempts"]) if row else 0,
            "fallback_attempts": int(row["fallback_attempts"]) if row else 0,
            "requests_with_retries": int(row["requests_with_retries"]) if row else 0,
            "traces_with_usage": int(row["traces_with_usage"]) if row else 0,
            "reported_input_tokens": int(row["reported_input_tokens"]) if (has_usage and row["reported_input_tokens"] is not None) else None,
            "reported_output_tokens": int(row["reported_output_tokens"]) if (has_usage and row["reported_output_tokens"] is not None) else None,
            "reported_total_tokens": int(row["reported_total_tokens"]) if (has_usage and row["reported_total_tokens"] is not None) else None,
            "sdk_events_recorded": int(sdk_row["event_count"]) if sdk_row else 0,
        }

    def find_recorded_trace_ids(
        self,
        project_id: str,
        trace_ids: List[str],
        *,
        conn: Any = None,
        chunk_size: int = 200,
    ) -> set[str]:
        """Return subset of `trace_ids` already recorded in usage_ledger for `project_id`."""
        cleaned = [str(tid) for tid in dict.fromkeys(trace_ids) if tid]
        if not cleaned:
            return set()
        pid = project_id or "default"
        matched: set[str] = set()
        step = max(1, min(chunk_size, 500))
        for idx in range(0, len(cleaned), step):
            chunk = cleaned[idx : idx + step]
            ph = ", ".join(["?"] * len(chunk))
            sql = (
                f"SELECT trace_id FROM usage_ledger "
                f"WHERE project_id = ? AND status != 'pending' AND trace_id IN ({ph})"
            )
            params: List[Any] = [pid, *chunk]
            if conn is not None:
                cur = conn.cursor()
                cur.execute(_translate_placeholders(sql, self._db.dialect), params)
                rows = cur.fetchall()
            else:
                with self._lock:
                    rows = self._db.fetchall(sql, params)
            for r in rows:
                matched.add(str(r["trace_id"] if isinstance(r, dict) or hasattr(r, "keys") else r[0]))
        return matched

    def count_audit_trail(self, project_id: str) -> int:
        """Return total number of usage ledger audit records for `project_id`."""
        with self._lock:
            row = self._db.fetchone(
                "SELECT COUNT(*) AS cnt FROM usage_ledger WHERE project_id = ?",
                (project_id,),
            )
        return int(row["cnt"]) if row else 0

    def get_audit_trail(
        self, project_id: str, limit: int = 100, offset: int = 0
    ) -> List[Dict[str, Any]]:
        """Return chronological usage ledger audit records strictly for `project_id`."""
        with self._lock:
            rows = self._db.fetchall(
                """
                SELECT entry_id, project_id, trace_id, recorded_at, trace_started_at,
                       logical_requests, provider_attempts, retry_attempts, fallback_attempts,
                       reported_input_tokens, reported_output_tokens, reported_total_tokens,
                       usage_available, status, metadata
                FROM usage_ledger
                WHERE project_id = ?
                ORDER BY trace_started_at DESC, entry_id DESC
                LIMIT ? OFFSET ?
                """,
                (project_id, limit, offset),
            )
        out = []
        for r in rows:
            d = dict(r)
            d["usage_available"] = bool(d["usage_available"])
            d["metadata"] = json.loads(d["metadata"]) if d["metadata"] else {}
            out.append(d)
        return out

    def check_quota(
        self,
        project_id: str,
        policy: QuotaPolicy,
        *,
        start_time: Optional[datetime] = None,
        end_time: Optional[datetime] = None,
        conn: Any = None,
        _precomputed: Optional[tuple[int, int]] = None,
    ) -> QuotaStatus:
        """Evaluate whether a project is within its configured quota policy."""
        if _precomputed is not None:
            reqs, toks = _precomputed
        else:
            try:
                usage = self.get_project_usage(
                    project_id,
                    start_time=start_time,
                    end_time=end_time,
                    conn=conn,
                )
            except StorageError:
                raise
            except Exception as exc:
                raise StorageError(f"Failed to evaluate quota policy: {exc}") from exc
            reqs = usage["logical_requests"]
            toks = usage["reported_total_tokens"] or 0
        if policy.max_logical_requests is not None and reqs >= policy.max_logical_requests:
            return QuotaStatus(
                allowed=False,
                logical_requests_used=reqs,
                reported_tokens_used=toks,
                reason=f"Logical request quota reached ({reqs}/{policy.max_logical_requests})",
            )
        if policy.max_reported_tokens is not None and toks >= policy.max_reported_tokens:
            return QuotaStatus(
                allowed=False,
                logical_requests_used=reqs,
                reported_tokens_used=toks,
                reason=f"Reported token quota reached ({toks}/{policy.max_reported_tokens})",
            )
        return QuotaStatus(
            allowed=True,
            logical_requests_used=reqs,
            reported_tokens_used=toks,
        )

    def check_quota_and_replay_on_conn(
        self,
        conn: Any,
        project_id: str,
        trace_key: Optional[str],
        policy: Optional[QuotaPolicy],
    ) -> tuple[bool, Optional[QuotaStatus]]:
        """Check idempotent replay and quota in a single SQL query on `conn`."""
        pid = project_id or "default"
        key = trace_key or ""
        sql = """
            SELECT
                COALESCE(SUM(logical_requests), 0) AS logical_requests,
                SUM(reported_total_tokens) AS reported_total_tokens,
                COALESCE(SUM(usage_available), 0) AS traces_with_usage,
                MAX(CASE WHEN trace_id = ? THEN 1 ELSE 0 END) AS already_recorded
            FROM usage_ledger
            WHERE project_id = ?
              AND NOT (status = 'cancelled' AND (metadata LIKE ? OR metadata LIKE ?))
        """
        row = self._fetchone_on_conn(
            conn,
            sql,
            (key, pid, '%"reaped": true%', '%"reserved": true%'),
        )
        already = bool(row and key and int(row["already_recorded"] or 0) > 0)
        if already or policy is None:
            return already, None

        reqs = int(row["logical_requests"] or 0) if row else 0
        has_usage = bool(row and int(row["traces_with_usage"] or 0) > 0)
        toks = (
            int(row["reported_total_tokens"])
            if (has_usage and row and row["reported_total_tokens"] is not None)
            else 0
        )
        return False, self.check_quota(pid, policy, _precomputed=(reqs, toks))

    def reserve_quota_slot(
        self,
        project: Project,
        *,
        reservation_id: str,
        default_policy: Optional[QuotaPolicy] = None,
        provider: str = "openai",
        model: str = "unknown",
    ) -> QuotaStatus:
        """Atomically evaluate quota and reserve one logical request slot across workers.

        Used by the proxy before dialing an upstream provider so concurrent
        requests across independent app instances cannot oversubscribe quota.
        """
        policy = self.resolve_effective_quota(project, default_policy)
        project_id = project.project_id or "default"
        try:
            with self.atomic_project_transaction(project_id) as conn:
                already, status = self.check_quota_and_replay_on_conn(
                    conn, project_id, reservation_id, policy
                )
                if already:
                    return QuotaStatus(
                        allowed=True,
                        logical_requests_used=0,
                        reported_tokens_used=0,
                    )
                if status is not None and not status.allowed:
                    return status
                base_reqs = status.logical_requests_used if status is not None else 0
                base_toks = status.reported_tokens_used if status is not None else 0
                now_iso = datetime.now(timezone.utc).isoformat()
                entry_id = f"ldg_{uuid.uuid4().hex[:16]}"
                cur = conn.cursor()
                cur.execute(
                    _translate_placeholders(
                        """
                        INSERT INTO usage_ledger
                            (entry_id, project_id, trace_id, recorded_at, trace_started_at,
                             logical_requests, provider_attempts, retry_attempts, fallback_attempts,
                             reported_input_tokens, reported_output_tokens, reported_total_tokens,
                             usage_available, status, metadata)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT (project_id, trace_id) DO NOTHING
                        """,
                        self._db.dialect,
                    ),
                    (
                        entry_id,
                        project_id,
                        reservation_id,
                        now_iso,
                        now_iso,
                        1,
                        1,
                        0,
                        0,
                        None,
                        None,
                        None,
                        0,
                        "pending",
                        json.dumps(
                            {
                                "final_provider": provider,
                                "final_model": model,
                                "integration_source": IntegrationSource.PROXY.value,
                                "event_id": reservation_id,
                                "reserved": True,
                            }
                        ),
                    ),
                )
                return QuotaStatus(
                    allowed=True,
                    logical_requests_used=base_reqs + 1,
                    reported_tokens_used=base_toks,
                )
        except StorageError:
            raise
        except Exception as exc:
            raise StorageError(f"Failed to reserve quota slot: {exc}") from exc

    def finalize_proxy_event_on_conn(self, conn: Any, event: UnifiedEvent) -> None:
        """Finalize a reserved proxy ledger entry (or insert if unreserved) on `conn`."""
        project_id = event.project_id or "default"
        now_iso = datetime.now(timezone.utc).isoformat()
        started_iso = to_utc_iso(event.timestamp) if event.timestamp else now_iso
        usage_avail = 1 if event.usage_available else 0
        meta_json = json.dumps(
            {
                "final_provider": event.provider,
                "final_model": event.model,
                "integration_source": event.integration_source,
                "event_id": event.event_id,
                "trace_id": event.trace_id,
            }
        )
        attempts_val = 1
        if isinstance(event.metadata, dict) and event.metadata.get("attempts") is not None:
            try:
                attempts_val = max(1, int(event.metadata["attempts"]))
            except (TypeError, ValueError):
                attempts_val = 1
        retry_val = max(0, attempts_val - 1)
        cur = conn.cursor()
        cur.execute(
            _translate_placeholders(
                """
                UPDATE usage_ledger
                SET recorded_at = ?,
                    trace_started_at = ?,
                    provider_attempts = ?,
                    retry_attempts = ?,
                    reported_input_tokens = ?,
                    reported_output_tokens = ?,
                    reported_total_tokens = ?,
                    usage_available = ?,
                    status = ?,
                    metadata = ?
                WHERE project_id = ? AND trace_id = ? AND status = 'pending'
                """,
                self._db.dialect,
            ),
            (
                now_iso,
                started_iso,
                attempts_val,
                retry_val,
                event.input_tokens,
                event.output_tokens,
                event.total_tokens,
                usage_avail,
                event.request_status,
                meta_json,
                project_id,
                event.event_id,
            ),
        )
        rc = getattr(cur, "rowcount", 0)
        if (int(rc) if rc is not None else 0) == 0:
            self._record_unified_event_on_conn(conn, event)

    def release_quota_slot(self, project_id: str, reservation_id: str) -> None:
        """Release an unused pending quota reservation if upstream was never dialed."""
        if not reservation_id:
            return
        try:
            with self.atomic_project_transaction(project_id) as conn:
                cur = conn.cursor()
                cur.execute(
                    _translate_placeholders(
                        "DELETE FROM usage_ledger WHERE project_id = ? AND trace_id = ? AND status = 'pending'",
                        self._db.dialect,
                    ),
                    (project_id or "default", reservation_id),
                )
        except Exception:
            pass

    def reset_sdk_event_counter(self, project_id: str) -> int:
        """Reset diagnostic raw SDK event counter when project telemetry is purged."""
        with self._lock:
            return self._db.execute(
                "DELETE FROM sdk_event_counters WHERE project_id = ?",
                (project_id or "default",),
            )

    def reap_stale_pending_reservations(
        self, *, max_age_seconds: int = 600, now: Optional[datetime] = None
    ) -> int:
        """Cancel stale pending proxy reservations older than `max_age_seconds` so quota slots never leak."""
        cutoff = (now or datetime.now(timezone.utc)) - timedelta(seconds=max(60, int(max_age_seconds)))
        cutoff_iso = to_utc_iso(cutoff)
        now_iso = to_utc_iso(now or datetime.now(timezone.utc))
        reaped_meta = json.dumps({"reaped": True, "reason": "stale_pending_reservation"})
        with self._lock:
            return self._db.execute(
                """
                UPDATE usage_ledger
                SET status = 'cancelled',
                    logical_requests = 0,
                    provider_attempts = 0,
                    recorded_at = ?,
                    metadata = ?
                WHERE status = 'pending' AND trace_started_at < ?
                """,
                (now_iso, reaped_meta, cutoff_iso),
            )

    def close(self) -> None:
        with self._lock:
            if self._owns_db:
                self._db.close()
