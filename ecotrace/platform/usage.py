"""Persistent SQLite-backed Usage Ledger for SaaS & self-hosted metering (M10)."""

from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from ecotrace.exceptions import StorageError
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
    """Durable, idempotent per-project usage ledger backed by SQLite."""

    def __init__(self, db_path: str = "ecotrace.db") -> None:
        self._db_path = db_path
        self._lock = threading.RLock()
        try:
            self._conn = sqlite3.connect(db_path, check_same_thread=False)
            self._conn.row_factory = sqlite3.Row
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute(_CREATE_USAGE_LEDGER)
            self._conn.execute(_CREATE_SDK_EVENT_COUNTERS)
            for stmt in _INDEX_USAGE:
                self._conn.execute(stmt)
            self._conn.commit()
        except sqlite3.Error as exc:
            raise StorageError(f"Failed to initialize PersistentUsageLedger: {exc}") from exc

    def record_trace_ingestion(self, trace: Trace) -> bool:
        """Record a trace idempotently; returns True if newly inserted, False if duplicate."""
        project_id = trace.project or "default"
        attempts = trace.all_attempts
        retry_count = sum(1 for a in attempts if a.is_retry)
        fallback_count = sum(1 for a in attempts if a.is_fallback)
        usage = trace.usage_summary
        usage_avail = 1 if usage.get("usage_available") else 0

        entry_id = f"ldg_{uuid.uuid4().hex[:16]}"
        now_iso = datetime.now(timezone.utc).isoformat()
        started_iso = (
            trace.started_at.isoformat()
            if trace.started_at
            else now_iso
        )

        with self._lock:
            try:
                cur = self._conn.execute(
                    """
                    INSERT OR IGNORE INTO usage_ledger
                        (entry_id, project_id, trace_id, recorded_at, trace_started_at,
                         logical_requests, provider_attempts, retry_attempts, fallback_attempts,
                         reported_input_tokens, reported_output_tokens, reported_total_tokens,
                         usage_available, status, metadata)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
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
                self._conn.commit()
                return cur.rowcount > 0
            except sqlite3.Error as exc:
                raise StorageError(f"Failed to record trace in usage ledger: {exc}") from exc

    def record_sdk_events(self, project_id: str, count: int = 1) -> None:
        """Separately track raw SDK event counts without mixing with logical trace ledger."""
        if count <= 0:
            return
        now_iso = datetime.now(timezone.utc).isoformat()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO sdk_event_counters (project_id, event_count, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(project_id) DO UPDATE SET
                    event_count = sdk_event_counters.event_count + excluded.event_count,
                    updated_at = excluded.updated_at
                """,
                (project_id or "default", count, now_iso),
            )
            self._conn.commit()

    def get_project_usage(
        self,
        project_id: str,
        *,
        start_time: Optional[datetime] = None,
        end_time: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        """Query persisted usage metrics for a project with optional time bounds."""
        clauses = ["project_id = ?"]
        params: List[Any] = [project_id]
        if start_time is not None:
            clauses.append("trace_started_at >= ?")
            params.append(start_time.isoformat())
        if end_time is not None:
            clauses.append("trace_started_at <= ?")
            params.append(end_time.isoformat())

        where = " AND ".join(clauses)
        with self._lock:
            row = self._conn.execute(
                f"""
                SELECT
                    COUNT(*) AS entries,
                    COALESCE(SUM(logical_requests), 0) AS logical_requests,
                    COALESCE(SUM(provider_attempts), 0) AS provider_attempts,
                    COALESCE(SUM(retry_attempts), 0) AS retry_attempts,
                    COALESCE(SUM(fallback_attempts), 0) AS fallback_attempts,
                    COALESCE(SUM(usage_available), 0) AS traces_with_usage,
                    SUM(reported_input_tokens) AS reported_input_tokens,
                    SUM(reported_output_tokens) AS reported_output_tokens,
                    SUM(reported_total_tokens) AS reported_total_tokens
                FROM usage_ledger
                WHERE {where}
                """,
                params,
            ).fetchone()

            sdk_row = self._conn.execute(
                "SELECT event_count FROM sdk_event_counters WHERE project_id = ?",
                (project_id,),
            ).fetchone()

        has_usage = bool(row and row["traces_with_usage"] > 0)
        return {
            "project_id": project_id,
            "logical_requests": int(row["logical_requests"]) if row else 0,
            "provider_attempts": int(row["provider_attempts"]) if row else 0,
            "retry_attempts": int(row["retry_attempts"]) if row else 0,
            "fallback_attempts": int(row["fallback_attempts"]) if row else 0,
            "traces_with_usage": int(row["traces_with_usage"]) if row else 0,
            "reported_input_tokens": int(row["reported_input_tokens"]) if (has_usage and row["reported_input_tokens"] is not None) else None,
            "reported_output_tokens": int(row["reported_output_tokens"]) if (has_usage and row["reported_output_tokens"] is not None) else None,
            "reported_total_tokens": int(row["reported_total_tokens"]) if (has_usage and row["reported_total_tokens"] is not None) else None,
            "sdk_events_recorded": int(sdk_row["event_count"]) if sdk_row else 0,
        }

    def get_audit_trail(
        self, project_id: str, limit: int = 100, offset: int = 0
    ) -> List[Dict[str, Any]]:
        """Return chronological usage ledger audit records strictly for `project_id`."""
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT entry_id, project_id, trace_id, recorded_at, trace_started_at,
                       logical_requests, provider_attempts, retry_attempts, fallback_attempts,
                       reported_input_tokens, reported_output_tokens, reported_total_tokens,
                       usage_available, status, metadata
                FROM usage_ledger
                WHERE project_id = ?
                ORDER BY trace_started_at DESC
                LIMIT ? OFFSET ?
                """,
                (project_id, limit, offset),
            ).fetchall()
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
    ) -> QuotaStatus:
        """Evaluate whether a project is within its configured quota policy."""
        usage = self.get_project_usage(
            project_id, start_time=start_time, end_time=end_time
        )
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

    def close(self) -> None:
        with self._lock:
            self._conn.close()
