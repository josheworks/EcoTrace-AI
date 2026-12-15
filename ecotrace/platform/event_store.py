"""Tenant-isolated repository for UnifiedEvents, Detections, and OptimizationRecords."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from ecotrace.events.schema import UnifiedEvent
from ecotrace.exceptions import StorageError
from ecotrace.storage.database import DatabaseAdapter, _translate_placeholders


def to_utc_datetime(dt: datetime) -> datetime:
    """Return a timezone-aware UTC datetime for consistent storage and range queries."""
    return dt.astimezone(timezone.utc) if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)


def to_utc_iso(dt: datetime) -> str:
    """Serialize any datetime as a normalized UTC ISO-8601 string for SQL ordering."""
    return to_utc_datetime(dt).isoformat()


def _parse_dt(raw: Any) -> datetime:
    if isinstance(raw, datetime):
        return to_utc_datetime(raw)
    dt = datetime.fromisoformat(str(raw))
    return to_utc_datetime(dt)


def _parse_json(raw: Any, default: Any) -> Any:
    if raw is None:
        return default
    if isinstance(raw, (dict, list)):
        return raw
    try:
        return json.loads(raw)
    except (TypeError, ValueError):
        return default


class CloudTelemetryRepository:
    """SQLite & PostgreSQL repository enforcing strict `(tenant_id, project_id)` isolation."""

    def __init__(self, db: DatabaseAdapter) -> None:
        self._db = db

    @property
    def db(self) -> DatabaseAdapter:
        return self._db

    # --- Unified Events ---

    def insert_event_idempotent(
        self, event: UnifiedEvent, *, conn: Any = None
    ) -> bool:
        """Persist a UnifiedEvent idempotently by `(tenant_id, project_id, event_id)`.

        Returns True if newly inserted, False if already present (replay).
        """
        if not event.tenant_id or not event.project_id:
            raise StorageError("UnifiedEvent requires non-empty tenant_id and project_id")

        row_id = f"ue_{uuid.uuid4().hex}"
        now_iso = datetime.now(timezone.utc).isoformat()
        ts_iso = to_utc_iso(event.timestamp)
        prompt_json = (
            json.dumps(event.prompt, default=str)
            if (event.content_captured and event.prompt is not None)
            else None
        )
        resp_text = event.response if event.content_captured else None
        sys_hash = (
            str(event.prompt_metadata.get("system_prompt_hash"))
            if isinstance(event.prompt_metadata, dict) and event.prompt_metadata.get("system_prompt_hash")
            else None
        )
        sql = """
            INSERT INTO unified_events (
                id, event_id, schema_version, tenant_id, project_id,
                trace_id, request_id, provider, model, integration_source,
                timestamp, endpoint, http_method, request_status, latency_ms,
                input_tokens, output_tokens, total_tokens,
                input_cost, output_cost, total_cost, currency,
                prompt_hash, normalized_prompt_hash, system_prompt_hash, prompt_metadata_json,
                response_status, error_type, finish_reason,
                environment, tags_json, metadata_json,
                content_captured, prompt_json, response_text, created_at
            ) VALUES (
                ?, ?, ?, ?, ?,
                ?, ?, ?, ?, ?,
                ?, ?, ?, ?, ?,
                ?, ?, ?,
                ?, ?, ?, ?,
                ?, ?, ?, ?,
                ?, ?, ?,
                ?, ?, ?,
                ?, ?, ?, ?
            )
            ON CONFLICT (tenant_id, project_id, event_id) DO NOTHING
        """
        params = (
            row_id,
            event.event_id,
            event.schema_version,
            event.tenant_id,
            event.project_id,
            event.trace_id,
            event.request_id,
            event.provider,
            event.model,
            event.integration_source,
            ts_iso,
            event.endpoint,
            event.http_method,
            event.request_status,
            event.latency_ms,
            event.input_tokens,
            event.output_tokens,
            event.total_tokens,
            event.input_cost,
            event.output_cost,
            event.total_cost,
            event.currency,
            event.prompt_hash,
            event.normalized_prompt_hash,
            sys_hash,
            json.dumps(event.prompt_metadata, default=str),
            event.response_status,
            event.error_type,
            event.finish_reason,
            event.environment,
            json.dumps(event.tags, default=str),
            json.dumps(event.metadata, default=str),
            1 if event.content_captured else 0,
            prompt_json,
            resp_text,
            now_iso,
        )

        try:
            if conn is not None:
                cur = conn.cursor()
                cur.execute(_translate_placeholders(sql, self._db.dialect), params)
                rc = getattr(cur, "rowcount", 0)
                return (int(rc) if rc is not None else 0) > 0
            affected = self._db.execute(sql, params)
            return affected > 0
        except Exception as exc:
            raise StorageError(f"Failed to persist unified event: {exc}") from exc

    def _row_to_event(self, r: Any) -> UnifiedEvent:
        captured = bool(r["content_captured"])
        prompt = _parse_json(r["prompt_json"], r["prompt_json"]) if (captured and r["prompt_json"] is not None) else None
        return UnifiedEvent(
            event_id=r["event_id"],
            schema_version=r["schema_version"],
            tenant_id=r["tenant_id"],
            project_id=r["project_id"],
            trace_id=r["trace_id"],
            request_id=r["request_id"],
            provider=r["provider"],
            model=r["model"],
            integration_source=r["integration_source"],
            timestamp=_parse_dt(r["timestamp"]),
            endpoint=r["endpoint"],
            http_method=r["http_method"],
            request_status=r["request_status"],
            latency_ms=r["latency_ms"],
            input_tokens=r["input_tokens"],
            output_tokens=r["output_tokens"],
            total_tokens=r["total_tokens"],
            input_cost=r["input_cost"],
            output_cost=r["output_cost"],
            total_cost=r["total_cost"],
            currency=r["currency"] or "USD",
            prompt_hash=r["prompt_hash"],
            normalized_prompt_hash=r["normalized_prompt_hash"],
            prompt_metadata=_parse_json(r["prompt_metadata_json"], {}),
            response_status=r["response_status"],
            error_type=r["error_type"],
            finish_reason=r["finish_reason"],
            environment=r["environment"],
            tags=_parse_json(r["tags_json"], []),
            metadata=_parse_json(r["metadata_json"], {}),
            content_captured=captured,
            prompt=prompt,
            response=r["response_text"] if captured else None,
        )

    def get_event(
        self,
        tenant_id: str,
        event_id: str,
        *,
        project_id: Optional[str] = None,
    ) -> Optional[UnifiedEvent]:
        if project_id is not None:
            row = self._db.fetchone(
                "SELECT * FROM unified_events WHERE tenant_id = ? AND project_id = ? AND event_id = ?",
                (tenant_id, project_id, event_id),
            )
        else:
            row = self._db.fetchone(
                "SELECT * FROM unified_events WHERE tenant_id = ? AND event_id = ?",
                (tenant_id, event_id),
            )
        return self._row_to_event(row) if row is not None else None

    def query_events(
        self,
        *,
        tenant_id: str,
        project_id: Optional[str] = None,
        provider: Optional[str] = None,
        model: Optional[str] = None,
        request_status: Optional[str] = None,
        integration_source: Optional[str] = None,
        environment: Optional[str] = None,
        start_time: Optional[datetime] = None,
        end_time: Optional[datetime] = None,
        search: Optional[str] = None,
        limit: int = 50,
        offset: int = 0,
    ) -> Tuple[List[UnifiedEvent], int]:
        clauses = ["tenant_id = ?"]
        params: List[Any] = [tenant_id]

        if project_id:
            clauses.append("project_id = ?")
            params.append(project_id)
        if provider:
            clauses.append("provider = ?")
            params.append(provider.strip().lower())
        if model:
            clauses.append("model = ?")
            params.append(model.strip())
        if request_status:
            clauses.append("request_status = ?")
            params.append(request_status.strip().lower())
        if integration_source:
            clauses.append("integration_source = ?")
            params.append(integration_source.strip().lower())
        if environment:
            clauses.append("environment = ?")
            params.append(environment.strip())
        if start_time is not None:
            clauses.append("timestamp >= ?")
            params.append(to_utc_iso(start_time))
        if end_time is not None:
            clauses.append("timestamp <= ?")
            params.append(to_utc_iso(end_time))
        if search and search.strip():
            like = f"%{search.strip().lower()}%"
            clauses.append(
                "(LOWER(event_id) LIKE ? OR LOWER(model) LIKE ? OR LOWER(provider) LIKE ? "
                "OR LOWER(COALESCE(trace_id, '')) LIKE ? OR LOWER(COALESCE(endpoint, '')) LIKE ?)"
            )
            params.extend([like, like, like, like, like])

        where = " AND ".join(clauses)
        count_row = self._db.fetchone(
            f"SELECT COUNT(*) AS cnt FROM unified_events WHERE {where}",
            params,
        )
        total = int(count_row["cnt"]) if count_row else 0

        rows = self._db.fetchall(
            f"SELECT * FROM unified_events WHERE {where} ORDER BY timestamp DESC, event_id DESC LIMIT ? OFFSET ?",
            [*params, limit, offset],
        )
        return [self._row_to_event(r) for r in rows], total

    def get_recent_captured_events(
        self,
        *,
        tenant_id: str,
        project_id: str,
        exclude_event_id: Optional[str] = None,
        limit: int = 100,
    ) -> List[UnifiedEvent]:
        if exclude_event_id:
            rows = self._db.fetchall(
                "SELECT * FROM unified_events "
                "WHERE tenant_id = ? AND project_id = ? AND content_captured = 1 "
                "AND prompt_json IS NOT NULL AND event_id != ? "
                "ORDER BY timestamp DESC, event_id DESC LIMIT ?",
                (tenant_id, project_id, exclude_event_id, limit),
            )
        else:
            rows = self._db.fetchall(
                "SELECT * FROM unified_events "
                "WHERE tenant_id = ? AND project_id = ? AND content_captured = 1 "
                "AND prompt_json IS NOT NULL "
                "ORDER BY timestamp DESC, event_id DESC LIMIT ?",
                (tenant_id, project_id, limit),
            )
        return [self._row_to_event(r) for r in rows]

    def get_duplicate_hash_stats(
        self,
        *,
        tenant_id: str,
        project_id: str,
        normalized_prompt_hash: str,
    ) -> Dict[str, Any]:
        agg = self._db.fetchone(
            """
            SELECT
                COUNT(*) AS cnt,
                SUM(total_tokens) AS sum_tokens,
                COUNT(total_tokens) AS tokens_count,
                SUM(total_cost) AS sum_cost,
                COUNT(total_cost) AS cost_count,
                MIN(total_tokens) AS first_tokens
            FROM unified_events
            WHERE tenant_id = ? AND project_id = ? AND normalized_prompt_hash = ?
            """,
            (tenant_id, project_id, normalized_prompt_hash),
        )
        sample_rows = self._db.fetchall(
            """
            SELECT event_id, model, provider, input_tokens, output_tokens, total_tokens, total_cost
            FROM unified_events
            WHERE tenant_id = ? AND project_id = ? AND normalized_prompt_hash = ?
            ORDER BY timestamp ASC, event_id ASC
            LIMIT 25
            """,
            (tenant_id, project_id, normalized_prompt_hash),
        )
        return {
            "count": int(agg["cnt"]) if agg else 0,
            "sum_tokens": int(agg["sum_tokens"]) if (agg and agg["sum_tokens"] is not None) else None,
            "tokens_count": int(agg["tokens_count"]) if agg else 0,
            "sum_cost": float(agg["sum_cost"]) if (agg and agg["sum_cost"] is not None) else None,
            "cost_count": int(agg["cost_count"]) if agg else 0,
            "samples": [dict(r) for r in sample_rows],
        }

    # --- Detections ---

    def upsert_detection(
        self,
        *,
        tenant_id: str,
        project_id: str,
        detection_type: str,
        fingerprint_hash: str,
        severity: str,
        title: str,
        description: str,
        occurrence_count: int,
        repeated_tokens: Optional[int],
        estimated_cost_impact: Optional[float],
        similarity_score: Optional[float],
        affected_event_ids: List[str],
        evidence: Dict[str, Any],
        status: str = "open",
    ) -> str:
        now_iso = datetime.now(timezone.utc).isoformat()
        det_id = f"det_{uuid.uuid4().hex[:16]}"
        self._db.execute(
            """
            INSERT INTO detections (
                detection_id, tenant_id, project_id, detection_type, fingerprint_hash,
                severity, title, description, occurrence_count, repeated_tokens,
                estimated_cost_impact, similarity_score, affected_event_ids_json,
                evidence_json, status, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT (tenant_id, project_id, detection_type, fingerprint_hash)
            DO UPDATE SET
                severity = excluded.severity,
                title = excluded.title,
                description = excluded.description,
                occurrence_count = excluded.occurrence_count,
                repeated_tokens = excluded.repeated_tokens,
                estimated_cost_impact = excluded.estimated_cost_impact,
                similarity_score = excluded.similarity_score,
                affected_event_ids_json = excluded.affected_event_ids_json,
                evidence_json = excluded.evidence_json,
                updated_at = excluded.updated_at
            """,
            (
                det_id,
                tenant_id,
                project_id,
                detection_type,
                fingerprint_hash,
                severity,
                title,
                description,
                occurrence_count,
                repeated_tokens,
                estimated_cost_impact,
                similarity_score,
                json.dumps(affected_event_ids[:50]),
                json.dumps(evidence, default=str),
                status,
                now_iso,
                now_iso,
            ),
        )
        return det_id

    def _row_to_detection(self, r: Any) -> Dict[str, Any]:
        return {
            "detection_id": r["detection_id"],
            "tenant_id": r["tenant_id"],
            "project_id": r["project_id"],
            "detection_type": r["detection_type"],
            "fingerprint_hash": r["fingerprint_hash"],
            "severity": r["severity"],
            "title": r["title"],
            "description": r["description"],
            "occurrence_count": r["occurrence_count"],
            "repeated_tokens": r["repeated_tokens"],
            "estimated_cost_impact": r["estimated_cost_impact"],
            "similarity_score": r["similarity_score"],
            "affected_event_ids": _parse_json(r["affected_event_ids_json"], []),
            "evidence": _parse_json(r["evidence_json"], {}),
            "status": r["status"],
            "metric_type": "estimated_opportunity",
            "created_at": r["created_at"],
            "updated_at": r["updated_at"],
        }

    def get_detection(
        self,
        *,
        tenant_id: str,
        project_id: str,
        detection_type: str,
        fingerprint_hash: str,
    ) -> Optional[Dict[str, Any]]:
        """Look up a single detection by its tenant-scoped composite key."""
        row = self._db.fetchone(
            """
            SELECT * FROM detections
            WHERE tenant_id = ? AND project_id = ? AND detection_type = ? AND fingerprint_hash = ?
            """,
            (tenant_id, project_id, detection_type, fingerprint_hash),
        )
        return self._row_to_detection(row) if row is not None else None

    def list_detections(
        self,
        *,
        tenant_id: str,
        project_id: Optional[str] = None,
        detection_type: Optional[str] = None,
        status: Optional[str] = None,
        start_time: Optional[datetime] = None,
        end_time: Optional[datetime] = None,
        limit: int = 50,
        offset: int = 0,
    ) -> Tuple[List[Dict[str, Any]], int]:
        clauses = ["tenant_id = ?"]
        params: List[Any] = [tenant_id]
        if project_id:
            clauses.append("project_id = ?")
            params.append(project_id)
        if detection_type:
            clauses.append("detection_type = ?")
            params.append(detection_type)
        if status and status.strip():
            clauses.append("status = ?")
            params.append(status.strip().lower())
        if start_time is not None:
            clauses.append("updated_at >= ?")
            params.append(to_utc_iso(start_time))
        if end_time is not None:
            clauses.append("updated_at <= ?")
            params.append(to_utc_iso(end_time))
        where = " AND ".join(clauses)
        cnt_row = self._db.fetchone(
            f"SELECT COUNT(*) AS cnt FROM detections WHERE {where}", params
        )
        total = int(cnt_row["cnt"]) if cnt_row else 0
        rows = self._db.fetchall(
            f"SELECT * FROM detections WHERE {where} ORDER BY updated_at DESC, detection_id DESC LIMIT ? OFFSET ?",
            [*params, limit, offset],
        )
        return [self._row_to_detection(r) for r in rows], total

    # --- Optimization Records (Verified Savings) ---

    def create_optimization_record(
        self,
        *,
        tenant_id: str,
        project_id: str,
        title: str,
        category: str,
        baseline_start: Optional[datetime] = None,
        baseline_end: Optional[datetime] = None,
        optimized_start: Optional[datetime] = None,
        optimized_end: Optional[datetime] = None,
        baseline_requests: int = 0,
        optimized_requests: int = 0,
        tokens_saved: Optional[int] = None,
        cost_saved_usd: Optional[float] = None,
        latency_delta_ms: Optional[float] = None,
        verified: bool = False,
        status: str = "proposed",
        notes: Optional[str] = None,
    ) -> Dict[str, Any]:
        opt_id = f"opt_{uuid.uuid4().hex[:16]}"
        now_iso = datetime.now(timezone.utc).isoformat()
        self._db.execute(
            """
            INSERT INTO optimization_records (
                optimization_id, tenant_id, project_id, title, category,
                baseline_start, baseline_end, optimized_start, optimized_end,
                baseline_requests, optimized_requests, tokens_saved,
                cost_saved_usd, latency_delta_ms, verified, status, notes, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                opt_id,
                tenant_id,
                project_id,
                title,
                category,
                baseline_start.isoformat() if baseline_start else None,
                baseline_end.isoformat() if baseline_end else None,
                optimized_start.isoformat() if optimized_start else None,
                optimized_end.isoformat() if optimized_end else None,
                baseline_requests,
                optimized_requests,
                tokens_saved,
                cost_saved_usd,
                latency_delta_ms,
                1 if verified else 0,
                status,
                notes,
                now_iso,
            ),
        )
        return {
            "optimization_id": opt_id,
            "tenant_id": tenant_id,
            "project_id": project_id,
            "title": title,
            "category": category,
            "baseline_requests": baseline_requests,
            "optimized_requests": optimized_requests,
            "tokens_saved": tokens_saved,
            "cost_saved_usd": cost_saved_usd,
            "latency_delta_ms": latency_delta_ms,
            "verified": verified,
            "status": status,
            "notes": notes,
            "created_at": now_iso,
        }

    def list_optimization_records(
        self,
        *,
        tenant_id: str,
        project_id: Optional[str] = None,
        limit: int = 50,
        offset: int = 0,
    ) -> List[Dict[str, Any]]:
        if project_id:
            rows = self._db.fetchall(
                "SELECT * FROM optimization_records WHERE tenant_id = ? AND project_id = ? "
                "ORDER BY created_at DESC, optimization_id DESC LIMIT ? OFFSET ?",
                (tenant_id, project_id, limit, offset),
            )
        else:
            rows = self._db.fetchall(
                "SELECT * FROM optimization_records WHERE tenant_id = ? "
                "ORDER BY created_at DESC, optimization_id DESC LIMIT ? OFFSET ?",
                (tenant_id, limit, offset),
            )
        return [
            {
                "optimization_id": r["optimization_id"],
                "tenant_id": r["tenant_id"],
                "project_id": r["project_id"],
                "title": r["title"],
                "category": r["category"],
                "baseline_start": r["baseline_start"],
                "baseline_end": r["baseline_end"],
                "optimized_start": r["optimized_start"],
                "optimized_end": r["optimized_end"],
                "baseline_requests": r["baseline_requests"],
                "optimized_requests": r["optimized_requests"],
                "tokens_saved": r["tokens_saved"],
                "cost_saved_usd": r["cost_saved_usd"],
                "latency_delta_ms": r["latency_delta_ms"],
                "verified": bool(r["verified"]),
                "status": r["status"],
                "notes": r["notes"],
                "created_at": r["created_at"],
            }
            for r in rows
        ]

    # --- Retention & Deletion ---

    def delete_project_telemetry(self, *, tenant_id: str, project_id: str) -> int:
        deleted = self._db.execute(
            "DELETE FROM unified_events WHERE tenant_id = ? AND project_id = ?",
            (tenant_id, project_id),
        )
        deleted += self._db.execute(
            "DELETE FROM detections WHERE tenant_id = ? AND project_id = ?",
            (tenant_id, project_id),
        )
        deleted += self._db.execute(
            "DELETE FROM optimization_records WHERE tenant_id = ? AND project_id = ?",
            (tenant_id, project_id),
        )
        return deleted

    def enforce_retention(
        self,
        *,
        tenant_id: str,
        project_id: str,
        retention_days: int,
        now: Optional[datetime] = None,
    ) -> int:
        breakdown = self.enforce_retention_detailed(
            tenant_id=tenant_id,
            project_id=project_id,
            retention_days=retention_days,
            now=now,
        )
        return int(breakdown["unified_events"])

    def enforce_retention_detailed(
        self,
        *,
        tenant_id: str,
        project_id: str,
        retention_days: int,
        now: Optional[datetime] = None,
    ) -> Dict[str, int]:
        """Purge expired cloud telemetry, detections, and unverified proposals while preserving billing/audit records."""
        if retention_days <= 0:
            return {"unified_events": 0, "detections": 0, "optimization_records": 0}
        cutoff = (now or datetime.now(timezone.utc)) - timedelta(days=retention_days)
        cutoff_iso = to_utc_iso(cutoff)
        del_events = self._db.execute(
            "DELETE FROM unified_events WHERE tenant_id = ? AND project_id = ? AND timestamp < ?",
            (tenant_id, project_id, cutoff_iso),
        )
        del_detections = self._db.execute(
            "DELETE FROM detections WHERE tenant_id = ? AND project_id = ? AND updated_at < ?",
            (tenant_id, project_id, cutoff_iso),
        )
        del_unverified_opt = self._db.execute(
            "DELETE FROM optimization_records WHERE tenant_id = ? AND project_id = ? AND verified = 0 AND created_at < ?",
            (tenant_id, project_id, cutoff_iso),
        )
        return {
            "unified_events": int(del_events),
            "detections": int(del_detections),
            "optimization_records": int(del_unverified_opt),
        }

    def cleanup_expired_security_state(self, *, now: Optional[datetime] = None) -> Dict[str, int]:
        """Remove expired/revoked dashboard sessions and stale rate-limit windows."""
        ref = now or datetime.now(timezone.utc)
        now_iso = to_utc_iso(ref)
        stale_rl_iso = to_utc_iso(ref - timedelta(days=1))
        sess_deleted = self._db.execute(
            "DELETE FROM dashboard_sessions WHERE expires_at < ? OR revoked = 1",
            (now_iso,),
        )
        user_sess_deleted = self._db.execute(
            "DELETE FROM user_sessions WHERE expires_at < ? OR revoked = 1",
            (now_iso,),
        )
        rl_deleted = self._db.execute(
            "DELETE FROM rate_limit_buckets WHERE updated_at < ?",
            (stale_rl_iso,),
        )
        return {
            "dashboard_sessions": int(sess_deleted),
            "user_sessions": int(user_sess_deleted),
            "rate_limit_buckets": int(rl_deleted),
        }
