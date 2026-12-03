"""Authenticated, project-isolated Platform API router (Milestone M6)."""

from __future__ import annotations

import hmac
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional

from fastapi import APIRouter, Body, Depends, Header, HTTPException, Query

from ecotrace.analysis.workload import AnalyticsFilter, WorkloadAnalyticsEngine
from ecotrace.impact.cost import CostCalculator
from ecotrace.optimization.advisor import OptimizationAdvisor
from ecotrace.platform.models import APIKeyRecord
from ecotrace.platform.store import PlatformStore
from ecotrace.platform.usage import PersistentUsageLedger
from ecotrace.storage.base import BaseStorage
from ecotrace.storage.models import (
    ProviderAttempt,
    Span,
    TelemetryStatus,
    Trace,
    UsageSource,
)
from ecotrace.utils.sanitization import redact_secrets


def _extract_bearer_token(
    authorization: Optional[str], x_api_key: Optional[str]
) -> Optional[str]:
    if x_api_key:
        return x_api_key.strip()
    if authorization and authorization.lower().startswith("bearer "):
        return authorization[7:].strip()
    return None


def _parse_iso_dt(value: Optional[str]) -> datetime:
    if not value:
        return datetime.now(timezone.utc)
    dt = datetime.fromisoformat(value)
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)


def create_platform_router(
    *,
    storage: BaseStorage,
    platform_store: PlatformStore,
    cost_calculator: Optional[CostCalculator] = None,
    admin_token: Optional[str] = None,
    allow_open_registration: bool = False,
    usage_ledger: Optional[PersistentUsageLedger] = None,
) -> APIRouter:
    """Create the `/api/v1` FastAPI router with strict project-level authorization."""
    router = APIRouter()
    effective_admin_token = admin_token if admin_token else None

    def _authenticate(
        required_scope: str,
    ) -> Callable[..., APIKeyRecord]:
        def _dep(
            authorization: Optional[str] = Header(None),
            x_api_key: Optional[str] = Header(None, alias="X-API-Key"),
        ) -> APIKeyRecord:
            raw = _extract_bearer_token(authorization, x_api_key)
            if not raw:
                raise HTTPException(status_code=401, detail="Missing API key")
            record = platform_store.verify_api_key(raw)
            if record is None:
                raise HTTPException(status_code=401, detail="Invalid or revoked API key")
            if not record.has_scope(required_scope):
                raise HTTPException(
                    status_code=403,
                    detail=f"API key lacks required scope: {required_scope}",
                )
            return record

        return _dep

    def _require_admin_registration(
        x_admin_token: Optional[str] = Header(None, alias="X-Admin-Token"),
    ) -> None:
        if effective_admin_token is None:
            if not allow_open_registration:
                raise HTTPException(
                    status_code=403,
                    detail="Project registration is disabled until ECOTRACE_ADMIN_TOKEN is configured",
                )
            return
        if not x_admin_token or not hmac.compare_digest(
            x_admin_token, effective_admin_token
        ):
            raise HTTPException(status_code=403, detail="Invalid admin token")

    # --- Project Registration & Key Management ---

    @router.post("/projects")
    async def register_project(
        payload: Dict[str, Any] = Body(...),
        _: None = Depends(_require_admin_registration),
    ) -> Dict[str, Any]:
        """Register a new project and issue its initial admin API key."""
        name = str(payload.get("name", "")).strip()
        if not name:
            raise HTTPException(status_code=422, detail="Project name is required")

        project = platform_store.create_project(
            name=name,
            slug=payload.get("slug"),
            owner_id=payload.get("owner_id"),
            retention_days=payload.get("retention_days"),
            capture_content_allowed=bool(payload.get("capture_content_allowed", False)),
            metadata=redact_secrets(payload.get("metadata") or {}),
        )
        raw_key, key_rec = platform_store.issue_api_key(
            project.project_id,
            name=str(payload.get("key_name", "default")),
            scopes=("read", "write", "admin"),
        )
        return {
            "project": project.to_dict(),
            "api_key": raw_key,
            "key_record": key_rec.to_public_dict(),
        }

    @router.get("/projects/me")
    async def get_my_project(
        auth: APIKeyRecord = Depends(_authenticate("read")),
    ) -> Dict[str, Any]:
        project = platform_store.get_project(auth.project_id)
        if project is None:
            raise HTTPException(status_code=404, detail="Project not found")
        return {"project": project.to_dict()}

    @router.get("/projects/keys")
    async def list_keys(
        auth: APIKeyRecord = Depends(_authenticate("admin")),
    ) -> Dict[str, Any]:
        records = platform_store.list_api_keys(auth.project_id)
        return {"keys": [k.to_public_dict() for k in records]}

    @router.post("/projects/keys")
    async def create_key(
        payload: Dict[str, Any] = Body(...),
        auth: APIKeyRecord = Depends(_authenticate("admin")),
    ) -> Dict[str, Any]:
        name = str(payload.get("name", "token")).strip() or "token"
        scopes = payload.get("scopes", ["read", "write"])
        if not isinstance(scopes, list) or not all(isinstance(s, str) for s in scopes):
            raise HTTPException(status_code=422, detail="Invalid scopes list")
        raw_key, rec = platform_store.issue_api_key(
            auth.project_id, name=name, scopes=scopes
        )
        return {"api_key": raw_key, "key_record": rec.to_public_dict()}

    @router.delete("/projects/keys/{key_id}")
    async def revoke_key(
        key_id: str,
        auth: APIKeyRecord = Depends(_authenticate("admin")),
    ) -> Dict[str, Any]:
        revoked = platform_store.revoke_api_key(key_id, project_id=auth.project_id)
        if not revoked:
            raise HTTPException(status_code=404, detail="API key not found in this project")
        return {"status": "revoked", "key_id": key_id}

    # --- Project-Scoped Telemetry Ingestion & Retrieval ---

    @router.post("/telemetry/traces")
    async def ingest_trace(
        payload: Dict[str, Any] = Body(...),
        auth: APIKeyRecord = Depends(_authenticate("write")),
    ) -> Dict[str, Any]:
        """Ingest a Trace payload strictly bound to the authenticated project."""
        requested_proj = payload.get("project")
        if requested_proj is not None and requested_proj != auth.project_id:
            raise HTTPException(
                status_code=403,
                detail="Cannot ingest telemetry into another project",
            )

        trace_id = str(payload.get("trace_id") or "")
        spans_in = payload.get("spans", [])
        spans: List[Span] = []
        for s_raw in spans_in:
            atts: List[ProviderAttempt] = []
            for a_raw in s_raw.get("attempts", []):
                atts.append(
                    ProviderAttempt(
                        provider=str(a_raw.get("provider", "generic")),
                        model=str(a_raw.get("model", "unknown")),
                        attempt_number=int(a_raw.get("attempt_number", len(atts) + 1)),
                        started_at=_parse_iso_dt(a_raw.get("started_at")),
                        ended_at=_parse_iso_dt(a_raw.get("ended_at")) if a_raw.get("ended_at") else None,
                        latency_ms=a_raw.get("latency_ms"),
                        ttft_ms=a_raw.get("ttft_ms"),
                        status=str(a_raw.get("status", TelemetryStatus.SUCCESS.value)),
                        error_type=a_raw.get("error_type"),
                        error_message=redact_secrets(a_raw.get("error_message")),
                        is_retry=bool(a_raw.get("is_retry", False)),
                        is_fallback=bool(a_raw.get("is_fallback", False)),
                        reported_input_tokens=a_raw.get("reported_input_tokens"),
                        reported_output_tokens=a_raw.get("reported_output_tokens"),
                        reported_total_tokens=a_raw.get("reported_total_tokens"),
                        usage_available=bool(a_raw.get("usage_available", False)),
                        usage_source=str(a_raw.get("usage_source", UsageSource.UNAVAILABLE.value)),
                        request_hash=a_raw.get("request_hash"),
                        metadata=redact_secrets(a_raw.get("metadata") or {}),
                    )
                )
            spans.append(
                Span(
                    name=str(s_raw.get("name", "span")),
                    kind=str(s_raw.get("kind", "custom")),
                    started_at=_parse_iso_dt(s_raw.get("started_at")),
                    ended_at=_parse_iso_dt(s_raw.get("ended_at")) if s_raw.get("ended_at") else None,
                    duration_ms=s_raw.get("duration_ms"),
                    status=str(s_raw.get("status", TelemetryStatus.SUCCESS.value)),
                    metadata=redact_secrets(s_raw.get("metadata") or {}),
                    attempts=atts,
                )
            )

        trace_kwargs: Dict[str, Any] = {
            "name": str(payload.get("name", "ai_request")),
            "project": auth.project_id,
            "session_id": payload.get("session_id"),
            "started_at": _parse_iso_dt(payload.get("started_at")),
            "ended_at": _parse_iso_dt(payload.get("ended_at")) if payload.get("ended_at") else None,
            "duration_ms": payload.get("duration_ms"),
            "status": str(payload.get("status", TelemetryStatus.SUCCESS.value)),
            "metadata": redact_secrets(payload.get("metadata") or {}),
            "spans": spans,
        }
        if trace_id:
            trace_kwargs["trace_id"] = trace_id
        trace = Trace(**trace_kwargs)
        storage.save_trace(trace)
        ledger_inserted: Optional[bool] = None
        if usage_ledger is not None:
            ledger_inserted = usage_ledger.record_trace_ingestion(trace)
        return {
            "status": "ingested",
            "trace_id": trace.trace_id,
            "project": auth.project_id,
            "ledger_recorded": ledger_inserted,
        }

    @router.get("/telemetry/traces")
    async def list_project_traces(
        status: Optional[str] = Query(None),
        limit: int = Query(50, ge=1, le=200),
        offset: int = Query(0, ge=0),
        auth: APIKeyRecord = Depends(_authenticate("read")),
    ) -> Dict[str, Any]:
        traces = storage.get_traces(
            project=auth.project_id, status=status, limit=limit, offset=offset
        )
        return {
            "project_id": auth.project_id,
            "total": storage.count_traces(project=auth.project_id, status=status),
            "traces": [t.to_dict() for t in traces],
        }

    @router.get("/telemetry/traces/{trace_id}")
    async def get_project_trace(
        trace_id: str,
        auth: APIKeyRecord = Depends(_authenticate("read")),
    ) -> Dict[str, Any]:
        trace = storage.get_trace(trace_id)
        if trace is None:
            raise HTTPException(status_code=404, detail="Trace not found")
        if trace.project != auth.project_id:
            raise HTTPException(status_code=403, detail="Access denied to cross-project trace")
        return trace.to_dict()

    # --- Usage, Analytics, Recommendations, Export & Deletion ---

    @router.get("/analytics")
    async def get_project_analytics(
        time_range: str = Query("all"),
        interval: str = Query("hour"),
        auth: APIKeyRecord = Depends(_authenticate("read")),
    ) -> Dict[str, Any]:
        traces = storage.get_traces(project=auth.project_id, limit=5000)
        engine = WorkloadAnalyticsEngine(cost_calculator=cost_calculator)
        report = engine.analyze(
            traces,
            AnalyticsFilter(project=auth.project_id, time_range=time_range, interval=interval),
        )
        return {"project_id": auth.project_id, "analytics": report.to_dict()}

    @router.get("/usage")
    async def get_project_usage(
        time_range: str = Query("all"),
        start_time: Optional[str] = Query(None),
        end_time: Optional[str] = Query(None),
        auth: APIKeyRecord = Depends(_authenticate("read")),
    ) -> Dict[str, Any]:
        if usage_ledger is not None:
            st = _parse_iso_dt(start_time) if start_time else None
            et = _parse_iso_dt(end_time) if end_time else None
            ledger_usage = usage_ledger.get_project_usage(
                auth.project_id, start_time=st, end_time=et
            )
            return {
                "project_id": auth.project_id,
                "source": "persistent_usage_ledger",
                "logical_requests": ledger_usage["logical_requests"],
                "total_attempts": ledger_usage["provider_attempts"],
                "retry_attempts": ledger_usage["retry_attempts"],
                "fallback_attempts": ledger_usage["fallback_attempts"],
                "sdk_events_recorded": ledger_usage["sdk_events_recorded"],
                "tokens": {
                    "total_input_tokens": ledger_usage["reported_input_tokens"],
                    "total_output_tokens": ledger_usage["reported_output_tokens"],
                    "total_tokens": ledger_usage["reported_total_tokens"],
                    "traces_with_usage": ledger_usage["traces_with_usage"],
                },
                "total_cost_usd": None,
            }
        traces = storage.get_traces(project=auth.project_id, limit=5000)
        engine = WorkloadAnalyticsEngine(cost_calculator=cost_calculator)
        report = engine.analyze(
            traces, AnalyticsFilter(project=auth.project_id, time_range=time_range)
        )
        return {
            "project_id": auth.project_id,
            "source": "trace_analytics",
            "logical_requests": report.total_requests,
            "total_attempts": report.total_attempts,
            "tokens": report.tokens.to_dict(),
            "total_cost_usd": report.total_cost_usd,
        }

    @router.get("/usage/audit")
    async def get_project_usage_audit(
        limit: int = Query(50, ge=1, le=200),
        offset: int = Query(0, ge=0),
        auth: APIKeyRecord = Depends(_authenticate("read")),
    ) -> Dict[str, Any]:
        if usage_ledger is None:
            return {"project_id": auth.project_id, "entries": []}
        entries = usage_ledger.get_audit_trail(
            auth.project_id, limit=limit, offset=offset
        )
        return {"project_id": auth.project_id, "entries": entries}

    @router.get("/recommendations")
    async def get_project_recommendations(
        auth: APIKeyRecord = Depends(_authenticate("read")),
    ) -> Dict[str, Any]:
        traces = storage.get_traces(project=auth.project_id, limit=5000)
        advisor = OptimizationAdvisor(cost_calculator=cost_calculator)
        recs = advisor.recommend(traces, project=auth.project_id)
        return {
            "project_id": auth.project_id,
            "total": len(recs),
            "recommendations": [r.to_dict() for r in recs],
        }

    @router.get("/export")
    async def export_project_data(
        auth: APIKeyRecord = Depends(_authenticate("read")),
    ) -> Dict[str, Any]:
        traces = storage.get_traces(project=auth.project_id, limit=10000)
        return {
            "project_id": auth.project_id,
            "exported_at": datetime.now(timezone.utc).isoformat(),
            "trace_count": len(traces),
            "traces": [t.to_dict() for t in traces],
        }

    @router.delete("/data")
    async def delete_project_data(
        auth: APIKeyRecord = Depends(_authenticate("admin")),
    ) -> Dict[str, Any]:
        deleted = storage.delete_project_data(auth.project_id)
        return {"project_id": auth.project_id, "deleted_records": deleted}

    return router
