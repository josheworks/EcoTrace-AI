"""Authenticated, tenant-isolated Cloud Ingestion & Platform API router (/api/v1)."""

from __future__ import annotations

import asyncio
import hmac
import inspect
import logging
import os
import threading
from contextlib import nullcontext
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional, Sequence

from fastapi import APIRouter, Body, Depends, Header, HTTPException, Query, Request, Response
from fastapi.responses import JSONResponse

from ecotrace.analysis.workload import AnalyticsFilter, WorkloadAnalyticsEngine
from ecotrace.events.validation import check_tenant_payload_mismatch
from ecotrace.exceptions import StorageError, TenantConflictError, ValidationError
from ecotrace.impact.cost import CostCalculator
from ecotrace.optimization.advisor import OptimizationAdvisor
from ecotrace.platform.analytics import CloudAnalyticsEngine, VALID_TIME_RANGES
from ecotrace.platform.event_store import CloudTelemetryRepository, to_utc_datetime
from ecotrace.platform.models import APIKeyRecord, Project
from ecotrace.platform.pipeline import EventProcessingPipeline
from ecotrace.platform.security import build_error_payload
from ecotrace.platform.store import (
    ACCEPTED_KEY_PREFIXES,
    ALLOWED_SCOPES,
    PlatformStore,
)
from ecotrace.platform.usage import PersistentUsageLedger, QuotaPolicy
from ecotrace.storage.base import BaseStorage
from ecotrace.storage.models import (
    ProviderAttempt,
    Span,
    TelemetryStatus,
    Trace,
    UsageSource,
)
from ecotrace.utils.sanitization import redact_secrets, sanitize_error_message

_api_logger = logging.getLogger("ecotrace.platform.api")
_DASHBOARD_SESSION_COOKIE = "adomo_session"
_STATE_CHANGING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


def _is_https_request(request: Request) -> bool:
    if request.url.scheme == "https":
        return True
    fwd_proto = (request.headers.get("x-forwarded-proto") or "").split(",")[0].strip().lower()
    return fwd_proto == "https"


def _extract_bearer_token(
    authorization: Optional[str], x_api_key: Optional[str]
) -> Optional[str]:
    if x_api_key:
        return x_api_key.strip()
    if authorization and authorization.lower().startswith("bearer "):
        return authorization[7:].strip()
    return None


def _parse_iso_dt(value: Optional[str], *, strict: bool = False) -> datetime:
    if not value:
        return datetime.now(timezone.utc)
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError as exc:
        if strict:
            raise HTTPException(status_code=422, detail=f"Invalid ISO datetime: {value!r}") from exc
        raise
    return to_utc_datetime(dt)


def _parse_optional_dt(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    return _parse_iso_dt(value, strict=True)


def _validate_time_range(time_range: str) -> str:
    if time_range not in VALID_TIME_RANGES:
        raise HTTPException(
            status_code=422,
            detail=f"Unsupported time_range {time_range!r}; expected one of {VALID_TIME_RANGES}",
        )
    return time_range


def _parse_and_validate_window(
    time_range: str,
    start_time: Optional[str],
    end_time: Optional[str],
) -> tuple[Optional[datetime], Optional[datetime]]:
    _validate_time_range(time_range)
    st = _parse_optional_dt(start_time)
    et = _parse_optional_dt(end_time)
    if st is not None and et is not None and et < st:
        raise HTTPException(
            status_code=422,
            detail="end_time must be on or after start_time",
        )
    return st, et


def _resolve_time_window(
    time_range: str,
    start_time: Optional[str],
    end_time: Optional[str],
) -> tuple[Optional[datetime], Optional[datetime]]:
    st, et = _parse_and_validate_window(time_range, start_time, end_time)
    if st is None and time_range in ("1h", "24h", "7d", "30d"):
        deltas = {
            "1h": timedelta(hours=1),
            "24h": timedelta(hours=24),
            "7d": timedelta(days=7),
            "30d": timedelta(days=30),
        }
        st = datetime.now(timezone.utc) - deltas[time_range]
    return st, et


def _validate_key_prefix(payload: Dict[str, Any], default: str) -> str:
    if "key_prefix" not in payload or payload["key_prefix"] is None:
        return default
    raw = payload["key_prefix"]
    if not isinstance(raw, str) or raw not in ACCEPTED_KEY_PREFIXES:
        raise HTTPException(
            status_code=422,
            detail=f"Unsupported key_prefix; expected one of {ACCEPTED_KEY_PREFIXES}",
        )
    return raw


def _validate_scopes(
    payload: Dict[str, Any], default: Sequence[str]
) -> List[str]:
    if "scopes" not in payload or payload["scopes"] is None:
        return list(default)
    raw = payload["scopes"]
    if not isinstance(raw, list) or len(raw) == 0:
        raise HTTPException(status_code=422, detail="scopes must be a non-empty list")
    cleaned: List[str] = []
    for item in raw:
        if not isinstance(item, str) or not item.strip():
            raise HTTPException(status_code=422, detail="Each scope must be a non-empty string")
        s = item.strip().lower()
        if s not in ALLOWED_SCOPES:
            raise HTTPException(
                status_code=422,
                detail=f"Unsupported scope {item!r}; allowed: {sorted(ALLOWED_SCOPES)}",
            )
        if s not in cleaned:
            cleaned.append(s)
    return cleaned


def _validate_positive_expiry(
    payload: Dict[str, Any], *, reject_explicit_null: bool = False
) -> Optional[int]:
    if "expires_in_days" not in payload:
        return None
    val = payload["expires_in_days"]
    if val is None:
        if reject_explicit_null:
            raise HTTPException(
                status_code=422,
                detail="expires_in_days must be a positive integer when provided",
            )
        return None
    if isinstance(val, bool) or not isinstance(val, int) or val <= 0:
        raise HTTPException(
            status_code=422,
            detail="expires_in_days must be a positive integer",
        )
    return val


def _validate_optional_quota(payload: Dict[str, Any], field_name: str) -> Optional[int]:
    if field_name not in payload or payload[field_name] is None:
        return None
    val = payload[field_name]
    if isinstance(val, bool) or not isinstance(val, int) or val <= 0:
        raise HTTPException(
            status_code=422,
            detail=f"{field_name} must be a positive integer or null",
        )
    return val


def create_platform_router(
    *,
    storage: BaseStorage,
    platform_store: PlatformStore,
    cost_calculator: Optional[CostCalculator] = None,
    admin_token: Optional[str] = None,
    allow_open_registration: bool = False,
    usage_ledger: Optional[PersistentUsageLedger] = None,
    pipeline: Optional[EventProcessingPipeline] = None,
    analytics_engine: Optional[CloudAnalyticsEngine] = None,
    default_quota_policy: Optional[QuotaPolicy] = None,
    max_batch_size: int = 100,
    ingestion_timeout_seconds: float = 10.0,
    rate_limiter: Optional[Any] = None,
) -> APIRouter:
    """Create the `/api/v1` FastAPI router with strict tenant & project isolation."""
    router = APIRouter()
    effective_admin_token = admin_token if admin_token else None
    repo = CloudTelemetryRepository(platform_store.db)
    eff_pipeline = pipeline or EventProcessingPipeline(
        platform_store.db,
        cost_calculator=cost_calculator,
        usage_ledger=usage_ledger,
    )
    eff_analytics = analytics_engine or CloudAnalyticsEngine(
        platform_store.db, cost_calculator=cost_calculator
    )

    def _authenticate(
        required_scope: str,
    ) -> Callable[..., APIKeyRecord]:
        def _dep(
            request: Request,
            authorization: Optional[str] = Header(None),
            x_api_key: Optional[str] = Header(None, alias="X-API-Key"),
            x_csrf_token: Optional[str] = Header(None, alias="X-CSRF-Token"),
        ) -> APIKeyRecord:
            raw = _extract_bearer_token(authorization, x_api_key)
            if raw:
                record = platform_store.verify_api_key(raw)
                if record is None:
                    raise HTTPException(status_code=401, detail="Invalid, expired, or revoked API key")
                if not record.has_scope(required_scope):
                    raise HTTPException(
                        status_code=403,
                        detail=f"API key lacks required scope: {required_scope}",
                    )
                return record

            sess_cookie = request.cookies.get(_DASHBOARD_SESSION_COOKIE)
            if sess_cookie:
                verified = platform_store.verify_dashboard_session(sess_cookie)
                if verified is None:
                    raise HTTPException(
                        status_code=401, detail="Invalid, expired, or revoked dashboard session"
                    )
                sess, record = verified
                if request.method.upper() in _STATE_CHANGING_METHODS:
                    if not x_csrf_token or not hmac.compare_digest(
                        x_csrf_token.strip(), sess.csrf_token
                    ):
                        raise HTTPException(
                            status_code=403,
                            detail="Missing or invalid CSRF token",
                        )
                if not record.has_scope(required_scope):
                    raise HTTPException(
                        status_code=403,
                        detail=f"Session lacks required scope: {required_scope}",
                    )
                return record

            raise HTTPException(status_code=401, detail="Missing API key")

        return _dep

    @router.post("/auth/session")
    def create_dashboard_session(
        request: Request,
        response: Response,
        payload: Optional[Dict[str, Any]] = Body(default=None),
        authorization: Optional[str] = Header(None),
        x_api_key: Optional[str] = Header(None, alias="X-API-Key"),
    ) -> Dict[str, Any]:
        """Exchange a dashboard-scoped API key once for an HttpOnly server session + CSRF token."""
        body = payload if isinstance(payload, dict) else {}
        raw = _extract_bearer_token(authorization, x_api_key)
        if not raw and isinstance(body.get("api_key"), str):
            raw = body["api_key"].strip()
        if not raw:
            raise HTTPException(status_code=401, detail="Missing API key")
        record = platform_store.verify_api_key(raw)
        if record is None:
            raise HTTPException(status_code=401, detail="Invalid, expired, or revoked API key")
        if not record.has_scope("dashboard"):
            raise HTTPException(
                status_code=403,
                detail="API key lacks required scope: dashboard",
            )
        with platform_store.transaction() as tx_conn:
            raw_sess, sess = platform_store.create_dashboard_session(
                record, conn=tx_conn
            )
            platform_store.record_audit_log(
                tenant_id=record.tenant_id,
                project_id=record.project_id,
                actor_key_id=record.key_id,
                action="dashboard_session.created",
                resource_type="dashboard_session",
                resource_id=sess.session_id,
                request_id=getattr(request.state, "request_id", None),
                conn=tx_conn,
            )
        cookie_max_age = max(1, int((sess.expires_at - sess.created_at).total_seconds()))
        response.set_cookie(
            key=_DASHBOARD_SESSION_COOKIE,
            value=raw_sess,
            max_age=cookie_max_age,
            httponly=True,
            samesite="lax",
            secure=_is_https_request(request),
            path="/",
        )
        return {
            "authenticated": True,
            "session_id": sess.session_id,
            "csrf_token": sess.csrf_token,
            "tenant_id": record.tenant_id,
            "project_id": record.project_id,
            "scopes": list(record.scopes),
            "expires_at": sess.expires_at.isoformat(),
        }

    @router.get("/auth/session")
    def get_dashboard_session(request: Request, response: Response) -> Dict[str, Any]:
        """Check whether an active HttpOnly dashboard session exists and return its non-secret metadata + CSRF token."""
        sess_cookie = request.cookies.get(_DASHBOARD_SESSION_COOKIE)
        if not sess_cookie:
            return {"authenticated": False}
        verified = platform_store.verify_dashboard_session(sess_cookie)
        if verified is None:
            response.delete_cookie(key=_DASHBOARD_SESSION_COOKIE, path="/")
            return {"authenticated": False}
        sess, record = verified
        return {
            "authenticated": True,
            "session_id": sess.session_id,
            "csrf_token": sess.csrf_token,
            "tenant_id": record.tenant_id,
            "project_id": record.project_id,
            "scopes": list(record.scopes),
            "expires_at": sess.expires_at.isoformat(),
        }

    @router.delete("/auth/session")
    def delete_dashboard_session(
        request: Request,
        response: Response,
        x_csrf_token: Optional[str] = Header(None, alias="X-CSRF-Token"),
        authorization: Optional[str] = Header(None),
        x_api_key: Optional[str] = Header(None, alias="X-API-Key"),
    ) -> Dict[str, Any]:
        """Revoke the active HttpOnly dashboard session and clear the session cookie."""
        sess_cookie = request.cookies.get(_DASHBOARD_SESSION_COOKIE)
        if sess_cookie:
            verified = platform_store.verify_dashboard_session(sess_cookie)
            if verified is not None:
                sess, _rec = verified
                raw_key = _extract_bearer_token(authorization, x_api_key)
                if not raw_key:
                    if not x_csrf_token or not hmac.compare_digest(
                        x_csrf_token.strip(), sess.csrf_token
                    ):
                        raise HTTPException(
                            status_code=403, detail="Missing or invalid CSRF token"
                        )
            platform_store.revoke_dashboard_session(sess_cookie)
        response.delete_cookie(key=_DASHBOARD_SESSION_COOKIE, path="/")
        return {"authenticated": False, "revoked": True}

    def _require_admin_registration(
        authorization: Optional[str] = Header(None),
        x_admin_token: Optional[str] = Header(None, alias="X-Admin-Token"),
    ) -> None:
        if effective_admin_token is None:
            if not allow_open_registration:
                raise HTTPException(
                    status_code=403,
                    detail="Project registration is disabled until ECOTRACE_ADMIN_TOKEN is configured",
                )
            return
        token = x_admin_token.strip() if x_admin_token else None
        if not token and authorization and authorization.lower().startswith("bearer "):
            token = authorization[7:].strip()
        if not token or not hmac.compare_digest(
            token, effective_admin_token
        ):
            raise HTTPException(status_code=403, detail="Invalid admin token")

    def _enforce_project_scope(
        auth: APIKeyRecord, requested_project_id: Optional[str], *, conn: Any = None
    ) -> str:
        if requested_project_id is None:
            return auth.project_id
        if not isinstance(requested_project_id, str):
            raise HTTPException(status_code=422, detail="project_id must be a string")
        req_proj = requested_project_id.strip()
        if not req_proj:
            return auth.project_id
        if req_proj == auth.project_id:
            return auth.project_id
        if not auth.has_scope("admin"):
            raise HTTPException(
                status_code=403,
                detail="Cross-project access denied for project-scoped API key",
            )
        proj = platform_store.get_project(req_proj, tenant_id=auth.tenant_id, conn=conn)
        if proj is None:
            raise HTTPException(
                status_code=403,
                detail="Cross-tenant project access denied",
            )
        return proj.project_id

    def _resolve_project(
        auth: APIKeyRecord,
        requested_project_id: Optional[str] = None,
        *,
        conn: Any = None,
    ) -> Project:
        scoped_proj = _enforce_project_scope(auth, requested_project_id, conn=conn)
        proj = platform_store.get_project(
            scoped_proj, tenant_id=auth.tenant_id, conn=conn
        )
        if proj is None:
            raise HTTPException(status_code=404, detail="Authenticated project not found")
        return proj

    def _resolve_mutation_project(
        auth: APIKeyRecord,
        query_project_id: Optional[str] = None,
        payload: Optional[Dict[str, Any]] = None,
        *,
        conn: Any = None,
    ) -> Project:
        q_proj: Optional[str] = None
        if query_project_id is not None:
            q_proj = query_project_id.strip() or None

        b_proj: Optional[str] = None
        if payload is not None and "project_id" in payload and payload["project_id"] is not None:
            raw_b = payload["project_id"]
            if not isinstance(raw_b, str):
                raise HTTPException(status_code=422, detail="project_id must be a string")
            b_proj = raw_b.strip() or None

        if q_proj is not None:
            _enforce_project_scope(auth, q_proj, conn=conn)
        if b_proj is not None:
            _enforce_project_scope(auth, b_proj, conn=conn)
        if q_proj is not None and b_proj is not None and q_proj != b_proj:
            raise HTTPException(
                status_code=422,
                detail="Conflicting project_id in query parameter and request body",
            )
        return _resolve_project(auth, q_proj or b_proj, conn=conn)

    # --- Health & Readiness ---

    def _collect_health_checks() -> tuple[bool, bool, Dict[str, Any]]:
        db_ok = platform_store.db.ping()
        legacy_ok = True
        try:
            storage.count_traces()
        except Exception:
            legacy_ok = False
        migrations_ok = False
        applied_versions: List[int] = []
        if db_ok:
            try:
                applied_versions = platform_store.db.get_applied_versions()
                migrations_ok = 107 in applied_versions
            except Exception:
                migrations_ok = False
        rl_degraded = bool(getattr(rate_limiter, "degraded", False))
        checks: Dict[str, Any] = {
            "database": "ok" if db_ok else "unavailable",
            "legacy_storage": "ok" if legacy_ok else "unavailable",
            "migrations": "ok" if migrations_ok else "pending",
            "applied_migrations": applied_versions,
            "rate_limiter": "degraded_memory_fallback" if rl_degraded else "ok",
        }
        if rl_degraded and getattr(rate_limiter, "last_error", None):
            checks["rate_limiter_fallback_count"] = int(
                getattr(rate_limiter, "fallback_count", 0)
            )
        healthy = bool(db_ok and legacy_ok)
        ready = bool(db_ok and legacy_ok and migrations_ok)
        return healthy, ready, checks

    @router.get("/health")
    def api_health() -> JSONResponse:
        """Cloud API health check verifying database, legacy storage, and rate limiter status."""
        healthy, _ready, checks = _collect_health_checks()
        rl_degraded = checks.get("rate_limiter") != "ok"
        status = "healthy" if (healthy and not rl_degraded) else ("degraded" if healthy else "unavailable")
        code = 200 if healthy else 503
        return JSONResponse(
            status_code=code,
            content={
                "status": status,
                "database": checks["database"],
                "legacy_storage": checks["legacy_storage"],
                "rate_limiter": checks["rate_limiter"],
                "dialect": platform_store.db.dialect,
                "checks": checks,
                "version": "0.1.2",
            },
        )

    @router.get("/ready")
    def api_ready() -> JSONResponse:
        """Production readiness check verifying primary DB, legacy storage, and schema migrations."""
        _healthy, ready, checks = _collect_health_checks()
        return JSONResponse(
            status_code=200 if ready else 503,
            content={
                "status": "ready" if ready else "not_ready",
                "dialect": platform_store.db.dialect,
                "checks": checks,
                "version": "0.1.2",
            },
        )

    # --- Organization, Project Registration & Key Management ---

    @router.post("/organizations")
    def create_organization(
        request: Request,
        payload: Dict[str, Any] = Body(...),
        _: None = Depends(_require_admin_registration),
    ) -> Dict[str, Any]:
        """Create an Organization (tenant) with an initial project and `et_live_` admin key."""
        name = str(payload.get("name", "")).strip()
        if not name:
            raise HTTPException(status_code=422, detail="Organization name is required")
        proj_name = str(payload.get("project_name", "Default Project")).strip() or "Default Project"
        max_req = _validate_optional_quota(payload, "max_logical_requests")
        max_tok = _validate_optional_quota(payload, "max_reported_tokens")
        req_id = getattr(request.state, "request_id", None)
        with platform_store.transaction() as tx_conn:
            org = platform_store.create_organization(
                name=name,
                slug=payload.get("slug"),
                metadata=payload.get("metadata") or {},
                conn=tx_conn,
            )
            proj = platform_store.create_project(
                name=proj_name,
                tenant_id=org.org_id,
                environment=str(payload.get("environment", "production")),
                capture_content_allowed=bool(payload.get("capture_content_allowed", False)),
                max_logical_requests=max_req,
                max_reported_tokens=max_tok,
                conn=tx_conn,
            )
            raw_key, key_rec = platform_store.issue_api_key(
                proj.project_id,
                name="default-admin",
                scopes=("ingest", "dashboard", "read", "write", "admin"),
                key_prefix="et_live_",
                conn=tx_conn,
            )
            platform_store.record_audit_log(
                tenant_id=org.org_id,
                project_id=proj.project_id,
                actor_key_id=key_rec.key_id,
                action="organization.created",
                resource_type="organization",
                resource_id=org.org_id,
                request_id=req_id,
                conn=tx_conn,
            )
            platform_store.record_audit_log(
                tenant_id=org.org_id,
                project_id=proj.project_id,
                actor_key_id=key_rec.key_id,
                action="project.created",
                resource_type="project",
                resource_id=proj.project_id,
                request_id=req_id,
                conn=tx_conn,
            )
        return {
            "organization": org.to_dict(),
            "project": proj.to_dict(),
            "api_key": raw_key,
            "key_record": key_rec.to_public_dict(),
        }

    @router.post("/projects")
    def register_project(
        request: Request,
        payload: Dict[str, Any] = Body(...),
        _: None = Depends(_require_admin_registration),
    ) -> Dict[str, Any]:
        """Register a new project and issue its initial API key."""
        name = str(payload.get("name", "")).strip()
        if not name:
            raise HTTPException(status_code=422, detail="Project name is required")

        scopes = _validate_scopes(
            payload, ("ingest", "dashboard", "read", "write", "admin")
        )
        key_prefix = _validate_key_prefix(payload, "eco_")
        max_req = _validate_optional_quota(payload, "max_logical_requests")
        max_tok = _validate_optional_quota(payload, "max_reported_tokens")
        req_id = getattr(request.state, "request_id", None)

        with platform_store.transaction() as tx_conn:
            project = platform_store.create_project(
                name=name,
                tenant_id=payload.get("tenant_id") or payload.get("org_id"),
                slug=payload.get("slug"),
                owner_id=payload.get("owner_id"),
                environment=str(payload.get("environment", "production")),
                retention_days=payload.get("retention_days"),
                capture_content_allowed=bool(payload.get("capture_content_allowed", False)),
                max_logical_requests=max_req,
                max_reported_tokens=max_tok,
                metadata=redact_secrets(payload.get("metadata") or {}),
                conn=tx_conn,
            )
            raw_key, key_rec = platform_store.issue_api_key(
                project.project_id,
                name=str(payload.get("key_name", "default")),
                scopes=scopes,
                key_prefix=key_prefix,
                conn=tx_conn,
            )
            platform_store.record_audit_log(
                tenant_id=project.tenant_id,
                project_id=project.project_id,
                actor_key_id=key_rec.key_id,
                action="project.created",
                resource_type="project",
                resource_id=project.project_id,
                request_id=req_id,
                conn=tx_conn,
            )
        return {
            "project": project.to_dict(),
            "api_key": raw_key,
            "key_record": key_rec.to_public_dict(),
        }

    @router.get("/projects")
    def list_tenant_projects(
        auth: APIKeyRecord = Depends(_authenticate("dashboard")),
    ) -> Dict[str, Any]:
        """List projects belonging strictly to the authenticated tenant."""
        projects = platform_store.list_projects(tenant_id=auth.tenant_id)
        return {
            "tenant_id": auth.tenant_id,
            "projects": [p.to_dict() for p in projects if p.project_id == auth.project_id or auth.has_scope("admin")],
        }

    @router.get("/projects/me")
    def get_my_project(
        project_id: Optional[str] = Query(None),
        auth: APIKeyRecord = Depends(_authenticate("dashboard")),
    ) -> Dict[str, Any]:
        project = _resolve_project(auth, project_id)
        org = platform_store.get_organization(auth.tenant_id)
        return {
            "project": project.to_dict(),
            "organization": org.to_dict() if org else None,
        }

    @router.patch("/projects/me")
    def update_my_project_policy(
        request: Request,
        project_id: Optional[str] = Query(None),
        payload: Dict[str, Any] = Body(...),
        auth: APIKeyRecord = Depends(_authenticate("admin")),
    ) -> Dict[str, Any]:
        """Update selected project's retention, content-capture, or environment policy."""
        if not isinstance(payload, dict):
            raise HTTPException(status_code=422, detail="Payload must be a JSON object")

        kwargs: Dict[str, Any] = {}
        if "retention_days" in payload:
            r_days = payload["retention_days"]
            if r_days is not None and (isinstance(r_days, bool) or not isinstance(r_days, int) or r_days < 0):
                raise HTTPException(status_code=422, detail="retention_days must be a non-negative integer or null")
            kwargs["retention_days"] = r_days
        if "capture_content_allowed" in payload:
            if not isinstance(payload["capture_content_allowed"], bool):
                raise HTTPException(status_code=422, detail="capture_content_allowed must be a boolean")
            kwargs["capture_content_allowed"] = payload["capture_content_allowed"]
        if "environment" in payload:
            env_val = payload["environment"]
            if not isinstance(env_val, str) or not env_val.strip():
                raise HTTPException(status_code=422, detail="environment must be a non-empty string")
            kwargs["environment"] = env_val.strip()
        if "max_logical_requests" in payload:
            kwargs["max_logical_requests"] = _validate_optional_quota(payload, "max_logical_requests")
        if "max_reported_tokens" in payload:
            kwargs["max_reported_tokens"] = _validate_optional_quota(payload, "max_reported_tokens")

        with platform_store.transaction() as tx_conn:
            target_project = _resolve_mutation_project(
                auth, project_id, payload, conn=tx_conn
            )
            updated = platform_store.update_project_policy(
                target_project.project_id,
                tenant_id=auth.tenant_id,
                conn=tx_conn,
                **kwargs,
            )
            if updated is None:
                raise HTTPException(status_code=404, detail="Authenticated project not found")

            platform_store.record_audit_log(
                tenant_id=auth.tenant_id,
                project_id=target_project.project_id,
                actor_key_id=auth.key_id,
                action="project.policy_updated",
                resource_type="project",
                resource_id=target_project.project_id,
                request_id=getattr(request.state, "request_id", None),
                details={k: v for k, v in kwargs.items()},
                conn=tx_conn,
            )
        return {"project": updated.to_dict()}

    @router.post("/organizations/projects")
    def create_org_project(
        request: Request,
        payload: Dict[str, Any] = Body(...),
        auth: APIKeyRecord = Depends(_authenticate("admin")),
    ) -> Dict[str, Any]:
        """Create an additional project strictly within the authenticated organization."""
        req_tenant = payload.get("tenant_id") or payload.get("org_id")
        if req_tenant is not None and str(req_tenant).strip() != "" and str(req_tenant).strip() != auth.tenant_id:
            raise HTTPException(status_code=403, detail="Cannot create a project in another organization")
        name = str(payload.get("name", "")).strip()
        if not name:
            raise HTTPException(status_code=422, detail="Project name is required")

        ret_days = payload.get("retention_days")
        if ret_days is not None and (isinstance(ret_days, bool) or not isinstance(ret_days, int) or ret_days < 0):
            raise HTTPException(status_code=422, detail="retention_days must be a non-negative integer or null")

        scopes = _validate_scopes(
            payload, ("ingest", "dashboard", "read", "write", "admin")
        )
        key_prefix = _validate_key_prefix(payload, "et_live_")
        max_req = _validate_optional_quota(payload, "max_logical_requests")
        max_tok = _validate_optional_quota(payload, "max_reported_tokens")
        req_id = getattr(request.state, "request_id", None)

        with platform_store.transaction() as tx_conn:
            project = platform_store.create_project(
                name=name,
                tenant_id=auth.tenant_id,
                slug=payload.get("slug"),
                owner_id=payload.get("owner_id"),
                environment=str(payload.get("environment", "production")),
                retention_days=ret_days,
                capture_content_allowed=bool(payload.get("capture_content_allowed", False)),
                max_logical_requests=max_req,
                max_reported_tokens=max_tok,
                metadata=redact_secrets(payload.get("metadata") or {}),
                conn=tx_conn,
            )
            raw_key, key_rec = platform_store.issue_api_key(
                project.project_id,
                name=str(payload.get("key_name", "default")),
                scopes=scopes,
                key_prefix=key_prefix,
                conn=tx_conn,
            )
            platform_store.record_audit_log(
                tenant_id=auth.tenant_id,
                project_id=project.project_id,
                actor_key_id=auth.key_id,
                action="project.created",
                resource_type="project",
                resource_id=project.project_id,
                request_id=req_id,
                conn=tx_conn,
            )
        return {
            "project": project.to_dict(),
            "api_key": raw_key,
            "key_record": key_rec.to_public_dict(),
        }

    @router.get("/organizations/users")
    def list_org_users(
        auth: APIKeyRecord = Depends(_authenticate("admin")),
    ) -> Dict[str, Any]:
        """List users belonging to the authenticated organization."""
        users = platform_store.list_users(auth.tenant_id)
        return {
            "tenant_id": auth.tenant_id,
            "users": [u.to_dict() for u in users],
        }

    @router.post("/organizations/users")
    def create_org_user(
        request: Request,
        payload: Dict[str, Any] = Body(...),
        auth: APIKeyRecord = Depends(_authenticate("admin")),
    ) -> Dict[str, Any]:
        """Create a user strictly within the authenticated organization."""
        req_org = payload.get("org_id") or payload.get("tenant_id")
        if req_org is not None and str(req_org).strip() != "" and str(req_org).strip() != auth.tenant_id:
            raise HTTPException(status_code=403, detail="Cannot create a user in another organization")
        email = str(payload.get("email", "")).strip().lower()
        if not email or "@" not in email:
            raise HTTPException(status_code=422, detail="Valid user email is required")
        role = str(payload.get("role", "member")).strip().lower()
        if role not in ("owner", "admin", "member", "viewer"):
            raise HTTPException(status_code=422, detail="role must be one of owner, admin, member, viewer")
        name = str(payload.get("name", "")).strip()
        with platform_store.transaction() as tx_conn:
            try:
                user = platform_store.create_user(
                    auth.tenant_id, email=email, name=name, role=role, conn=tx_conn
                )
            except Exception as exc:
                msg = str(exc).lower()
                if any(tok in msg for tok in ("unique", "constraint", "duplicate", "already exists")):
                    raise HTTPException(status_code=409, detail="User with this email already exists") from exc
                raise

            platform_store.record_audit_log(
                tenant_id=auth.tenant_id,
                project_id=auth.project_id,
                actor_key_id=auth.key_id,
                action="user.created",
                resource_type="user",
                resource_id=user.user_id,
                request_id=getattr(request.state, "request_id", None),
                details={"role": role},
                conn=tx_conn,
            )
        return {"user": user.to_dict()}

    @router.get("/projects/keys")
    def list_keys(
        project_id: Optional[str] = Query(None),
        auth: APIKeyRecord = Depends(_authenticate("admin")),
    ) -> Dict[str, Any]:
        scoped_proj = _enforce_project_scope(auth, project_id)
        records = platform_store.list_api_keys(scoped_proj, tenant_id=auth.tenant_id)
        return {"project_id": scoped_proj, "keys": [k.to_public_dict() for k in records]}

    @router.post("/projects/keys")
    def create_key(
        request: Request,
        project_id: Optional[str] = Query(None),
        payload: Dict[str, Any] = Body(...),
        auth: APIKeyRecord = Depends(_authenticate("admin")),
    ) -> Dict[str, Any]:
        if not isinstance(payload, dict):
            raise HTTPException(status_code=422, detail="Payload must be a JSON object")
        name = str(payload.get("name", "token")).strip() or "token"
        scopes = _validate_scopes(payload, ("ingest", "dashboard"))
        expires_in_days = _validate_positive_expiry(payload, reject_explicit_null=False)
        key_prefix = _validate_key_prefix(payload, "et_live_")
        req_id = getattr(request.state, "request_id", None)
        with platform_store.transaction() as tx_conn:
            target_project = _resolve_mutation_project(
                auth, project_id, payload, conn=tx_conn
            )
            raw_key, rec = platform_store.issue_api_key(
                target_project.project_id,
                name=name,
                scopes=scopes,
                key_prefix=key_prefix,
                expires_in_days=expires_in_days,
                conn=tx_conn,
            )
            platform_store.record_audit_log(
                tenant_id=auth.tenant_id,
                project_id=target_project.project_id,
                actor_key_id=auth.key_id,
                action="api_key.created",
                resource_type="api_key",
                resource_id=rec.key_id,
                request_id=req_id,
                details={"name": name, "scopes": scopes},
                conn=tx_conn,
            )
        return {"api_key": raw_key, "key_record": rec.to_public_dict()}

    @router.post("/projects/keys/{key_id}/rotate")
    def rotate_key(
        request: Request,
        key_id: str,
        project_id: Optional[str] = Query(None),
        payload: Optional[Dict[str, Any]] = Body(default=None),
        auth: APIKeyRecord = Depends(_authenticate("admin")),
    ) -> Dict[str, Any]:
        if payload is not None and not isinstance(payload, dict):
            raise HTTPException(status_code=422, detail="Payload must be a JSON object")
        body = payload or {}
        revoke_old = bool(body.get("revoke_old", True))
        expires_in_days = _validate_positive_expiry(body, reject_explicit_null=True)
        key_prefix = _validate_key_prefix(body, "et_live_")
        req_id = getattr(request.state, "request_id", None)
        with platform_store.transaction() as tx_conn:
            target_project = _resolve_mutation_project(
                auth, project_id, body, conn=tx_conn
            )
            rotated = platform_store.rotate_api_key(
                key_id,
                project_id=target_project.project_id,
                tenant_id=auth.tenant_id,
                revoke_old=revoke_old,
                expires_in_days=expires_in_days,
                key_prefix=key_prefix,
                conn=tx_conn,
            )
            if rotated is None:
                raise HTTPException(status_code=404, detail="Active API key not found in this project")
            raw_new, rec_new = rotated
            platform_store.record_audit_log(
                tenant_id=auth.tenant_id,
                project_id=target_project.project_id,
                actor_key_id=auth.key_id,
                action="api_key.rotated",
                resource_type="api_key",
                resource_id=rec_new.key_id,
                request_id=req_id,
                details={"rotated_from_key_id": key_id, "revoke_old": revoke_old},
                conn=tx_conn,
            )
        return {"api_key": raw_new, "key_record": rec_new.to_public_dict()}

    @router.delete("/projects/keys/{key_id}")
    def revoke_key(
        request: Request,
        key_id: str,
        project_id: Optional[str] = Query(None),
        auth: APIKeyRecord = Depends(_authenticate("admin")),
    ) -> Dict[str, Any]:
        req_id = getattr(request.state, "request_id", None)
        with platform_store.transaction() as tx_conn:
            target_project = _resolve_project(auth, project_id, conn=tx_conn)
            revoked = platform_store.revoke_api_key(
                key_id,
                project_id=target_project.project_id,
                tenant_id=auth.tenant_id,
                conn=tx_conn,
            )
            if not revoked:
                raise HTTPException(status_code=404, detail="API key not found in this project")
            platform_store.record_audit_log(
                tenant_id=auth.tenant_id,
                project_id=target_project.project_id,
                actor_key_id=auth.key_id,
                action="api_key.revoked",
                resource_type="api_key",
                resource_id=key_id,
                request_id=req_id,
                conn=tx_conn,
            )
        return {"status": "revoked", "key_id": key_id}

    @router.get("/audit-logs")
    def get_audit_logs(
        project_id: Optional[str] = Query(None),
        limit: int = Query(50, ge=1, le=200),
        offset: int = Query(0, ge=0),
        auth: APIKeyRecord = Depends(_authenticate("admin")),
    ) -> Dict[str, Any]:
        if project_id is not None:
            proj = platform_store.get_project(project_id, tenant_id=auth.tenant_id)
            if proj is None:
                raise HTTPException(
                    status_code=403,
                    detail="Cross-tenant project audit access denied",
                )
        total_logs = platform_store.count_audit_logs(
            auth.tenant_id, project_id=project_id
        )
        logs = platform_store.list_audit_logs(
            auth.tenant_id, project_id=project_id, limit=limit, offset=offset
        )
        return {
            "tenant_id": auth.tenant_id,
            "project_id": project_id,
            "total": total_logs,
            "limit": limit,
            "offset": offset,
            "audit_logs": [l.to_dict() for l in logs],
        }

    # --- Cloud Unified Event Ingestion (SDK & Proxy) ---

    def _check_project_quota_or_error(
        project: Project,
        *,
        event_or_trace_key: Optional[str] = None,
    ) -> Optional[str]:
        """Return rejection reason if project quota is exceeded for a non-replay request."""
        if usage_ledger is None:
            return None
        policy = usage_ledger.resolve_effective_quota(project, default_quota_policy)
        if policy is None:
            return None
        if event_or_trace_key and usage_ledger.has_event_recorded(project.project_id, event_or_trace_key):
            return None
        status = usage_ledger.check_quota(project.project_id, policy)
        if not status.allowed:
            return status.reason or "Project usage quota exceeded"
        return None

    @router.post("/ingest/events")
    async def ingest_event(
        request: Request,
        payload: Dict[str, Any] = Body(...),
        auth: APIKeyRecord = Depends(_authenticate("ingest")),
    ) -> Any:
        """Validate, normalize, redact, and idempotently ingest a single UnifiedEvent."""
        if not isinstance(payload, dict):
            raise HTTPException(status_code=422, detail="Payload must be a JSON object")

        mismatch = check_tenant_payload_mismatch(
            payload, auth_tenant_id=auth.tenant_id, auth_project_id=auth.project_id
        )
        if mismatch is not None:
            raise HTTPException(status_code=403, detail=mismatch[1])

        project = _resolve_project(auth)
        req_id = getattr(request.state, "request_id", None)
        trace_id = getattr(request.state, "trace_id", None)

        timeout_ms = max(100, int(float(ingestion_timeout_seconds) * 1000))

        def _run() -> Any:
            return eff_pipeline.process_raw_event_with_quota(
                payload,
                project=project,
                default_policy=default_quota_policy,
                usage_ledger=usage_ledger,
                statement_timeout_ms=timeout_ms,
            )

        try:
            res = await asyncio.wait_for(
                asyncio.to_thread(_run), timeout=ingestion_timeout_seconds
            )
        except ValidationError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        except StorageError as exc:
            raise HTTPException(
                status_code=503, detail="Database error during event ingestion"
            ) from exc
        except asyncio.TimeoutError as exc:
            raise HTTPException(status_code=408, detail="Event ingestion timed out") from exc

        if res.quota_exceeded:
            return JSONResponse(
                status_code=429,
                content=build_error_payload(
                    code="quota_exceeded",
                    message=res.quota_reason or "Project usage quota exceeded",
                    request_id=req_id,
                    trace_id=trace_id,
                ),
            )

        return {
            "status": "duplicate_ignored" if res.duplicate_replay else "ingested",
            "event_id": res.event_id,
            "duplicate_replay": res.duplicate_replay,
            "tenant_id": res.tenant_id,
            "project_id": res.project_id,
            "detections_triggered": res.detections_triggered,
            "request_id": req_id,
            "trace_id": trace_id,
        }

    @router.post("/ingest/batch")
    async def ingest_batch(
        request: Request,
        payload: Dict[str, Any] = Body(...),
        auth: APIKeyRecord = Depends(_authenticate("ingest")),
    ) -> JSONResponse:
        """Ingest a batch of UnifiedEvents with per-item validation and idempotency."""
        req_id = getattr(request.state, "request_id", None)
        trace_id = getattr(request.state, "trace_id", None)
        events_in = payload.get("events") if isinstance(payload, dict) else None
        if not isinstance(events_in, list) or len(events_in) == 0:
            raise HTTPException(status_code=422, detail="'events' must be a non-empty list")
        if len(events_in) > max_batch_size:
            raise HTTPException(
                status_code=413,
                detail=f"Batch size {len(events_in)} exceeds max_batch_size of {max_batch_size}",
            )

        project = _resolve_project(auth)
        cancel_event = threading.Event()
        timeout_ms = max(100, int(float(ingestion_timeout_seconds) * 1000))

        def _process_batch() -> Dict[str, Any]:
            accepted = 0
            duplicates = 0
            errors: List[Dict[str, Any]] = []
            results: List[Dict[str, Any]] = []

            for idx, item in enumerate(events_in):
                if cancel_event.is_set():
                    break
                if not isinstance(item, dict):
                    errors.append({"index": idx, "code": "validation_error", "message": "Item must be an object"})
                    continue
                mismatch = check_tenant_payload_mismatch(
                    item, auth_tenant_id=auth.tenant_id, auth_project_id=auth.project_id
                )
                if mismatch is not None:
                    errors.append({"index": idx, "code": "forbidden", "message": mismatch[1]})
                    continue
                try:
                    res = eff_pipeline.process_raw_event_with_quota(
                        item,
                        project=project,
                        default_policy=default_quota_policy,
                        usage_ledger=usage_ledger,
                        statement_timeout_ms=timeout_ms,
                    )
                    if res.quota_exceeded:
                        errors.append(
                            {
                                "index": idx,
                                "code": "quota_exceeded",
                                "message": res.quota_reason or "Project usage quota exceeded",
                            }
                        )
                        continue
                    if res.duplicate_replay:
                        duplicates += 1
                    else:
                        accepted += 1
                    results.append(
                        {
                            "index": idx,
                            "event_id": res.event_id,
                            "status": "duplicate_ignored" if res.duplicate_replay else "ingested",
                            "duplicate_replay": res.duplicate_replay,
                        }
                    )
                except ValidationError as exc:
                    errors.append({"index": idx, "code": "validation_error", "message": str(exc)})

            return {
                "tenant_id": auth.tenant_id,
                "project_id": auth.project_id,
                "total_received": len(events_in),
                "accepted_count": accepted,
                "duplicate_count": duplicates,
                "rejected_count": len(errors),
                "results": results,
                "errors": errors,
                "request_id": req_id,
                "trace_id": trace_id,
            }

        try:
            summary = await asyncio.wait_for(
                asyncio.to_thread(_process_batch), timeout=ingestion_timeout_seconds
            )
        except StorageError as exc:
            raise HTTPException(
                status_code=503, detail="Database error during batch ingestion"
            ) from exc
        except asyncio.TimeoutError as exc:
            cancel_event.set()
            raise HTTPException(status_code=408, detail="Batch ingestion timed out") from exc

        if summary["accepted_count"] == 0 and summary["duplicate_count"] == 0 and summary["rejected_count"] > 0:
            if any(e["code"] == "forbidden" for e in summary["errors"]):
                return JSONResponse(status_code=403, content=summary)
            if any(e["code"] == "quota_exceeded" for e in summary["errors"]):
                return JSONResponse(
                    status_code=429,
                    content={
                        **summary,
                        **build_error_payload(
                            code="quota_exceeded",
                            message="Project usage quota exceeded",
                            request_id=req_id,
                            trace_id=trace_id,
                            details=summary["errors"],
                        ),
                    },
                )
            return JSONResponse(
                status_code=422,
                content={
                    **summary,
                    **build_error_payload(
                        code="batch_validation_failed",
                        message="All events in batch failed validation",
                        request_id=req_id,
                        trace_id=trace_id,
                        details=summary["errors"],
                    ),
                },
            )
        status_code = 207 if summary["rejected_count"] > 0 else 200
        return JSONResponse(status_code=status_code, content=summary)

    # --- Cloud Query, Overview, Analytics, Detections & Savings ---

    def _load_legacy_traces(
        scoped_proj: str,
        *,
        page_size: int = 500,
        max_traces: int = 50_000,
    ) -> Dict[str, Any]:
        traces: List[Trace] = []
        try:
            total_count = int(storage.count_traces(project=scoped_proj))
        except Exception as exc:
            msg = sanitize_error_message(exc)
            _api_logger.warning(
                "Failed to count legacy traces for project %s: %s",
                scoped_proj,
                msg,
            )
            return {
                "traces": [],
                "total_count": None,
                "loaded_count": 0,
                "complete": False,
                "status": "error",
                "error": "Legacy trace count failed; legacy data unavailable.",
            }

        if total_count <= 0:
            return {
                "traces": [],
                "total_count": 0,
                "loaded_count": 0,
                "complete": True,
                "status": "complete",
                "error": None,
            }

        offset = 0
        while len(traces) < total_count:
            if len(traces) >= max_traces:
                err_msg = (
                    f"Legacy trace pagination limit ({max_traces}) reached "
                    f"while loading {total_count} traces"
                )
                _api_logger.warning(
                    "Truncated legacy trace load for project %s: %s",
                    scoped_proj,
                    err_msg,
                )
                return {
                    "traces": traces,
                    "total_count": total_count,
                    "loaded_count": len(traces),
                    "complete": False,
                    "status": "partial",
                    "error": err_msg,
                }
            batch_limit = min(page_size, max_traces - len(traces))
            try:
                batch = storage.get_traces(
                    project=scoped_proj, limit=batch_limit, offset=offset
                )
            except Exception as exc:
                msg = sanitize_error_message(exc)
                _api_logger.warning(
                    "Failed loading legacy traces for project %s at offset %s: %s",
                    scoped_proj,
                    offset,
                    msg,
                )
                return {
                    "traces": traces,
                    "total_count": total_count,
                    "loaded_count": len(traces),
                    "complete": False,
                    "status": "error",
                    "error": f"Legacy trace query failed at offset {offset}.",
                }
            if not batch:
                err_msg = (
                    f"Legacy trace pagination stopped early at offset {offset}: "
                    f"empty page returned after loading {len(traces)} of {total_count} traces"
                )
                _api_logger.warning(
                    "Incomplete legacy trace load for project %s: %s",
                    scoped_proj,
                    err_msg,
                )
                return {
                    "traces": traces,
                    "total_count": total_count,
                    "loaded_count": len(traces),
                    "complete": False,
                    "status": "partial",
                    "error": err_msg,
                }
            traces.extend(batch)
            offset += len(batch)
            if len(batch) < batch_limit and len(traces) < total_count:
                err_msg = (
                    f"Legacy trace pagination returned short page at offset {offset - len(batch)} "
                    f"({len(batch)} < {batch_limit}); loaded {len(traces)} of {total_count} traces"
                )
                _api_logger.warning(
                    "Incomplete legacy trace load for project %s: %s",
                    scoped_proj,
                    err_msg,
                )
                return {
                    "traces": traces,
                    "total_count": total_count,
                    "loaded_count": len(traces),
                    "complete": False,
                    "status": "partial",
                    "error": err_msg,
                }

        if len(traces) < total_count:
            err_msg = (
                f"Legacy trace load incomplete: loaded {len(traces)} of {total_count} traces"
            )
            _api_logger.warning(
                "Incomplete legacy trace load for project %s: %s",
                scoped_proj,
                err_msg,
            )
            return {
                "traces": traces,
                "total_count": total_count,
                "loaded_count": len(traces),
                "complete": False,
                "status": "partial",
                "error": err_msg,
            }

        return {
            "traces": traces,
            "total_count": total_count,
            "loaded_count": len(traces),
            "complete": True,
            "status": "complete",
            "error": None,
        }

    def _build_reconciliation_envelope(
        legacy_load: Dict[str, Any],
        reconciled_count: int,
        reconciled_payload: Optional[Dict[str, Any]] = None,
    ) -> tuple[bool, List[str], Dict[str, Any]]:
        legacy_complete = bool(legacy_load["complete"])
        warnings: List[str] = []
        if not legacy_complete:
            warnings.append(
                legacy_load.get("error")
                or "Legacy trace telemetry failed to load completely; analytics reflect available Cloud telemetry."
            )
        retry_complete = True
        if reconciled_payload is not None:
            retry_rec = reconciled_payload.get("retry_reconciliation") or {}
            retry_complete = bool(retry_rec.get("complete", True))
            for w in reconciled_payload.get("warnings") or []:
                if w not in warnings:
                    warnings.append(w)
        meta = {
            "complete": legacy_complete,
            "status": legacy_load["status"],
            "total_legacy_traces": legacy_load["total_count"],
            "loaded_legacy_traces": legacy_load["loaded_count"],
            "reconciled_legacy_traces": reconciled_count,
            "error": legacy_load.get("error"),
        }
        return (legacy_complete and retry_complete), warnings, meta

    @router.get("/overview")
    def get_cloud_overview(
        time_range: str = Query("all"),
        start_time: Optional[str] = Query(None),
        end_time: Optional[str] = Query(None),
        project_id: Optional[str] = Query(None),
        auth: APIKeyRecord = Depends(_authenticate("dashboard")),
    ) -> Dict[str, Any]:
        scoped_proj = _enforce_project_scope(auth, project_id)
        st, et = _parse_and_validate_window(time_range, start_time, end_time)
        legacy_load = _load_legacy_traces(scoped_proj)
        if legacy_load["traces"]:
            rec = eff_analytics.get_reconciled_analytics(
                tenant_id=auth.tenant_id,
                project_id=scoped_proj,
                time_range=time_range,
                start_time=st,
                end_time=et,
                legacy_traces=legacy_load["traces"],
            )
            sav = eff_analytics.get_savings(tenant_id=auth.tenant_id, project_id=scoped_proj)
            data_complete, warnings, rec_meta = _build_reconciliation_envelope(
                legacy_load,
                int(rec.get("reconciled_legacy_traces") or 0),
                rec,
            )
            return {
                "tenant_id": auth.tenant_id,
                "project_id": scoped_proj,
                "time_range": time_range,
                "data_complete": data_complete,
                "warnings": warnings,
                "legacy_reconciliation": rec_meta,
                "retry_reconciliation": rec.get("retry_reconciliation"),
                "observed": rec["observed"],
                "latency_distribution": rec["latency_distribution"],
                "duplicates": rec["duplicates"],
                "estimated": rec["estimated"],
                "verified": sav["verified"],
                "model_usage": rec["model_usage"],
                "provider_usage": rec["provider_usage"],
                "daily_trends": rec["daily_trends"],
                "hourly_trends": rec["hourly_trends"],
                "duplicate_groups": rec["duplicate_groups"],
            }
        ov = eff_analytics.get_overview(
            tenant_id=auth.tenant_id,
            project_id=scoped_proj,
            time_range=time_range,
            start_time=st,
            end_time=et,
        )
        data_complete, warnings, rec_meta = _build_reconciliation_envelope(legacy_load, 0)
        return {
            **ov,
            "data_complete": data_complete,
            "warnings": warnings,
            "legacy_reconciliation": rec_meta,
        }

    @router.get("/events")
    def list_cloud_events(
        provider: Optional[str] = Query(None),
        model: Optional[str] = Query(None),
        request_status: Optional[str] = Query(None),
        integration_source: Optional[str] = Query(None),
        environment: Optional[str] = Query(None),
        search: Optional[str] = Query(None),
        time_range: str = Query("all"),
        start_time: Optional[str] = Query(None),
        end_time: Optional[str] = Query(None),
        project_id: Optional[str] = Query(None),
        limit: int = Query(50, ge=1, le=200),
        offset: int = Query(0, ge=0),
        include_content: bool = Query(False),
        auth: APIKeyRecord = Depends(_authenticate("dashboard")),
    ) -> Dict[str, Any]:
        scoped_proj = _enforce_project_scope(auth, project_id)
        st, et = _resolve_time_window(time_range, start_time, end_time)

        events, total = repo.query_events(
            tenant_id=auth.tenant_id,
            project_id=scoped_proj,
            provider=provider,
            model=model,
            request_status=request_status,
            integration_source=integration_source,
            environment=environment,
            start_time=st,
            end_time=et,
            search=search,
            limit=limit,
            offset=offset,
        )
        return {
            "tenant_id": auth.tenant_id,
            "project_id": scoped_proj,
            "total": total,
            "limit": limit,
            "offset": offset,
            "content_included": include_content,
            "events": [e.to_dict(include_content=include_content) for e in events],
        }

    @router.get("/detections")
    def list_cloud_detections(
        detection_type: Optional[str] = Query(None),
        status: Optional[str] = Query(None),
        time_range: str = Query("all"),
        start_time: Optional[str] = Query(None),
        end_time: Optional[str] = Query(None),
        project_id: Optional[str] = Query(None),
        limit: int = Query(50, ge=1, le=200),
        offset: int = Query(0, ge=0),
        auth: APIKeyRecord = Depends(_authenticate("dashboard")),
    ) -> Dict[str, Any]:
        scoped_proj = _enforce_project_scope(auth, project_id)
        st, et = _resolve_time_window(time_range, start_time, end_time)
        items, total = repo.list_detections(
            tenant_id=auth.tenant_id,
            project_id=scoped_proj,
            detection_type=detection_type,
            status=status,
            start_time=st,
            end_time=et,
            limit=limit,
            offset=offset,
        )
        return {
            "tenant_id": auth.tenant_id,
            "project_id": scoped_proj,
            "total": total,
            "limit": limit,
            "offset": offset,
            "note": "Detections identify optimization opportunities; actual savings require verified before-and-after measurement.",
            "detections": items,
        }

    @router.get("/savings")
    def get_cloud_savings(
        project_id: Optional[str] = Query(None),
        auth: APIKeyRecord = Depends(_authenticate("dashboard")),
    ) -> Dict[str, Any]:
        scoped_proj = _enforce_project_scope(auth, project_id)
        return eff_analytics.get_savings(
            tenant_id=auth.tenant_id,
            project_id=scoped_proj,
        )

    @router.post("/savings/measure")
    def measure_cloud_savings(
        request: Request,
        project_id: Optional[str] = Query(None),
        payload: Dict[str, Any] = Body(...),
        auth: APIKeyRecord = Depends(_authenticate("admin")),
    ) -> Dict[str, Any]:
        if not isinstance(payload, dict):
            raise HTTPException(status_code=422, detail="Payload must be a JSON object")
        target_project = _resolve_mutation_project(auth, project_id, payload)
        scoped_proj = target_project.project_id
        title = str(payload.get("title", "")).strip()
        category = str(payload.get("category", "duplicate_request_caching")).strip()
        if not title:
            raise HTTPException(status_code=422, detail="Optimization title is required")
        b_start = _parse_optional_dt(payload.get("baseline_start"))
        b_end = _parse_optional_dt(payload.get("baseline_end"))
        o_start = _parse_optional_dt(payload.get("optimized_start"))
        o_end = _parse_optional_dt(payload.get("optimized_end"))
        if not all([b_start, b_end, o_start, o_end]):
            raise HTTPException(
                status_code=422,
                detail="baseline_start, baseline_end, optimized_start, and optimized_end are required",
            )
        assert b_start and b_end and o_start and o_end
        if b_end <= b_start:
            raise HTTPException(
                status_code=422, detail="baseline_end must be after baseline_start"
            )
        if o_end <= o_start:
            raise HTTPException(
                status_code=422, detail="optimized_end must be after optimized_start"
            )
        record = eff_analytics.measure_and_record_optimization(
            tenant_id=auth.tenant_id,
            project_id=scoped_proj,
            title=title,
            category=category,
            baseline_start=b_start,
            baseline_end=b_end,
            optimized_start=o_start,
            optimized_end=o_end,
            notes=payload.get("notes"),
        )
        platform_store.record_audit_log(
            tenant_id=auth.tenant_id,
            project_id=scoped_proj,
            actor_key_id=auth.key_id,
            action="optimization.measured",
            resource_type="optimization_record",
            resource_id=record["optimization_id"],
            request_id=getattr(request.state, "request_id", None),
        )
        return {"optimization_record": record}

    # --- Project-Scoped Legacy Trace Telemetry Ingestion & Retrieval (Preserved for M6/M10) ---

    @router.post("/telemetry/traces")
    async def ingest_trace(
        request: Request,
        payload: Dict[str, Any] = Body(...),
        auth: APIKeyRecord = Depends(_authenticate("ingest")),
    ) -> Any:
        """Ingest a Trace payload strictly bound to the authenticated project."""
        if not isinstance(payload, dict):
            raise HTTPException(status_code=422, detail="Payload must be a JSON object")
        requested_proj = payload.get("project")
        if requested_proj is not None and requested_proj != auth.project_id:
            raise HTTPException(
                status_code=403,
                detail="Cannot ingest telemetry into another project",
            )

        def _validate_attempt_number(raw_val: Any, default_num: int) -> int:
            if raw_val is None:
                return default_num
            if isinstance(raw_val, bool):
                raise HTTPException(status_code=422, detail="attempt_number must be a positive integer")
            if isinstance(raw_val, str):
                raw_val = raw_val.strip()
                if not raw_val:
                    raise HTTPException(status_code=422, detail="attempt_number must be a positive integer")
            try:
                if isinstance(raw_val, float):
                    raise ValueError("float not allowed")
                val = int(raw_val)
            except (TypeError, ValueError) as exc:
                raise HTTPException(
                    status_code=422, detail="attempt_number must be a positive integer"
                ) from exc
            if val < 1:
                raise HTTPException(
                    status_code=422, detail="attempt_number must be >= 1"
                )
            return val

        def _validate_opt_float(raw_val: Any, field_name: str) -> Optional[float]:
            if raw_val is None:
                return None
            if isinstance(raw_val, bool):
                raise HTTPException(status_code=422, detail=f"{field_name} must be numeric")
            try:
                fval = float(raw_val)
            except (TypeError, ValueError) as exc:
                raise HTTPException(status_code=422, detail=f"{field_name} must be numeric") from exc
            if fval < 0:
                raise HTTPException(status_code=422, detail=f"{field_name} must be non-negative")
            return fval

        project = _resolve_project(auth)
        trace_id = str(payload.get("trace_id") or "")
        spans_in = payload.get("spans", [])
        if not isinstance(spans_in, list):
            raise HTTPException(status_code=422, detail="spans must be a list")
        spans: List[Span] = []
        for s_raw in spans_in:
            if not isinstance(s_raw, dict):
                raise HTTPException(status_code=422, detail="Each span must be a JSON object")
            attempts_in = s_raw.get("attempts", [])
            if not isinstance(attempts_in, list):
                raise HTTPException(status_code=422, detail="attempts must be a list")
            atts: List[ProviderAttempt] = []
            for a_raw in attempts_in:
                if not isinstance(a_raw, dict):
                    raise HTTPException(status_code=422, detail="Each attempt must be a JSON object")
                att_kwargs: Dict[str, Any] = {
                    "provider": str(a_raw.get("provider", "generic")),
                    "model": str(a_raw.get("model", "unknown")),
                    "attempt_number": _validate_attempt_number(
                        a_raw.get("attempt_number"), len(atts) + 1
                    ),
                    "started_at": _parse_iso_dt(a_raw.get("started_at"), strict=True),
                    "ended_at": _parse_iso_dt(a_raw.get("ended_at"), strict=True) if a_raw.get("ended_at") else None,
                    "latency_ms": _validate_opt_float(a_raw.get("latency_ms"), "latency_ms"),
                    "ttft_ms": _validate_opt_float(a_raw.get("ttft_ms"), "ttft_ms"),
                    "status": str(a_raw.get("status", TelemetryStatus.SUCCESS.value)),
                    "error_type": a_raw.get("error_type"),
                    "error_message": redact_secrets(a_raw.get("error_message")),
                    "is_retry": bool(a_raw.get("is_retry", False)),
                    "is_fallback": bool(a_raw.get("is_fallback", False)),
                    "reported_input_tokens": a_raw.get("reported_input_tokens"),
                    "reported_output_tokens": a_raw.get("reported_output_tokens"),
                    "reported_total_tokens": a_raw.get("reported_total_tokens"),
                    "usage_available": bool(a_raw.get("usage_available", False)),
                    "usage_source": str(a_raw.get("usage_source", UsageSource.UNAVAILABLE.value)),
                    "request_hash": a_raw.get("request_hash"),
                    "metadata": redact_secrets(a_raw.get("metadata") or {}),
                }
                if a_raw.get("attempt_id"):
                    att_kwargs["attempt_id"] = str(a_raw["attempt_id"])
                atts.append(ProviderAttempt(**att_kwargs))
            span_kwargs: Dict[str, Any] = {
                "name": str(s_raw.get("name", "span")),
                "kind": str(s_raw.get("kind", "custom")),
                "started_at": _parse_iso_dt(s_raw.get("started_at"), strict=True),
                "ended_at": _parse_iso_dt(s_raw.get("ended_at"), strict=True) if s_raw.get("ended_at") else None,
                "duration_ms": _validate_opt_float(s_raw.get("duration_ms"), "duration_ms"),
                "status": str(s_raw.get("status", TelemetryStatus.SUCCESS.value)),
                "metadata": redact_secrets(s_raw.get("metadata") or {}),
                "attempts": atts,
            }
            if s_raw.get("span_id"):
                span_kwargs["span_id"] = str(s_raw["span_id"])
            spans.append(Span(**span_kwargs))

        trace_kwargs: Dict[str, Any] = {
            "name": str(payload.get("name", "ai_request")),
            "project": auth.project_id,
            "session_id": payload.get("session_id"),
            "started_at": _parse_iso_dt(payload.get("started_at"), strict=True),
            "ended_at": _parse_iso_dt(payload.get("ended_at"), strict=True) if payload.get("ended_at") else None,
            "duration_ms": _validate_opt_float(payload.get("duration_ms"), "duration_ms"),
            "status": str(payload.get("status", TelemetryStatus.SUCCESS.value)),
            "metadata": redact_secrets(payload.get("metadata") or {}),
            "spans": spans,
        }
        if trace_id:
            trace_kwargs["trace_id"] = trace_id
        trace = Trace(**trace_kwargs)

        def _can_share_tx_conn() -> bool:
            if getattr(storage, "_db", None) is getattr(usage_ledger, "_db", None):
                return True
            ledger_db = getattr(usage_ledger, "_db", None)
            if getattr(ledger_db, "dialect", None) == "sqlite":
                s_path = getattr(storage, "_db_path", None)
                l_path = getattr(ledger_db, "_db_path", None)
                if (
                    isinstance(s_path, str)
                    and isinstance(l_path, str)
                    and s_path != ":memory:"
                    and l_path != ":memory:"
                    and os.path.abspath(s_path) == os.path.abspath(l_path)
                ):
                    return True
            return False

        def _save_trace_on_storage(tx_conn: Any = None) -> None:
            if (
                tx_conn is not None
                and _can_share_tx_conn()
                and "conn" in inspect.signature(storage.save_trace).parameters
            ):
                storage.save_trace(trace, conn=tx_conn)  # type: ignore[call-arg]
            else:
                storage.save_trace(trace)

        def _save_trace_atomic() -> tuple[str, Any]:
            if usage_ledger is None:
                _save_trace_on_storage()
                return ("ok", None)
            policy = usage_ledger.resolve_effective_quota(project, default_quota_policy)
            with usage_ledger.atomic_project_transaction(project.project_id) as conn:
                already = usage_ledger.has_event_recorded(
                    project.project_id, trace.trace_id, conn=conn
                )
                if not already and policy is not None:
                    q_status = usage_ledger.check_quota(
                        project.project_id, policy, conn=conn
                    )
                    if not q_status.allowed:
                        return (
                            "quota_exceeded",
                            q_status.reason or "Project usage quota exceeded",
                        )
                _save_trace_on_storage(conn)
                inserted = usage_ledger.record_trace_ingestion(trace, conn=conn)
                return ("ok", inserted)

        try:
            kind, outcome = await asyncio.to_thread(_save_trace_atomic)
        except TenantConflictError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except StorageError as exc:
            raise HTTPException(
                status_code=503, detail="Database error during trace ingestion"
            ) from exc

        if kind == "quota_exceeded":
            return JSONResponse(
                status_code=429,
                content=build_error_payload(
                    code="quota_exceeded",
                    message=str(outcome),
                    request_id=getattr(request.state, "request_id", None),
                    trace_id=getattr(request.state, "trace_id", None),
                ),
            )

        return {
            "status": "ingested",
            "trace_id": trace.trace_id,
            "project": auth.project_id,
            "ledger_recorded": outcome,
        }

    @router.get("/telemetry/traces")
    def list_project_traces(
        status: Optional[str] = Query(None),
        project_id: Optional[str] = Query(None),
        limit: int = Query(50, ge=1, le=200),
        offset: int = Query(0, ge=0),
        auth: APIKeyRecord = Depends(_authenticate("dashboard")),
    ) -> Dict[str, Any]:
        scoped_proj = _enforce_project_scope(auth, project_id)
        traces = storage.get_traces(
            project=scoped_proj, status=status, limit=limit, offset=offset
        )
        return {
            "project_id": scoped_proj,
            "total": storage.count_traces(project=scoped_proj, status=status),
            "limit": limit,
            "offset": offset,
            "traces": [t.to_dict() for t in traces],
        }

    @router.get("/telemetry/traces/{trace_id}")
    def get_project_trace(
        trace_id: str,
        auth: APIKeyRecord = Depends(_authenticate("dashboard")),
    ) -> Dict[str, Any]:
        trace = storage.get_trace(trace_id)
        if trace is None:
            raise HTTPException(status_code=404, detail="Trace not found")
        if trace.project != auth.project_id:
            if not (
                auth.has_scope("admin")
                and trace.project
                and platform_store.get_project(trace.project, tenant_id=auth.tenant_id) is not None
            ):
                raise HTTPException(status_code=403, detail="Access denied to cross-project trace")
        return trace.to_dict()

    # --- Usage, Analytics, Recommendations, Export & Deletion ---

    @router.get("/analytics")
    def get_project_analytics(
        time_range: str = Query("all"),
        interval: str = Query("hour"),
        start_time: Optional[str] = Query(None),
        end_time: Optional[str] = Query(None),
        project_id: Optional[str] = Query(None),
        auth: APIKeyRecord = Depends(_authenticate("dashboard")),
    ) -> Dict[str, Any]:
        if interval not in ("minute", "hour", "day"):
            raise HTTPException(
                status_code=422,
                detail=f"Unsupported interval {interval!r}; expected one of ('minute', 'hour', 'day')",
            )
        scoped_proj = _enforce_project_scope(auth, project_id)
        st, et = _parse_and_validate_window(time_range, start_time, end_time)
        res_st, res_et = _resolve_time_window(time_range, start_time, end_time)
        legacy_load = _load_legacy_traces(scoped_proj)
        ledger_usage: Optional[Dict[str, Any]] = None
        if usage_ledger is not None:
            try:
                ledger_usage = usage_ledger.get_project_usage(
                    scoped_proj, start_time=res_st, end_time=res_et
                )
            except Exception as exc:
                err_msg = sanitize_error_message(exc)
                _api_logger.warning(
                    "Failed loading usage ledger for analytics project %s: %s",
                    scoped_proj,
                    err_msg,
                )
                ledger_usage = {"__error__": err_msg}
        reconciled = eff_analytics.get_reconciled_analytics(
            tenant_id=auth.tenant_id,
            project_id=scoped_proj,
            time_range=time_range,
            start_time=st,
            end_time=et,
            interval=interval,
            legacy_traces=legacy_load["traces"],
            ledger_usage=ledger_usage,
        )
        data_complete, warnings, rec_meta = _build_reconciliation_envelope(
            legacy_load,
            int(reconciled.get("reconciled_legacy_traces") or 0),
            reconciled,
        )
        payload = {
            **reconciled,
            "tenant_id": auth.tenant_id,
            "project_id": scoped_proj,
            "data_complete": data_complete,
            "warnings": warnings,
            "legacy_reconciliation": rec_meta,
        }
        return payload

    @router.get("/usage")
    def get_project_usage(
        time_range: str = Query("all"),
        start_time: Optional[str] = Query(None),
        end_time: Optional[str] = Query(None),
        project_id: Optional[str] = Query(None),
        auth: APIKeyRecord = Depends(_authenticate("dashboard")),
    ) -> Dict[str, Any]:
        scoped_proj = _enforce_project_scope(auth, project_id)
        st, et = _parse_and_validate_window(time_range, start_time, end_time)
        res_st, res_et = _resolve_time_window(time_range, start_time, end_time)
        legacy_load = _load_legacy_traces(scoped_proj)
        if usage_ledger is not None:
            try:
                ledger_usage = usage_ledger.get_project_usage(
                    scoped_proj, start_time=res_st, end_time=res_et
                )
            except Exception as exc:
                err_msg = sanitize_error_message(exc)
                _api_logger.warning(
                    "Failed loading usage ledger for project %s: %s",
                    scoped_proj,
                    err_msg,
                )
                raise HTTPException(
                    status_code=503,
                    detail="Database error while loading project usage ledger",
                ) from exc
            reconciled = eff_analytics.get_reconciled_analytics(
                tenant_id=auth.tenant_id,
                project_id=scoped_proj,
                time_range=time_range,
                start_time=st,
                end_time=et,
                legacy_traces=legacy_load["traces"],
                ledger_usage=ledger_usage,
            )
            data_complete, warnings, rec_meta = _build_reconciliation_envelope(
                legacy_load,
                int(reconciled.get("reconciled_legacy_traces") or 0),
                reconciled,
            )
            retry_sum = reconciled.get("retry_summary") or {}
            retry_ok = bool(retry_sum.get("available", True))
            obs = reconciled["observed"]
            est_cost = reconciled["estimated"]["estimated_total_cost_usd"]
            rep_cost = obs["reported_cost_usd"]
            tot_cost = est_cost if est_cost is not None else rep_cost
            logical_requests = max(
                int(ledger_usage["logical_requests"]),
                int(obs["total_requests"]),
            )
            in_tok = (
                obs["total_input_tokens"]
                if obs["total_input_tokens"] is not None
                else ledger_usage["reported_input_tokens"]
            )
            out_tok = (
                obs["total_output_tokens"]
                if obs["total_output_tokens"] is not None
                else ledger_usage["reported_output_tokens"]
            )
            tot_tok = (
                obs["total_tokens"]
                if obs["total_tokens"] is not None
                else ledger_usage["reported_total_tokens"]
            )
            return {
                "project_id": scoped_proj,
                "time_range": time_range,
                "source": "persistent_usage_ledger",
                "data_complete": data_complete,
                "warnings": warnings,
                "legacy_reconciliation": rec_meta,
                "retry_reconciliation": reconciled.get("retry_reconciliation"),
                "logical_requests": logical_requests,
                "total_attempts": retry_sum.get("total_attempts") if not retry_ok else retry_sum.get("total_attempts", ledger_usage["provider_attempts"]),
                "retry_attempts": retry_sum.get("retry_attempts") if not retry_ok else retry_sum.get("retry_attempts", ledger_usage["retry_attempts"]),
                "fallback_attempts": retry_sum.get("fallback_attempts") if not retry_ok else retry_sum.get("fallback_attempts", ledger_usage["fallback_attempts"]),
                "requests_with_retries": retry_sum.get("requests_with_retries") if not retry_ok else retry_sum.get(
                    "requests_with_retries", ledger_usage.get("requests_with_retries", 0)
                ),
                "retry_rate_pct": retry_sum.get("retry_rate_pct"),
                "sdk_events_recorded": ledger_usage["sdk_events_recorded"],
                "tokens": {
                    "total_input_tokens": in_tok,
                    "total_output_tokens": out_tok,
                    "total_tokens": tot_tok,
                    "traces_with_usage": max(
                        int(ledger_usage["traces_with_usage"]),
                        int(obs.get("usage_available_events") or 0),
                    ),
                },
                "reported_cost_usd": rep_cost,
                "estimated_cost_usd": est_cost,
                "total_cost_usd": tot_cost,
                "duplicate_requests": reconciled["duplicates"]["duplicate_requests"],
                "duplicate_rate_pct": reconciled["duplicates"]["duplicate_rate_pct"],
            }
        engine = WorkloadAnalyticsEngine(cost_calculator=cost_calculator)
        report = engine.analyze(
            legacy_load["traces"],
            AnalyticsFilter(
                project=scoped_proj,
                time_range=time_range,
                start_time=st,
                end_time=et,
            ),
        )
        data_complete, warnings, rec_meta = _build_reconciliation_envelope(
            legacy_load, len(legacy_load["traces"])
        )
        rep_dict = report.to_dict()
        return {
            "project_id": scoped_proj,
            "time_range": time_range,
            "source": "trace_analytics",
            "data_complete": data_complete,
            "warnings": warnings,
            "legacy_reconciliation": rec_meta,
            "logical_requests": report.total_requests,
            "total_attempts": report.total_attempts,
            "retry_attempts": rep_dict["retry_attempts"],
            "requests_with_retries": report.requests_with_retries,
            "retry_rate_pct": rep_dict["retry_rate_pct"],
            "tokens": report.tokens.to_dict(),
            "total_cost_usd": report.total_cost_usd,
        }

    @router.get("/usage/audit")
    def get_project_usage_audit(
        project_id: Optional[str] = Query(None),
        limit: int = Query(50, ge=1, le=200),
        offset: int = Query(0, ge=0),
        auth: APIKeyRecord = Depends(_authenticate("dashboard")),
    ) -> Dict[str, Any]:
        scoped_proj = _enforce_project_scope(auth, project_id)
        if usage_ledger is None:
            return {
                "project_id": scoped_proj,
                "total": 0,
                "limit": limit,
                "offset": offset,
                "entries": [],
            }
        total = usage_ledger.count_audit_trail(scoped_proj)
        entries = usage_ledger.get_audit_trail(
            scoped_proj, limit=limit, offset=offset
        )
        return {
            "project_id": scoped_proj,
            "total": total,
            "limit": limit,
            "offset": offset,
            "entries": entries,
        }

    @router.get("/recommendations")
    def get_project_recommendations(
        project_id: Optional[str] = Query(None),
        limit: int = Query(1000, ge=1, le=5000),
        auth: APIKeyRecord = Depends(_authenticate("dashboard")),
    ) -> Dict[str, Any]:
        scoped_proj = _enforce_project_scope(auth, project_id)
        total_traces = storage.count_traces(project=scoped_proj)
        traces = storage.get_traces(project=scoped_proj, limit=limit)
        seen_ids = {t.trace_id for t in traces}
        events, total_events = repo.query_events(
            tenant_id=auth.tenant_id, project_id=scoped_proj, limit=limit
        )
        for ev in events:
            projected = ev.to_trace()
            if projected.trace_id not in seen_ids:
                traces.append(projected)
                seen_ids.add(projected.trace_id)

        advisor = OptimizationAdvisor(cost_calculator=cost_calculator)
        recs = advisor.recommend(traces, project=scoped_proj)

        total = len(traces)
        fps: set[str] = set()
        dup_count = 0
        content_captured_count = 0
        usage_avail_count = 0
        in_tokens = 0
        out_tokens = 0
        tot_tokens = 0
        latencies: List[float] = []
        for t in traces:
            if t.duration_ms is not None and t.duration_ms >= 0:
                latencies.append(float(t.duration_ms))
            att = t.final_attempt
            if att and att.content_captured:
                content_captured_count += 1
            fp = (att.request_hash if att else None) or None
            if fp:
                if fp in fps:
                    dup_count += 1
                else:
                    fps.add(fp)
            u = t.usage_summary
            if u.get("usage_available"):
                usage_avail_count += 1
                ri = u.get("reported_input_tokens") or 0
                ro = u.get("reported_output_tokens") or 0
                rt = u.get("reported_total_tokens") or (ri + ro)
                in_tokens += ri
                out_tokens += ro
                tot_tokens += rt

        observation_summary = {
            "total_requests": total,
            "unique_fingerprints": len(fps),
            "duplicate_requests": dup_count,
            "content_captured_requests": content_captured_count,
            "usage_available_requests": usage_avail_count,
            "total_input_tokens": in_tokens if usage_avail_count > 0 else None,
            "total_output_tokens": out_tokens if usage_avail_count > 0 else None,
            "total_tokens": tot_tokens if usage_avail_count > 0 else None,
            "avg_latency_ms": round(sum(latencies) / len(latencies), 1) if latencies else None,
            "similarity_method": (
                "lexical_tfidf_ngram (non-embedding fallback)"
                if content_captured_count >= 2
                else "unavailable (requires >= 2 prompts with capture_content=True)"
            ),
        }
        if total == 0:
            analysis_status = "empty"
            guidance = (
                "No telemetry recorded yet. Send requests through EcoTrace to unlock caching, "
                "context reduction, model selection, and latency recommendations."
            )
        elif not recs:
            analysis_status = "low_data" if total < 5 else "active"
            guidance = (
                f"Analyzed {total} request(s) ({observation_summary['unique_fingerprints']} unique fingerprint(s), "
                f"{dup_count} duplicate(s)). No optimization triggers met evidence thresholds yet; "
                "record more varied or repeated workload traffic (5+ requests) to surface actionable opportunities."
            )
        else:
            analysis_status = "active"
            guidance = (
                f"Generated {len(recs)} evidence-backed recommendation(s) across {total} observed request(s). "
                "All projected savings are estimated opportunities until verified with before-and-after measurements."
            )

        return {
            "tenant_id": auth.tenant_id,
            "project_id": scoped_proj,
            "total": len(recs),
            "recommendations": [r.to_dict() for r in recs],
            "analysis_status": analysis_status,
            "observation_summary": observation_summary,
            "guidance": guidance,
            "sample_bounded": (total_traces > limit) or (total_events > limit),
            "sample_limit": limit,
            "total_traces": total_traces,
            "total_events": total_events,
        }

    @router.get("/export")
    def export_project_data(
        project_id: Optional[str] = Query(None),
        limit: int = Query(500, ge=1, le=5000),
        offset: int = Query(0, ge=0),
        include_content: bool = Query(False),
        auth: APIKeyRecord = Depends(_authenticate("dashboard")),
    ) -> Dict[str, Any]:
        scoped_proj = _enforce_project_scope(auth, project_id)
        total_traces = storage.count_traces(project=scoped_proj)
        traces = storage.get_traces(project=scoped_proj, limit=limit, offset=offset)
        events, total_events = repo.query_events(
            tenant_id=auth.tenant_id, project_id=scoped_proj, limit=limit, offset=offset
        )
        return {
            "tenant_id": auth.tenant_id,
            "project_id": scoped_proj,
            "exported_at": datetime.now(timezone.utc).isoformat(),
            "limit": limit,
            "offset": offset,
            "content_included": include_content,
            "total_traces": total_traces,
            "total_events": total_events,
            "has_more": (offset + len(traces) < total_traces) or (offset + len(events) < total_events),
            "trace_count": len(traces),
            "traces": [t.to_dict() for t in traces],
            "event_count": len(events),
            "events": [e.to_dict(include_content=include_content) for e in events],
        }

    @router.delete("/data")
    def delete_project_data(
        request: Request,
        project_id: Optional[str] = Query(None),
        auth: APIKeyRecord = Depends(_authenticate("admin")),
    ) -> Dict[str, Any]:
        target_project = _resolve_project(auth, project_id)
        deleted = storage.delete_project_data(target_project.project_id)
        deleted += repo.delete_project_telemetry(
            tenant_id=auth.tenant_id, project_id=target_project.project_id
        )
        sdk_counters_cleared = 0
        if usage_ledger is not None:
            sdk_counters_cleared = usage_ledger.reset_sdk_event_counter(
                target_project.project_id
            )
        platform_store.record_audit_log(
            tenant_id=auth.tenant_id,
            project_id=target_project.project_id,
            actor_key_id=auth.key_id,
            action="project.data_deleted",
            resource_type="telemetry",
            resource_id=target_project.project_id,
            request_id=getattr(request.state, "request_id", None),
            details={
                "deleted_records": deleted,
                "sdk_counters_cleared": sdk_counters_cleared,
                "preserved_records": ["usage_ledger", "audit_logs"],
            },
        )
        return {
            "tenant_id": auth.tenant_id,
            "project_id": target_project.project_id,
            "deleted_records": deleted,
            "sdk_counters_cleared": sdk_counters_cleared,
            "preserved_records": ["usage_ledger", "audit_logs"],
            "policy": "telemetry_purged_billing_quota_audit_preserved",
        }

    @router.post("/retention/enforce")
    def enforce_project_retention(
        request: Request,
        project_id: Optional[str] = Query(None),
        payload: Optional[Dict[str, Any]] = Body(default=None),
        auth: APIKeyRecord = Depends(_authenticate("admin")),
    ) -> Dict[str, Any]:
        """Enforce retention window across cloud and legacy telemetry while preserving billing/audit records."""
        if payload is not None and not isinstance(payload, dict):
            raise HTTPException(status_code=422, detail="Payload must be a JSON object")
        body = payload or {}
        project = _resolve_mutation_project(auth, project_id, body)
        days = body.get("retention_days", project.retention_days)
        if days is None:
            return {
                "tenant_id": auth.tenant_id,
                "project_id": project.project_id,
                "retention_days": None,
                "deleted_events": 0,
                "status": "skipped_no_retention_policy",
            }
        if isinstance(days, bool) or not isinstance(days, int) or days <= 0:
            raise HTTPException(status_code=422, detail="retention_days must be a positive integer")
        now_utc = datetime.now(timezone.utc)
        cutoff = now_utc - timedelta(days=days)
        breakdown = repo.enforce_retention_detailed(
            tenant_id=auth.tenant_id,
            project_id=project.project_id,
            retention_days=days,
            now=now_utc,
        )
        del_legacy_fn = getattr(storage, "delete_traces_before", None)
        legacy_deleted = (
            int(del_legacy_fn(project=project.project_id, cutoff=cutoff))
            if callable(del_legacy_fn)
            else 0
        )
        breakdown["legacy_traces"] = legacy_deleted
        deleted_total = (
            breakdown["unified_events"]
            + breakdown["detections"]
            + breakdown["optimization_records"]
            + legacy_deleted
        )
        platform_store.record_audit_log(
            tenant_id=auth.tenant_id,
            project_id=project.project_id,
            actor_key_id=auth.key_id,
            action="retention.enforced",
            resource_type="telemetry",
            resource_id=project.project_id,
            request_id=getattr(request.state, "request_id", None),
            details={
                "retention_days": days,
                "deleted_events": deleted_total,
                "deleted_breakdown": breakdown,
                "preserved_records": ["usage_ledger", "audit_logs", "verified_optimizations"],
            },
        )
        return {
            "tenant_id": auth.tenant_id,
            "project_id": project.project_id,
            "retention_days": days,
            "deleted_events": deleted_total,
            "deleted_breakdown": breakdown,
            "preserved_records": ["usage_ledger", "audit_logs", "verified_optimizations"],
            "status": "enforced",
        }

    @router.get("/settings")
    def get_cloud_settings(
        project_id: Optional[str] = Query(None),
        auth: APIKeyRecord = Depends(_authenticate("dashboard")),
    ) -> Dict[str, Any]:
        """Return tenant-safe cloud project configuration and model pricing reference."""
        project = _resolve_project(auth, project_id)
        org = platform_store.get_organization(auth.tenant_id)
        pricing = dict(cost_calculator._pricing) if cost_calculator is not None else {}
        return {
            "tenant_id": auth.tenant_id,
            "project": project.to_dict(),
            "organization": org.to_dict() if org else None,
            "storage": {
                "dialect": platform_store.db.dialect,
                "multi_tenant": True,
            },
            "pricing": pricing,
            "version": "0.1.2",
        }

    return router
