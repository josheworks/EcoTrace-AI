"""Authenticated, tenant-isolated Cloud Ingestion & Platform API router (/api/v1)."""

from __future__ import annotations

import asyncio
import hmac
import inspect
import logging
import os
import re
import threading
from contextlib import nullcontext
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional, Sequence
from urllib.parse import urlsplit

from fastapi import APIRouter, Body, Depends, Header, HTTPException, Query, Request, Response
from fastapi.responses import JSONResponse

from ecotrace.analysis.workload import AnalyticsFilter, WorkloadAnalyticsEngine
from ecotrace.events.validation import check_tenant_payload_mismatch
from ecotrace.exceptions import StorageError, TenantConflictError, ValidationError
from ecotrace.impact.cost import CostCalculator
from ecotrace.optimization.advisor import OptimizationAdvisor
from ecotrace.platform.analytics import CloudAnalyticsEngine, VALID_TIME_RANGES
from ecotrace.platform.event_store import CloudTelemetryRepository, to_utc_datetime
from ecotrace.platform.models import (
    APIKeyRecord,
    OrganizationMembership,
    Project,
    User,
    UserSession,
)
from ecotrace.platform.pipeline import EventProcessingPipeline
from ecotrace.platform.security import (
    _parse_trusted_networks,
    build_error_payload,
    extract_api_key_header,
    extract_bearer_token,
    find_duplicate_auth_cookie,
    find_duplicate_auth_header,
    is_trusted_https_request,
    parse_strict_bool_query,
    strip_trace_content,
)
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
_USER_SESSION_COOKIE = "adomo_user_session"
_STATE_CHANGING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


def _is_https_request(
    request: Request, trusted_networks: Sequence[Any] = ()
) -> bool:
    return is_trusted_https_request(request, trusted_networks)


def _extract_bearer_token(
    authorization: Optional[str],
    x_api_key: Optional[str],
    *,
    request: Optional[Request] = None,
) -> Optional[str]:
    if request is not None:
        dup_hdr = find_duplicate_auth_header(request.headers)
        if dup_hdr is not None:
            raise HTTPException(
                status_code=400,
                detail=f"Duplicate authentication header {dup_hdr!r} is not permitted",
            )
    if x_api_key and x_api_key.strip():
        return x_api_key.strip()
    if request is not None:
        for hdr in ("x-ecotrace-key", "x-adomo-key"):
            val = request.headers.get(hdr)
            if val and val.strip():
                return val.strip()
    if authorization and authorization.lower().startswith("bearer "):
        tok = authorization[7:].strip()
        if tok:
            return tok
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


def _validate_optional_strict_bool(
    payload: Dict[str, Any], field_name: str, *, default: bool = False
) -> bool:
    """Validate an optional boolean field strictly (reject strings, ints, and explicit null)."""
    if field_name not in payload:
        return default
    val = payload[field_name]
    if not isinstance(val, bool):
        raise HTTPException(
            status_code=422,
            detail=f"{field_name} must be a boolean",
        )
    return val


def _parse_strict_bool_query(
    request: Request, name: str, *, default: bool = False
) -> bool:
    parsed = parse_strict_bool_query(request, name, default=default)
    return bool(parsed)


def _strip_trace_content(trace_dict: Dict[str, Any]) -> Dict[str, Any]:
    return strip_trace_content(trace_dict)


_SAAS_DEFAULT_PUBLIC_BASE_URL = "https://adomo.cloud"
_HOST_HEADER_RE = re.compile(
    r"^(?:\[[0-9A-Fa-f:]+\]|[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?)(?::([0-9]{1,5}))?$"
)
_LOOPBACK_TEST_HOSTS = frozenset({"localhost", "127.0.0.1", "::1", "testserver", "testserver.local"})


def _extract_valid_host_header(raw_host: Optional[str]) -> Optional[tuple[str, str]]:
    """Return `(netloc, hostname_lower)` if `Host` is syntactically safe, else `None`."""
    if not raw_host or not isinstance(raw_host, str):
        return None
    cleaned = raw_host.strip()
    if not cleaned or len(cleaned) > 255:
        return None
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in cleaned):
        return None
    if any(bad in cleaned for bad in ("@", "/", "?", "#", "\\")):
        return None
    m = _HOST_HEADER_RE.match(cleaned)
    if not m:
        return None
    port_str = m.group(1)
    if port_str is not None:
        port = int(port_str)
        if not (1 <= port <= 65535):
            return None
    parsed = urlsplit(f"http://{cleaned}")
    hostname = (parsed.hostname or "").lower()
    if not hostname:
        return None
    return cleaned, hostname


def create_platform_router(
    *,
    storage: BaseStorage,
    platform_store: PlatformStore,
    cost_calculator: Optional[CostCalculator] = None,
    admin_token: Optional[str] = None,
    allow_open_registration: bool = False,
    deployment_mode: str = "self_hosted",
    usage_ledger: Optional[PersistentUsageLedger] = None,
    pipeline: Optional[EventProcessingPipeline] = None,
    analytics_engine: Optional[CloudAnalyticsEngine] = None,
    default_quota_policy: Optional[QuotaPolicy] = None,
    max_batch_size: int = 100,
    ingestion_timeout_seconds: float = 10.0,
    rate_limiter: Optional[Any] = None,
    public_base_url: Optional[str] = None,
    cors_origins: Optional[Sequence[str]] = None,
    max_projects_per_org: Optional[int] = None,
    trusted_proxies: Optional[Sequence[str]] = None,
) -> APIRouter:
    """Create the `/api/v1` FastAPI router with strict tenant & project isolation."""
    router = APIRouter()
    trusted_networks = _parse_trusted_networks(trusted_proxies)
    effective_admin_token = admin_token if admin_token else None
    configured_public_base_url = public_base_url.strip().rstrip("/") if isinstance(public_base_url, str) and public_base_url.strip() else None
    allowed_saas_hosts: set[str] = set(_LOOPBACK_TEST_HOSTS)
    for origin in cors_origins or ():
        try:
            o_host = urlsplit(str(origin).strip()).hostname
            if o_host:
                allowed_saas_hosts.add(o_host.lower())
        except Exception:
            continue
    repo = CloudTelemetryRepository(platform_store.db)
    eff_pipeline = pipeline or EventProcessingPipeline(
        platform_store.db,
        cost_calculator=cost_calculator,
        usage_ledger=usage_ledger,
    )
    eff_analytics = analytics_engine or CloudAnalyticsEngine(
        platform_store.db, cost_calculator=cost_calculator
    )

    def _reject_duplicate_auth_cookie(request: Request) -> None:
        dup_cookie = find_duplicate_auth_cookie(request.headers)
        if dup_cookie is not None:
            raise HTTPException(
                status_code=400,
                detail=f"Duplicate authentication cookie {dup_cookie!r} is not permitted",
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
            _reject_duplicate_auth_cookie(request)
            raw = _extract_bearer_token(authorization, x_api_key, request=request)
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
        raw = _extract_bearer_token(authorization, x_api_key, request=request)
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
            secure=_is_https_request(request, trusted_networks),
            path="/",
        )
        return {
            "authenticated": True,
            "session_type": "api_key",
            "session_id": sess.session_id,
            "csrf_token": sess.csrf_token,
            "tenant_id": record.tenant_id,
            "project_id": record.project_id,
            "scopes": list(record.scopes),
            "expires_at": sess.expires_at.isoformat(),
        }

    def _set_user_session_cookie(
        request: Request,
        response: Response,
        raw_token: str,
        sess: UserSession,
    ) -> None:
        cookie_max_age = max(1, int((sess.expires_at - sess.created_at).total_seconds()))
        response.set_cookie(
            key=_USER_SESSION_COOKIE,
            value=raw_token,
            max_age=cookie_max_age,
            httponly=True,
            samesite="lax",
            secure=_is_https_request(request, trusted_networks),
            path="/",
        )

    def _build_user_auth_payload(
        sess: UserSession,
        user: User,
        membership: OrganizationMembership,
        *,
        conn: Any = None,
    ) -> Dict[str, Any]:
        active_org = platform_store.get_organization(
            membership.organization_id, conn=conn
        )
        memberships = platform_store.list_user_memberships(user.user_id, conn=conn)
        return {
            "authenticated": True,
            "session_type": "user",
            "session_id": sess.session_id,
            "csrf_token": sess.csrf_token,
            "user": user.to_dict(),
            "active_organization": active_org.to_dict() if active_org else None,
            "active_membership": membership.to_dict(),
            "memberships": [m.to_dict() for m in memberships],
            "active_project_id": sess.active_project_id,
            "onboarding": {
                "step": user.onboarding_step,
                "completed": user.onboarding_completed,
            },
            "expires_at": sess.expires_at.isoformat(),
        }

    def _authenticate_user(
        *,
        require_csrf: bool = True,
    ) -> Callable[..., tuple[UserSession, User, OrganizationMembership]]:
        def _user_dep(
            request: Request,
            x_csrf_token: Optional[str] = Header(None, alias="X-CSRF-Token"),
        ) -> tuple[UserSession, User, OrganizationMembership]:
            _reject_duplicate_auth_cookie(request)
            raw_tok = request.cookies.get(_USER_SESSION_COOKIE)
            if not raw_tok:
                raise HTTPException(status_code=401, detail="Authentication required")
            verified = platform_store.verify_user_session(raw_tok)
            if verified is None:
                raise HTTPException(
                    status_code=401,
                    detail="Invalid, expired, or revoked user session",
                )
            sess, user, membership = verified
            if require_csrf and request.method.upper() in _STATE_CHANGING_METHODS:
                if not x_csrf_token or not hmac.compare_digest(
                    x_csrf_token.strip(), sess.csrf_token
                ):
                    raise HTTPException(
                        status_code=403, detail="Missing or invalid CSRF token"
                    )
            return sess, user, membership

        return _user_dep

    @router.post("/auth/signup")
    def signup_customer(
        request: Request,
        response: Response,
        payload: Dict[str, Any] = Body(...),
    ) -> Dict[str, Any]:
        """Register a new customer user, organization, owner membership, and session atomically."""
        if not allow_open_registration:
            raise HTTPException(
                status_code=403,
                detail=(
                    f"Customer registration is disabled in {deployment_mode} mode "
                    "unless ECOTRACE_ALLOW_OPEN_REGISTRATION=true"
                ),
            )
        if not isinstance(payload, dict):
            raise HTTPException(status_code=422, detail="Payload must be a JSON object")
        email = str(payload.get("email") or "")
        password = payload.get("password")
        if not isinstance(password, str):
            raise HTTPException(status_code=422, detail="Password is required")
        name = str(payload.get("name") or "")
        org_name = payload.get("organization_name") or payload.get("org_name")
        if org_name is not None and not isinstance(org_name, str):
            raise HTTPException(status_code=422, detail="organization_name must be a string")
        req_id = getattr(request.state, "request_id", None)
        try:
            raw_tok, sess, user, _org, membership = platform_store.signup_customer(
                email=email,
                password=password,
                name=name,
                organization_name=org_name,
                request_id=req_id,
            )
        except ValidationError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        except StorageError as exc:
            msg = str(exc).lower()
            if any(tok in msg for tok in ("already exists", "unique", "constraint", "duplicate")):
                raise HTTPException(
                    status_code=409,
                    detail="An account with this email already exists",
                ) from exc
            raise
        _set_user_session_cookie(request, response, raw_tok, sess)
        return _build_user_auth_payload(sess, user, membership)

    @router.post("/auth/login")
    def login_customer(
        request: Request,
        response: Response,
        payload: Dict[str, Any] = Body(...),
    ) -> Dict[str, Any]:
        """Authenticate customer email/password and rotate server-side user session."""
        if not isinstance(payload, dict):
            raise HTTPException(status_code=422, detail="Payload must be a JSON object")
        email = payload.get("email")
        password = payload.get("password")
        if not isinstance(email, str) or not email.strip() or not isinstance(password, str) or not password:
            raise HTTPException(status_code=422, detail="Email and password are required")
        prev_tok = request.cookies.get(_USER_SESSION_COOKIE)
        req_id = getattr(request.state, "request_id", None)
        raw_tok, sess, user, membership, status = platform_store.login_customer(
            email=email,
            password=password,
            previous_session_token=prev_tok,
            request_id=req_id,
        )
        if status == "inactive":
            raise HTTPException(status_code=403, detail="Account is inactive")
        if status != "ok" or not raw_tok or sess is None or user is None or membership is None:
            raise HTTPException(status_code=401, detail="Invalid email or password")
        _set_user_session_cookie(request, response, raw_tok, sess)
        return _build_user_auth_payload(sess, user, membership)

    def _revoke_cookie_sessions(
        request: Request,
        response: Response,
        x_csrf_token: Optional[str],
        *,
        audit_user_logout: bool,
    ) -> Dict[str, Any]:
        """Validate CSRF (user-first, dashboard-second) and atomically revoke active cookie sessions."""
        _reject_duplicate_auth_cookie(request)
        user_cookie = request.cookies.get(_USER_SESSION_COOKIE)
        dash_cookie = request.cookies.get(_DASHBOARD_SESSION_COOKIE)
        u_verified = (
            platform_store.verify_user_session(user_cookie, cleanup_invalid=False)
            if user_cookie
            else None
        )
        d_verified = (
            platform_store.verify_dashboard_session(dash_cookie, cleanup_invalid=False)
            if dash_cookie
            else None
        )

        active_csrf: Optional[str] = None
        if u_verified is not None:
            active_csrf = u_verified[0].csrf_token
        elif d_verified is not None:
            active_csrf = d_verified[0].csrf_token

        if active_csrf is not None:
            if not x_csrf_token or not hmac.compare_digest(
                x_csrf_token.strip(), active_csrf
            ):
                raise HTTPException(
                    status_code=403, detail="Missing or invalid CSRF token"
                )

        if u_verified is not None or d_verified is not None:
            with platform_store.transaction() as tx_conn:
                if u_verified is not None and user_cookie:
                    platform_store.revoke_user_session(user_cookie, conn=tx_conn)
                    if audit_user_logout:
                        sess, user, membership = u_verified
                        platform_store.record_audit_log(
                            tenant_id=membership.organization_id,
                            actor_key_id=user.user_id,
                            action="user.logged_out",
                            resource_type="user_session",
                            resource_id=sess.session_id,
                            request_id=getattr(request.state, "request_id", None),
                            conn=tx_conn,
                        )
                if d_verified is not None and dash_cookie:
                    platform_store.revoke_dashboard_session(
                        dash_cookie, conn=tx_conn
                    )

        response.delete_cookie(key=_USER_SESSION_COOKIE, path="/")
        response.delete_cookie(key=_DASHBOARD_SESSION_COOKIE, path="/")
        return {"authenticated": False, "revoked": True}

    @router.post("/auth/logout")
    def logout_customer(
        request: Request,
        response: Response,
        x_csrf_token: Optional[str] = Header(None, alias="X-CSRF-Token"),
    ) -> Dict[str, Any]:
        """Revoke active customer user and/or dashboard sessions and clear cookies."""
        return _revoke_cookie_sessions(
            request,
            response,
            x_csrf_token,
            audit_user_logout=True,
        )

    @router.get("/auth/me")
    def get_current_customer(
        auth_ctx: tuple[UserSession, User, OrganizationMembership] = Depends(_authenticate_user(require_csrf=False)),
    ) -> Dict[str, Any]:
        """Return the authenticated customer profile, active organization, memberships, and onboarding state."""
        sess, user, membership = auth_ctx
        return _build_user_auth_payload(sess, user, membership)

    @router.patch("/auth/onboarding")
    def update_customer_onboarding(
        payload: Dict[str, Any] = Body(...),
        auth_ctx: tuple[UserSession, User, OrganizationMembership] = Depends(_authenticate_user(require_csrf=True)),
    ) -> Dict[str, Any]:
        """Persist customer guided onboarding progress and optional active project context."""
        if not isinstance(payload, dict):
            raise HTTPException(status_code=422, detail="Payload must be a JSON object")
        sess, user, membership = auth_ctx
        allowed_steps = (
            "welcome",
            "create_project",
            "generate_key",
            "sdk_setup",
            "verify_connection",
            "open_dashboard",
            "completed",
        )
        step = payload.get("onboarding_step")
        if step is not None:
            if not isinstance(step, str) or step.strip() not in allowed_steps:
                raise HTTPException(
                    status_code=422,
                    detail=f"onboarding_step must be one of {allowed_steps}",
                )
            step = step.strip()
        completed = payload.get("onboarding_completed")
        if completed is not None and not isinstance(completed, bool):
            raise HTTPException(status_code=422, detail="onboarding_completed must be a boolean")
        if step == "completed" and completed is None:
            completed = True
        active_project_id = payload.get("active_project_id")
        with platform_store.transaction() as tx_conn:
            if active_project_id is not None:
                if not isinstance(active_project_id, str) or not active_project_id.strip():
                    raise HTTPException(status_code=422, detail="active_project_id must be a non-empty string")
                proj = platform_store.get_project(
                    active_project_id.strip(),
                    tenant_id=membership.organization_id,
                    conn=tx_conn,
                )
                if proj is None:
                    raise HTTPException(status_code=404, detail="Project not found in active organization")
                platform_store.update_user_session_context(
                    sess.session_id,
                    user_id=user.user_id,
                    active_project_id=proj.project_id,
                    conn=tx_conn,
                )
                sess.active_project_id = proj.project_id
            updated_user = platform_store.update_user_onboarding(
                user.user_id,
                onboarding_step=step,
                onboarding_completed=completed,
                conn=tx_conn,
            )
        return _build_user_auth_payload(sess, updated_user or user, membership)

    @router.get("/auth/session")
    def get_dashboard_session(request: Request, response: Response) -> Dict[str, Any]:
        """Check whether an active customer user or API-key session exists and return non-secret metadata + CSRF token."""
        _reject_duplicate_auth_cookie(request)
        user_cookie = request.cookies.get(_USER_SESSION_COOKIE)
        if user_cookie:
            u_verified = platform_store.verify_user_session(user_cookie)
            if u_verified is not None:
                u_sess, user, membership = u_verified
                return _build_user_auth_payload(u_sess, user, membership)
            response.delete_cookie(key=_USER_SESSION_COOKIE, path="/")

        sess_cookie = request.cookies.get(_DASHBOARD_SESSION_COOKIE)
        if sess_cookie:
            verified = platform_store.verify_dashboard_session(sess_cookie)
            if verified is not None:
                sess, record = verified
                return {
                    "authenticated": True,
                    "session_type": "api_key",
                    "session_id": sess.session_id,
                    "csrf_token": sess.csrf_token,
                    "tenant_id": record.tenant_id,
                    "project_id": record.project_id,
                    "scopes": list(record.scopes),
                    "expires_at": sess.expires_at.isoformat(),
                }
            response.delete_cookie(key=_DASHBOARD_SESSION_COOKIE, path="/")

        return {"authenticated": False}

    @router.delete("/auth/session")
    def delete_dashboard_session(
        request: Request,
        response: Response,
        x_csrf_token: Optional[str] = Header(None, alias="X-CSRF-Token"),
    ) -> Dict[str, Any]:
        """Revoke active HttpOnly dashboard/user sessions and clear session cookies."""
        return _revoke_cookie_sessions(
            request,
            response,
            x_csrf_token,
            audit_user_logout=False,
        )

    def _require_admin_registration(
        request: Request,
        authorization: Optional[str] = Header(None),
        x_admin_token: Optional[str] = Header(None, alias="X-Admin-Token"),
    ) -> None:
        dup_hdr = find_duplicate_auth_header(request.headers)
        if dup_hdr is not None:
            raise HTTPException(
                status_code=400,
                detail=f"Duplicate authentication header {dup_hdr!r} is not permitted",
            )
        if effective_admin_token is None:
            has_explicit_auth = bool(
                (x_admin_token and x_admin_token.strip())
                or extract_bearer_token(authorization)
            )
            if has_explicit_auth:
                raise HTTPException(status_code=403, detail="Invalid admin token")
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
                migrations_ok = 110 in applied_versions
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
        try:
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
                    capture_content_allowed=_validate_optional_strict_bool(
                        payload, "capture_content_allowed", default=False
                    ),
                    max_logical_requests=max_req,
                    max_reported_tokens=max_tok,
                    max_projects_per_org=max_projects_per_org,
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
        except TenantConflictError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except ValidationError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return {
            "organization": org.to_dict(),
            "project": proj.to_dict(),
            "api_key": raw_key,
            "key_record": key_rec.to_public_dict(),
        }

    def _resolve_user_or_api_auth(
        request: Request,
        *,
        required_scope: str,
        authorization: Optional[str] = None,
        x_api_key: Optional[str] = None,
        x_csrf_token: Optional[str] = None,
        conn: Any = None,
    ) -> tuple[str, Any]:
        """Authenticate via API key, customer user session, or API-key dashboard session."""
        _reject_duplicate_auth_cookie(request)
        raw = _extract_bearer_token(authorization, x_api_key, request=request)
        if raw:
            record = platform_store.verify_api_key(raw, conn=conn)
            if record is None:
                raise HTTPException(status_code=401, detail="Invalid, expired, or revoked API key")
            if not record.has_scope(required_scope):
                raise HTTPException(
                    status_code=403,
                    detail=f"API key lacks required scope: {required_scope}",
                )
            return ("api_key", record)

        user_cookie = request.cookies.get(_USER_SESSION_COOKIE)
        if user_cookie:
            u_verified = platform_store.verify_user_session(user_cookie, conn=conn)
            if u_verified is None:
                raise HTTPException(
                    status_code=401,
                    detail="Invalid, expired, or revoked user session",
                )
            u_sess, user, membership = u_verified
            if request.method.upper() in _STATE_CHANGING_METHODS:
                if not x_csrf_token or not hmac.compare_digest(
                    x_csrf_token.strip(), u_sess.csrf_token
                ):
                    raise HTTPException(
                        status_code=403,
                        detail="Missing or invalid CSRF token",
                    )
            if required_scope in ("write", "admin") and membership.role == "viewer":
                raise HTTPException(
                    status_code=403,
                    detail="Viewer role lacks permission for this action",
                )
            return ("user", (u_sess, user, membership))

        sess_cookie = request.cookies.get(_DASHBOARD_SESSION_COOKIE)
        if sess_cookie:
            verified = platform_store.verify_dashboard_session(sess_cookie, conn=conn)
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
            return ("api_key", record)

        raise HTTPException(status_code=401, detail="Authentication required")

    @router.get("/organizations/me")
    def get_my_organization(
        auth_ctx: tuple[UserSession, User, OrganizationMembership] = Depends(_authenticate_user(require_csrf=False)),
    ) -> Dict[str, Any]:
        """Return active organization details, membership role, and member roster."""
        _sess, user, membership = auth_ctx
        org = platform_store.get_organization(membership.organization_id)
        if org is None:
            raise HTTPException(status_code=404, detail="Organization not found")
        memberships = platform_store.list_user_memberships(user.user_id)
        members = platform_store.list_organization_members(membership.organization_id)
        return {
            "organization": org.to_dict(),
            "membership": membership.to_dict(),
            "memberships": [m.to_dict() for m in memberships],
            "members": members,
        }

    @router.get("/organizations/members")
    def list_my_organization_members(
        auth_ctx: tuple[UserSession, User, OrganizationMembership] = Depends(_authenticate_user(require_csrf=False)),
    ) -> Dict[str, Any]:
        """List members and roles of the active organization (membership-verified)."""
        _sess, _user, membership = auth_ctx
        members = platform_store.list_organization_members(membership.organization_id)
        return {
            "organization_id": membership.organization_id,
            "members": members,
        }

    @router.post("/organizations/switch")
    def switch_my_organization(
        request: Request,
        payload: Dict[str, Any] = Body(...),
        auth_ctx: tuple[UserSession, User, OrganizationMembership] = Depends(_authenticate_user(require_csrf=True)),
    ) -> Dict[str, Any]:
        """Switch active organization context only after verifying user membership."""
        if not isinstance(payload, dict):
            raise HTTPException(status_code=422, detail="Payload must be a JSON object")
        target_org = str(payload.get("organization_id") or payload.get("org_id") or "").strip()
        if not target_org:
            raise HTTPException(status_code=422, detail="organization_id is required")
        sess, user, _cur_mem = auth_ctx
        new_mem = platform_store.switch_active_organization(
            user_id=user.user_id,
            session_id=sess.session_id,
            organization_id=target_org,
            request_id=getattr(request.state, "request_id", None),
        )
        if new_mem is None:
            raise HTTPException(
                status_code=403,
                detail="Access denied: you are not a member of this organization",
            )
        sess.active_org_id = new_mem.organization_id
        sess.active_project_id = None
        return _build_user_auth_payload(sess, user, new_mem)

    @router.post("/projects")
    def register_project(
        request: Request,
        payload: Dict[str, Any] = Body(...),
        authorization: Optional[str] = Header(None),
        x_admin_token: Optional[str] = Header(None, alias="X-Admin-Token"),
        x_csrf_token: Optional[str] = Header(None, alias="X-CSRF-Token"),
    ) -> Dict[str, Any]:
        """Register a project via admin token (with initial key) or customer user session (self-service)."""
        if not isinstance(payload, dict):
            raise HTTPException(status_code=422, detail="Payload must be a JSON object")
        dup_hdr = find_duplicate_auth_header(request.headers)
        if dup_hdr is not None:
            raise HTTPException(
                status_code=400,
                detail=f"Duplicate authentication header {dup_hdr!r} is not permitted",
            )
        _reject_duplicate_auth_cookie(request)

        has_x_admin = bool(x_admin_token and x_admin_token.strip())
        bearer_tok = extract_bearer_token(authorization)
        has_api_key_hdr = bool(extract_api_key_header(request.headers))
        has_admin_hdr = has_x_admin or bool(bearer_tok)
        user_cookie = request.cookies.get(_USER_SESSION_COOKIE)

        if has_api_key_hdr and not has_admin_hdr:
            raise HTTPException(
                status_code=403,
                detail="API keys are not accepted for POST /api/v1/projects; use admin token or user session",
            )

        if user_cookie and not has_admin_hdr:
            u_verified = platform_store.verify_user_session(user_cookie)
            if u_verified is None:
                raise HTTPException(
                    status_code=401,
                    detail="Invalid, expired, or revoked user session",
                )
            u_sess, user, membership = u_verified
            if not x_csrf_token or not hmac.compare_digest(
                x_csrf_token.strip(), u_sess.csrf_token
            ):
                raise HTTPException(status_code=403, detail="Missing or invalid CSRF token")
            if membership.role not in ("owner", "admin", "member"):
                raise HTTPException(
                    status_code=403,
                    detail="Insufficient organization role to create projects",
                )

            req_tenant = payload.get("tenant_id") or payload.get("org_id")
            if (
                req_tenant is not None
                and str(req_tenant).strip() != ""
                and str(req_tenant).strip() != membership.organization_id
            ):
                raise HTTPException(
                    status_code=403,
                    detail="Cannot create a project in another organization",
                )

            name = str(payload.get("name", "")).strip()
            if not name:
                raise HTTPException(status_code=422, detail="Project name is required")
            ret_days = payload.get("retention_days")
            if ret_days is not None and (
                isinstance(ret_days, bool) or not isinstance(ret_days, int) or ret_days < 0
            ):
                raise HTTPException(
                    status_code=422,
                    detail="retention_days must be a non-negative integer or null",
                )
            capture_content_allowed = _validate_optional_strict_bool(
                payload, "capture_content_allowed", default=False
            )
            if capture_content_allowed and membership.role not in ("owner", "admin"):
                raise HTTPException(
                    status_code=403,
                    detail="Only organization owners or admins can enable raw content capture consent",
                )
            max_req = _validate_optional_quota(payload, "max_logical_requests")
            max_tok = _validate_optional_quota(payload, "max_reported_tokens")
            env_val = str(payload.get("environment") or "production").strip() or "production"
            lang_val = str(payload.get("language") or "python").strip().lower() or "python"
            req_id = getattr(request.state, "request_id", None)

            try:
                with platform_store.transaction() as tx_conn:
                    project = platform_store.create_project(
                        name=name,
                        tenant_id=membership.organization_id,
                        slug=payload.get("slug"),
                        owner_id=user.user_id,
                        environment=env_val,
                        language=lang_val,
                        retention_days=ret_days,
                        capture_content_allowed=capture_content_allowed,
                        max_logical_requests=max_req,
                        max_reported_tokens=max_tok,
                        max_projects_per_org=max_projects_per_org,
                        metadata=redact_secrets(payload.get("metadata") or {}),
                        auto_slug=True,
                        conn=tx_conn,
                    )
                    platform_store.update_user_session_context(
                        u_sess.session_id,
                        user_id=user.user_id,
                        active_project_id=project.project_id,
                        conn=tx_conn,
                    )
                    if user.onboarding_step in ("welcome", "create_project"):
                        platform_store.update_user_onboarding(
                            user.user_id,
                            onboarding_step="generate_key",
                            conn=tx_conn,
                        )
                    platform_store.record_audit_log(
                        tenant_id=membership.organization_id,
                        project_id=project.project_id,
                        actor_key_id=user.user_id,
                        action="project.created",
                        resource_type="project",
                        resource_id=project.project_id,
                        request_id=req_id,
                        details={"environment": project.environment, "language": project.language},
                        conn=tx_conn,
                    )
            except TenantConflictError as exc:
                raise HTTPException(status_code=409, detail=str(exc)) from exc
            except ValidationError as exc:
                raise HTTPException(status_code=422, detail=str(exc)) from exc

            return {"project": project.to_dict()}

        _require_admin_registration(request=request, authorization=authorization, x_admin_token=x_admin_token)
        name = str(payload.get("name", "")).strip()
        if not name:
            raise HTTPException(status_code=422, detail="Project name is required")

        scopes = _validate_scopes(
            payload, ("ingest", "dashboard", "read", "write", "admin")
        )
        key_prefix = _validate_key_prefix(payload, "eco_")
        capture_content_allowed = _validate_optional_strict_bool(
            payload, "capture_content_allowed", default=False
        )
        max_req = _validate_optional_quota(payload, "max_logical_requests")
        max_tok = _validate_optional_quota(payload, "max_reported_tokens")
        req_id = getattr(request.state, "request_id", None)

        try:
            with platform_store.transaction() as tx_conn:
                project = platform_store.create_project(
                    name=name,
                    tenant_id=payload.get("tenant_id") or payload.get("org_id"),
                    slug=payload.get("slug"),
                    owner_id=payload.get("owner_id"),
                    environment=str(payload.get("environment", "production")),
                    language=str(payload.get("language", "python")),
                    retention_days=payload.get("retention_days"),
                    capture_content_allowed=capture_content_allowed,
                    max_logical_requests=max_req,
                    max_reported_tokens=max_tok,
                    max_projects_per_org=max_projects_per_org,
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
        except TenantConflictError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except ValidationError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return {
            "project": project.to_dict(),
            "api_key": raw_key,
            "key_record": key_rec.to_public_dict(),
        }

    @router.get("/projects")
    def list_tenant_projects(
        request: Request,
        org_id: Optional[str] = Query(None),
        authorization: Optional[str] = Header(None),
        x_api_key: Optional[str] = Header(None, alias="X-API-Key"),
        x_csrf_token: Optional[str] = Header(None, alias="X-CSRF-Token"),
    ) -> Dict[str, Any]:
        """List projects belonging strictly to the authenticated tenant or user organization."""
        kind, auth_obj = _resolve_user_or_api_auth(
            request,
            required_scope="dashboard",
            authorization=authorization,
            x_api_key=x_api_key,
            x_csrf_token=x_csrf_token,
        )
        if kind == "api_key":
            auth: APIKeyRecord = auth_obj
            projects = platform_store.list_projects(tenant_id=auth.tenant_id)
            return {
                "tenant_id": auth.tenant_id,
                "projects": [
                    p.to_dict()
                    for p in projects
                    if p.project_id == auth.project_id or auth.has_scope("admin")
                ],
            }

        u_sess, user, membership = auth_obj
        target_org = membership.organization_id
        if org_id is not None and org_id.strip():
            req_org = org_id.strip()
            checked = platform_store.get_membership(user.user_id, req_org)
            if checked is None:
                raise HTTPException(
                    status_code=403,
                    detail="Access denied: not a member of requested organization",
                )
            target_org = checked.organization_id
        projects = platform_store.list_projects(tenant_id=target_org)
        enriched: List[Dict[str, Any]] = []
        for p in projects:
            item = p.to_dict()
            item["connection_status"] = platform_store.get_project_connection_status(
                p.project_id, tenant_id=target_org
            )
            enriched.append(item)
        return {
            "tenant_id": target_org,
            "org_id": target_org,
            "projects": enriched,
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
        capture_content_allowed = _validate_optional_strict_bool(
            payload, "capture_content_allowed", default=False
        )
        max_req = _validate_optional_quota(payload, "max_logical_requests")
        max_tok = _validate_optional_quota(payload, "max_reported_tokens")
        req_id = getattr(request.state, "request_id", None)

        try:
            with platform_store.transaction() as tx_conn:
                project = platform_store.create_project(
                    name=name,
                    tenant_id=auth.tenant_id,
                    slug=payload.get("slug"),
                    owner_id=payload.get("owner_id"),
                    environment=str(payload.get("environment", "production")),
                    retention_days=ret_days,
                    capture_content_allowed=capture_content_allowed,
                    max_logical_requests=max_req,
                    max_reported_tokens=max_tok,
                    max_projects_per_org=max_projects_per_org,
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
        except TenantConflictError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except ValidationError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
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

    def _enforce_raw_content_access(
        kind: str,
        auth_obj: Any,
        target_proj: Project,
        *,
        include_content: bool,
    ) -> None:
        """Require both privileged authorization and explicit project-level consent for raw content."""
        if not include_content:
            return
        if kind == "api_key":
            if not auth_obj.has_scope("admin"):
                raise HTTPException(
                    status_code=403,
                    detail="Raw content access requires admin-scoped API key or owner/admin role",
                )
        else:
            _u_sess, _user, membership = auth_obj
            if membership.role not in ("owner", "admin"):
                raise HTTPException(
                    status_code=403,
                    detail="Only organization owners or admins can access raw prompt/response content",
                )
        if target_proj.capture_content_allowed is not True:
            raise HTTPException(
                status_code=403,
                detail="Raw content access requires explicit project-level content capture consent",
            )

    def _resolve_auth_context(
        request: Request,
        *,
        required_scope: str,
        explicit_project_id: Optional[str] = None,
        payload: Optional[Dict[str, Any]] = None,
        authorization: Optional[str] = None,
        x_api_key: Optional[str] = None,
        x_csrf_token: Optional[str] = None,
        allowed_user_roles: Optional[Sequence[str]] = None,
        conn: Any = None,
    ) -> tuple[str, Project, str, str, Optional[User], Any]:
        """Resolve `(kind, project, tenant_id, actor_id, user_or_none, auth_obj)`."""
        kind, auth_obj = _resolve_user_or_api_auth(
            request,
            required_scope=required_scope,
            authorization=authorization,
            x_api_key=x_api_key,
            x_csrf_token=x_csrf_token,
            conn=conn,
        )
        if kind == "api_key":
            auth: APIKeyRecord = auth_obj
            if payload is not None:
                proj = _resolve_mutation_project(auth, explicit_project_id, payload, conn=conn)
            else:
                proj = _resolve_project(auth, explicit_project_id, conn=conn)
            return ("api_key", proj, auth.tenant_id, auth.key_id, None, auth_obj)

        u_sess, user, membership = auth_obj
        if allowed_user_roles is not None:
            permitted_roles = tuple(allowed_user_roles)
        elif required_scope == "admin":
            permitted_roles = ("owner", "admin")
        else:
            permitted_roles = ("owner", "admin", "member")
        if required_scope in ("write", "admin") and membership.role not in permitted_roles:
            raise HTTPException(status_code=403, detail="Insufficient role permissions")
        q_proj = explicit_project_id.strip() if isinstance(explicit_project_id, str) and explicit_project_id.strip() else None
        b_proj = None
        if payload is not None and "project_id" in payload and payload["project_id"] is not None:
            raw_b = payload["project_id"]
            if not isinstance(raw_b, str):
                raise HTTPException(status_code=422, detail="project_id must be a string")
            b_proj = raw_b.strip() or None
        if q_proj is not None and b_proj is not None and q_proj != b_proj:
            raise HTTPException(
                status_code=422,
                detail="Conflicting project_id in query parameter and request body",
            )
        target_pid = q_proj or b_proj or u_sess.active_project_id
        if not target_pid:
            raise HTTPException(status_code=422, detail="project_id is required")
        proj = platform_store.get_project(
            target_pid, tenant_id=membership.organization_id, conn=conn
        )
        if proj is None:
            raise HTTPException(status_code=404, detail="Project not found")
        return ("user", proj, membership.organization_id, user.user_id, user, auth_obj)

    def _resolve_auth_project_and_actor(
        request: Request,
        *,
        required_scope: str,
        explicit_project_id: Optional[str] = None,
        payload: Optional[Dict[str, Any]] = None,
        authorization: Optional[str] = None,
        x_api_key: Optional[str] = None,
        x_csrf_token: Optional[str] = None,
        allowed_user_roles: Optional[Sequence[str]] = None,
        conn: Any = None,
    ) -> tuple[str, Project, str, str, Optional[User]]:
        """Resolve `(kind, project, tenant_id, actor_id, user_or_none)` for API key or user session."""
        kind, proj, tenant_id, actor_id, user, _auth_obj = _resolve_auth_context(
            request,
            required_scope=required_scope,
            explicit_project_id=explicit_project_id,
            payload=payload,
            authorization=authorization,
            x_api_key=x_api_key,
            x_csrf_token=x_csrf_token,
            allowed_user_roles=allowed_user_roles,
            conn=conn,
        )
        return (kind, proj, tenant_id, actor_id, user)

    def _list_keys_impl(
        request: Request,
        *,
        project_id: Optional[str],
        authorization: Optional[str],
        x_api_key: Optional[str],
        x_csrf_token: Optional[str],
    ) -> Dict[str, Any]:
        _kind, proj, tenant_id, _actor_id, _user = _resolve_auth_project_and_actor(
            request,
            required_scope="admin",
            explicit_project_id=project_id,
            authorization=authorization,
            x_api_key=x_api_key,
            x_csrf_token=x_csrf_token,
        )
        records = platform_store.list_api_keys(proj.project_id, tenant_id=tenant_id)
        return {"project_id": proj.project_id, "keys": [k.to_public_dict() for k in records]}

    def _create_key_impl(
        request: Request,
        *,
        project_id: Optional[str],
        payload: Dict[str, Any],
        authorization: Optional[str],
        x_api_key: Optional[str],
        x_csrf_token: Optional[str],
    ) -> Dict[str, Any]:
        if not isinstance(payload, dict):
            raise HTTPException(status_code=422, detail="Payload must be a JSON object")
        name = str(payload.get("name", "token")).strip() or "token"
        scopes = _validate_scopes(payload, ("ingest",))
        requires_elevated_role = not set(scopes).issubset({"ingest"})
        expires_in_days = _validate_positive_expiry(payload, reject_explicit_null=False)
        key_prefix = _validate_key_prefix(payload, "et_live_")
        req_id = getattr(request.state, "request_id", None)
        with platform_store.transaction() as tx_conn:
            kind, target_project, tenant_id, actor_id, user = _resolve_auth_project_and_actor(
                request,
                required_scope="admin",
                explicit_project_id=project_id,
                payload=payload,
                authorization=authorization,
                x_api_key=x_api_key,
                x_csrf_token=x_csrf_token,
                allowed_user_roles=("owner", "admin") if requires_elevated_role else ("owner", "admin", "member"),
                conn=tx_conn,
            )
            raw_key, rec = platform_store.issue_api_key(
                target_project.project_id,
                name=name,
                scopes=scopes,
                key_prefix=key_prefix,
                expires_in_days=expires_in_days,
                conn=tx_conn,
            )
            if kind == "user" and user is not None and user.onboarding_step in (
                "welcome",
                "create_project",
                "generate_key",
            ):
                platform_store.update_user_onboarding(
                    user.user_id,
                    onboarding_step="verify_connection",
                    conn=tx_conn,
                )
            platform_store.record_audit_log(
                tenant_id=tenant_id,
                project_id=target_project.project_id,
                actor_key_id=actor_id,
                action="api_key.created",
                resource_type="api_key",
                resource_id=rec.key_id,
                request_id=req_id,
                details={"name": name, "scopes": scopes},
                conn=tx_conn,
            )
        return {"api_key": raw_key, "key_record": rec.to_public_dict()}

    def _rotate_key_impl(
        request: Request,
        *,
        key_id: str,
        project_id: Optional[str],
        payload: Optional[Dict[str, Any]],
        authorization: Optional[str],
        x_api_key: Optional[str],
        x_csrf_token: Optional[str],
    ) -> Dict[str, Any]:
        if payload is not None and not isinstance(payload, dict):
            raise HTTPException(status_code=422, detail="Payload must be a JSON object")
        body = payload or {}
        revoke_old = bool(body.get("revoke_old", True))
        expires_in_days = _validate_positive_expiry(body, reject_explicit_null=True)
        key_prefix = _validate_key_prefix(body, "et_live_")
        req_id = getattr(request.state, "request_id", None)
        with platform_store.transaction() as tx_conn:
            kind, target_project, tenant_id, actor_id, user = _resolve_auth_project_and_actor(
                request,
                required_scope="admin",
                explicit_project_id=project_id,
                payload=body,
                authorization=authorization,
                x_api_key=x_api_key,
                x_csrf_token=x_csrf_token,
                conn=tx_conn,
            )
            old_key = platform_store.get_api_key(
                key_id, project_id=target_project.project_id, tenant_id=tenant_id, conn=tx_conn
            )
            if old_key is None or old_key.revoked:
                raise HTTPException(status_code=404, detail="Active API key not found in this project")
            if kind == "user" and user is not None and "admin" in old_key.scopes:
                membership = platform_store.get_membership(user.user_id, tenant_id, conn=tx_conn)
                if membership is None or membership.role not in ("owner", "admin"):
                    raise HTTPException(
                        status_code=403,
                        detail="Only organization owners or admins can rotate admin-scoped API keys",
                    )
            rotated = platform_store.rotate_api_key(
                key_id,
                project_id=target_project.project_id,
                tenant_id=tenant_id,
                revoke_old=revoke_old,
                expires_in_days=expires_in_days,
                key_prefix=key_prefix,
                conn=tx_conn,
            )
            if rotated is None:
                raise HTTPException(status_code=404, detail="Active API key not found in this project")
            raw_new, rec_new = rotated
            platform_store.record_audit_log(
                tenant_id=tenant_id,
                project_id=target_project.project_id,
                actor_key_id=actor_id,
                action="api_key.rotated",
                resource_type="api_key",
                resource_id=rec_new.key_id,
                request_id=req_id,
                details={"rotated_from_key_id": key_id, "revoke_old": revoke_old},
                conn=tx_conn,
            )
        return {"api_key": raw_new, "key_record": rec_new.to_public_dict()}

    def _revoke_key_impl(
        request: Request,
        *,
        key_id: str,
        project_id: Optional[str],
        authorization: Optional[str],
        x_api_key: Optional[str],
        x_csrf_token: Optional[str],
    ) -> Dict[str, Any]:
        req_id = getattr(request.state, "request_id", None)
        with platform_store.transaction() as tx_conn:
            kind, target_project, tenant_id, actor_id, user = _resolve_auth_project_and_actor(
                request,
                required_scope="admin",
                explicit_project_id=project_id,
                authorization=authorization,
                x_api_key=x_api_key,
                x_csrf_token=x_csrf_token,
                conn=tx_conn,
            )
            existing_key = platform_store.get_api_key(
                key_id, project_id=target_project.project_id, tenant_id=tenant_id, conn=tx_conn
            )
            if existing_key is None:
                raise HTTPException(status_code=404, detail="API key not found in this project")
            if kind == "user" and user is not None and "admin" in existing_key.scopes:
                membership = platform_store.get_membership(user.user_id, tenant_id, conn=tx_conn)
                if membership is None or membership.role not in ("owner", "admin"):
                    raise HTTPException(
                        status_code=403,
                        detail="Only organization owners or admins can revoke admin-scoped API keys",
                    )
            revoked = platform_store.revoke_api_key(
                key_id,
                project_id=target_project.project_id,
                tenant_id=tenant_id,
                conn=tx_conn,
            )
            if not revoked:
                raise HTTPException(status_code=404, detail="API key not found in this project")
            platform_store.record_audit_log(
                tenant_id=tenant_id,
                project_id=target_project.project_id,
                actor_key_id=actor_id,
                action="api_key.revoked",
                resource_type="api_key",
                resource_id=key_id,
                request_id=req_id,
                conn=tx_conn,
            )
        return {"status": "revoked", "key_id": key_id}

    @router.get("/projects/keys")
    def list_keys(
        request: Request,
        project_id: Optional[str] = Query(None),
        authorization: Optional[str] = Header(None),
        x_api_key: Optional[str] = Header(None, alias="X-API-Key"),
        x_csrf_token: Optional[str] = Header(None, alias="X-CSRF-Token"),
    ) -> Dict[str, Any]:
        return _list_keys_impl(
            request,
            project_id=project_id,
            authorization=authorization,
            x_api_key=x_api_key,
            x_csrf_token=x_csrf_token,
        )

    @router.post("/projects/keys")
    def create_key(
        request: Request,
        project_id: Optional[str] = Query(None),
        payload: Dict[str, Any] = Body(...),
        authorization: Optional[str] = Header(None),
        x_api_key: Optional[str] = Header(None, alias="X-API-Key"),
        x_csrf_token: Optional[str] = Header(None, alias="X-CSRF-Token"),
    ) -> Dict[str, Any]:
        return _create_key_impl(
            request,
            project_id=project_id,
            payload=payload,
            authorization=authorization,
            x_api_key=x_api_key,
            x_csrf_token=x_csrf_token,
        )

    @router.post("/projects/keys/{key_id}/rotate")
    def rotate_key(
        request: Request,
        key_id: str,
        project_id: Optional[str] = Query(None),
        payload: Optional[Dict[str, Any]] = Body(default=None),
        authorization: Optional[str] = Header(None),
        x_api_key: Optional[str] = Header(None, alias="X-API-Key"),
        x_csrf_token: Optional[str] = Header(None, alias="X-CSRF-Token"),
    ) -> Dict[str, Any]:
        return _rotate_key_impl(
            request,
            key_id=key_id,
            project_id=project_id,
            payload=payload,
            authorization=authorization,
            x_api_key=x_api_key,
            x_csrf_token=x_csrf_token,
        )

    @router.delete("/projects/keys/{key_id}")
    def revoke_key(
        request: Request,
        key_id: str,
        project_id: Optional[str] = Query(None),
        authorization: Optional[str] = Header(None),
        x_api_key: Optional[str] = Header(None, alias="X-API-Key"),
        x_csrf_token: Optional[str] = Header(None, alias="X-CSRF-Token"),
    ) -> Dict[str, Any]:
        return _revoke_key_impl(
            request,
            key_id=key_id,
            project_id=project_id,
            authorization=authorization,
            x_api_key=x_api_key,
            x_csrf_token=x_csrf_token,
        )

    @router.get("/projects/{project_id}/keys")
    def list_project_keys(
        request: Request,
        project_id: str,
        authorization: Optional[str] = Header(None),
        x_api_key: Optional[str] = Header(None, alias="X-API-Key"),
        x_csrf_token: Optional[str] = Header(None, alias="X-CSRF-Token"),
    ) -> Dict[str, Any]:
        return _list_keys_impl(
            request,
            project_id=project_id,
            authorization=authorization,
            x_api_key=x_api_key,
            x_csrf_token=x_csrf_token,
        )

    @router.post("/projects/{project_id}/keys")
    def create_project_key(
        request: Request,
        project_id: str,
        payload: Dict[str, Any] = Body(...),
        authorization: Optional[str] = Header(None),
        x_api_key: Optional[str] = Header(None, alias="X-API-Key"),
        x_csrf_token: Optional[str] = Header(None, alias="X-CSRF-Token"),
    ) -> Dict[str, Any]:
        return _create_key_impl(
            request,
            project_id=project_id,
            payload=payload,
            authorization=authorization,
            x_api_key=x_api_key,
            x_csrf_token=x_csrf_token,
        )

    @router.post("/projects/{project_id}/keys/{key_id}/rotate")
    def rotate_project_key(
        request: Request,
        project_id: str,
        key_id: str,
        payload: Optional[Dict[str, Any]] = Body(default=None),
        authorization: Optional[str] = Header(None),
        x_api_key: Optional[str] = Header(None, alias="X-API-Key"),
        x_csrf_token: Optional[str] = Header(None, alias="X-CSRF-Token"),
    ) -> Dict[str, Any]:
        return _rotate_key_impl(
            request,
            key_id=key_id,
            project_id=project_id,
            payload=payload,
            authorization=authorization,
            x_api_key=x_api_key,
            x_csrf_token=x_csrf_token,
        )

    @router.delete("/projects/{project_id}/keys/{key_id}")
    def revoke_project_key(
        request: Request,
        project_id: str,
        key_id: str,
        authorization: Optional[str] = Header(None),
        x_api_key: Optional[str] = Header(None, alias="X-API-Key"),
        x_csrf_token: Optional[str] = Header(None, alias="X-CSRF-Token"),
    ) -> Dict[str, Any]:
        return _revoke_key_impl(
            request,
            key_id=key_id,
            project_id=project_id,
            authorization=authorization,
            x_api_key=x_api_key,
            x_csrf_token=x_csrf_token,
        )

    def _resolve_sdk_setup_endpoint(request: Request) -> str:
        """Resolve a safe public endpoint URL for SDK setup snippets (never reflecting spoofed Host)."""
        if configured_public_base_url:
            return configured_public_base_url
        parsed_host = _extract_valid_host_header(request.headers.get("host"))
        if parsed_host is None:
            return _SAAS_DEFAULT_PUBLIC_BASE_URL if deployment_mode == "saas" else f"{request.url.scheme}://127.0.0.1"
        netloc, hostname = parsed_host
        if deployment_mode == "saas" and hostname not in allowed_saas_hosts:
            return _SAAS_DEFAULT_PUBLIC_BASE_URL
        scheme = "https" if _is_https_request(request, trusted_networks) else request.url.scheme
        if scheme not in ("http", "https"):
            scheme = "https"
        return f"{scheme}://{netloc}".rstrip("/")

    @router.get("/projects/{project_id}/sdk-setup")
    def get_project_sdk_setup(
        request: Request,
        project_id: str,
        authorization: Optional[str] = Header(None),
        x_api_key: Optional[str] = Header(None, alias="X-API-Key"),
        x_csrf_token: Optional[str] = Header(None, alias="X-CSRF-Token"),
    ) -> Dict[str, Any]:
        """Return copyable Python SDK installation, configuration, and integration instructions."""
        _kind, proj, tenant_id, _actor_id, _user = _resolve_auth_project_and_actor(
            request,
            required_scope="dashboard",
            explicit_project_id=project_id,
            authorization=authorization,
            x_api_key=x_api_key,
            x_csrf_token=x_csrf_token,
        )
        endpoint_url = _resolve_sdk_setup_endpoint(request)
        env_block = (
            f"ADOMO_API_KEY=your_project_api_key\n"
            f"ADOMO_ENDPOINT={endpoint_url}\n"
            f"ADOMO_ENVIRONMENT={proj.environment}\n"
            f"# Compatible aliases also supported: ECOTRACE_API_KEY, ECOTRACE_ENDPOINT"
        )
        init_snippet = (
            "from ecotrace import EcoTrace\n\n"
            "eco = EcoTrace.from_env()\n"
            "# Or configure explicitly:\n"
            "# eco = EcoTrace(\n"
            "#     api_key=\"your_project_api_key\",\n"
            f"#     endpoint=\"{endpoint_url}\",\n"
            f"#     environment=\"{proj.environment}\",\n"
            "# )\n"
        )
        verify_snippet = (
            "from ecotrace import EcoTrace\n\n"
            "eco = EcoTrace.from_env()\n"
            "status = eco.verify_connection()\n"
            "print(\"Connected:\", status)\n"
        )
        ingest_snippet = (
            "from ecotrace import EcoTrace\n\n"
            "eco = EcoTrace.from_env()\n"
            "eco.track(\n"
            "    provider=\"openai\",\n"
            "    model=\"gpt-4o-mini\",\n"
            "    prompt=\"Summarize quarterly AI cost drivers\",\n"
            "    response={\n"
            "        \"choices\": [{\"message\": {\"content\": \"Summary...\"}}],\n"
            "        \"usage\": {\"prompt_tokens\": 18, \"completion_tokens\": 12, \"total_tokens\": 30},\n"
            "    },\n"
            "    latency_ms=185.0,\n"
            ")\n"
            "eco.flush()\n"
        )
        active_keys = [
            k for k in platform_store.list_api_keys(proj.project_id, tenant_id=tenant_id) if k.is_active
        ]
        return {
            "project_id": proj.project_id,
            "project_name": proj.name,
            "environment": proj.environment,
            "language": proj.language,
            "endpoint": endpoint_url,
            "install_command": "pip install ecotrace-ai",
            "env_vars": env_block,
            "init_code": init_snippet,
            "verify_code": verify_snippet,
            "ingest_code": ingest_snippet,
            "active_key_count": len(active_keys),
            "active_key_prefixes": [k.key_prefix for k in active_keys],
        }

    @router.get("/projects/{project_id}")
    def get_project_detail(
        request: Request,
        project_id: str,
        authorization: Optional[str] = Header(None),
        x_api_key: Optional[str] = Header(None, alias="X-API-Key"),
        x_csrf_token: Optional[str] = Header(None, alias="X-CSRF-Token"),
    ) -> Dict[str, Any]:
        """Fetch a single project within the authenticated organization/tenant boundary."""
        kind, auth_obj = _resolve_user_or_api_auth(
            request,
            required_scope="dashboard",
            authorization=authorization,
            x_api_key=x_api_key,
            x_csrf_token=x_csrf_token,
        )
        if kind == "api_key":
            auth: APIKeyRecord = auth_obj
            if project_id != auth.project_id and not auth.has_scope("admin"):
                raise HTTPException(status_code=403, detail="Cross-project access denied")
            proj = platform_store.get_project(project_id, tenant_id=auth.tenant_id)
            if proj is None:
                raise HTTPException(status_code=404, detail="Project not found")
            org = platform_store.get_organization(auth.tenant_id)
            return {
                "project": proj.to_dict(),
                "organization": org.to_dict() if org else None,
                "connection_status": platform_store.get_project_connection_status(
                    proj.project_id, tenant_id=auth.tenant_id
                ),
            }

        u_sess, user, membership = auth_obj
        proj = platform_store.get_project(project_id, tenant_id=membership.organization_id)
        if proj is None:
            raise HTTPException(status_code=404, detail="Project not found")
        org = platform_store.get_organization(membership.organization_id)
        return {
            "project": proj.to_dict(),
            "organization": org.to_dict() if org else None,
            "connection_status": platform_store.get_project_connection_status(
                proj.project_id, tenant_id=membership.organization_id
            ),
        }

    @router.get("/projects/{project_id}/connection-status")
    def get_project_connection_status_route(
        request: Request,
        project_id: str,
        authorization: Optional[str] = Header(None),
        x_api_key: Optional[str] = Header(None, alias="X-API-Key"),
        x_csrf_token: Optional[str] = Header(None, alias="X-CSRF-Token"),
    ) -> Dict[str, Any]:
        """Return trustworthy SDK verification & connection status for a project."""
        _kind, proj, tenant_id, _actor_id, _user = _resolve_auth_project_and_actor(
            request,
            required_scope="dashboard",
            explicit_project_id=project_id,
            authorization=authorization,
            x_api_key=x_api_key,
            x_csrf_token=x_csrf_token,
        )
        return platform_store.get_project_connection_status(
            proj.project_id, tenant_id=tenant_id
        )

    @router.post("/sdk/verify")
    def verify_sdk_connection(
        request: Request,
        payload: Optional[Dict[str, Any]] = Body(default=None),
        authorization: Optional[str] = Header(None),
        x_api_key: Optional[str] = Header(None, alias="X-API-Key"),
    ) -> Dict[str, Any]:
        """Authenticate a real SDK connection handshake without polluting workload analytics or quotas."""
        raw_key = _extract_bearer_token(authorization, x_api_key, request=request)
        if not raw_key:
            raise HTTPException(
                status_code=401,
                detail="API key is required for SDK connection verification",
            )
        auth = platform_store.verify_api_key(raw_key)
        if auth is None:
            raise HTTPException(
                status_code=401, detail="Invalid, expired, or revoked API key"
            )
        if not auth.has_scope("ingest"):
            raise HTTPException(
                status_code=403, detail="API key lacks required scope: ingest"
            )
        body = payload if isinstance(payload, dict) else {}
        if payload is not None and not isinstance(payload, dict):
            raise HTTPException(status_code=422, detail="Payload must be a JSON object")
        mismatch = check_tenant_payload_mismatch(
            body, auth_tenant_id=auth.tenant_id, auth_project_id=auth.project_id
        )
        if mismatch is not None:
            raise HTTPException(status_code=403, detail=mismatch[1])

        sdk_name = str(body.get("sdk_name") or "ecotrace-python").strip()[:64] or "ecotrace-python"
        sdk_version = str(body.get("sdk_version") or "").strip()[:32]
        environment = str(body.get("environment") or "").strip()[:32]
        try:
            with platform_store.transaction() as tx_conn:
                proj = _resolve_project(auth, conn=tx_conn)
                status_doc = platform_store.record_sdk_verification(
                    tenant_id=auth.tenant_id,
                    project_id=proj.project_id,
                    key_id=auth.key_id,
                    sdk_name=sdk_name,
                    sdk_version=sdk_version,
                    environment=environment or proj.environment,
                    source="sdk_verify",
                    metadata={"request_id": getattr(request.state, "request_id", None)},
                    conn=tx_conn,
                )
                if proj.owner_id:
                    owner = platform_store.get_user_by_id(proj.owner_id, conn=tx_conn)
                    if owner is not None and owner.onboarding_step in (
                        "welcome",
                        "create_project",
                        "generate_key",
                        "verify_connection",
                    ):
                        platform_store.update_user_onboarding(
                            owner.user_id,
                            onboarding_step="open_dashboard",
                            conn=tx_conn,
                        )
        except HTTPException:
            raise
        except StorageError as exc:
            raise HTTPException(
                status_code=503, detail="Database error during SDK verification"
            ) from exc
        return status_doc

    @router.patch("/projects/{project_id}")
    def update_project_detail(
        request: Request,
        project_id: str,
        payload: Dict[str, Any] = Body(...),
        authorization: Optional[str] = Header(None),
        x_api_key: Optional[str] = Header(None, alias="X-API-Key"),
        x_csrf_token: Optional[str] = Header(None, alias="X-CSRF-Token"),
    ) -> Dict[str, Any]:
        """Update project metadata, environment, language, or policy within organization boundaries."""
        if not isinstance(payload, dict):
            raise HTTPException(status_code=422, detail="Payload must be a JSON object")
        kind, auth_obj = _resolve_user_or_api_auth(
            request,
            required_scope="admin",
            authorization=authorization,
            x_api_key=x_api_key,
            x_csrf_token=x_csrf_token,
        )
        if kind == "api_key":
            auth: APIKeyRecord = auth_obj
            tenant_id = auth.tenant_id
            actor_id = auth.key_id
            if project_id != auth.project_id and not auth.has_scope("admin"):
                raise HTTPException(status_code=403, detail="Cross-project mutation denied")
        else:
            _u_sess, user, membership = auth_obj
            if membership.role not in ("owner", "admin"):
                raise HTTPException(
                    status_code=403,
                    detail="Only organization owners or admins can update project settings",
                )
            tenant_id = membership.organization_id
            actor_id = user.user_id

        req_tenant = payload.get("tenant_id") or payload.get("org_id")
        if req_tenant is not None and str(req_tenant).strip() != "" and str(req_tenant).strip() != tenant_id:
            raise HTTPException(status_code=403, detail="Cannot transfer project to another organization")

        kwargs: Dict[str, Any] = {}
        if "name" in payload and payload["name"] is not None:
            if not isinstance(payload["name"], str) or not payload["name"].strip():
                raise HTTPException(status_code=422, detail="Project name must be non-empty")
            kwargs["name"] = payload["name"].strip()
        if "slug" in payload and payload["slug"] is not None:
            if not isinstance(payload["slug"], str) or not payload["slug"].strip():
                raise HTTPException(status_code=422, detail="slug must be a non-empty string")
            kwargs["slug"] = payload["slug"].strip()
        if "environment" in payload and payload["environment"] is not None:
            if not isinstance(payload["environment"], str) or not payload["environment"].strip():
                raise HTTPException(status_code=422, detail="environment must be a non-empty string")
            kwargs["environment"] = payload["environment"].strip()
        if "language" in payload and payload["language"] is not None:
            if not isinstance(payload["language"], str) or not payload["language"].strip():
                raise HTTPException(status_code=422, detail="language must be a non-empty string")
            kwargs["language"] = payload["language"].strip().lower()
        if "retention_days" in payload:
            r_days = payload["retention_days"]
            if r_days is not None and (isinstance(r_days, bool) or not isinstance(r_days, int) or r_days < 0):
                raise HTTPException(status_code=422, detail="retention_days must be a non-negative integer or null")
            kwargs["retention_days"] = r_days
        if "capture_content_allowed" in payload:
            if not isinstance(payload["capture_content_allowed"], bool):
                raise HTTPException(status_code=422, detail="capture_content_allowed must be a boolean")
            kwargs["capture_content_allowed"] = payload["capture_content_allowed"]
        if "max_logical_requests" in payload:
            kwargs["max_logical_requests"] = _validate_optional_quota(payload, "max_logical_requests")
        if "max_reported_tokens" in payload:
            kwargs["max_reported_tokens"] = _validate_optional_quota(payload, "max_reported_tokens")

        try:
            with platform_store.transaction() as tx_conn:
                updated = platform_store.update_project(
                    project_id,
                    tenant_id=tenant_id,
                    conn=tx_conn,
                    **kwargs,
                )
                if updated is None:
                    raise HTTPException(status_code=404, detail="Project not found")
                platform_store.record_audit_log(
                    tenant_id=tenant_id,
                    project_id=project_id,
                    actor_key_id=actor_id,
                    action="project.updated",
                    resource_type="project",
                    resource_id=project_id,
                    request_id=getattr(request.state, "request_id", None),
                    details={k: v for k, v in kwargs.items()},
                    conn=tx_conn,
                )
        except TenantConflictError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except ValidationError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

        return {"project": updated.to_dict()}

    @router.delete("/projects/{project_id}")
    def delete_project_detail(
        request: Request,
        project_id: str,
        confirm: Optional[str] = Query(None),
        authorization: Optional[str] = Header(None),
        x_api_key: Optional[str] = Header(None, alias="X-API-Key"),
        x_csrf_token: Optional[str] = Header(None, alias="X-CSRF-Token"),
    ) -> Dict[str, Any]:
        """Safely delete a project (owners/admins only) and audit-log the deletion atomically."""
        kind, auth_obj = _resolve_user_or_api_auth(
            request,
            required_scope="admin",
            authorization=authorization,
            x_api_key=x_api_key,
            x_csrf_token=x_csrf_token,
        )
        if kind == "api_key":
            auth: APIKeyRecord = auth_obj
            tenant_id = auth.tenant_id
            actor_id = auth.key_id
            if project_id != auth.project_id and not auth.has_scope("admin"):
                raise HTTPException(status_code=403, detail="Cross-project deletion denied")
        else:
            _u_sess, user, membership = auth_obj
            if membership.role not in ("owner", "admin"):
                raise HTTPException(
                    status_code=403,
                    detail="Only organization owners or admins can delete projects",
                )
            tenant_id = membership.organization_id
            actor_id = user.user_id

        with platform_store.transaction() as tx_conn:
            existing = platform_store.get_project(
                project_id, tenant_id=tenant_id, conn=tx_conn
            )
            if existing is None:
                raise HTTPException(status_code=404, detail="Project not found")
            if confirm is None or confirm.strip().lower() not in (
                "1",
                "true",
                "yes",
                project_id.lower(),
            ):
                raise HTTPException(
                    status_code=422,
                    detail="Project deletion requires explicit valid confirmation (confirm=true or confirm=<project_id>)",
                )
            deleted = platform_store.delete_project(
                project_id, tenant_id=tenant_id, conn=tx_conn
            )
            if not deleted:
                raise HTTPException(status_code=404, detail="Project not found")
            deleted_legacy = 0
            if getattr(storage, "_db", None) is platform_store._db:
                deleted_legacy = storage.delete_project_data(project_id, conn=tx_conn)
            platform_store.record_audit_log(
                tenant_id=tenant_id,
                project_id=None,
                actor_key_id=actor_id,
                action="project.deleted",
                resource_type="project",
                resource_id=project_id,
                request_id=getattr(request.state, "request_id", None),
                details={
                    "deleted_legacy_records": deleted_legacy,
                    "cleanup_scope": [
                        "cloud_platform",
                        "traces",
                        "spans",
                        "provider_attempts",
                        "request_events",
                    ],
                },
                conn=tx_conn,
            )
        if getattr(storage, "_db", None) is not platform_store._db:
            deleted_legacy = storage.delete_project_data(project_id)
        return {
            "status": "deleted",
            "project_id": project_id,
            "deleted_legacy_records": deleted_legacy,
        }

    @router.get("/audit-logs")
    def get_audit_logs(
        request: Request,
        project_id: Optional[str] = Query(None),
        limit: int = Query(50, ge=1, le=200),
        offset: int = Query(0, ge=0),
        authorization: Optional[str] = Header(None),
        x_api_key: Optional[str] = Header(None, alias="X-API-Key"),
    ) -> Dict[str, Any]:
        kind, auth_obj = _resolve_user_or_api_auth(
            request,
            required_scope="admin",
            authorization=authorization,
            x_api_key=x_api_key,
        )
        if kind == "user":
            membership = auth_obj[2]
            if membership.role not in ("owner", "admin"):
                raise HTTPException(
                    status_code=403,
                    detail="Only organization owners or admins can view audit logs",
                )
            tenant_id = membership.organization_id
        else:
            tenant_id = auth_obj.tenant_id
        if project_id is not None:
            proj = platform_store.get_project(project_id, tenant_id=tenant_id)
            if proj is None:
                raise HTTPException(
                    status_code=403,
                    detail="Cross-tenant project audit access denied",
                )
        total_logs = platform_store.count_audit_logs(
            tenant_id, project_id=project_id
        )
        logs = platform_store.list_audit_logs(
            tenant_id, project_id=project_id, limit=limit, offset=offset
        )
        return {
            "tenant_id": tenant_id,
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

        req_id = getattr(request.state, "request_id", None)
        trace_id = getattr(request.state, "trace_id", None)

        timeout_ms = max(100, int(float(ingestion_timeout_seconds) * 1000))

        def _run() -> Any:
            project = _resolve_project(auth)
            outcome = eff_pipeline.process_raw_event_with_quota(
                payload,
                project=project,
                default_policy=default_quota_policy,
                usage_ledger=usage_ledger,
                statement_timeout_ms=timeout_ms,
            )
            if not outcome.quota_exceeded:
                try:
                    platform_store.record_sdk_verification(
                        tenant_id=auth.tenant_id,
                        project_id=project.project_id,
                        key_id=auth.key_id,
                        environment=project.environment,
                        source="sdk_ingest",
                    )
                except Exception:
                    pass
            return outcome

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

        cancel_event = threading.Event()
        timeout_ms = max(100, int(float(ingestion_timeout_seconds) * 1000))

        def _process_batch() -> Dict[str, Any]:
            project = _resolve_project(auth)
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

            if accepted > 0 or duplicates > 0:
                try:
                    platform_store.record_sdk_verification(
                        tenant_id=auth.tenant_id,
                        project_id=project.project_id,
                        key_id=auth.key_id,
                        environment=project.environment,
                        source="sdk_ingest",
                    )
                except Exception:
                    pass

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
        request: Request,
        time_range: str = Query("all"),
        start_time: Optional[str] = Query(None),
        end_time: Optional[str] = Query(None),
        project_id: Optional[str] = Query(None),
        authorization: Optional[str] = Header(None),
        x_api_key: Optional[str] = Header(None, alias="X-API-Key"),
    ) -> Dict[str, Any]:
        _kind, target_proj, tenant_id, _actor_id, _user = _resolve_auth_project_and_actor(
            request,
            required_scope="dashboard",
            explicit_project_id=project_id,
            authorization=authorization,
            x_api_key=x_api_key,
        )
        scoped_proj = target_proj.project_id
        st, et = _parse_and_validate_window(time_range, start_time, end_time)
        legacy_load = _load_legacy_traces(scoped_proj)
        if legacy_load["traces"]:
            rec = eff_analytics.get_reconciled_analytics(
                tenant_id=tenant_id,
                project_id=scoped_proj,
                time_range=time_range,
                start_time=st,
                end_time=et,
                legacy_traces=legacy_load["traces"],
            )
            sav = eff_analytics.get_savings(tenant_id=tenant_id, project_id=scoped_proj)
            data_complete, warnings, rec_meta = _build_reconciliation_envelope(
                legacy_load,
                int(rec.get("reconciled_legacy_traces") or 0),
                rec,
            )
            return {
                "tenant_id": tenant_id,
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
            tenant_id=tenant_id,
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
        request: Request,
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
        include_content: Optional[str] = Query(None),
        authorization: Optional[str] = Header(None),
        x_api_key: Optional[str] = Header(None, alias="X-API-Key"),
    ) -> Dict[str, Any]:
        _ = include_content
        eff_include_content = _parse_strict_bool_query(request, "include_content", default=False)
        kind, target_proj, tenant_id, _actor_id, _user, auth_obj = _resolve_auth_context(
            request,
            required_scope="dashboard",
            explicit_project_id=project_id,
            authorization=authorization,
            x_api_key=x_api_key,
        )
        _enforce_raw_content_access(
            kind, auth_obj, target_proj, include_content=eff_include_content
        )
        scoped_proj = target_proj.project_id
        st, et = _resolve_time_window(time_range, start_time, end_time)

        events, total = repo.query_events(
            tenant_id=tenant_id,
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
            "tenant_id": tenant_id,
            "project_id": scoped_proj,
            "total": total,
            "limit": limit,
            "offset": offset,
            "content_included": eff_include_content,
            "events": [e.to_dict(include_content=eff_include_content) for e in events],
        }

    @router.get("/detections")
    def list_cloud_detections(
        request: Request,
        detection_type: Optional[str] = Query(None),
        status: Optional[str] = Query(None),
        time_range: str = Query("all"),
        start_time: Optional[str] = Query(None),
        end_time: Optional[str] = Query(None),
        project_id: Optional[str] = Query(None),
        limit: int = Query(50, ge=1, le=200),
        offset: int = Query(0, ge=0),
        authorization: Optional[str] = Header(None),
        x_api_key: Optional[str] = Header(None, alias="X-API-Key"),
    ) -> Dict[str, Any]:
        _kind, target_proj, tenant_id, _actor_id, _user = _resolve_auth_project_and_actor(
            request,
            required_scope="dashboard",
            explicit_project_id=project_id,
            authorization=authorization,
            x_api_key=x_api_key,
        )
        scoped_proj = target_proj.project_id
        st, et = _resolve_time_window(time_range, start_time, end_time)
        items, total = repo.list_detections(
            tenant_id=tenant_id,
            project_id=scoped_proj,
            detection_type=detection_type,
            status=status,
            start_time=st,
            end_time=et,
            limit=limit,
            offset=offset,
        )
        return {
            "tenant_id": tenant_id,
            "project_id": scoped_proj,
            "total": total,
            "limit": limit,
            "offset": offset,
            "note": "Detections identify optimization opportunities; actual savings require verified before-and-after measurement.",
            "detections": items,
        }

    @router.get("/savings")
    def get_cloud_savings(
        request: Request,
        project_id: Optional[str] = Query(None),
        authorization: Optional[str] = Header(None),
        x_api_key: Optional[str] = Header(None, alias="X-API-Key"),
    ) -> Dict[str, Any]:
        _kind, target_proj, tenant_id, _actor_id, _user = _resolve_auth_project_and_actor(
            request,
            required_scope="dashboard",
            explicit_project_id=project_id,
            authorization=authorization,
            x_api_key=x_api_key,
        )
        return eff_analytics.get_savings(
            tenant_id=tenant_id,
            project_id=target_proj.project_id,
        )

    @router.post("/savings/measure")
    def measure_cloud_savings(
        request: Request,
        project_id: Optional[str] = Query(None),
        payload: Dict[str, Any] = Body(...),
        authorization: Optional[str] = Header(None),
        x_api_key: Optional[str] = Header(None, alias="X-API-Key"),
        x_csrf_token: Optional[str] = Header(None, alias="X-CSRF-Token"),
    ) -> Dict[str, Any]:
        if not isinstance(payload, dict):
            raise HTTPException(status_code=422, detail="Payload must be a JSON object")
        _kind, target_project, tenant_id, actor_id, _user = _resolve_auth_project_and_actor(
            request,
            required_scope="admin",
            explicit_project_id=project_id,
            payload=payload,
            authorization=authorization,
            x_api_key=x_api_key,
            x_csrf_token=x_csrf_token,
        )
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
            tenant_id=tenant_id,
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
            tenant_id=tenant_id,
            project_id=scoped_proj,
            actor_key_id=actor_id,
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
            project = _resolve_project(auth)
            if usage_ledger is None:
                _save_trace_on_storage()
                try:
                    platform_store.record_sdk_verification(
                        tenant_id=auth.tenant_id,
                        project_id=project.project_id,
                        key_id=auth.key_id,
                        environment=project.environment,
                        source="sdk_ingest",
                    )
                except Exception:
                    pass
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
            try:
                platform_store.record_sdk_verification(
                    tenant_id=auth.tenant_id,
                    project_id=project.project_id,
                    key_id=auth.key_id,
                    environment=project.environment,
                    source="sdk_ingest",
                )
            except Exception:
                pass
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
        request: Request,
        status: Optional[str] = Query(None),
        project_id: Optional[str] = Query(None),
        limit: int = Query(50, ge=1, le=200),
        offset: int = Query(0, ge=0),
        include_content: Optional[str] = Query(None),
        authorization: Optional[str] = Header(None),
        x_api_key: Optional[str] = Header(None, alias="X-API-Key"),
    ) -> Dict[str, Any]:
        _ = include_content
        eff_include_content = _parse_strict_bool_query(request, "include_content", default=False)
        kind, target_proj, _tenant_id, _actor_id, _user, auth_obj = _resolve_auth_context(
            request,
            required_scope="dashboard",
            explicit_project_id=project_id,
            authorization=authorization,
            x_api_key=x_api_key,
        )
        _enforce_raw_content_access(
            kind, auth_obj, target_proj, include_content=eff_include_content
        )
        scoped_proj = target_proj.project_id
        traces = storage.get_traces(
            project=scoped_proj, status=status, limit=limit, offset=offset
        )
        return {
            "project_id": scoped_proj,
            "total": storage.count_traces(project=scoped_proj, status=status),
            "limit": limit,
            "offset": offset,
            "content_included": eff_include_content,
            "traces": [
                t.to_dict() if eff_include_content else _strip_trace_content(t.to_dict())
                for t in traces
            ],
        }

    @router.get("/telemetry/traces/{trace_id}")
    def get_project_trace(
        request: Request,
        trace_id: str,
        include_content: Optional[str] = Query(None),
        authorization: Optional[str] = Header(None),
        x_api_key: Optional[str] = Header(None, alias="X-API-Key"),
    ) -> Dict[str, Any]:
        _ = include_content
        eff_include_content = _parse_strict_bool_query(request, "include_content", default=False)
        kind, auth_obj = _resolve_user_or_api_auth(
            request,
            required_scope="dashboard",
            authorization=authorization,
            x_api_key=x_api_key,
        )
        trace = storage.get_trace(trace_id)
        if trace is None:
            raise HTTPException(status_code=404, detail="Trace not found")
        target_proj: Optional[Project] = None
        if kind == "api_key":
            auth: APIKeyRecord = auth_obj
            if trace.project == auth.project_id:
                target_proj = platform_store.get_project(trace.project, tenant_id=auth.tenant_id)
            elif auth.has_scope("admin") and trace.project:
                target_proj = platform_store.get_project(trace.project, tenant_id=auth.tenant_id)
            if target_proj is None:
                raise HTTPException(status_code=403, detail="Access denied to cross-project trace")
        else:
            _u_sess, _user, membership = auth_obj
            if trace.project:
                target_proj = platform_store.get_project(
                    trace.project, tenant_id=membership.organization_id
                )
            if target_proj is None:
                raise HTTPException(status_code=403, detail="Access denied to cross-project trace")
        _enforce_raw_content_access(
            kind, auth_obj, target_proj, include_content=eff_include_content
        )
        payload = trace.to_dict()
        return payload if eff_include_content else _strip_trace_content(payload)

    # --- Usage, Analytics, Recommendations, Export & Deletion ---

    @router.get("/analytics")
    def get_project_analytics(
        request: Request,
        time_range: str = Query("all"),
        interval: str = Query("hour"),
        start_time: Optional[str] = Query(None),
        end_time: Optional[str] = Query(None),
        project_id: Optional[str] = Query(None),
        authorization: Optional[str] = Header(None),
        x_api_key: Optional[str] = Header(None, alias="X-API-Key"),
    ) -> Dict[str, Any]:
        if interval not in ("minute", "hour", "day"):
            raise HTTPException(
                status_code=422,
                detail=f"Unsupported interval {interval!r}; expected one of ('minute', 'hour', 'day')",
            )
        _kind, target_proj, tenant_id, _actor_id, _user = _resolve_auth_project_and_actor(
            request,
            required_scope="dashboard",
            explicit_project_id=project_id,
            authorization=authorization,
            x_api_key=x_api_key,
        )
        scoped_proj = target_proj.project_id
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
            tenant_id=tenant_id,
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
            "tenant_id": tenant_id,
            "project_id": scoped_proj,
            "data_complete": data_complete,
            "warnings": warnings,
            "legacy_reconciliation": rec_meta,
        }
        return payload

    @router.get("/usage")
    def get_project_usage(
        request: Request,
        time_range: str = Query("all"),
        start_time: Optional[str] = Query(None),
        end_time: Optional[str] = Query(None),
        project_id: Optional[str] = Query(None),
        authorization: Optional[str] = Header(None),
        x_api_key: Optional[str] = Header(None, alias="X-API-Key"),
    ) -> Dict[str, Any]:
        _kind, target_proj, tenant_id, _actor_id, _user = _resolve_auth_project_and_actor(
            request,
            required_scope="dashboard",
            explicit_project_id=project_id,
            authorization=authorization,
            x_api_key=x_api_key,
        )
        scoped_proj = target_proj.project_id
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
                tenant_id=tenant_id,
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
        request: Request,
        project_id: Optional[str] = Query(None),
        limit: int = Query(50, ge=1, le=200),
        offset: int = Query(0, ge=0),
        authorization: Optional[str] = Header(None),
        x_api_key: Optional[str] = Header(None, alias="X-API-Key"),
    ) -> Dict[str, Any]:
        _kind, target_proj, _tenant_id, _actor_id, _user = _resolve_auth_project_and_actor(
            request,
            required_scope="dashboard",
            explicit_project_id=project_id,
            authorization=authorization,
            x_api_key=x_api_key,
        )
        scoped_proj = target_proj.project_id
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
        request: Request,
        project_id: Optional[str] = Query(None),
        limit: int = Query(1000, ge=1, le=5000),
        authorization: Optional[str] = Header(None),
        x_api_key: Optional[str] = Header(None, alias="X-API-Key"),
    ) -> Dict[str, Any]:
        _kind, target_proj, tenant_id, _actor_id, _user = _resolve_auth_project_and_actor(
            request,
            required_scope="dashboard",
            explicit_project_id=project_id,
            authorization=authorization,
            x_api_key=x_api_key,
        )
        scoped_proj = target_proj.project_id
        total_traces = storage.count_traces(project=scoped_proj)
        traces = storage.get_traces(project=scoped_proj, limit=limit)
        seen_ids = {t.trace_id for t in traces}
        events, total_events = repo.query_events(
            tenant_id=tenant_id, project_id=scoped_proj, limit=limit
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
            "tenant_id": tenant_id,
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
        request: Request,
        project_id: Optional[str] = Query(None),
        limit: int = Query(500, ge=1, le=5000),
        offset: int = Query(0, ge=0),
        include_content: Optional[str] = Query(None),
        authorization: Optional[str] = Header(None),
        x_api_key: Optional[str] = Header(None, alias="X-API-Key"),
    ) -> Dict[str, Any]:
        _ = include_content
        eff_include_content = _parse_strict_bool_query(request, "include_content", default=False)
        kind, target_proj, tenant_id, _actor_id, _user, auth_obj = _resolve_auth_context(
            request,
            required_scope="dashboard",
            explicit_project_id=project_id,
            authorization=authorization,
            x_api_key=x_api_key,
        )
        _enforce_raw_content_access(
            kind, auth_obj, target_proj, include_content=eff_include_content
        )
        scoped_proj = target_proj.project_id
        total_traces = storage.count_traces(project=scoped_proj)
        traces = storage.get_traces(project=scoped_proj, limit=limit, offset=offset)
        events, total_events = repo.query_events(
            tenant_id=tenant_id, project_id=scoped_proj, limit=limit, offset=offset
        )
        return {
            "tenant_id": tenant_id,
            "project_id": scoped_proj,
            "exported_at": datetime.now(timezone.utc).isoformat(),
            "limit": limit,
            "offset": offset,
            "content_included": eff_include_content,
            "total_traces": total_traces,
            "total_events": total_events,
            "has_more": (offset + len(traces) < total_traces) or (offset + len(events) < total_events),
            "trace_count": len(traces),
            "traces": [
                t.to_dict() if eff_include_content else _strip_trace_content(t.to_dict())
                for t in traces
            ],
            "event_count": len(events),
            "events": [e.to_dict(include_content=eff_include_content) for e in events],
        }

    @router.delete("/data")
    def delete_project_data(
        request: Request,
        project_id: Optional[str] = Query(None),
        authorization: Optional[str] = Header(None),
        x_api_key: Optional[str] = Header(None, alias="X-API-Key"),
        x_csrf_token: Optional[str] = Header(None, alias="X-CSRF-Token"),
    ) -> Dict[str, Any]:
        _kind, target_project, tenant_id, actor_id, _user = _resolve_auth_project_and_actor(
            request,
            required_scope="admin",
            explicit_project_id=project_id,
            authorization=authorization,
            x_api_key=x_api_key,
            x_csrf_token=x_csrf_token,
        )
        deleted = storage.delete_project_data(target_project.project_id)
        deleted += repo.delete_project_telemetry(
            tenant_id=tenant_id, project_id=target_project.project_id
        )
        sdk_counters_cleared = 0
        if usage_ledger is not None:
            sdk_counters_cleared = usage_ledger.reset_sdk_event_counter(
                target_project.project_id
            )
        platform_store.record_audit_log(
            tenant_id=tenant_id,
            project_id=target_project.project_id,
            actor_key_id=actor_id,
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
            "tenant_id": tenant_id,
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
        authorization: Optional[str] = Header(None),
        x_api_key: Optional[str] = Header(None, alias="X-API-Key"),
        x_csrf_token: Optional[str] = Header(None, alias="X-CSRF-Token"),
    ) -> Dict[str, Any]:
        """Enforce retention window across cloud and legacy telemetry while preserving billing/audit records."""
        if payload is not None and not isinstance(payload, dict):
            raise HTTPException(status_code=422, detail="Payload must be a JSON object")
        body = payload or {}
        _kind, project, tenant_id, actor_id, _user = _resolve_auth_project_and_actor(
            request,
            required_scope="admin",
            explicit_project_id=project_id,
            payload=body,
            authorization=authorization,
            x_api_key=x_api_key,
            x_csrf_token=x_csrf_token,
        )
        days = body.get("retention_days", project.retention_days)
        if days is None:
            return {
                "tenant_id": tenant_id,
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
            tenant_id=tenant_id,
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
            tenant_id=tenant_id,
            project_id=project.project_id,
            actor_key_id=actor_id,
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
            "tenant_id": tenant_id,
            "project_id": project.project_id,
            "retention_days": days,
            "deleted_events": deleted_total,
            "deleted_breakdown": breakdown,
            "preserved_records": ["usage_ledger", "audit_logs", "verified_optimizations"],
            "status": "enforced",
        }

    @router.get("/settings")
    def get_cloud_settings(
        request: Request,
        project_id: Optional[str] = Query(None),
        authorization: Optional[str] = Header(None),
        x_api_key: Optional[str] = Header(None, alias="X-API-Key"),
    ) -> Dict[str, Any]:
        """Return tenant-safe cloud project configuration and model pricing reference."""
        _kind, project, tenant_id, _actor_id, _user = _resolve_auth_project_and_actor(
            request,
            required_scope="dashboard",
            explicit_project_id=project_id,
            authorization=authorization,
            x_api_key=x_api_key,
        )
        org = platform_store.get_organization(tenant_id)
        pricing = dict(cost_calculator._pricing) if cost_calculator is not None else {}
        return {
            "tenant_id": tenant_id,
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
