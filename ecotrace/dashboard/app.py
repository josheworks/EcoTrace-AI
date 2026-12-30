"""FastAPI web server for the EcoTrace Observability Dashboard."""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import logging
import os
import re
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, AsyncIterator, Callable, Dict, List, Optional

from fastapi import APIRouter, Body, Depends, FastAPI, Header, HTTPException, Query, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from ecotrace.dashboard.seed import seed_database
from ecotrace.dashboard.service import DashboardService
from ecotrace.platform import (
    DeploymentConfig,
    PersistentUsageLedger,
    PlatformStore,
    QuotaPolicy,
    create_platform_router,
    create_proxy_router,
)
from ecotrace.platform.analytics import CloudAnalyticsEngine
from ecotrace.platform.deployment import RetentionScheduler, is_loopback_host
from ecotrace.platform.event_store import CloudTelemetryRepository
from ecotrace.platform.pipeline import CloudDetectionEngine, DetectionConfig, EventProcessingPipeline
from ecotrace.platform.security import (
    DatabaseRateLimiter,
    RateLimiter,
    build_dashboard_csp,
    extract_api_key_header,
    extract_bearer_token,
    find_duplicate_auth_cookie,
    find_duplicate_auth_header,
    install_security_handlers,
    parse_strict_bool_query,
    strip_trace_content,
)
from ecotrace.storage.base import BaseStorage
from ecotrace.storage.database import DatabaseAdapter
from ecotrace.storage.postgres import PostgresStorage
from ecotrace.storage.sqlite import SQLiteStorage

STATIC_DIR = Path(__file__).parent / "static"


def create_app(
    db_path: str = "ecotrace.db",
    *,
    storage: Optional[BaseStorage] = None,
    admin_token: Optional[str] = None,
    deployment_config: Optional[DeploymentConfig] = None,
    cors_origins: Optional[List[str]] = None,
    cors_allow_credentials: Optional[bool] = None,
    require_dashboard_auth: Optional[bool] = None,
    allow_open_registration: Optional[bool] = None,
    db: Optional[DatabaseAdapter] = None,
    pg_connect_fn: Optional[Callable[[str], Any]] = None,
    rate_limiter: Optional[Any] = None,
) -> FastAPI:
    """Create and configure the FastAPI application."""
    cfg = deployment_config or DeploymentConfig.from_env()
    logging.basicConfig(level=getattr(logging, cfg.log_level.upper(), logging.INFO))
    effective_admin = admin_token if admin_token is not None else cfg.admin_token
    if effective_admin == "":
        effective_admin = None

    non_loopback_bind = not is_loopback_host(cfg.host)
    requested_dash_auth = (
        cfg.require_dashboard_auth
        if require_dashboard_auth is None
        else require_dashboard_auth
    )
    effective_require_dash_auth = bool(
        requested_dash_auth or cfg.mode == "saas" or non_loopback_bind
    )
    effective_open_reg = (
        cfg.allow_open_registration
        if allow_open_registration is None
        else allow_open_registration
    )
    effective_origins = cfg.cors_origins if cors_origins is None else cors_origins
    effective_creds = (
        cfg.cors_allow_credentials
        if cors_allow_credentials is None
        else cors_allow_credentials
    )
    if "*" in effective_origins and effective_creds:
        effective_creds = False

    effective_db_path = db_path if db_path != "ecotrace.db" else cfg.sqlite_path
    shared_db = db
    if shared_db is None:
        if cfg.storage_backend == "postgres":
            shared_db = DatabaseAdapter(
                backend="postgres",
                dsn=cfg.database_url,
                connect_fn=pg_connect_fn,
                pool_size=cfg.db_pool_size,
                max_overflow=cfg.db_max_overflow,
            )
        else:
            shared_db = DatabaseAdapter(backend="sqlite", db_path=effective_db_path)

    effective_storage = storage
    service: Optional[DashboardService] = None
    platform_store: Optional[PlatformStore] = None
    usage_ledger: Optional[PersistentUsageLedger] = None
    pipeline: Optional[EventProcessingPipeline] = None
    try:
        if effective_storage is None:
            if cfg.storage_backend == "postgres":
                assert cfg.database_url is not None
                effective_storage = PostgresStorage(
                    cfg.database_url, connect_fn=pg_connect_fn, db=shared_db
                )
            else:
                effective_storage = SQLiteStorage(db_path=effective_db_path, db=shared_db)

        service = DashboardService(storage=effective_storage, db_path=effective_db_path)
        platform_store = PlatformStore(db_path=effective_db_path, db=shared_db)
        usage_ledger = PersistentUsageLedger(db_path=effective_db_path, db=shared_db)
        detection_engine = CloudDetectionEngine(
            shared_db,
            cost_calculator=service.cost_calculator,
            config=DetectionConfig(similarity_threshold=cfg.similarity_threshold),
        )
        pipeline = EventProcessingPipeline(
            shared_db,
            cost_calculator=service.cost_calculator,
            detection_engine=detection_engine,
            usage_ledger=usage_ledger,
            background_detection=cfg.background_detection,
        )
        analytics_engine = CloudAnalyticsEngine(
            shared_db, cost_calculator=service.cost_calculator
        )
        default_quota_policy: Optional[QuotaPolicy] = None
        if (
            cfg.default_max_logical_requests is not None
            or cfg.default_max_reported_tokens is not None
        ):
            default_quota_policy = QuotaPolicy(
                max_logical_requests=cfg.default_max_logical_requests,
                max_reported_tokens=cfg.default_max_reported_tokens,
            )

        use_db_rate_limiter = cfg.rate_limit_backend == "database" or (
            cfg.rate_limit_backend == "auto" and cfg.workers > 1
        )
        if rate_limiter is not None:
            effective_rate_limiter = rate_limiter
        elif use_db_rate_limiter:
            effective_rate_limiter = DatabaseRateLimiter(
                shared_db,
                limit=cfg.rate_limit_requests,
                window_seconds=cfg.rate_limit_window_seconds,
            )
        else:
            effective_rate_limiter = RateLimiter(
                limit=cfg.rate_limit_requests,
                window_seconds=cfg.rate_limit_window_seconds,
            )

        effective_auth_limit = min(cfg.auth_rate_limit_requests, cfg.rate_limit_requests) if rate_limiter is not None else cfg.auth_rate_limit_requests
        if use_db_rate_limiter:
            effective_auth_rate_limiter: Any = DatabaseRateLimiter(
                shared_db,
                limit=max(1, effective_auth_limit),
                window_seconds=cfg.auth_rate_limit_window_seconds,
            )
        else:
            effective_auth_rate_limiter = RateLimiter(
                limit=max(1, effective_auth_limit),
                window_seconds=cfg.auth_rate_limit_window_seconds,
            )

        retention_scheduler = RetentionScheduler(
            platform_store=platform_store,
            repo=CloudTelemetryRepository(shared_db),
            storage=service.storage,
            usage_ledger=usage_ledger,
            default_retention_days=cfg.retention_days,
            interval_seconds=cfg.retention_interval_seconds,
            initial_delay_seconds=cfg.retention_initial_delay_seconds,
            pending_ttl_seconds=cfg.pending_reservation_ttl_seconds,
        )

        @asynccontextmanager
        async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
            retention_scheduler.start()
            try:
                yield
            finally:
                retention_scheduler.stop()
                pipeline.stop()
                service.close()
                usage_ledger.close()
                platform_store.close()
                if db is None:
                    shared_db.close()

        app = FastAPI(
            title="EcoTrace AI Observability & Cloud Platform",
            description="Multi-tenant LLM observability, detection, and optimization platform",
            version="0.1.2",
            lifespan=lifespan,
        )
        app.state.service = service
        app.state.platform_store = platform_store
        app.state.usage_ledger = usage_ledger
        app.state.db = shared_db
        app.state.pipeline = pipeline
        app.state.analytics_engine = analytics_engine
        app.state.retention_scheduler = retention_scheduler
        app.state.deployment_config = cfg

        _API_KEY_ONLY_ENDPOINTS = frozenset(
            {
                ("/api/v1/sdk/verify", "POST"),
                ("/api/v1/auth/session", "POST"),
                ("/v1/chat/completions", "POST"),
                ("/api/v1/proxy/chat/completions", "POST"),
            }
        )
        _USER_COOKIE_ONLY_ENDPOINTS = frozenset(
            {
                ("/api/v1/auth/me", "GET"),
                ("/api/v1/auth/onboarding", "PATCH"),
                ("/api/v1/organizations/me", "GET"),
                ("/api/v1/organizations/members", "GET"),
                ("/api/v1/organizations/switch", "POST"),
                ("/api/v1/projects", "POST"),
            }
        )
        _UNAUTH_ONLY_ENDPOINTS = frozenset(
            {
                ("/api/v1/auth/signup", "POST"),
                ("/api/v1/auth/login", "POST"),
            }
        )
        _DASHBOARD_COOKIE_ONLY_ENDPOINTS = frozenset(
            {
                ("/api/v1/projects/me", "GET"),
                ("/api/v1/projects/me", "PATCH"),
                ("/api/v1/organizations/projects", "POST"),
                ("/api/v1/organizations/users", "GET"),
                ("/api/v1/organizations/users", "POST"),
                ("/api/v1/ingest/events", "POST"),
                ("/api/v1/ingest/batch", "POST"),
                ("/api/v1/telemetry/traces", "POST"),
            }
        )
        _FALLBACK_SESSION_ENDPOINTS = frozenset(
            {
                ("/api/v1/auth/session", "GET"),
                ("/api/v1/auth/session", "DELETE"),
                ("/api/v1/auth/logout", "POST"),
            }
        )

        def _verify_rate_limit_identity(request: Request) -> Optional[str]:
            if (
                find_duplicate_auth_header(request.headers) is not None
                or find_duplicate_auth_cookie(request.headers) is not None
            ):
                return None

            path = request.url.path
            method = request.method.upper()
            endpoint = (path, method)

            if endpoint in _UNAUTH_ONLY_ENDPOINTS:
                return None

            adm_tok = (request.headers.get("x-admin-token") or "").strip()
            bearer_tok = extract_bearer_token(request.headers.get("authorization"))
            api_key_hdr = extract_api_key_header(request.headers)
            user_cookie = request.cookies.get("adomo_user_session")
            dash_cookie = request.cookies.get("adomo_session")

            # Admin-registration endpoints prioritize X-Admin-Token / Bearer over other credentials.
            if path == "/api/v1/organizations" and method == "POST":
                cand_adm = adm_tok or bearer_tok
                if cand_adm and effective_admin and hmac.compare_digest(cand_adm, effective_admin):
                    return "admin:token"
                return None
            if path == "/api/v1/projects" and method == "POST":
                if adm_tok or bearer_tok:
                    cand_adm = adm_tok or bearer_tok
                    if cand_adm and effective_admin and hmac.compare_digest(cand_adm, effective_admin):
                        return "admin:token"
                    return None
                if api_key_hdr:
                    return None
                if user_cookie:
                    u_verified = platform_store.verify_user_session(
                        user_cookie, cleanup_invalid=False
                    )
                    if u_verified is not None:
                        return f"usess:{u_verified[0].session_id}"
                return None

            # API-key-only endpoints (including proxy routes) never fall back to cookies or admin token.
            is_proxy_route = path.startswith("/proxy/") or path.startswith("/api/v1/proxy/")
            if endpoint in _API_KEY_ONLY_ENDPOINTS or is_proxy_route:
                # Note: POST /api/v1/auth/session with a JSON body {"api_key": ...} intentionally
                # falls back to ip:<client_ip> because rate limiting runs before body buffering.
                raw_key_tok = api_key_hdr or bearer_tok
                if raw_key_tok:
                    rec = platform_store.verify_api_key(raw_key_tok, update_last_used=False)
                    if rec is not None:
                        return f"key:{rec.key_id}"
                return None

            # User-cookie-only endpoints never fall back to API keys, admin token, or dashboard cookies.
            if endpoint in _USER_COOKIE_ONLY_ENDPOINTS:
                if user_cookie:
                    u_verified = platform_store.verify_user_session(
                        user_cookie, cleanup_invalid=False
                    )
                    if u_verified is not None:
                        return f"usess:{u_verified[0].session_id}"
                return None

            # Fallback-session endpoints ignore API key / Bearer / admin headers and only read cookies.
            if endpoint in _FALLBACK_SESSION_ENDPOINTS:
                if user_cookie:
                    u_verified = platform_store.verify_user_session(
                        user_cookie, cleanup_invalid=False
                    )
                    if u_verified is not None:
                        return f"usess:{u_verified[0].session_id}"
                if dash_cookie:
                    d_verified = platform_store.verify_dashboard_session(
                        dash_cookie, cleanup_invalid=False
                    )
                    if d_verified is not None:
                        return f"sess:{d_verified[0].session_id}"
                return None

            # API-key/session endpoints accept API key first (never X-Admin-Token).
            raw_tok = api_key_hdr or bearer_tok
            if raw_tok:
                rec = platform_store.verify_api_key(raw_tok, update_last_used=False)
                if rec is not None:
                    return f"key:{rec.key_id}"
                return None

            if endpoint in _DASHBOARD_COOKIE_ONLY_ENDPOINTS:
                if dash_cookie:
                    d_verified = platform_store.verify_dashboard_session(
                        dash_cookie, cleanup_invalid=False
                    )
                    if d_verified is not None:
                        return f"sess:{d_verified[0].session_id}"
                return None

            if user_cookie:
                u_verified = platform_store.verify_user_session(
                    user_cookie, cleanup_invalid=False
                )
                if u_verified is not None:
                    return f"usess:{u_verified[0].session_id}"
                return None

            if dash_cookie:
                d_verified = platform_store.verify_dashboard_session(
                    dash_cookie, cleanup_invalid=False
                )
                if d_verified is not None:
                    return f"sess:{d_verified[0].session_id}"
                return None

            return None

        install_security_handlers(
            app,
            max_request_bytes=cfg.max_request_bytes,
            rate_limiter=effective_rate_limiter,
            auth_rate_limiter=effective_auth_rate_limiter,
            trusted_proxies=cfg.trusted_proxies,
            credential_verifier=_verify_rate_limit_identity,
            hsts_max_age=cfg.hsts_max_age,
            hsts_include_subdomains=cfg.hsts_include_subdomains,
        )

        app.add_middleware(
            CORSMiddleware,
            allow_origins=effective_origins,
            allow_credentials=effective_creds,
            allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
            allow_headers=[
                "Authorization",
                "Content-Type",
                "X-API-Key",
                "X-EcoTrace-Key",
                "X-Adomo-Key",
                "X-CSRF-Token",
                "X-Admin-Token",
                "X-Upstream-Authorization",
                "X-Provider-API-Key",
                "X-Request-ID",
                "X-Trace-ID",
            ],
        )

        # Static asset mounts
        if STATIC_DIR.exists():
            app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
            app.mount("/ecotrace/static", StaticFiles(directory=STATIC_DIR), name="ecotrace_static")

        def _serve_csp_html(filename: str) -> HTMLResponse:
            html_file = STATIC_DIR / filename
            if not html_file.exists():
                raise HTTPException(status_code=404, detail=f"UI file {filename} not found")
            runtime_auth_json = json.dumps(
                {
                    "mode": cfg.mode,
                    "require_dashboard_auth": bool(effective_require_dash_auth),
                }
            )
            raw = html_file.read_text(encoding="utf-8")
            content = raw.replace(
                '/*__ECOTRACE_RUNTIME_CONFIG__*/{"mode": "self_hosted", "require_dashboard_auth": false}',
                runtime_auth_json,
                1,
            ).replace(
                '/*__ECOTRACE_RUNTIME_CONFIG__*/{"mode": "saas", "require_dashboard_auth": true}',
                runtime_auth_json,
                1,
            )
            m_script = re.search(r"<script>(.*?)</script>", content, flags=re.DOTALL)
            csp_val = build_dashboard_csp(
                script_sha256=(
                    base64.b64encode(hashlib.sha256(m_script.group(1).encode("utf-8")).digest()).decode("ascii")
                    if m_script
                    else None
                ),
                allow_chart_cdn=(filename == "dashboard.html"),
            )
            return HTMLResponse(content=content, headers={"Content-Security-Policy": csp_val})

        # Root Route: ADOMO Cloud Landing Page in SaaS mode (or HTML browser requests), JSON info for self-hosted API clients
        @app.get("/")
        async def root(request: Request) -> Response:
            """Serve ADOMO Cloud landing page in SaaS/browser mode or backend metadata in self-hosted mode."""
            accept = (request.headers.get("accept") or "").lower()
            if (cfg.mode == "saas" or "text/html" in accept) and (STATIC_DIR / "saas.html").exists():
                return _serve_csp_html("saas.html")
            return JSONResponse(
                content={
                    "name": "EcoTrace AI",
                    "status": "running",
                    "health": "/health",
                    "dashboard": "/ecotrace/",
                    "api": "/api/",
                }
            )

        # Customer Cloud Auth & Application SPA Routes
        @app.get("/signup", response_class=HTMLResponse)
        @app.get("/login", response_class=HTMLResponse)
        @app.get("/app", response_class=HTMLResponse)
        @app.get("/app/{subpath:path}", response_class=HTMLResponse)
        async def saas_portal(subpath: str = "") -> HTMLResponse:
            """Serve ADOMO Cloud customer authentication, guided onboarding, and workspace UI."""
            _ = subpath
            return _serve_csp_html("saas.html")

        # Health & Readiness Check Routes
        @app.get("/health")
        async def health() -> Dict[str, str]:
            """Liveness health check endpoint returning process status."""
            return {"status": "healthy"}

        @app.get("/ready")
        async def ready() -> JSONResponse:
            """Readiness check verifying primary database pool connectivity."""
            db_ok = shared_db.ping()
            return JSONResponse(
                status_code=200 if db_ok else 503,
                content={"status": "ready" if db_ok else "unavailable", "dialect": shared_db.dialect},
            )

        # Dashboard HTML routes (accessible at /ecotrace/ and /ecotrace)
        @app.get("/ecotrace", response_class=HTMLResponse)
        @app.get("/ecotrace/", response_class=HTMLResponse)
        async def dashboard() -> HTMLResponse:
            """Serve the dashboard single-page interface with non-secret auth mode metadata."""
            return _serve_csp_html("dashboard.html")

        # Optional admin guard for global /api/* dashboard routes in multi-tenant/SaaS mode
        def _require_dashboard_access(
            x_admin_token: Optional[str] = Header(None, alias="X-Admin-Token"),
            authorization: Optional[str] = Header(None),
        ) -> None:
            if not effective_require_dash_auth:
                return
            if not effective_admin:
                raise HTTPException(
                    status_code=403,
                    detail="Global dashboard API is disabled in authenticated/SaaS mode without ECOTRACE_ADMIN_TOKEN",
                )
            token = x_admin_token
            if not token and authorization and authorization.lower().startswith("bearer "):
                token = authorization[7:].strip()
            if not token or not hmac.compare_digest(token, effective_admin):
                raise HTTPException(status_code=401, detail="Admin authentication required for global dashboard API")

        def _legacy_content_policy(project_id: Optional[str]) -> tuple[bool, bool]:
            """Return `(has_consent, require_explicit_include)` for legacy `/api/*` endpoints."""
            if project_id:
                proj = platform_store.get_project(project_id)
                if proj is not None:
                    return (proj.capture_content_allowed is True, True)
            if cfg.mode == "saas" or effective_require_dash_auth:
                return (False, True)
            return (True, False)

        def _is_legacy_project_content_consented(project_id: Optional[str]) -> bool:
            return _legacy_content_policy(project_id)[0]

        def _resolve_legacy_include_content(
            req_include: Optional[bool], project_id: Optional[str]
        ) -> bool:
            has_consent, require_explicit = _legacy_content_policy(project_id)
            if req_include is True:
                if not has_consent:
                    raise HTTPException(
                        status_code=403,
                        detail="Raw content access requires explicit project-level content capture consent",
                    )
                return True
            if req_include is False:
                return False
            return has_consent and (not require_explicit)

        # API endpoints router
        api_router = APIRouter(dependencies=[Depends(_require_dashboard_access)])

        @api_router.get("/overview")
        async def get_overview(
            time_range: str = Query("all"),
            project: Optional[str] = Query(None),
        ) -> Dict[str, Any]:
            """Return KPI metrics and overview summary charts."""
            return service.get_overview(time_range=time_range, project=project)

        @api_router.get("/requests")
        async def get_requests(
            search: Optional[str] = Query(None),
            provider: Optional[str] = Query(None),
            model: Optional[str] = Query(None),
            duplicate_filter: Optional[str] = Query(None),
            time_range: str = Query("all"),
            sort_by: str = Query("timestamp"),
            sort_order: str = Query("desc"),
            limit: int = Query(50, ge=1, le=200),
            offset: int = Query(0, ge=0),
            project: Optional[str] = Query(None),
        ) -> Dict[str, Any]:
            """Query and paginate requests with manual filtering."""
            return service.get_requests(
                search=search,
                provider=provider,
                model=model,
                duplicate_filter=duplicate_filter,
                time_range=time_range,
                sort_by=sort_by,
                sort_order=sort_order,
                limit=limit,
                offset=offset,
                project=project,
                content_consent_fn=_is_legacy_project_content_consented,
            )

        @api_router.get("/requests/{request_id}")
        async def get_request_details(
            request: Request,
            request_id: str,
            include_content: Optional[str] = Query(None),
        ) -> Dict[str, Any]:
            """Return comprehensive metadata and fingerprint history for a single request."""
            _ = include_content
            req_include = parse_strict_bool_query(request, "include_content", default=None)
            details = service.get_request_details(request_id)
            if details is None:
                raise HTTPException(status_code=404, detail="Request not found")
            proj_id = (details.get("basic") or {}).get("project")
            show_content = _resolve_legacy_include_content(req_include, proj_id)
            if not show_content:
                details["content"] = {
                    "prompt": None,
                    "response": None,
                    "content_captured": False,
                }
            details["content_included"] = show_content
            return details

        @api_router.get("/fingerprints")
        async def get_fingerprints(
            search: Optional[str] = Query(None),
            provider: Optional[str] = Query(None),
            model: Optional[str] = Query(None),
            sort_by: str = Query("occurrences"),
            sort_order: str = Query("desc"),
            limit: int = Query(50, ge=1, le=200),
            offset: int = Query(0, ge=0),
            project: Optional[str] = Query(None),
        ) -> Dict[str, Any]:
            """Aggregate and analyze request fingerprints."""
            return service.get_fingerprints(
                search=search,
                provider=provider,
                model=model,
                sort_by=sort_by,
                sort_order=sort_order,
                limit=limit,
                offset=offset,
                project=project,
                content_consent_fn=_is_legacy_project_content_consented,
            )

        @api_router.get("/models")
        async def get_models(project: Optional[str] = Query(None)) -> Dict[str, Any]:
            """Return model usage and performance metrics for manual comparison."""
            return service.get_models_comparison(project=project)

        @api_router.get("/analytics")
        async def get_analytics(
            time_range: str = Query("all"),
            project: Optional[str] = Query(None),
        ) -> Dict[str, Any]:
            """Return granular analytical time-series and distributions."""
            return service.get_analytics(time_range=time_range, project=project)

        @api_router.get("/recommendations")
        async def get_recommendations(
            project: Optional[str] = Query(None),
        ) -> Dict[str, Any]:
            """Return rule-based, deterministic optimization recommendations."""
            return {
                "recommendations": service.get_recommendations(
                    project=project,
                    content_consent_fn=_is_legacy_project_content_consented,
                )
            }

        @api_router.get("/settings")
        async def get_settings() -> Dict[str, Any]:
            """Return database storage, pricing, and system details."""
            return service.get_settings_info()

        @api_router.get("/projects")
        async def get_projects() -> Dict[str, Any]:
            """Return distinct project identifiers across stored events and traces."""
            return {"projects": service.get_projects()}

        @api_router.get("/live-status")
        async def get_live_status(
            project: Optional[str] = Query(None),
        ) -> Dict[str, Any]:
            """Return lightweight counts and latest timestamps for auto-refresh checks."""
            return service.get_live_signature(project=project)

        @api_router.get("/traces")
        async def get_traces(
            project: Optional[str] = Query(None),
            status: Optional[str] = Query(None),
            provider: Optional[str] = Query(None),
            model: Optional[str] = Query(None),
            search: Optional[str] = Query(None),
            duplicate_filter: Optional[str] = Query(None),
            time_range: str = Query("all"),
            limit: int = Query(50, ge=1, le=200),
            offset: int = Query(0, ge=0),
        ) -> Dict[str, Any]:
            """Query persisted logical traces and tracked events with span/attempt summaries."""
            return service.get_traces(
                project=project,
                status=status,
                provider=provider,
                model=model,
                search=search,
                duplicate_filter=duplicate_filter,
                time_range=time_range,
                limit=limit,
                offset=offset,
                content_consent_fn=_is_legacy_project_content_consented,
            )

        @api_router.get("/traces/{trace_id}")
        async def get_trace_details(
            request: Request,
            trace_id: str,
            include_content: Optional[str] = Query(None),
        ) -> Dict[str, Any]:
            """Return complete span hierarchy and provider attempts for a single trace."""
            _ = include_content
            req_include = parse_strict_bool_query(request, "include_content", default=None)
            details = service.get_trace_details(trace_id)
            if details is None:
                raise HTTPException(status_code=404, detail="Trace not found")
            proj_id = details.get("project")
            show_content = _resolve_legacy_include_content(req_include, proj_id)
            if not show_content:
                strip_trace_content(details)
            details["content_included"] = show_content
            return details

        @api_router.get("/providers")
        async def get_provider_analytics(
            time_range: str = Query("all"),
            project: Optional[str] = Query(None),
        ) -> Dict[str, Any]:
            """Return trace-aware provider & model analytics."""
            return service.get_provider_analytics(time_range=time_range, project=project)

        @api_router.get("/intelligence")
        async def get_intelligence(project: Optional[str] = Query(None)) -> Dict[str, Any]:
            """Return workload inefficiency detection findings."""
            return service.get_intelligence_findings(
                project=project,
                content_consent_fn=_is_legacy_project_content_consented,
            )

        @api_router.get("/optimizations")
        async def get_optimizations(project: Optional[str] = Query(None)) -> Dict[str, Any]:
            """Return structured optimization recommendations."""
            return service.get_optimization_center(
                project=project,
                content_consent_fn=_is_legacy_project_content_consented,
            )

        @api_router.post("/optimizations/compare")
        async def compare_optimizations(
            payload: Dict[str, Any] = Body(...),
        ) -> Dict[str, Any]:
            """Compare baseline vs. optimized trace IDs."""
            baseline_ids = payload.get("baseline_trace_ids", [])
            optimized_ids = payload.get("optimized_trace_ids", [])
            return service.compare_trace_sets(baseline_ids, optimized_ids)

        @api_router.post("/seed")
        async def seed_data() -> Dict[str, Any]:
            """Seed realistic developer sample observability events."""
            count = seed_database(db_path=db_path)
            return {"status": "success", "seeded_events": count}

        @api_router.post("/clear")
        async def clear_data() -> Dict[str, Any]:
            """Clear all stored events."""
            service.clear_database()
            return {"status": "success", "message": "Database cleared"}

        # Register API router strictly under /api and authenticated Platform API under /api/v1
        app.include_router(api_router, prefix="/api")
        platform_router = create_platform_router(
            storage=service.storage,
            platform_store=platform_store,
            cost_calculator=service.cost_calculator,
            admin_token=effective_admin,
            allow_open_registration=effective_open_reg,
            deployment_mode=cfg.mode,
            usage_ledger=usage_ledger,
            pipeline=pipeline,
            analytics_engine=analytics_engine,
            default_quota_policy=default_quota_policy,
            max_batch_size=cfg.max_batch_size,
            ingestion_timeout_seconds=cfg.ingestion_timeout_seconds,
            rate_limiter=effective_rate_limiter,
            public_base_url=cfg.public_base_url,
            cors_origins=effective_origins,
            max_projects_per_org=cfg.max_projects_per_org,
            trusted_proxies=cfg.trusted_proxies,
        )
        app.include_router(platform_router, prefix="/api/v1")
        proxy_router = create_proxy_router(
            platform_store=platform_store,
            pipeline=pipeline,
            usage_ledger=usage_ledger,
            default_quota_policy=default_quota_policy,
            default_upstream_url=cfg.proxy_upstream_url,
            default_timeout_seconds=cfg.proxy_timeout_seconds,
            default_max_retries=cfg.proxy_max_retries,
            default_capture_content=cfg.proxy_capture_content,
            allowed_upstreams=list(cfg.proxy_allowed_upstreams),
            require_https=cfg.proxy_require_https,
        )
        app.include_router(proxy_router)

        return app
    except BaseException:
        if pipeline is not None:
            try:
                pipeline.stop()
            except Exception:
                pass
        for obj in (
            service if storage is None else None,
            usage_ledger,
            platform_store,
        ):
            if obj is not None:
                try:
                    obj.close()
                except Exception:
                    pass
        if effective_storage is not None and storage is None and service is None:
            try:
                effective_storage.close()
            except Exception:
                pass
        if db is None and shared_db is not None:
            try:
                shared_db.close()
            except Exception:
                pass
        raise


def create_asgi_app() -> FastAPI:
    """ASGI factory entrypoint for production servers (`uvicorn ecotrace.dashboard.app:create_asgi_app --factory`)."""
    cfg = DeploymentConfig.from_env()
    return create_app(db_path=cfg.sqlite_path, deployment_config=cfg)


def run_dashboard(
    host: str = "127.0.0.1",
    port: int = 8000,
    db_path: str = "ecotrace.db",
    auto_seed: bool = False,
    *,
    storage: Optional[BaseStorage] = None,
) -> None:
    """Launch the dashboard web server via Uvicorn."""
    import uvicorn

    cfg = DeploymentConfig.from_env()
    if (
        auto_seed
        and cfg.storage_backend == "sqlite"
        and storage is None
        and not os.path.exists(db_path)
    ):
        print(f"[*] Seeding initial developer sample telemetry into '{db_path}'...")
        seed_database(db_path=db_path)

    app = create_app(
        db_path=db_path,
        storage=storage,
        admin_token=os.environ.get("ECOTRACE_ADMIN_TOKEN") or None,
        deployment_config=cfg,
        require_dashboard_auth=True if not is_loopback_host(host) else None,
    )
    print("============================================================")
    print(" EcoTrace AI Observability & Analytics Platform")
    print(f" Backend Info:  http://{host}:{port}/")
    print(f" Health Check:  http://{host}:{port}/health")
    print(f" Dashboard UI:  http://{host}:{port}/ecotrace/")
    print(f" API Base:      http://{host}:{port}/api/")
    print(f" Database:      {os.path.abspath(db_path)}")
    print("============================================================")
    uvicorn.run(app, host=host, port=port, log_level="info")
