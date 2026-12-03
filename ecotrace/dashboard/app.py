"""FastAPI web server for the EcoTrace Observability Dashboard."""

from __future__ import annotations

import argparse
import hmac
import os
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Body, Depends, FastAPI, Header, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from ecotrace.dashboard.seed import seed_database
from ecotrace.dashboard.service import DashboardService
from ecotrace.storage.base import BaseStorage
from ecotrace.platform import (
    DeploymentConfig,
    PersistentUsageLedger,
    PlatformStore,
    create_platform_router,
)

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
) -> FastAPI:
    """Create and configure the FastAPI application."""
    cfg = deployment_config or DeploymentConfig.from_env()
    effective_admin = admin_token if admin_token is not None else cfg.admin_token
    if effective_admin == "":
        effective_admin = None

    effective_require_dash_auth = (
        cfg.require_dashboard_auth
        if require_dashboard_auth is None
        else require_dashboard_auth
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

    service = DashboardService(storage=storage, db_path=db_path)
    platform_store = PlatformStore(db_path=db_path)
    usage_ledger = PersistentUsageLedger(db_path=db_path)

    app = FastAPI(
        title="EcoTrace AI Observability Dashboard",
        description="Developer LLM observability and analytics platform",
        version="0.1.2",
    )
    app.state.service = service
    app.state.platform_store = platform_store
    app.state.usage_ledger = usage_ledger
    app.state.deployment_config = cfg

    app.add_middleware(
        CORSMiddleware,
        allow_origins=effective_origins,
        allow_credentials=effective_creds,
        allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-API-Key", "X-Admin-Token"],
    )

    # Static asset mounts
    if STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
        app.mount("/ecotrace/static", StaticFiles(directory=STATIC_DIR), name="ecotrace_static")

    # Root Route: Backend information
    @app.get("/")
    async def root() -> Dict[str, Any]:
        """Return backend and API server information."""
        return {
            "name": "EcoTrace AI",
            "status": "running",
            "health": "/health",
            "dashboard": "/ecotrace/",
            "api": "/api/",
        }

    # Health Check Route
    @app.get("/health")
    async def health() -> Dict[str, str]:
        """Health check endpoint returning system status."""
        return {"status": "healthy"}

    # Dashboard HTML routes (accessible at /ecotrace/ and /ecotrace)
    @app.get("/ecotrace", response_class=HTMLResponse)
    @app.get("/ecotrace/", response_class=HTMLResponse)
    async def dashboard() -> HTMLResponse:
        """Serve the dashboard single-page interface."""
        html_file = STATIC_DIR / "dashboard.html"
        if not html_file.exists():
            raise HTTPException(status_code=404, detail="Dashboard UI file not found")
        return HTMLResponse(content=html_file.read_text(encoding="utf-8"))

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
        )

    @api_router.get("/requests/{request_id}")
    async def get_request_details(request_id: str) -> Dict[str, Any]:
        """Return comprehensive metadata and fingerprint history for a single request."""
        details = service.get_request_details(request_id)
        if details is None:
            raise HTTPException(status_code=404, detail="Request not found")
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
        return {"recommendations": service.get_recommendations(project=project)}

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
        )

    @api_router.get("/traces/{trace_id}")
    async def get_trace_details(trace_id: str) -> Dict[str, Any]:
        """Return complete span hierarchy and provider attempts for a single trace."""
        details = service.get_trace_details(trace_id)
        if details is None:
            raise HTTPException(status_code=404, detail="Trace not found")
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
        return service.get_intelligence_findings(project=project)

    @api_router.get("/optimizations")
    async def get_optimizations(project: Optional[str] = Query(None)) -> Dict[str, Any]:
        """Return structured optimization recommendations."""
        return service.get_optimization_center(project=project)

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
        usage_ledger=usage_ledger,
    )
    app.include_router(platform_router, prefix="/api/v1")

    return app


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

    if auto_seed and storage is None and not os.path.exists(db_path):
        print(f"[*] Seeding initial developer sample telemetry into '{db_path}'...")
        seed_database(db_path=db_path)

    app = create_app(
        db_path=db_path,
        storage=storage,
        admin_token=os.environ.get("ECOTRACE_ADMIN_TOKEN") or None,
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
