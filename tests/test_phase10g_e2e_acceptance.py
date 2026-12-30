"""Phase 10G end-to-end acceptance tests across the complete ADOMO Cloud customer journey."""

from __future__ import annotations

import os
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

from fastapi.testclient import TestClient

from ecotrace.client import EcoTrace
from ecotrace.dashboard.app import create_app
from ecotrace.platform.deployment import DeploymentConfig
from ecotrace.transport import TransportResponse


def _make_app_and_client(tmp_path, *, auth_rl: int = 100) -> tuple[object, TestClient]:
    db_path = str(tmp_path / "phase10g.db")
    cfg = DeploymentConfig(
        mode="saas",
        sqlite_path=db_path,
        admin_token="phase10g-admin-secret",
        require_dashboard_auth=True,
        allow_open_registration=True,
        rate_limit_requests=500,
        auth_rate_limit_requests=auth_rl,
    )
    app = create_app(db_path=db_path, deployment_config=cfg)
    return app, TestClient(app)


def test_complete_visitor_to_dashboard_and_returning_customer_journey(tmp_path):
    """End-to-end journey: Visitor -> Signup -> Project -> Key -> SDK Verify -> Ingest -> Dashboard -> Return."""
    app, client = _make_app_and_client(tmp_path)

    # 1. Visitor opens root landing page & /signup
    landing = client.get("/")
    assert landing.status_code == 200
    assert "ADOMO Cloud" in landing.text
    assert client.get("/signup").status_code == 200

    # 2. Signup creates user + organization + session; NO project or API key yet
    signup = client.post(
        "/api/v1/auth/signup",
        json={
            "name": "Ada Builder",
            "email": "Ada@Acme.AI ",
            "password": "StrongPassword!123",
            "organization_name": "Acme Robotics",
        },
    )
    assert signup.status_code == 200
    s_data = signup.json()
    csrf = s_data["csrf_token"]
    assert s_data["user"]["email"] == "ada@acme.ai"
    assert s_data["user"]["onboarding_step"] == "create_project"
    assert s_data["user"]["onboarding_completed"] is False
    assert client.get("/api/v1/projects").json()["projects"] == []

    # 3. Create first project with environment & language; still NO auto API key, status=not_connected
    proj_resp = client.post(
        "/api/v1/projects",
        json={"name": "Support Triage", "environment": "production", "language": "python"},
        headers={"X-CSRF-Token": csrf},
    )
    assert proj_resp.status_code == 200
    project_id = proj_resp.json()["project"]["project_id"]
    assert client.get(f"/api/v1/projects/{project_id}/keys").json()["keys"] == []
    assert client.get(f"/api/v1/projects/{project_id}/connection-status").json()["status"] == "not_connected"

    # 4. Generate scoped API key; shown once only; connection status becomes waiting_for_event
    key_resp = client.post(
        f"/api/v1/projects/{project_id}/keys",
        json={"name": "prod-worker", "scopes": ["ingest", "dashboard"]},
        headers={"X-CSRF-Token": csrf},
    )
    assert key_resp.status_code == 200
    raw_key = key_resp.json()["api_key"]
    assert raw_key not in str(client.get(f"/api/v1/projects/{project_id}/keys").json())
    assert client.get(f"/api/v1/projects/{project_id}/connection-status").json()["status"] == "waiting_for_event"

    # 5. Fetch SDK setup, initialize EcoTrace.from_env(), verify connection (non-polluting)
    setup = client.get(f"/api/v1/projects/{project_id}/sdk-setup").json()
    assert setup["install_command"] == "pip install ecotrace-ai"

    def _send(url: str, headers: dict, body: bytes, timeout: float = 5.0):
        path = "/" + url.split("://", 1)[1].split("/", 1)[1]
        resp = client.post(path, headers=headers, content=body)
        return TransportResponse(status_code=resp.status_code, body=resp.text)

    with patch.dict(
        os.environ,
        {
            "ADOMO_API_KEY": raw_key,
            "ADOMO_ENDPOINT": "http://testserver",
            "ADOMO_ENVIRONMENT": "production",
        },
        clear=False,
    ):
        eco = EcoTrace.from_env(cloud_send_fn=_send)
        ver = eco.verify_connection()
        assert ver["connected"] is True
        assert client.get("/api/v1/overview", headers={"X-API-Key": raw_key}).json()["observed"]["total_requests"] == 0

        # 6. Track duplicate prompts via real SDK ingestion
        for _ in range(2):
            eco.track(
                provider="openai",
                model="gpt-4o-mini",
                prompt="Reset user API token instructions",
                response={
                    "choices": [{"message": {"content": "Open Settings > API Keys."}}],
                    "usage": {"prompt_tokens": 20, "completion_tokens": 10, "total_tokens": 30},
                },
                latency_ms=110.0,
            )
        assert eco.flush() == 1
        eco.close()

    # 7. Customer dashboard endpoints reflect genuine workload metrics
    ov = client.get(f"/api/v1/overview?project_id={project_id}")
    assert ov.status_code == 200
    assert ov.json()["observed"]["total_requests"] == 2
    assert ov.json()["duplicates"]["duplicate_requests"] >= 1
    assert client.get(f"/api/v1/analytics?project_id={project_id}").status_code == 200
    assert client.get(f"/api/v1/recommendations?project_id={project_id}").status_code == 200

    # Complete onboarding & logout
    assert (
        client.patch(
            "/api/v1/auth/onboarding",
            json={"onboarding_step": "completed", "onboarding_completed": True},
            headers={"X-CSRF-Token": csrf},
        ).status_code
        == 200
    )
    assert client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": csrf}).status_code == 200

    # 8. Returning user logs in -> sees projects overview directly, can delete project
    client.cookies.clear()
    login = client.post(
        "/api/v1/auth/login",
        json={"email": "ada@acme.ai", "password": "StrongPassword!123"},
    )
    assert login.status_code == 200
    assert login.json()["user"]["onboarding_completed"] is True
    csrf2 = login.json()["csrf_token"]
    assert len(client.get("/api/v1/projects").json()["projects"]) == 1

    # Readiness check verifies all migrations through 110
    ready = client.get("/api/v1/ready", headers={"X-Admin-Token": "phase10g-admin-secret"})
    assert ready.status_code == 200
    assert 110 in ready.json()["checks"]["applied_migrations"]

    # Unconfirmed delete rejected; confirmed delete completes cleanly
    assert (
        client.delete(
            f"/api/v1/projects/{project_id}",
            headers={"X-CSRF-Token": csrf2},
        ).status_code
        == 422
    )
    assert (
        client.delete(
            f"/api/v1/projects/{project_id}?confirm={project_id}",
            headers={"X-CSRF-Token": csrf2},
        ).status_code
        == 200
    )
    assert client.get("/api/v1/projects").json()["projects"] == []


def test_concurrent_signup_and_auth_rate_limiting(tmp_path):
    """Concurrent identical signups allow only one owner; repeated bad logins are rate-limited safely."""
    app, client = _make_app_and_client(tmp_path, auth_rl=5)
    store = app.state.platform_store

    def _try_signup(idx: int) -> str:
        try:
            store.signup_customer(
                email="race@acme.ai",
                password="StrongPassword!123",
                organization_name=f"Race Org {idx}",
            )
            return "ok"
        except Exception:
            return "conflict"

    with ThreadPoolExecutor(max_workers=4) as pool:
        outcomes = list(pool.map(_try_signup, range(4)))
    assert outcomes.count("ok") == 1
    assert outcomes.count("conflict") == 3

    # Rate limiting kicks in after auth_rl attempts
    statuses = []
    for _ in range(7):
        r = client.post(
            "/api/v1/auth/login",
            json={"email": "nonexistent@acme.ai", "password": "WrongPassword!123"},
        )
        statuses.append(r.status_code)
        # Never leak whether email exists
        if r.status_code == 401:
            assert "nonexistent" not in r.text
    assert 429 in statuses


def test_deployment_config_production_defaults():
    """Production DeploymentConfig enforces open-registration disabled and cookie security."""
    cfg = DeploymentConfig(mode="saas", database_url="postgresql://user:pass@db.example.com/adomo")
    assert cfg.allow_open_registration is False
    assert cfg.require_dashboard_auth is True
    assert cfg.auth_rate_limit_requests > 0
