"""Phase 10F tests: landing page, customer UI routes, CSP security, and persistent guided onboarding."""

from __future__ import annotations

import base64
import hashlib
import re
import shutil
import subprocess
import tempfile

import pytest
from fastapi.testclient import TestClient

from ecotrace.dashboard.app import create_app
from ecotrace.platform.deployment import DeploymentConfig


def _make_saas_client(tmp_path) -> TestClient:
    db_path = str(tmp_path / "phase10f.db")
    cfg = DeploymentConfig(
        mode="saas",
        sqlite_path=db_path,
        admin_token="phase10f-admin-secret",
        require_dashboard_auth=True,
        allow_open_registration=False,
        rate_limit_requests=500,
        auth_rate_limit_requests=100,
    )
    return TestClient(create_app(db_path=db_path, deployment_config=cfg))


def test_landing_page_and_spa_routes_with_strict_csp(tmp_path):
    """Landing page and customer SPA routes serve CSP-hashed HTML with zero unsafe storage/handlers."""
    client = _make_saas_client(tmp_path)
    routes = [
        "/",
        "/signup",
        "/login",
        "/app",
        "/app/projects",
        "/app/projects/new",
        "/app/projects/proj_demo/setup",
        "/app/projects/proj_demo/verify",
        "/app/projects/proj_demo/overview",
        "/app/projects/proj_demo/analytics",
        "/app/projects/proj_demo/optimizations",
        "/app/projects/proj_demo/settings/api-keys",
    ]
    for path in routes:
        res = client.get(path)
        assert res.status_code == 200, f"Expected 200 for {path}, got {res.status_code}"
        assert "text/html" in res.headers.get("content-type", "")
        html = res.text
        scripts = re.findall(r"<script>(.*?)</script>", html, flags=re.DOTALL)
        assert len(scripts) == 1
        assert "localStorage." not in html
        assert "sessionStorage." not in html
        assert not re.search(r"\bon(?:click|change|input|submit)=", html, flags=re.IGNORECASE)
        expected_sha = base64.b64encode(
            hashlib.sha256(scripts[0].encode("utf-8")).digest()
        ).decode("ascii")
        csp = res.headers.get("content-security-policy", "")
        assert f"'sha256-{expected_sha}'" in csp

    landing_html = client.get("/").text
    assert "ADOMO Cloud" in landing_html
    assert "Observe AI Workloads" in landing_html
    assert "Observe" in landing_html
    assert "Measure Savings" in landing_html
    assert "Get Started" in landing_html
    assert "Log In" in landing_html
    assert "/docs" in landing_html

    # Syntax-check extracted JS when node is available
    node_bin = shutil.which("node")
    if node_bin:
        m = re.search(r"<script>(.*?)</script>", landing_html, flags=re.DOTALL)
        assert m is not None
        with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False) as tf:
            tf.write(m.group(1))
            js_path = tf.name
        proc = subprocess.run([node_bin, "--check", js_path], capture_output=True, text=True)
        assert proc.returncode == 0, proc.stderr


def test_self_hosted_root_preserves_json_contract(tmp_path):
    """Self-hosted mode keeps JSON response on GET / for API/programmatic clients."""
    db_path = str(tmp_path / "self_hosted.db")
    app = create_app(db_path=db_path)
    client = TestClient(app)
    res = client.get("/")
    assert res.status_code == 200
    assert res.json()["name"] == "EcoTrace AI"
    assert res.json()["dashboard"] == "/ecotrace/"


def test_persistent_guided_onboarding_and_customer_telemetry_reads(tmp_path):
    """Customer onboarding progress persists across logout/login and unlocks project dashboard reads."""
    client = _make_saas_client(tmp_path)

    # 1. Signup enters onboarding at welcome (no project or key created yet)
    s_res = client.post(
        "/api/v1/auth/signup",
        json={
            "email": "founder@acme.ai",
            "password": "StrongPassword!123",
            "organization_name": "Acme AI",
        },
    )
    assert s_res.status_code == 200
    csrf = s_res.json()["csrf_token"]
    assert s_res.json()["user"]["onboarding_step"] == "create_project"
    assert s_res.json()["user"]["onboarding_completed"] is False

    # 2. Onboarding step update requires CSRF and persists state
    assert (
        client.patch("/api/v1/auth/onboarding", json={"onboarding_step": "welcome"}).status_code
        == 403
    )
    step_res = client.patch(
        "/api/v1/auth/onboarding",
        json={"onboarding_step": "welcome"},
        headers={"X-CSRF-Token": csrf},
    )
    assert step_res.status_code == 200
    assert step_res.json()["user"]["onboarding_step"] == "welcome"

    # 3. Create project -> backend persists generate_key & active_project_id
    p_res = client.post(
        "/api/v1/projects",
        json={"name": "Support Copilot", "environment": "production", "language": "python"},
        headers={"X-CSRF-Token": csrf},
    )
    assert p_res.status_code == 200
    project_id = p_res.json()["project"]["project_id"]

    # 4. Logout & log back in -> onboarding resumes cleanly at generate_key with active_project_id
    assert client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": csrf}).status_code == 200
    client.cookies.clear()
    l_res = client.post(
        "/api/v1/auth/login",
        json={"email": "founder@acme.ai", "password": "StrongPassword!123"},
    )
    assert l_res.status_code == 200
    csrf2 = l_res.json()["csrf_token"]
    assert l_res.json()["user"]["onboarding_step"] == "generate_key"
    assert l_res.json()["user"]["onboarding_completed"] is False

    # 5. Customer session can load real dashboard data endpoints for the project
    for ep in (
        f"/api/v1/overview?project_id={project_id}",
        f"/api/v1/events?project_id={project_id}",
        f"/api/v1/analytics?project_id={project_id}",
        f"/api/v1/detections?project_id={project_id}",
        f"/api/v1/recommendations?project_id={project_id}",
        f"/api/v1/savings?project_id={project_id}",
        f"/api/v1/settings?project_id={project_id}",
    ):
        r = client.get(ep)
        assert r.status_code == 200, f"{ep} returned {r.status_code}: {r.text}"

    # 6. Complete onboarding -> returning user is marked completed
    done_res = client.patch(
        "/api/v1/auth/onboarding",
        json={
            "onboarding_step": "completed",
            "onboarding_completed": True,
            "active_project_id": project_id,
        },
        headers={"X-CSRF-Token": csrf2},
    )
    assert done_res.status_code == 200
    assert done_res.json()["user"]["onboarding_completed"] is True
    assert done_res.json()["active_project_id"] == project_id
