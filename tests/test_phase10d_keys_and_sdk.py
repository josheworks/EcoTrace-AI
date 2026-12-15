"""Phase 10D tests: customer API-key management, audit logs, SDK setup, and EcoTrace.from_env()."""

from __future__ import annotations

import os
from unittest.mock import patch

from fastapi.testclient import TestClient

from ecotrace.client import EcoTrace
from ecotrace.dashboard.app import create_app
from ecotrace.platform.deployment import DeploymentConfig
from ecotrace.platform.store import hash_password
from ecotrace.transport import TransportResponse


def _make_client(tmp_path) -> tuple[TestClient, object]:
    db_path = str(tmp_path / "phase10d.db")
    cfg = DeploymentConfig(
        mode="saas",
        sqlite_path=db_path,
        admin_token="phase10d-admin-secret",
        require_dashboard_auth=True,
        allow_open_registration=False,
        rate_limit_requests=500,
        auth_rate_limit_requests=100,
    )
    app = create_app(db_path=db_path, deployment_config=cfg)
    return TestClient(app), app


def _signup_and_create_project(
    client: TestClient, email: str, org_name: str, proj_name: str = "Support Copilot"
) -> tuple[str, str]:
    signup = client.post(
        "/api/v1/auth/signup",
        json={
            "email": email,
            "password": "StrongPassword!123",
            "organization_name": org_name,
        },
    )
    assert signup.status_code == 200
    csrf = signup.json()["csrf_token"]
    proj = client.post(
        "/api/v1/projects",
        json={"name": proj_name, "environment": "production", "language": "python"},
        headers={"X-CSRF-Token": csrf},
    )
    assert proj.status_code in (200, 201)
    return csrf, proj.json()["project"]["project_id"]


def test_customer_key_lifecycle_one_time_visibility_and_audit(tmp_path):
    """Customer user session can create, list (no secret/hash), rotate, revoke, and audit keys."""
    client, _app = _make_client(tmp_path)
    csrf, project_id = _signup_and_create_project(client, "keys@example.com", "Keys Org")

    # Empty key list initially (project creation for customers does NOT auto-issue a key)
    empty_list = client.get(f"/api/v1/projects/{project_id}/keys")
    assert empty_list.status_code == 200
    assert empty_list.json()["keys"] == []

    # Create key without CSRF must fail
    no_csrf = client.post(
        f"/api/v1/projects/{project_id}/keys",
        json={"name": "prod-sdk", "scopes": ["ingest", "dashboard"]},
    )
    assert no_csrf.status_code == 403

    # Create key with CSRF succeeds and returns raw secret once + updates onboarding_step
    created = client.post(
        f"/api/v1/projects/{project_id}/keys",
        json={"name": "prod-sdk", "scopes": ["ingest", "dashboard"]},
        headers={"X-CSRF-Token": csrf},
    )
    assert created.status_code == 200
    body = created.json()
    raw_key = body["api_key"]
    key_id = body["key_record"]["key_id"]
    assert raw_key.startswith("et_live_")
    assert "key_hash" not in body["key_record"]

    me_resp = client.get("/api/v1/auth/me")
    assert me_resp.status_code == 200
    assert me_resp.json()["user"]["onboarding_step"] == "verify_connection"

    # List keys must NOT leak raw_key or key_hash
    listed = client.get(f"/api/v1/projects/{project_id}/keys")
    assert listed.status_code == 200
    keys = listed.json()["keys"]
    assert len(keys) == 1
    assert keys[0]["key_id"] == key_id
    assert "key_hash" not in keys[0]
    assert "api_key" not in keys[0]
    assert raw_key not in str(listed.json())

    # Scope violation: ingest-only key cannot access dashboard/admin key endpoints
    ingest_created = client.post(
        f"/api/v1/projects/{project_id}/keys",
        json={"name": "ingest-only", "scopes": ["ingest"]},
        headers={"X-CSRF-Token": csrf},
    )
    assert ingest_created.status_code == 200
    ingest_raw = ingest_created.json()["api_key"]
    scope_denied = client.get(
        f"/api/v1/projects/{project_id}/keys",
        headers={"X-API-Key": ingest_raw},
    )
    assert scope_denied.status_code == 403

    # Rotate key via /projects/{project_id}/keys/{key_id}/rotate
    rotated = client.post(
        f"/api/v1/projects/{project_id}/keys/{key_id}/rotate",
        json={"revoke_old": True},
        headers={"X-CSRF-Token": csrf},
    )
    assert rotated.status_code == 200
    rot_body = rotated.json()
    new_raw = rot_body["api_key"]
    new_key_id = rot_body["key_record"]["key_id"]
    assert new_key_id != key_id
    assert new_raw != raw_key
    assert "key_hash" not in rot_body["key_record"]

    # Revoke rotated key via DELETE /projects/{project_id}/keys/{key_id}
    revoked = client.delete(
        f"/api/v1/projects/{project_id}/keys/{new_key_id}",
        headers={"X-CSRF-Token": csrf},
    )
    assert revoked.status_code == 200
    assert revoked.json()["status"] == "revoked"

    # Customer audit log endpoint shows create, rotate, and revoke events
    audit = client.get(f"/api/v1/audit-logs?project_id={project_id}")
    assert audit.status_code == 200
    actions = [entry["action"] for entry in audit.json()["audit_logs"]]
    assert "api_key.created" in actions
    assert "api_key.rotated" in actions
    assert "api_key.revoked" in actions


def test_cross_tenant_key_and_viewer_isolation(tmp_path):
    """Customers cannot manage or list another tenant's keys; viewer role is blocked."""
    client, app = _make_client(tmp_path)
    csrf_a, proj_a = _signup_and_create_project(client, "ownera@example.com", "Org A")

    # User B signs up separately
    client.cookies.clear()
    signup_b = client.post(
        "/api/v1/auth/signup",
        json={"email": "ownerb@example.com", "password": "StrongPassword!123", "organization_name": "Org B"},
    )
    assert signup_b.status_code == 200
    csrf_b = signup_b.json()["csrf_token"]

    # User B cannot access or issue keys on User A's project
    assert client.get(f"/api/v1/projects/{proj_a}/keys").status_code == 404
    assert (
        client.post(
            f"/api/v1/projects/{proj_a}/keys",
            json={"name": "evil"},
            headers={"X-CSRF-Token": csrf_b},
        ).status_code
        == 404
    )

    # Viewer member inside Org A cannot view or issue API keys
    store = app.state.platform_store
    org_a = store.get_project(proj_a).tenant_id
    with store.transaction() as conn:
        viewer = store.create_user(
            org_id=org_a,
            email="viewer@example.com",
            password_hash=hash_password("StrongPassword!123"),
            role="viewer",
            conn=conn,
        )
        assert viewer.role == "viewer"
    client.cookies.clear()
    login_v = client.post(
        "/api/v1/auth/login",
        json={"email": "viewer@example.com", "password": "StrongPassword!123"},
    )
    assert login_v.status_code == 200
    csrf_v = login_v.json()["csrf_token"]
    assert client.get(f"/api/v1/projects/{proj_a}/keys").status_code == 403
    assert (
        client.post(
            f"/api/v1/projects/{proj_a}/keys",
            json={"name": "vkey"},
            headers={"X-CSRF-Token": csrf_v},
        ).status_code
        == 403
    )
    assert csrf_a  # keeps variable used


def test_sdk_setup_endpoint_and_ecotrace_from_env_ingestion(tmp_path):
    """GET /sdk-setup returns real working SDK snippets and EcoTrace.from_env works with ADOMO_* & ECOTRACE_*."""
    client, _app = _make_client(tmp_path)
    csrf, project_id = _signup_and_create_project(client, "sdk@example.com", "SDK Org")

    created = client.post(
        f"/api/v1/projects/{project_id}/keys",
        json={"name": "sdk-key", "scopes": ["ingest", "dashboard"]},
        headers={"X-CSRF-Token": csrf},
    )
    assert created.status_code == 200
    raw_key = created.json()["api_key"]

    setup_resp = client.get(f"/api/v1/projects/{project_id}/sdk-setup")
    assert setup_resp.status_code == 200
    setup = setup_resp.json()
    assert setup["install_command"] == "pip install ecotrace-ai"
    assert "ADOMO_API_KEY=" in setup["env_vars"]
    assert "EcoTrace.from_env()" in setup["init_code"]
    assert "eco.verify_connection()" in setup["verify_code"]
    assert "eco.track(" in setup["ingest_code"]
    assert setup["active_key_count"] == 1
    assert raw_key not in str(setup)  # Setup endpoint must never echo full secret

    def _testclient_send(url: str, headers: dict, body: bytes, timeout: float = 5.0):
        path = "/" + url.split("://", 1)[1].split("/", 1)[1]
        resp = client.post(path, headers=headers, content=body)
        return TransportResponse(status_code=resp.status_code, body=resp.text)

    # 1) ADOMO_* environment variables select cloud storage automatically
    with patch.dict(
        os.environ,
        {
            "ADOMO_API_KEY": raw_key,
            "ADOMO_ENDPOINT": "http://testserver",
            "ADOMO_ENVIRONMENT": "production",
        },
        clear=False,
    ):
        eco = EcoTrace.from_env(cloud_send_fn=_testclient_send)
        assert eco.config.storage == "cloud"
        assert eco.config.api_key == raw_key
        assert eco.config.environment == "production"
        event = eco.track(
            provider="openai",
            model="gpt-4o-mini",
            prompt="Summarize quarterly AI cost drivers",
            response={
                "choices": [{"message": {"content": "Tokens and duplicate prompts."}}],
                "usage": {"prompt_tokens": 18, "completion_tokens": 12, "total_tokens": 30},
            },
            latency_ms=120.0,
        )
        assert event is not None
        assert eco.flush() == 1
        eco.close()

    # 2) ECOTRACE_* compatibility aliases also work
    with patch.dict(
        os.environ,
        {
            "ECOTRACE_API_KEY": raw_key,
            "ECOTRACE_ENDPOINT": "http://testserver",
            "ECOTRACE_STORAGE": "cloud",
        },
        clear=False,
    ):
        eco2 = EcoTrace.from_env(cloud_send_fn=_testclient_send)
        assert eco2.config.storage == "cloud"
        assert eco2.config.api_key == raw_key
        eco2.close()

    # Verify the event landed in the tenant project
    events_resp = client.get("/api/v1/events", headers={"X-API-Key": raw_key})
    assert events_resp.status_code == 200
    assert len(events_resp.json()["events"]) == 1
