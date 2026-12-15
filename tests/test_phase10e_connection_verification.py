"""Phase 10E tests: genuine, non-polluting SDK connection verification."""

from __future__ import annotations

import os
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from ecotrace.client import EcoTrace
from ecotrace.dashboard.app import create_app
from ecotrace.exceptions import StorageError
from ecotrace.platform.deployment import DeploymentConfig
from ecotrace.transport import TransportResponse


def _make_client(tmp_path) -> tuple[TestClient, object]:
    db_path = str(tmp_path / "phase10e.db")
    cfg = DeploymentConfig(
        mode="saas",
        sqlite_path=db_path,
        admin_token="phase10e-admin-secret",
        require_dashboard_auth=True,
        allow_open_registration=False,
        rate_limit_requests=500,
        auth_rate_limit_requests=100,
    )
    app = create_app(db_path=db_path, deployment_config=cfg)
    return TestClient(app), app


def _setup_project(client: TestClient, email: str, org_name: str, proj_name: str) -> tuple[str, str]:
    signup = client.post(
        "/api/v1/auth/signup",
        json={"email": email, "password": "StrongPassword!123", "organization_name": org_name},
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


def test_project_and_key_existence_never_marks_connected(tmp_path):
    """A project is not_connected before keys and waiting_for_event after key generation."""
    client, _app = _make_client(tmp_path)
    csrf, project_id = _setup_project(client, "conn@example.com", "Conn Org", "Support Bot")

    # Project merely exists -> not_connected
    s1 = client.get(f"/api/v1/projects/{project_id}/connection-status")
    assert s1.status_code == 200
    assert s1.json()["status"] == "not_connected"
    assert s1.json()["connected"] is False

    # Dashboard cookie alone cannot verify SDK connection
    cookie_verify = client.post("/api/v1/sdk/verify", json={"sdk_name": "browser"})
    assert cookie_verify.status_code == 401

    # API key generated -> still NOT connected; state is waiting_for_event
    key_resp = client.post(
        f"/api/v1/projects/{project_id}/keys",
        json={"name": "sdk", "scopes": ["ingest", "dashboard"]},
        headers={"X-CSRF-Token": csrf},
    )
    assert key_resp.status_code == 200
    s2 = client.get(f"/api/v1/projects/{project_id}/connection-status")
    assert s2.status_code == 200
    assert s2.json()["status"] == "waiting_for_event"
    assert s2.json()["connected"] is False
    assert s2.json()["active_key_count"] == 1


def test_valid_verify_idempotency_no_analytics_pollution_and_real_ingest(tmp_path):
    """Valid SDK verify marks Connected, is idempotent, does not pollute telemetry/quotas, and allows real ingestion."""
    client, app = _make_client(tmp_path)
    csrf, project_id = _setup_project(client, "sdkverify@example.com", "Verify Org", "Prod Agent")
    key_resp = client.post(
        f"/api/v1/projects/{project_id}/keys",
        json={"name": "sdk", "scopes": ["ingest", "dashboard"]},
        headers={"X-CSRF-Token": csrf},
    )
    raw_key = key_resp.json()["api_key"]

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
        res1 = eco.verify_connection()
        assert res1["connected"] is True
        assert res1["status"] == "connected"
        assert res1["project_id"] == project_id
        first_verified_at = res1["verified_at"]
        assert first_verified_at

        # Idempotent repeated verification keeps original verified_at
        res2 = eco.verify_connection()
        assert res2["connected"] is True
        assert res2["verified_at"] == first_verified_at

        # Zero pollution in unified_events, overview, and usage quotas
        overview = client.get("/api/v1/overview", headers={"X-API-Key": raw_key})
        assert overview.status_code == 200
        assert overview.json()["observed"]["total_requests"] == 0

        usage = client.get("/api/v1/usage", headers={"X-API-Key": raw_key})
        assert usage.status_code == 200
        assert usage.json()["logical_requests"] == 0

        events = client.get("/api/v1/events", headers={"X-API-Key": raw_key})
        assert events.status_code == 200
        assert events.json()["events"] == []

        # Onboarding progressed cleanly to open_dashboard after SDK verified
        me = client.get("/api/v1/auth/me")
        assert me.status_code == 200
        assert me.json()["user"]["onboarding_step"] == "open_dashboard"

        # Genuine event ingestion after verification works cleanly
        eco.track(
            provider="openai",
            model="gpt-4o-mini",
            prompt="Customer ticket summary",
            response={
                "choices": [{"message": {"content": "Resolved"}}],
                "usage": {"prompt_tokens": 12, "completion_tokens": 6, "total_tokens": 18},
            },
            latency_ms=95.0,
        )
        assert eco.flush() == 1
        eco.close()

    overview_after = client.get("/api/v1/overview", headers={"X-API-Key": raw_key})
    assert overview_after.status_code == 200
    assert overview_after.json()["observed"]["total_requests"] == 1
    status_after = client.get(f"/api/v1/projects/{project_id}/connection-status")
    assert status_after.json()["status"] == "connected"
    assert status_after.json()["source"] == "sdk_ingest"


def test_verify_rejects_invalid_revoked_wrong_scope_and_cross_project(tmp_path):
    """Invalid, revoked, dashboard-only, or cross-project keys fail verification cleanly."""
    client, _app = _make_client(tmp_path)
    csrf, proj_a = _setup_project(client, "sec@example.com", "Sec Org", "Project A")
    proj_b_resp = client.post(
        "/api/v1/projects",
        json={"name": "Project B"},
        headers={"X-CSRF-Token": csrf},
    )
    proj_b = proj_b_resp.json()["project"]["project_id"]

    # Create ingest key + dashboard-only key + revocable key
    k_ingest = client.post(
        f"/api/v1/projects/{proj_a}/keys",
        json={"name": "ingest", "scopes": ["ingest"]},
        headers={"X-CSRF-Token": csrf},
    ).json()
    k_dash = client.post(
        f"/api/v1/projects/{proj_a}/keys",
        json={"name": "dash", "scopes": ["dashboard"]},
        headers={"X-CSRF-Token": csrf},
    ).json()

    # Invalid key
    assert (
        client.post("/api/v1/sdk/verify", headers={"X-API-Key": "et_live_invalid_secret_999"}).status_code
        == 401
    )
    # Wrong scope (dashboard-only)
    assert (
        client.post("/api/v1/sdk/verify", headers={"X-API-Key": k_dash["api_key"]}).status_code
        == 403
    )
    # Wrong project in payload
    assert (
        client.post(
            "/api/v1/sdk/verify",
            json={"project_id": proj_b},
            headers={"X-API-Key": k_ingest["api_key"]},
        ).status_code
        == 403
    )

    # Revoke key then verify fails
    del_resp = client.delete(
        f"/api/v1/projects/{proj_a}/keys/{k_ingest['key_record']['key_id']}",
        headers={"X-CSRF-Token": csrf},
    )
    assert del_resp.status_code == 200
    assert (
        client.post("/api/v1/sdk/verify", headers={"X-API-Key": k_ingest["api_key"]}).status_code
        == 401
    )
    # Project remains NOT connected
    assert client.get(f"/api/v1/projects/{proj_a}/connection-status").json()["connected"] is False


def test_verify_network_and_database_failures(tmp_path):
    """Network failures respect fail_open and DB failures return 503 without marking Connected."""
    client, app = _make_client(tmp_path)
    csrf, project_id = _setup_project(client, "err@example.com", "Err Org", "Err Proj")
    raw_key = client.post(
        f"/api/v1/projects/{project_id}/keys",
        json={"name": "sdk", "scopes": ["ingest", "dashboard"]},
        headers={"X-CSRF-Token": csrf},
    ).json()["api_key"]

    # Network failure (fail_open=True vs fail_open=False)
    def _failing_send(_url, _headers, _body, _timeout):
        raise ConnectionError("DNS lookup timed out")

    eco_open = EcoTrace(
        endpoint="http://testserver",
        api_key=raw_key,
        storage="cloud",
        fail_open=True,
        cloud_send_fn=_failing_send,
    )
    res = eco_open.verify_connection()
    assert res["connected"] is False
    assert res["status"] == "connection_error"
    assert eco_open.telemetry_error_count >= 1
    eco_open.close()

    eco_strict = EcoTrace(
        endpoint="http://testserver",
        api_key=raw_key,
        storage="cloud",
        fail_open=False,
        cloud_send_fn=_failing_send,
    )
    with pytest.raises(RuntimeError):
        eco_strict.verify_connection()
    eco_strict.close()

    # Database failure inside /api/v1/sdk/verify returns 503 and does NOT mark connected
    with patch.object(
        app.state.platform_store,
        "record_sdk_verification",
        side_effect=StorageError("simulated PG outage"),
    ):
        db_err = client.post("/api/v1/sdk/verify", headers={"X-API-Key": raw_key})
        assert db_err.status_code == 503

    assert client.get(f"/api/v1/projects/{project_id}/connection-status").json()["connected"] is False
    assert client.get(f"/api/v1/projects/{project_id}/connection-status").json()["status"] == "waiting_for_event"


def test_direct_ingestion_marks_project_connected(tmp_path):
    """Genuine SDK telemetry ingestion marks project connected even without calling /sdk/verify first."""
    client, _app = _make_client(tmp_path)
    csrf, project_id = _setup_project(client, "direct@example.com", "Direct Org", "Direct Proj")
    raw_key = client.post(
        f"/api/v1/projects/{project_id}/keys",
        json={"name": "sdk", "scopes": ["ingest", "dashboard"]},
        headers={"X-CSRF-Token": csrf},
    ).json()["api_key"]

    assert client.get(f"/api/v1/projects/{project_id}/connection-status").json()["status"] == "waiting_for_event"

    ingest = client.post(
        "/api/v1/ingest/events",
        headers={"X-API-Key": raw_key},
        json={
            "event_id": "evt_direct_001",
            "provider": "openai",
            "model": "gpt-4o-mini",
            "prompt": "Hello",
            "response_text": "Hi!",
            "prompt_tokens": 5,
            "completion_tokens": 3,
            "total_tokens": 8,
            "latency_ms": 50.0,
        },
    )
    assert ingest.status_code == 200
    status = client.get(f"/api/v1/projects/{project_id}/connection-status").json()
    assert status["connected"] is True
    assert status["status"] == "connected"
    assert status["source"] == "sdk_ingest"
