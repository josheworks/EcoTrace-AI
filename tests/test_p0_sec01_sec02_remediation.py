"""Regression tests reproducing SEC-01 (container/non-loopback dashboard auth) and SEC-02 (project deletion integrity)."""

from __future__ import annotations

import os
import tempfile
import unittest
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from unittest.mock import patch

from fastapi.testclient import TestClient

from ecotrace import ProviderAttempt, RequestEvent, Span, TelemetryStatus, Trace
from ecotrace.dashboard.app import create_app
from ecotrace.platform.deployment import DeploymentConfig
from ecotrace.platform.store import hash_password

REPO_ROOT = Path(__file__).resolve().parent.parent


def _has_pg_driver() -> bool:
    for mod in ("psycopg", "psycopg2"):
        try:
            __import__(mod)
            return True
        except ImportError:
            continue
    return False


_PG_DSN = (os.environ.get("ECOTRACE_DATABASE_URL") or "").strip()
_LIVE_PG_READY = bool(_PG_DSN and _has_pg_driver())


class TestSec01DashboardAuth(unittest.TestCase):
    """SEC-01: Default dashboard auth in containers and non-loopback deployments."""

    def _make_app(
        self,
        *,
        mode: str = "self_hosted",
        host: str = "127.0.0.1",
        admin_token: str | None = None,
        require_dashboard_auth: bool | None = None,
    ) -> tuple[Any, str, TestClient]:
        tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        db_path = tmp.name
        tmp.close()
        cfg = DeploymentConfig(
            mode=mode,
            host=host,
            sqlite_path=db_path,
            admin_token=admin_token,
            require_dashboard_auth=require_dashboard_auth,
            rate_limit_requests=500,
        )
        app = create_app(
            db_path=db_path,
            deployment_config=cfg,
            require_dashboard_auth=require_dashboard_auth,
        )
        return app, db_path, TestClient(app)

    def _cleanup_app(self, app: Any, db_path: str) -> None:
        app.state.pipeline.stop()
        app.state.service.close()
        app.state.usage_ledger.close()
        app.state.platform_store.close()
        app.state.db.close()
        for suffix in ("", "-wal", "-shm"):
            p = db_path + suffix
            if os.path.exists(p):
                os.remove(p)

    def test_container_configs_enable_dashboard_auth_by_default(self) -> None:
        dockerfile_text = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
        compose_text = (REPO_ROOT / "docker-compose.yml").read_text(encoding="utf-8")
        self.assertIn("ECOTRACE_REQUIRE_DASHBOARD_AUTH=true", dockerfile_text)
        self.assertIn("ECOTRACE_REQUIRE_DASHBOARD_AUTH", compose_text)
        self.assertRegex(
            compose_text,
            r"ECOTRACE_REQUIRE_DASHBOARD_AUTH:\s*['\"]?true['\"]?",
        )

    def test_non_loopback_host_fails_closed_even_without_explicit_auth_flag(self) -> None:
        # Case 1: 0.0.0.0 without admin token -> all legacy /api/* endpoints fail closed (403)
        app_no_tok, db_no_tok, client_no_tok = self._make_app(
            mode="self_hosted",
            host="0.0.0.0",
            admin_token=None,
            require_dashboard_auth=None,
        )
        try:
            self.assertEqual(client_no_tok.get("/api/requests").status_code, 403)
            self.assertEqual(client_no_tok.get("/api/traces").status_code, 403)
            self.assertEqual(client_no_tok.get("/api/settings").status_code, 403)
            self.assertEqual(client_no_tok.post("/api/seed").status_code, 403)
            self.assertEqual(client_no_tok.post("/api/clear").status_code, 403)
            self.assertIn(
                '"require_dashboard_auth": true',
                client_no_tok.get("/ecotrace/").text,
            )
        finally:
            self._cleanup_app(app_no_tok, db_no_tok)

        # Case 2: 0.0.0.0 with require_dashboard_auth=False + admin_token -> unauthenticated 401,
        # authenticated admin token 200
        app_tok, db_tok, client_tok = self._make_app(
            mode="self_hosted",
            host="0.0.0.0",
            admin_token="sec01-admin-secret",
            require_dashboard_auth=False,
        )
        try:
            for method, path in (
                ("GET", "/api/requests"),
                ("GET", "/api/traces"),
                ("GET", "/api/settings"),
                ("POST", "/api/seed"),
                ("POST", "/api/clear"),
            ):
                unauth = client_tok.request(method, path)
                self.assertEqual(unauth.status_code, 401, f"Expected 401 for {method} {path}")

            auth_headers = {"X-Admin-Token": "sec01-admin-secret"}
            self.assertEqual(client_tok.get("/api/settings", headers=auth_headers).status_code, 200)
            self.assertEqual(client_tok.get("/api/requests", headers=auth_headers).status_code, 200)
            self.assertEqual(client_tok.get("/api/traces", headers=auth_headers).status_code, 200)
            self.assertEqual(client_tok.post("/api/seed", headers=auth_headers).status_code, 200)
            self.assertEqual(client_tok.post("/api/clear", headers=auth_headers).status_code, 200)
        finally:
            self._cleanup_app(app_tok, db_tok)

    def test_loopback_self_hosted_preserves_local_dev_ergonomics(self) -> None:
        for local_host in ("127.0.0.1", "localhost", "::1"):
            app, db_path, client = self._make_app(
                mode="self_hosted",
                host=local_host,
                admin_token=None,
                require_dashboard_auth=None,
            )
            try:
                self.assertEqual(client.get("/api/settings").status_code, 200)
                self.assertEqual(client.get("/api/requests").status_code, 200)
                self.assertEqual(client.get("/api/traces").status_code, 200)
                self.assertEqual(client.post("/api/clear").status_code, 200)
                self.assertIn(
                    '"require_dashboard_auth": false',
                    client.get("/ecotrace/").text,
                )
            finally:
                self._cleanup_app(app, db_path)


class TestSec02ProjectDeletionIntegrity(unittest.TestCase):
    """SEC-02: Confirmation enforcement and legacy telemetry purge on project deletion."""

    def _make_app(self) -> tuple[Any, str, TestClient]:
        tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        db_path = tmp.name
        tmp.close()
        cfg = DeploymentConfig(
            mode="saas",
            sqlite_path=db_path,
            admin_token="sec02-admin-secret",
            require_dashboard_auth=True,
            allow_open_registration=True,
            rate_limit_requests=500,
        )
        app = create_app(db_path=db_path, deployment_config=cfg)
        return app, db_path, TestClient(app)

    def _cleanup_app(self, app: Any, db_path: str) -> None:
        app.state.pipeline.stop()
        app.state.service.close()
        app.state.usage_ledger.close()
        app.state.platform_store.close()
        app.state.db.close()
        for suffix in ("", "-wal", "-shm"):
            p = db_path + suffix
            if os.path.exists(p):
                os.remove(p)

    def _signup_and_two_projects(
        self, client: TestClient
    ) -> tuple[str, str, str, str]:
        res = client.post(
            "/api/v1/auth/signup",
            json={
                "email": "owner@sec02.ai",
                "password": "StrongPassword!123",
                "organization_name": "Sec02 Org",
            },
        )
        self.assertEqual(res.status_code, 200, res.text)
        data = res.json()
        csrf = data["csrf_token"]
        org_id = data["active_organization"]["org_id"]

        r_a = client.post(
            "/api/v1/projects",
            headers={"X-CSRF-Token": csrf},
            json={"name": "Project A"},
        )
        self.assertEqual(r_a.status_code, 200, r_a.text)
        proj_a = r_a.json()["project"]["project_id"]

        r_b = client.post(
            "/api/v1/projects",
            headers={"X-CSRF-Token": csrf},
            json={"name": "Project B"},
        )
        self.assertEqual(r_b.status_code, 200, r_b.text)
        proj_b = r_b.json()["project"]["project_id"]
        return csrf, org_id, proj_a, proj_b

    def _seed_legacy_and_cloud_data(
        self, app: Any, client: TestClient, csrf: str, proj_id: str, suffix: str
    ) -> None:
        # Mint ingest key and send a cloud event
        r_key = client.post(
            f"/api/v1/projects/{proj_id}/keys",
            headers={"X-CSRF-Token": csrf},
            json={"name": f"ingest-{suffix}", "scopes": ["ingest"]},
        )
        self.assertEqual(r_key.status_code, 200, r_key.text)
        ingest_key = r_key.json()["api_key"]

        ev_res = client.post(
            "/api/v1/ingest/events",
            headers={"X-API-Key": ingest_key},
            json={
                "provider": "openai",
                "model": "gpt-4o-mini",
                "input_tokens": 25,
                "output_tokens": 10,
                "latency_ms": 42.0,
                "status": "success",
            },
        )
        self.assertEqual(ev_res.status_code, 200, ev_res.text)

        # Save legacy Trace + Span + ProviderAttempt + RequestEvent directly into storage
        now = datetime.now(timezone.utc)
        trace_id = f"trace-{suffix}"
        span_id = f"span-{suffix}"
        attempt = ProviderAttempt(
            attempt_id=f"att-{suffix}",
            trace_id=trace_id,
            span_id=span_id,
            provider="openai",
            model="gpt-4o-mini",
            started_at=now,
            ended_at=now,
            latency_ms=30.0,
            status=TelemetryStatus.SUCCESS.value,
            reported_input_tokens=10,
            reported_output_tokens=5,
            reported_total_tokens=15,
        )
        span = Span(
            span_id=span_id,
            trace_id=trace_id,
            name="chat",
            started_at=now,
            ended_at=now,
            duration_ms=30.0,
            status=TelemetryStatus.SUCCESS.value,
            attempts=[attempt],
        )
        trace = Trace(
            trace_id=trace_id,
            project=proj_id,
            name="workflow",
            started_at=now,
            ended_at=now,
            duration_ms=35.0,
            status=TelemetryStatus.SUCCESS.value,
            spans=[span],
        )
        app.state.service.storage.save_trace(trace)
        req_event = RequestEvent(
            request_id=f"req-{suffix}",
            project=proj_id,
            timestamp=now,
            provider="openai",
            model="gpt-4o-mini",
            prompt="hello secret prompt",
            response="hello secret response",
            input_tokens=10,
            output_tokens=5,
            total_tokens=15,
            latency_ms=30.0,
        )
        app.state.service.storage.save_event(req_event)

    def test_missing_or_invalid_confirm_is_rejected_with_422(self) -> None:
        app, db_path, client = self._make_app()
        try:
            csrf, _org_id, proj_a, _proj_b = self._signup_and_two_projects(client)

            # Missing confirm must fail with 422 and keep project intact
            r_missing = client.delete(
                f"/api/v1/projects/{proj_a}",
                headers={"X-CSRF-Token": csrf},
            )
            self.assertEqual(r_missing.status_code, 422, r_missing.text)
            self.assertEqual(client.get(f"/api/v1/projects/{proj_a}").status_code, 200)

            # Invalid confirm must fail with 422 and keep project intact
            r_invalid = client.delete(
                f"/api/v1/projects/{proj_a}?confirm=nope",
                headers={"X-CSRF-Token": csrf},
            )
            self.assertEqual(r_invalid.status_code, 422, r_invalid.text)
            self.assertEqual(client.get(f"/api/v1/projects/{proj_a}").status_code, 200)
        finally:
            self._cleanup_app(app, db_path)

    def test_confirmed_delete_purges_cloud_and_all_legacy_telemetry_tables(self) -> None:
        app, db_path, client = self._make_app()
        try:
            csrf, org_id, proj_a, proj_b = self._signup_and_two_projects(client)
            self._seed_legacy_and_cloud_data(app, client, csrf, proj_a, "alpha")
            self._seed_legacy_and_cloud_data(app, client, csrf, proj_b, "beta")

            r_del = client.delete(
                f"/api/v1/projects/{proj_a}?confirm={proj_a}",
                headers={"X-CSRF-Token": csrf},
            )
            self.assertEqual(r_del.status_code, 200, r_del.text)
            body = r_del.json()
            self.assertEqual(body["status"], "deleted")
            self.assertEqual(body["project_id"], proj_a)
            self.assertGreaterEqual(body["deleted_legacy_records"], 2)

            # Cloud tables purged for proj_a
            self.assertIsNone(app.state.platform_store.get_project(proj_a, tenant_id=org_id))
            self.assertEqual(
                app.state.db.fetchone(
                    "SELECT COUNT(*) AS c FROM unified_events WHERE project_id = ?",
                    (proj_a,),
                )["c"],
                0,
            )

            # Legacy tables (traces, spans, provider_attempts, request_events) purged for proj_a
            self.assertEqual(app.state.service.storage.count_traces(project=proj_a), 0)
            self.assertEqual(
                app.state.db.fetchone(
                    "SELECT COUNT(*) AS c FROM spans WHERE trace_id = ?",
                    ("trace-alpha",),
                )["c"],
                0,
            )
            self.assertEqual(
                app.state.db.fetchone(
                    "SELECT COUNT(*) AS c FROM provider_attempts WHERE trace_id = ?",
                    ("trace-alpha",),
                )["c"],
                0,
            )
            self.assertEqual(
                app.state.db.fetchone(
                    "SELECT COUNT(*) AS c FROM request_events WHERE project = ?",
                    (proj_a,),
                )["c"],
                0,
            )

            # Project B data (cloud + legacy) remains completely untouched
            self.assertIsNotNone(app.state.platform_store.get_project(proj_b, tenant_id=org_id))
            self.assertEqual(app.state.service.storage.count_traces(project=proj_b), 1)
            self.assertEqual(
                app.state.db.fetchone(
                    "SELECT COUNT(*) AS c FROM spans WHERE trace_id = ?",
                    ("trace-beta",),
                )["c"],
                1,
            )
            self.assertEqual(
                app.state.db.fetchone(
                    "SELECT COUNT(*) AS c FROM provider_attempts WHERE trace_id = ?",
                    ("trace-beta",),
                )["c"],
                1,
            )

            # Audit log records deletion details
            auds = app.state.platform_store.list_audit_logs(org_id)
            deleted_aud = next(
                a for a in auds if a.action == "project.deleted" and a.resource_id == proj_a
            )
            self.assertGreaterEqual(deleted_aud.details.get("deleted_legacy_records", 0), 2)
        finally:
            self._cleanup_app(app, db_path)

    def test_delete_rolls_back_atomically_on_audit_failure(self) -> None:
        app, db_path, client = self._make_app()
        try:
            csrf, org_id, proj_a, _proj_b = self._signup_and_two_projects(client)
            self._seed_legacy_and_cloud_data(app, client, csrf, proj_a, "rollback")

            with patch.object(
                app.state.platform_store,
                "record_audit_log",
                side_effect=RuntimeError("simulated audit failure"),
            ):
                try:
                    res = client.delete(
                        f"/api/v1/projects/{proj_a}?confirm=true",
                        headers={"X-CSRF-Token": csrf},
                    )
                    self.assertEqual(res.status_code, 500)
                except RuntimeError:
                    pass

            # Neither project nor legacy trace should be deleted on transaction rollback
            self.assertIsNotNone(app.state.platform_store.get_project(proj_a, tenant_id=org_id))
            self.assertEqual(app.state.service.storage.count_traces(project=proj_a), 1)
        finally:
            self._cleanup_app(app, db_path)


@unittest.skipUnless(
    _LIVE_PG_READY,
    "Live PostgreSQL tests require ECOTRACE_DATABASE_URL and psycopg/psycopg2",
)
class TestSec02LivePostgresDeletionIntegrity(unittest.TestCase):
    """SEC-02 live PostgreSQL 16 verification for transactional legacy + cloud deletion."""

    def test_live_pg_project_deletion_purges_cloud_and_legacy_atomically(self) -> None:
        tag = uuid.uuid4().hex[:8]
        cfg = DeploymentConfig(
            mode="saas",
            storage_backend="postgres",
            database_url=_PG_DSN,
            admin_token="pg-sec02-admin",
            require_dashboard_auth=True,
            allow_open_registration=False,
            workers=1,
            rate_limit_requests=500,
        )
        app = create_app(deployment_config=cfg)
        store = app.state.platform_store
        db = app.state.db
        storage = app.state.service.storage
        org_id: str | None = None
        proj_a: str | None = None
        proj_b: str | None = None
        email = f"sec02-{tag}@policy.local"
        try:
            org = store.create_organization(name=f"PG Sec02 Org {tag}")
            org_id = org.org_id
            store.create_user(
                org_id,
                email,
                name="Owner",
                role="owner",
                password_hash=hash_password("StrongPassword!123"),
            )
            client = TestClient(app)
            l_res = client.post(
                "/api/v1/auth/login",
                json={"email": email, "password": "StrongPassword!123"},
            )
            self.assertEqual(l_res.status_code, 200, l_res.text)
            csrf = l_res.json()["csrf_token"]

            r_a = client.post(
                "/api/v1/projects",
                headers={"X-CSRF-Token": csrf},
                json={"name": f"PG Proj A {tag}"},
            )
            r_b = client.post(
                "/api/v1/projects",
                headers={"X-CSRF-Token": csrf},
                json={"name": f"PG Proj B {tag}"},
            )
            self.assertEqual(r_a.status_code, 200, r_a.text)
            self.assertEqual(r_b.status_code, 200, r_b.text)
            proj_a = r_a.json()["project"]["project_id"]
            proj_b = r_b.json()["project"]["project_id"]

            now = datetime.now(timezone.utc)
            for pid, sfx in ((proj_a, f"a-{tag}"), (proj_b, f"b-{tag}")):
                tid = f"pg-trace-{sfx}"
                sid = f"pg-span-{sfx}"
                storage.save_trace(
                    Trace(
                        trace_id=tid,
                        project=pid,
                        name="pg-wf",
                        started_at=now,
                        ended_at=now,
                        duration_ms=25.0,
                        status=TelemetryStatus.SUCCESS.value,
                        spans=[
                            Span(
                                span_id=sid,
                                trace_id=tid,
                                name="llm",
                                started_at=now,
                                ended_at=now,
                                duration_ms=20.0,
                                status=TelemetryStatus.SUCCESS.value,
                                attempts=[
                                    ProviderAttempt(
                                        attempt_id=f"pg-att-{sfx}",
                                        trace_id=tid,
                                        span_id=sid,
                                        provider="openai",
                                        model="gpt-4o-mini",
                                        started_at=now,
                                        ended_at=now,
                                        latency_ms=15.0,
                                        status=TelemetryStatus.SUCCESS.value,
                                    )
                                ],
                            )
                        ],
                    )
                )
                storage.save_event(
                    RequestEvent(
                        request_id=f"pg-req-{sfx}",
                        project=pid,
                        timestamp=now,
                        provider="openai",
                        model="gpt-4o-mini",
                        prompt="pg secret prompt",
                        response="pg secret response",
                        input_tokens=5,
                        output_tokens=5,
                        total_tokens=10,
                        latency_ms=15.0,
                    )
                )

            # Missing confirmation fails with 422 without deleting legacy or cloud rows
            r_missing = client.delete(
                f"/api/v1/projects/{proj_a}",
                headers={"X-CSRF-Token": csrf},
            )
            self.assertEqual(r_missing.status_code, 422, r_missing.text)
            self.assertEqual(storage.count_traces(project=proj_a), 1)

            # Confirmed deletion atomically removes cloud + legacy rows for proj_a only
            r_ok = client.delete(
                f"/api/v1/projects/{proj_a}?confirm={proj_a}",
                headers={"X-CSRF-Token": csrf},
            )
            self.assertEqual(r_ok.status_code, 200, r_ok.text)
            self.assertGreaterEqual(r_ok.json()["deleted_legacy_records"], 2)
            self.assertIsNone(store.get_project(proj_a, tenant_id=org_id))
            self.assertEqual(storage.count_traces(project=proj_a), 0)
            self.assertEqual(
                db.fetchone("SELECT COUNT(*) AS c FROM spans WHERE trace_id = ?", (f"pg-trace-a-{tag}",))["c"],
                0,
            )
            self.assertEqual(
                db.fetchone("SELECT COUNT(*) AS c FROM provider_attempts WHERE trace_id = ?", (f"pg-trace-a-{tag}",))["c"],
                0,
            )
            self.assertEqual(
                db.fetchone("SELECT COUNT(*) AS c FROM request_events WHERE project = ?", (proj_a,))["c"],
                0,
            )
            self.assertEqual(storage.count_traces(project=proj_b), 1)
        finally:
            if proj_a:
                storage.delete_project_data(proj_a)
            if proj_b:
                storage.delete_project_data(proj_b)
            if org_id:
                for p in store.list_projects(tenant_id=org_id):
                    store.delete_project(p.project_id, tenant_id=org_id)
                db.execute("DELETE FROM organization_memberships WHERE organization_id = ?", (org_id,))
                db.execute("DELETE FROM user_sessions WHERE active_org_id = ?", (org_id,))
                db.execute("DELETE FROM audit_logs WHERE tenant_id = ?", (org_id,))
                db.execute("DELETE FROM organizations WHERE org_id = ?", (org_id,))
            db.execute("DELETE FROM users WHERE email = ?", (email,))
            app.state.pipeline.stop()
            app.state.service.close()
            app.state.usage_ledger.close()
            store.close()
            db.close()
