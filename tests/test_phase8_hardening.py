"""Phase 8 Production Hardening Regression Tests (Phases 8.1 - 8.5)."""

from __future__ import annotations

import asyncio
import os
import re
import sqlite3
import tempfile
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient

from ecotrace import ProviderAttempt, Span, TelemetryStatus, Trace
from ecotrace.dashboard.app import create_app
from ecotrace.platform.deployment import DeploymentConfig
from ecotrace.platform.proxy import _build_upstream_headers
from ecotrace.storage.database import DatabaseAdapter
from ecotrace.storage.postgres import PostgresStorage
from ecotrace.storage.sqlite import SQLiteStorage
from tests.test_cloud_phase1_phase2 import _FakePGConn


def _cleanup_app(app: object, db_path: str) -> None:
    app.state.pipeline.stop()  # type: ignore[attr-defined]
    app.state.service.close()  # type: ignore[attr-defined]
    app.state.usage_ledger.close()  # type: ignore[attr-defined]
    app.state.platform_store.close()  # type: ignore[attr-defined]
    app.state.db.close()  # type: ignore[attr-defined]
    for suffix in ("", "-wal", "-shm"):
        p = db_path + suffix
        if os.path.exists(p):
            os.remove(p)


class TestPhase81TenantIsolationAndDbIntegrity(unittest.TestCase):
    """Regression suite for Phase 8.1 findings F-01, F-02, F-03."""

    def _make_saas_app(self) -> tuple[object, str, TestClient]:
        tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        db_path = tmp.name
        tmp.close()
        cfg = DeploymentConfig(
            mode="saas",
            sqlite_path=db_path,
            admin_token="phase8-admin-secret",
            rate_limit_requests=500,
        )
        app = create_app(db_path=db_path, deployment_config=cfg)
        return app, db_path, TestClient(app)

    def test_f01_cross_project_trace_span_attempt_collisions_return_409_sqlite(self) -> None:
        app, db_path, client = self._make_saas_app()
        try:
            org_a = client.post(
                "/api/v1/organizations",
                headers={"X-Admin-Token": "phase8-admin-secret"},
                json={"name": "Tenant Alpha"},
            ).json()
            org_b = client.post(
                "/api/v1/organizations",
                headers={"X-Admin-Token": "phase8-admin-secret"},
                json={"name": "Tenant Beta"},
            ).json()
            key_a, proj_a = org_a["api_key"], org_a["project"]["project_id"]
            key_b, proj_b = org_b["api_key"], org_b["project"]["project_id"]

            t0 = datetime(2026, 5, 1, 10, 0, tzinfo=timezone.utc).isoformat()
            res_a = client.post(
                "/api/v1/telemetry/traces",
                headers={"X-API-Key": key_a},
                json={
                    "trace_id": "tr_shared_collision_1",
                    "name": "tenant-a-trace",
                    "started_at": t0,
                    "status": "success",
                    "spans": [
                        {
                            "span_id": "sp_shared_collision_1",
                            "name": "llm-call",
                            "started_at": t0,
                            "attempts": [
                                {
                                    "attempt_id": "att_shared_collision_1",
                                    "provider": "openai",
                                    "model": "gpt-4o-mini",
                                    "started_at": t0,
                                    "reported_total_tokens": 50,
                                    "usage_available": True,
                                }
                            ],
                        }
                    ],
                },
            )
            self.assertEqual(res_a.status_code, 200)

            # 1. Cross-project trace_id collision -> 409 without overwriting Tenant A
            col_trace = client.post(
                "/api/v1/telemetry/traces",
                headers={"X-API-Key": key_b},
                json={
                    "trace_id": "tr_shared_collision_1",
                    "name": "attacker-overwrite",
                    "started_at": t0,
                    "status": "error",
                },
            )
            self.assertEqual(col_trace.status_code, 409)

            # 2. Cross-project span_id collision on distinct trace_id -> 409
            col_span = client.post(
                "/api/v1/telemetry/traces",
                headers={"X-API-Key": key_b},
                json={
                    "trace_id": "tr_beta_unique_1",
                    "name": "attacker-span",
                    "started_at": t0,
                    "spans": [
                        {
                            "span_id": "sp_shared_collision_1",
                            "name": "hijack",
                            "started_at": t0,
                        }
                    ],
                },
            )
            self.assertEqual(col_span.status_code, 409)

            # 3. Cross-project attempt_id collision on distinct trace & span -> 409
            col_att = client.post(
                "/api/v1/telemetry/traces",
                headers={"X-API-Key": key_b},
                json={
                    "trace_id": "tr_beta_unique_2",
                    "name": "attacker-att",
                    "started_at": t0,
                    "spans": [
                        {
                            "span_id": "sp_beta_unique_2",
                            "name": "span-ok",
                            "started_at": t0,
                            "attempts": [
                                {
                                    "attempt_id": "att_shared_collision_1",
                                    "provider": "openai",
                                    "model": "gpt-4o",
                                    "started_at": t0,
                                }
                            ],
                        }
                    ],
                },
            )
            self.assertEqual(col_att.status_code, 409)

            # Verify Tenant A's trace, span, and attempt remain completely untouched
            tr_a = client.get(
                "/api/v1/telemetry/traces/tr_shared_collision_1",
                headers={"X-API-Key": key_a},
            )
            self.assertEqual(tr_a.status_code, 200)
            body_a = tr_a.json()
            self.assertEqual(body_a["project"], proj_a)
            self.assertEqual(body_a["name"], "tenant-a-trace")
            self.assertEqual(len(body_a["spans"]), 1)
            self.assertEqual(body_a["spans"][0]["attempts"][0]["attempt_id"], "att_shared_collision_1")

            # Verify Tenant B cannot see Tenant A's trace or any partial beta rows
            self.assertEqual(
                client.get(
                    "/api/v1/telemetry/traces/tr_shared_collision_1",
                    headers={"X-API-Key": key_b},
                ).status_code,
                403,
            )
            self.assertEqual(
                client.get("/api/v1/telemetry/traces", headers={"X-API-Key": key_b}).json()["traces"],
                [],
            )

            # 4. Same-project idempotent update preserves child spans/attempts without cascade delete
            upd = client.post(
                "/api/v1/telemetry/traces",
                headers={"X-API-Key": key_a},
                json={
                    "trace_id": "tr_shared_collision_1",
                    "name": "tenant-a-trace-updated",
                    "started_at": t0,
                    "duration_ms": 180.0,
                    "status": "success",
                },
            )
            self.assertEqual(upd.status_code, 200)
            tr_after = client.get(
                "/api/v1/telemetry/traces/tr_shared_collision_1",
                headers={"X-API-Key": key_a},
            ).json()
            self.assertEqual(tr_after["name"], "tenant-a-trace-updated")
            self.assertEqual(len(tr_after["spans"]), 1)
            self.assertEqual(len(tr_after["spans"][0]["attempts"]), 1)
            self.assertEqual(proj_b != proj_a, True)
        finally:
            _cleanup_app(app, db_path)

    def test_f01_f03_postgres_storage_shared_tx_and_rollback(self) -> None:
        cfg = DeploymentConfig(
            mode="saas",
            storage_backend="postgres",
            database_url="postgresql://fake/phase8_pg",
            admin_token="pg-phase8-admin",
        )
        # Share one in-memory SQLite DB inside _FakePGConn across pool checkouts
        shared_sqlite = sqlite3.connect(":memory:", check_same_thread=False)

        class _SharedPGConn:
            closed = False
            broken = False

            def cursor(self):  # type: ignore[no-untyped-def]
                from tests.test_cloud_phase1_phase2 import _FakePGCursor
                return _FakePGCursor(shared_sqlite)

            def commit(self) -> None:
                shared_sqlite.commit()

            def rollback(self) -> None:
                shared_sqlite.rollback()

            def close(self) -> None:
                pass

        app = create_app(
            deployment_config=cfg,
            pg_connect_fn=lambda _dsn: _SharedPGConn(),
        )
        client = TestClient(app)
        try:
            org_a = client.post(
                "/api/v1/organizations",
                headers={"X-Admin-Token": "pg-phase8-admin"},
                json={"name": "PG Alpha"},
            ).json()
            org_b = client.post(
                "/api/v1/organizations",
                headers={"X-Admin-Token": "pg-phase8-admin"},
                json={"name": "PG Beta"},
            ).json()
            key_a, key_b = org_a["api_key"], org_b["api_key"]
            t0 = datetime(2026, 5, 1, 10, 0, tzinfo=timezone.utc).isoformat()

            # Atomic rollback check: if usage_ledger fails after save_trace, trace MUST NOT persist
            with patch.object(
                app.state.usage_ledger,
                "record_trace_ingestion",
                side_effect=RuntimeError("simulated ledger failure"),
            ):
                with self.assertRaises(RuntimeError):
                    client.post(
                        "/api/v1/telemetry/traces",
                        headers={"X-API-Key": key_a},
                        json={"trace_id": "tr_pg_rollback_1", "started_at": t0},
                    )
            self.assertEqual(
                client.get("/api/v1/telemetry/traces/tr_pg_rollback_1", headers={"X-API-Key": key_a}).status_code,
                404,
            )

            # Successful trace write & cross-tenant 409 check on PostgresStorage
            self.assertEqual(
                client.post(
                    "/api/v1/telemetry/traces",
                    headers={"X-API-Key": key_a},
                    json={"trace_id": "tr_pg_shared_1", "started_at": t0},
                ).status_code,
                200,
            )
            self.assertEqual(
                client.post(
                    "/api/v1/telemetry/traces",
                    headers={"X-API-Key": key_b},
                    json={"trace_id": "tr_pg_shared_1", "started_at": t0},
                ).status_code,
                409,
            )
        finally:
            _cleanup_app(app, "unused")
            shared_sqlite.close()

    def test_f02_dashboard_sessions_csrf_csp_and_no_localstorage(self) -> None:
        app, db_path, client = self._make_saas_app()
        try:
            # 1. CSP removes unsafe-inline from script-src and pins script sha256; HTML omits localStorage keys & inline onclick
            dash = client.get("/ecotrace/")
            self.assertEqual(dash.status_code, 200)
            csp = dash.headers.get("Content-Security-Policy", "")
            self.assertIn("script-src", csp)
            script_src = next(p for p in csp.split(";") if p.strip().startswith("script-src"))
            self.assertNotIn("'unsafe-inline'", script_src)
            self.assertIn("'sha256-", script_src)
            self.assertIsNone(re.search(r"localStorage\.(get|set)Item\(", dash.text))
            self.assertIsNone(re.search(r"on(click|change|input|submit)=", dash.text))

            org = client.post(
                "/api/v1/organizations",
                headers={"X-Admin-Token": "phase8-admin-secret"},
                json={"name": "Session Org"},
            ).json()
            admin_key = org["api_key"]
            ingest_key = client.post(
                "/api/v1/projects/keys",
                headers={"X-API-Key": admin_key},
                json={"name": "ingest-only", "scopes": ["ingest"]},
            ).json()["api_key"]

            # 2. Ingest-only key cannot establish dashboard session -> 403
            self.assertEqual(
                client.post("/api/v1/auth/session", json={"api_key": ingest_key}).status_code,
                403,
            )

            # 3. Dashboard-capable key exchanges for HttpOnly cookie + CSRF token
            s_res = client.post("/api/v1/auth/session", json={"api_key": admin_key})
            self.assertEqual(s_res.status_code, 200)
            s_data = s_res.json()
            self.assertTrue(s_data["authenticated"])
            self.assertNotIn(admin_key, s_res.text)
            csrf = s_data["csrf_token"]
            self.assertIn("adomo_session=", s_res.headers.get("set-cookie", ""))
            self.assertIn("HttpOnly", s_res.headers.get("set-cookie", ""))

            # 4. Cookie session works for GET without X-API-Key
            # (s_res already stored the server-issued adomo_session cookie in client.cookies)
            self.assertEqual(client.get("/api/v1/overview").status_code, 200)
            self.assertTrue(client.get("/api/v1/auth/session").json()["authenticated"])

            # 5. State-changing POST/PATCH/DELETE via cookie requires X-CSRF-Token
            self.assertEqual(
                client.patch("/api/v1/projects/me", json={"retention_days": 14}).status_code,
                403,
            )
            self.assertEqual(
                client.patch(
                    "/api/v1/projects/me",
                    headers={"X-CSRF-Token": "wrong-csrf"},
                    json={"retention_days": 14},
                ).status_code,
                403,
            )
            ok_patch = client.patch(
                "/api/v1/projects/me",
                headers={"X-CSRF-Token": csrf},
                json={"retention_days": 14},
            )
            self.assertEqual(ok_patch.status_code, 200)
            self.assertEqual(ok_patch.json()["project"]["retention_days"], 14)

            # 6. Sign-out revokes session
            self.assertEqual(
                client.delete("/api/v1/auth/session", headers={"X-CSRF-Token": csrf}).status_code,
                200,
            )
            self.assertEqual(client.get("/api/v1/overview").status_code, 401)

            # 7. Revoking backing API key immediately revokes active dashboard sessions
            s_res2 = client.post("/api/v1/auth/session", json={"api_key": admin_key})
            self.assertEqual(s_res2.status_code, 200)
            app.state.platform_store.revoke_api_key(
                org["key_record"]["key_id"],
                org["project"]["project_id"],
                tenant_id=org["organization"]["org_id"],
            )
            self.assertEqual(client.get("/api/v1/overview").status_code, 401)
        finally:
            _cleanup_app(app, db_path)


class TestPhase82LifecycleAndProxySecurity(unittest.TestCase):
    """Regression suite for Phase 8.2 findings F-04 and F-05."""

    def _make_saas_app(self) -> tuple[object, str, TestClient]:
        tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        db_path = tmp.name
        tmp.close()
        cfg = DeploymentConfig(
            mode="saas",
            sqlite_path=db_path,
            admin_token="phase82-admin-secret",
            rate_limit_requests=500,
            proxy_allowed_upstreams=["https://api.openai.com"],
            proxy_require_https=True,
        )
        app = create_app(db_path=db_path, deployment_config=cfg)
        return app, db_path, TestClient(app)

    def test_f04_project_scoped_data_deletion_preserves_quota_billing_and_audit(self) -> None:
        app, db_path, client = self._make_saas_app()
        try:
            org = client.post(
                "/api/v1/organizations",
                headers={"X-Admin-Token": "phase82-admin-secret"},
                json={"name": "Lifecycle Org"},
            ).json()
            org_id = org["organization"]["org_id"]
            proj1 = org["project"]["project_id"]
            admin_key = org["api_key"]

            proj2_res = client.post(
                "/api/v1/projects",
                headers={"X-Admin-Token": "phase82-admin-secret"},
                json={"name": "Second Project", "tenant_id": org_id, "max_logical_requests": 2},
            ).json()
            proj2 = proj2_res["project"]["project_id"]
            proj2_key = proj2_res["api_key"]

            other_org = client.post(
                "/api/v1/organizations",
                headers={"X-Admin-Token": "phase82-admin-secret"},
                json={"name": "Other Tenant"},
            ).json()
            other_proj = other_org["project"]["project_id"]

            # Non-admin dashboard/ingest key cannot delete sibling project
            scoped_admin = client.post(
                "/api/v1/projects/keys",
                headers={"X-API-Key": admin_key},
                json={"name": "limited-key", "scopes": ["dashboard", "ingest"]},
            ).json()["api_key"]
            self.assertEqual(
                client.delete(f"/api/v1/data?project_id={proj2}", headers={"X-API-Key": scoped_admin}).status_code,
                403,
            )
            # Admin key cannot delete another tenant's project
            self.assertEqual(
                client.delete(f"/api/v1/data?project_id={other_proj}", headers={"X-API-Key": admin_key}).status_code,
                403,
            )

            # Ingest telemetry into both proj1 and proj2
            self.assertEqual(
                client.post(
                    "/api/v1/ingest/events",
                    headers={"X-API-Key": admin_key},
                    json={"provider": "openai", "model": "gpt-4o-mini", "prompt": "keep me"},
                ).status_code,
                200,
            )
            self.assertEqual(
                client.post(
                    "/api/v1/ingest/events",
                    headers={"X-API-Key": proj2_key},
                    json={"provider": "openai", "model": "gpt-4o-mini", "prompt": "delete me"},
                ).status_code,
                200,
            )
            self.assertEqual(
                client.post(
                    "/api/v1/telemetry/traces",
                    headers={"X-API-Key": proj2_key},
                    json={"trace_id": "tr_p2_del_1", "name": "delete-trace"},
                ).status_code,
                200,
            )

            # Admin deletes ONLY proj2 data via ?project_id=
            del_res = client.delete(
                f"/api/v1/data?project_id={proj2}",
                headers={"X-API-Key": admin_key},
            )
            self.assertEqual(del_res.status_code, 200)
            del_body = del_res.json()
            self.assertEqual(del_body["project_id"], proj2)
            self.assertEqual(del_body["preserved_records"], ["usage_ledger", "audit_logs"])
            self.assertGreaterEqual(del_body["deleted_records"], 2)

            # proj1 remains untouched
            ov1 = client.get(f"/api/v1/overview?project_id={proj1}", headers={"X-API-Key": admin_key}).json()
            self.assertEqual(ov1["observed"]["total_requests"], 1)

            # proj2 raw telemetry & sdk_event_counters are cleared, but quota ledger & audit logs persist!
            ov2 = client.get(f"/api/v1/overview?project_id={proj2}", headers={"X-API-Key": admin_key}).json()
            self.assertEqual(ov2["observed"]["total_requests"], 0)
            usage2 = app.state.usage_ledger.get_project_usage(proj2)
            self.assertEqual(usage2["logical_requests"], 2)  # Preserved for quota enforcement!
            self.assertEqual(usage2["sdk_events_recorded"], 0)
            self.assertGreaterEqual(app.state.platform_store.count_audit_logs(org_id, project_id=proj2), 1)
            # Quota limit (max=2) is NOT bypassed by deleting telemetry!
            quota_blocked = client.post(
                "/api/v1/ingest/events",
                headers={"X-API-Key": proj2_key},
                json={"provider": "openai", "model": "gpt-4o-mini", "prompt": "quota check"},
            )
            self.assertEqual(quota_blocked.status_code, 429)
        finally:
            _cleanup_app(app, db_path)

    def test_f04_retention_enforcement_and_scheduler(self) -> None:
        app, db_path, client = self._make_saas_app()
        try:
            org = client.post(
                "/api/v1/organizations",
                headers={"X-Admin-Token": "phase82-admin-secret"},
                json={"name": "Retention Org"},
            ).json()
            org_id = org["organization"]["org_id"]
            proj_id = org["project"]["project_id"]
            key = org["api_key"]
            self.assertEqual(
                client.patch(
                    "/api/v1/projects/me",
                    headers={"X-API-Key": key},
                    json={"retention_days": 7},
                ).status_code,
                200,
            )

            old_dt = datetime.now(timezone.utc) - timedelta(days=15)
            new_dt = datetime.now(timezone.utc) - timedelta(days=1)

            # Seed old and fresh unified_events, detections, optimization_records (1 verified, 1 unverified), and legacy traces
            for idx, dt in enumerate((old_dt, new_dt)):
                self.assertEqual(
                    client.post(
                        "/api/v1/ingest/events",
                        headers={"X-API-Key": key},
                        json={
                            "event_id": f"evt_ret_{idx}",
                            "provider": "openai",
                            "model": "gpt-4o-mini",
                            "prompt": "dup prompt",
                            "timestamp": dt.isoformat(),
                        },
                    ).status_code,
                    200,
                )
                self.assertEqual(
                    client.post(
                        "/api/v1/telemetry/traces",
                        headers={"X-API-Key": key},
                        json={
                            "trace_id": f"tr_ret_{idx}",
                            "started_at": dt.isoformat(),
                        },
                    ).status_code,
                    200,
                )

            # Backdate old detection & add unverified vs verified optimization records + stale pending reservation
            repo = app.state.pipeline._repo
            repo.create_optimization_record(
                tenant_id=org_id, project_id=proj_id, title="old-proposal", category="cache", verified=False
            )
            repo.create_optimization_record(
                tenant_id=org_id, project_id=proj_id, title="old-verified-proof", category="cache", verified=True
            )
            old_iso = old_dt.isoformat()
            app.state.db.execute(
                "UPDATE detections SET updated_at = ? WHERE tenant_id = ? AND project_id = ?",
                (old_iso, org_id, proj_id),
            )
            app.state.db.execute(
                "UPDATE optimization_records SET created_at = ? WHERE tenant_id = ? AND project_id = ?",
                (old_iso, org_id, proj_id),
            )
            app.state.db.execute(
                """
                INSERT INTO usage_ledger
                    (entry_id, project_id, trace_id, recorded_at, trace_started_at,
                     logical_requests, provider_attempts, retry_attempts, fallback_attempts,
                     usage_available, status, metadata)
                VALUES (?, ?, ?, ?, ?, 1, 1, 0, 0, 0, 'pending', '{}')
                """,
                ("ldg_stale_pend", proj_id, "evt_stale_pend_1", old_iso, old_iso),
            )

            summary = app.state.retention_scheduler.run_once()
            self.assertGreaterEqual(summary["unified_events_deleted"], 1)
            self.assertGreaterEqual(summary["legacy_traces_deleted"], 1)
            self.assertGreaterEqual(summary["detections_deleted"], 1)
            self.assertEqual(summary["optimization_records_deleted"], 1)  # Only unverified purged
            self.assertEqual(summary["pending_reservations_reaped"], 1)

            # Fresh records + verified optimization + billing/audit ledger preserved
            rem_events, total_ev = repo.query_events(tenant_id=org_id, project_id=proj_id)
            self.assertEqual(total_ev, 1)
            self.assertEqual(rem_events[0].event_id, "evt_ret_1")
            opts = repo.list_optimization_records(tenant_id=org_id, project_id=proj_id)
            self.assertEqual([o["title"] for o in opts], ["old-verified-proof"])
            row_reaped = app.state.db.fetchone(
                "SELECT status FROM usage_ledger WHERE entry_id = 'ldg_stale_pend'"
            )
            self.assertEqual(row_reaped["status"], "cancelled")
        finally:
            _cleanup_app(app, db_path)

    def test_f05_proxy_strips_cookie_and_forwarded_headers(self) -> None:
        clean = _build_upstream_headers(
            {
                "Content-Type": "application/json",
                "Cookie": "adomo_session=secret_sess_123; other=abc",
                "Forwarded": "for=10.0.0.5;proto=https",
                "X-Forwarded-For": "10.0.0.5",
                "X-Forwarded-Proto": "https",
                "X-Forwarded-Host": "internal.adomo.local",
                "Authorization": "Bearer et_live_should_be_replaced",
                "X-EcoTrace-Key": "et_live_drop_me",
                "X-Adomo-Provider": "openai",
                "User-Agent": "AdomoTest/1.0",
            },
            upstream_auth="Bearer sk-upstream-123",
            target_host_header="api.openai.com",
        )
        lowered = {k.lower(): v for k, v in clean.items()}
        self.assertNotIn("cookie", lowered)
        self.assertNotIn("forwarded", lowered)
        self.assertNotIn("x-forwarded-for", lowered)
        self.assertNotIn("x-forwarded-proto", lowered)
        self.assertNotIn("x-forwarded-host", lowered)
        self.assertNotIn("x-ecotrace-key", lowered)
        self.assertNotIn("x-adomo-provider", lowered)
        self.assertEqual(lowered["authorization"], "Bearer sk-upstream-123")
        self.assertEqual(lowered["host"], "api.openai.com")
        self.assertEqual(lowered["user-agent"], "AdomoTest/1.0")

    def test_f05_proxy_sse_cancellation_finalizes_ledger_no_pending_leak(self) -> None:
        from ecotrace.platform.proxy import create_proxy_router

        tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        db_path = tmp.name
        tmp.close()
        app = create_app(
            db_path=db_path,
            deployment_config=DeploymentConfig(
                mode="saas",
                sqlite_path=db_path,
                admin_token="proxy-cancel-admin",
                proxy_allowed_upstreams=["https://api.openai.com"],
                rate_limit_requests=500,
            ),
        )
        client = TestClient(app)
        try:
            org = client.post(
                "/api/v1/organizations",
                headers={"X-Admin-Token": "proxy-cancel-admin"},
                json={"name": "Proxy Cancel Org"},
            ).json()
            key = org["api_key"]
            proj_id = org["project"]["project_id"]
            tenant_id = org["organization"]["org_id"]

            class _FakeStreamResp:
                status_code = 200
                headers = {"content-type": "text/event-stream"}

                def __init__(self) -> None:
                    self.closed = False

                async def aiter_raw(self):  # type: ignore[no-untyped-def]
                    yield b'data: {"id":"cmpl-1","model":"gpt-4o-mini","choices":[{"delta":{"content":"Hi"}}]}\n\n'
                    raise asyncio.CancelledError()

                async def aclose(self) -> None:
                    self.closed = True

            fake_resp = _FakeStreamResp()

            class _FakeAsyncClient:
                def __init__(self) -> None:
                    self.closed = False

                def build_request(self, method: str, url: str, **kwargs):  # type: ignore[no-untyped-def]
                    return {"method": method, "url": url}

                async def send(self, req, stream: bool = False):  # type: ignore[no-untyped-def]
                    return fake_resp

                async def aclose(self) -> None:
                    self.closed = True

            fake_client = _FakeAsyncClient()

            # Directly exercise streaming proxy endpoint cancellation using mocked httpx client + DNS pin
            with patch(
                "ecotrace.platform.proxy._validate_and_pin_upstream",
                new_callable=AsyncMock,
            ) as pin_mock, patch(
                "ecotrace.platform.proxy._create_async_client",
                return_value=fake_client,
            ):
                from fastapi.responses import StreamingResponse
                from ecotrace.platform.proxy import _ValidatedUpstreamTarget

                pin_mock.return_value = _ValidatedUpstreamTarget(
                    canonical_url="https://api.openai.com/v1/chat/completions",
                    pinned_url="https://104.18.7.192/v1/chat/completions",
                    host="api.openai.com",
                    host_header="api.openai.com",
                )

                async def _consume_cancelled() -> None:
                    matched_routes = []
                    for r in app.routes:
                        if getattr(r, "path", None) == "/v1/chat/completions":
                            matched_routes.append(r)
                        orig = getattr(r, "original_router", None)
                        for sr in getattr(orig, "routes", ()):
                            if getattr(sr, "path", None) == "/v1/chat/completions":
                                matched_routes.append(sr)
                    self.assertTrue(matched_routes, "Proxy route /v1/chat/completions must be mounted")
                    endpoint = matched_routes[0].endpoint  # type: ignore[attr-defined]
                    from starlette.requests import Request as StarletteRequest

                    scope = {
                        "type": "http",
                        "method": "POST",
                        "path": "/v1/chat/completions",
                        "headers": [
                            (b"x-api-key", key.encode("utf-8")),
                            (b"x-upstream-authorization", b"Bearer sk-test-123"),
                            (b"content-type", b"application/json"),
                        ],
                        "query_string": b"",
                        "scheme": "https",
                        "server": ("testserver", 443),
                        "client": ("127.0.0.1", 12345),
                    }

                    async def _receive():  # type: ignore[no-untyped-def]
                        return {
                            "type": "http.request",
                            "body": b'{"model":"gpt-4o-mini","stream":true,"messages":[{"role":"user","content":"hi"}]}',
                            "more_body": False,
                        }

                    req = StarletteRequest(scope, _receive)
                    req.state.request_id = "req_cancel_1"
                    req.state.trace_id = "tr_cancel_1"
                    resp = await endpoint(req)
                    self.assertIsInstance(resp, StreamingResponse, f"Unexpected response: {getattr(resp, 'body', b'')}")
                    async for _chunk in resp.body_iterator:
                        pass

                with self.assertRaises(asyncio.CancelledError):
                    asyncio.run(_consume_cancelled())

            self.assertTrue(fake_resp.closed)
            self.assertTrue(fake_client.closed)

            # Verify ZERO pending ledger rows leaked & event was recorded cleanly as cancelled
            pending_cnt = app.state.db.fetchone(
                "SELECT COUNT(*) AS cnt FROM usage_ledger WHERE project_id = ? AND status = 'pending'",
                (proj_id,),
            )["cnt"]
            self.assertEqual(pending_cnt, 0)
            events, total = app.state.pipeline._repo.query_events(
                tenant_id=tenant_id, project_id=proj_id
            )
            self.assertEqual(total, 1)
            self.assertEqual(events[0].response_status, 499)
            self.assertEqual(events[0].error_type, "ClientDisconnected")
        finally:
            _cleanup_app(app, db_path)


class TestPhase83PerformanceAndScalability(unittest.TestCase):
    """Regression suite for Phase 8.3 findings F-06 and F-07."""

    def _make_saas_app(self, *, ingestion_timeout: float = 10.0) -> tuple[object, str, TestClient]:
        tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        db_path = tmp.name
        tmp.close()
        cfg = DeploymentConfig(
            mode="saas",
            sqlite_path=db_path,
            admin_token="phase83-admin-secret",
            rate_limit_requests=1000,
            ingestion_timeout_seconds=ingestion_timeout,
        )
        app = create_app(db_path=db_path, deployment_config=cfg)
        return app, db_path, TestClient(app)

    def test_f06_verify_api_key_debounces_last_used_at_writes(self) -> None:
        app, db_path, client = self._make_saas_app()
        try:
            org = client.post(
                "/api/v1/organizations",
                headers={"X-Admin-Token": "phase83-admin-secret"},
                json={"name": "Debounce Org"},
            ).json()
            key = org["api_key"]
            update_sqls: list[str] = []
            orig_exec = app.state.db.execute

            def _spy_exec(sql: str, params=()):  # type: ignore[no-untyped-def]
                if "UPDATE api_keys SET last_used_at" in sql:
                    update_sqls.append(sql)
                return orig_exec(sql, params)

            with patch.object(app.state.db, "execute", side_effect=_spy_exec):
                for _ in range(10):
                    self.assertEqual(
                        client.get("/api/v1/overview", headers={"X-API-Key": key}).status_code,
                        200,
                    )
            # 1st call sets last_used_at; subsequent 9 calls within 300s debounce window issue 0 updates!
            self.assertEqual(len(update_sqls), 1)
        finally:
            _cleanup_app(app, db_path)

    def test_f06_indexed_system_prompt_hash_detection_without_like_scan(self) -> None:
        app, db_path, client = self._make_saas_app()
        try:
            org = client.post(
                "/api/v1/organizations",
                headers={"X-Admin-Token": "phase83-admin-secret"},
                json={"name": "SysHash Org"},
            ).json()
            key = org["api_key"]
            proj_id = org["project"]["project_id"]
            tenant_id = org["organization"]["org_id"]

            seen_sqls: list[str] = []
            orig_fetchone = app.state.db.fetchone

            def _spy_fetchone(sql: str, params=()):  # type: ignore[no-untyped-def]
                seen_sqls.append(sql)
                return orig_fetchone(sql, params)

            with patch.object(app.state.db, "fetchone", side_effect=_spy_fetchone):
                for i in range(3):
                    res = client.post(
                        "/api/v1/ingest/events",
                        headers={"X-API-Key": key},
                        json={
                            "provider": "openai",
                            "model": "gpt-4o-mini",
                            "prompt": [
                                {"role": "system", "content": "Always output concise JSON."},
                                {"role": "user", "content": f"Question {i}"},
                            ],
                        },
                    )
                    self.assertEqual(res.status_code, 200)

            self.assertFalse(any("prompt_metadata_json LIKE" in s for s in seen_sqls))
            self.assertTrue(any("system_prompt_hash =" in s for s in seen_sqls))
            row = app.state.db.fetchone(
                "SELECT system_prompt_hash FROM unified_events WHERE tenant_id = ? AND project_id = ?",
                (tenant_id, proj_id),
            )
            self.assertIsNotNone(row["system_prompt_hash"])
            dets = client.get(
                "/api/v1/detections?detection_type=context_efficiency",
                headers={"X-API-Key": key},
            ).json()
            self.assertGreaterEqual(dets["total"], 1)
        finally:
            _cleanup_app(app, db_path)

    def test_f06_batch_timeout_stops_remaining_background_items(self) -> None:
        app, db_path, client = self._make_saas_app(ingestion_timeout=0.05)
        try:
            org = client.post(
                "/api/v1/organizations",
                headers={"X-Admin-Token": "phase83-admin-secret"},
                json={"name": "Batch Timeout Org"},
            ).json()
            key = org["api_key"]
            processed: list[int] = []
            orig_proc = app.state.pipeline.process_raw_event_with_quota

            def _slow_proc(*args, **kwargs):  # type: ignore[no-untyped-def]
                processed.append(1)
                import time as _t

                _t.sleep(0.08)
                return orig_proc(*args, **kwargs)

            with patch.object(
                app.state.pipeline, "process_raw_event_with_quota", side_effect=_slow_proc
            ):
                res = client.post(
                    "/api/v1/ingest/batch",
                    headers={"X-API-Key": key},
                    json={
                        "events": [
                            {"provider": "openai", "model": "gpt-4o-mini", "prompt": f"p{i}"}
                            for i in range(6)
                        ]
                    },
                )
            self.assertEqual(res.status_code, 408)
            import time as _t

            _t.sleep(0.15)
            # Only 1 (or at most 2) item ran before cancel_event halted the rest of the batch!
            self.assertLess(len(processed), 6)
        finally:
            _cleanup_app(app, db_path)

    def test_f07_events_and_export_omit_content_by_default_and_paginate(self) -> None:
        app, db_path, client = self._make_saas_app()
        try:
            org = client.post(
                "/api/v1/organizations",
                headers={"X-Admin-Token": "phase83-admin-secret"},
                json={"name": "Privacy Export Org"},
            ).json()
            key = org["api_key"]
            client.patch(
                "/api/v1/projects/me",
                headers={"X-API-Key": key},
                json={"capture_content_allowed": True},
            )
            for idx in range(3):
                self.assertEqual(
                    client.post(
                        "/api/v1/ingest/events",
                        headers={"X-API-Key": key},
                        json={
                            "event_id": f"evt_priv_{idx}",
                            "provider": "openai",
                            "model": "gpt-4o-mini",
                            "prompt": f"secret user prompt {idx}",
                            "response": f"secret assistant reply {idx}",
                            "capture_content": True,
                        },
                    ).status_code,
                    200,
                )

            # Default /api/v1/events hides raw content
            ev_default = client.get("/api/v1/events", headers={"X-API-Key": key}).json()
            self.assertFalse(ev_default["content_included"])
            self.assertEqual(ev_default["total"], 3)
            for ev in ev_default["events"]:
                self.assertIsNone(ev.get("prompt"))
                self.assertIsNone(ev.get("response"))

            # Explicit ?include_content=true reveals stored content
            ev_inc = client.get(
                "/api/v1/events?include_content=true", headers={"X-API-Key": key}
            ).json()
            self.assertTrue(ev_inc["content_included"])
            self.assertIn("secret user prompt", str(ev_inc["events"][0]["prompt"]))

            # Export paginates and hides content unless requested
            exp_p1 = client.get("/api/v1/export?limit=2&offset=0", headers={"X-API-Key": key}).json()
            self.assertEqual(exp_p1["event_count"], 2)
            self.assertEqual(exp_p1["total_events"], 3)
            self.assertTrue(exp_p1["has_more"])
            self.assertFalse(exp_p1["content_included"])
            self.assertIsNone(exp_p1["events"][0].get("prompt"))

            exp_p2 = client.get(
                "/api/v1/export?limit=2&offset=2&include_content=true",
                headers={"X-API-Key": key},
            ).json()
            self.assertEqual(exp_p2["event_count"], 1)
            self.assertFalse(exp_p2["has_more"])
            self.assertTrue(exp_p2["content_included"])
            self.assertIsNotNone(exp_p2["events"][0].get("prompt"))
        finally:
            _cleanup_app(app, db_path)

    def test_f07_analytics_trend_bounds_and_stratified_latency_merge(self) -> None:
        from ecotrace.platform.analytics import MAX_HOURLY_TREND_BUCKETS, MAX_LATENCY_MERGE_SAMPLES

        app, db_path, client = self._make_saas_app()
        try:
            org = client.post(
                "/api/v1/organizations",
                headers={"X-Admin-Token": "phase83-admin-secret"},
                json={"name": "Scalable Analytics Org"},
            ).json()
            key = org["api_key"]
            org_id = org["organization"]["org_id"]
            proj_id = org["project"]["project_id"]

            # Seed 520 distinct hourly buckets quickly
            base_dt = datetime(2026, 1, 1, 0, 0, tzinfo=timezone.utc)
            for h in range(520):
                ts = (base_dt + timedelta(hours=h)).isoformat()
                app.state.db.execute(
                    """
                    INSERT INTO unified_events (
                        id, event_id, schema_version, tenant_id, project_id,
                        provider, model, integration_source, timestamp, request_status,
                        latency_ms, prompt_metadata_json, tags_json, metadata_json,
                        content_captured, created_at
                    ) VALUES (?, ?, '1.0', ?, ?, 'openai', 'gpt-4o-mini', 'sdk', ?, 'success', ?, '{}', '[]', '{}', 0, ?)
                    """,
                    (f"row_h_{h}", f"evt_h_{h}", org_id, proj_id, ts, float(50 + (h % 200)), ts),
                )

            an = client.get("/api/v1/analytics", headers={"X-API-Key": key}).json()
            self.assertEqual(len(an["hourly_trends"]), MAX_HOURLY_TREND_BUCKETS)
            self.assertTrue(an["hourly_trends_truncated"])

            # Verify stratified merge path executes bounded query when cloud count exceeds threshold
            fake_cloud = {
                "tenant_id": org_id,
                "project_id": proj_id,
                "observed": {
                    "total_requests": MAX_LATENCY_MERGE_SAMPLES + 100,
                    "success_count": MAX_LATENCY_MERGE_SAMPLES + 100,
                    "error_count": 0,
                    "running_count": 0,
                    "total_input_tokens": None,
                    "total_output_tokens": None,
                    "total_tokens": None,
                    "usage_available_events": 0,
                    "reported_cost_usd": None,
                    "avg_latency_ms": 150.0,
                    "p50_latency_ms": 140.0,
                    "p95_latency_ms": 240.0,
                    "p99_latency_ms": 248.0,
                    "min_latency_ms": 50.0,
                    "max_latency_ms": 249.0,
                    "latency_sample_count": MAX_LATENCY_MERGE_SAMPLES + 100,
                    "p95_meaningful": True,
                    "p99_meaningful": True,
                    "min_timestamp": base_dt.isoformat(),
                    "max_timestamp": base_dt.isoformat(),
                },
                "latency_distribution": {"sample_count": MAX_LATENCY_MERGE_SAMPLES + 100},
                "duplicates": {"duplicate_requests": 0, "duplicate_rate_pct": 0.0},
                "estimated": {"estimated_total_cost_usd": None, "costed_events": 0, "uncosted_events": 0, "cost_completeness": "unavailable"},
                "provider_usage": [],
                "model_usage": [],
                "daily_trends": [],
                "hourly_trends": [],
            }
            leg_tr = Trace(
                trace_id="tr_strat_leg_1",
                project=proj_id,
                started_at=base_dt,
                duration_ms=400.0,
                status="success",
                spans=[
                    Span(
                        name="call",
                        started_at=base_dt,
                        attempts=[
                            ProviderAttempt(
                                provider="openai",
                                model="gpt-4o-mini",
                                started_at=base_dt,
                                latency_ms=400.0,
                            )
                        ],
                    )
                ],
            )
            merged = app.state.analytics_engine._merge_legacy_traces_into_cloud(
                fake_cloud,
                [leg_tr],
                cloud_where="tenant_id = ? AND project_id = ?",
                cloud_params=[org_id, proj_id],
            )
            self.assertEqual(
                merged["latency_distribution"]["sample_count"],
                MAX_LATENCY_MERGE_SAMPLES + 101,
            )
            self.assertEqual(merged["latency_distribution"]["max_ms"], 400.0)
            self.assertEqual(merged["latency_distribution"]["min_ms"], 50.0)
            self.assertTrue(merged["latency_distribution"].get("sampled_merge"))
        finally:
            _cleanup_app(app, db_path)


class TestPhase84InfrastructureAndSdk(unittest.TestCase):
    """Regression suite for Phase 8.4 findings F-08, F-09, and F-10."""

    def test_f08_rate_limiter_degradation_chunked_limit_headers_and_cors(self) -> None:
        tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        db_path = tmp.name
        tmp.close()
        cfg = DeploymentConfig(
            mode="saas",
            sqlite_path=db_path,
            admin_token="phase84-admin",
            rate_limit_backend="database",
            rate_limit_requests=100,
            max_request_bytes=256,
            cors_origins=["https://app.adomo.example"],
        )
        app = create_app(db_path=db_path, deployment_config=cfg)
        client = TestClient(app)
        try:
            # 1. Observable DatabaseRateLimiter degradation + recovery via /api/v1/health
            orig_conn = app.state.db.connection
            with patch.object(
                app.state.db, "connection", side_effect=RuntimeError("simulated rl db outage")
            ):
                res_rl = client.get("/api/v1/events")
                self.assertEqual(res_rl.status_code, 401)
            h_deg = client.get("/api/v1/health")
            self.assertEqual(h_deg.status_code, 200)
            self.assertEqual(h_deg.json()["rate_limiter"], "degraded_memory_fallback")
            self.assertEqual(h_deg.json()["status"], "degraded")
            # Next DB-backed rate-limit check succeeds and clears degraded flag
            app.state.db.connection = orig_conn  # type: ignore[method-assign]
            client.get("/api/v1/events")
            h_ok = client.get("/api/v1/health")
            self.assertEqual(h_ok.json()["rate_limiter"], "ok")
            self.assertEqual(h_ok.json()["status"], "healthy")

            # 2. Streaming chunked-size enforcement without Content-Length header -> 413 with security headers
            def _chunk_gen():  # type: ignore[no-untyped-def]
                yield b'{"provider":"openai","prompt":"'
                yield b"x" * 300
                yield b'"}'

            res_413 = client.post(
                "/api/v1/ingest/events",
                headers={"X-API-Key": "et_live_test", "Transfer-Encoding": "chunked"},
                content=_chunk_gen(),
            )
            self.assertEqual(res_413.status_code, 413)
            self.assertEqual(res_413.headers.get("X-Content-Type-Options"), "nosniff")
            self.assertEqual(res_413.headers.get("Cache-Control"), "no-store")

            # 3. 422 RequestValidationError responses receive full security headers
            org = client.post(
                "/api/v1/organizations",
                headers={"X-Admin-Token": "phase84-admin"},
                json={"name": "SecHeaders Org"},
            ).json()
            res_422 = client.get(
                "/api/v1/events?limit=-5",
                headers={"X-API-Key": org["api_key"]},
            )
            self.assertEqual(res_422.status_code, 422)
            self.assertEqual(res_422.headers.get("X-Content-Type-Options"), "nosniff")
            self.assertEqual(res_422.headers.get("X-Frame-Options"), "DENY")

            # 4. CORS preflight accepts X-Adomo-Key, X-EcoTrace-Key, X-CSRF-Token
            pre = client.options(
                "/api/v1/overview",
                headers={
                    "Origin": "https://app.adomo.example",
                    "Access-Control-Request-Method": "GET",
                    "Access-Control-Request-Headers": "X-Adomo-Key, X-EcoTrace-Key, X-CSRF-Token",
                },
            )
            self.assertEqual(pre.status_code, 200)
            allowed = pre.headers.get("access-control-allow-headers", "").lower()
            for hdr in ("x-adomo-key", "x-ecotrace-key", "x-csrf-token"):
                self.assertIn(hdr, allowed)
        finally:
            _cleanup_app(app, db_path)

    def test_f09_readiness_docker_ci_and_stray_file_removed(self) -> None:
        tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        db_path = tmp.name
        tmp.close()
        cfg = DeploymentConfig(
            mode="self_hosted",
            storage_backend="sqlite",
            sqlite_path=db_path,
        )
        app = create_app(db_path=db_path, deployment_config=cfg)
        client = TestClient(app)
        try:
            r_ok = client.get("/api/v1/ready")
            self.assertEqual(r_ok.status_code, 200)
            self.assertEqual(r_ok.json()["status"], "ready")
            self.assertEqual(r_ok.json()["checks"]["migrations"], "ok")

            # Simulate legacy storage failure -> both /health and /ready fail closed (503)
            with patch.object(
                app.state.service.storage, "count_traces", side_effect=RuntimeError("pg down")
            ):
                self.assertEqual(client.get("/api/v1/health").status_code, 503)
                self.assertEqual(client.get("/api/v1/ready").status_code, 503)

            repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
            with open(os.path.join(repo_root, "Dockerfile"), encoding="utf-8") as fh:
                df = fh.read()
            self.assertIn("USER adomo", df)
            self.assertIn("HEALTHCHECK", df)
            self.assertTrue(
                os.path.exists(os.path.join(repo_root, ".github", "workflows", "ci.yml"))
            )
            self.assertFalse(
                os.path.exists(os.path.join(repo_root, "requirements.txt setup.cfg"))
            )
        finally:
            _cleanup_app(app, db_path)

    def test_f10_adomo_env_aliases_pooled_http_and_atexit_flush(self) -> None:
        from ecotrace import EcoTrace, EcoTraceConfig
        from ecotrace.transport import TransportResponse

        old = dict(os.environ)
        try:
            for k in list(os.environ.keys()):
                if k.startswith(("ECOTRACE_", "ADOMO_")):
                    os.environ.pop(k, None)
            os.environ["ADOMO_API_KEY"] = "et_live_adomo_alias_key"
            os.environ["ADOMO_ENDPOINT"] = "https://adomo.example.com/"
            os.environ["ADOMO_ENVIRONMENT"] = "production"
            os.environ["ADOMO_MODE"] = "saas"
            os.environ["ADOMO_STORAGE_BACKEND"] = "sqlite"
            os.environ["ADOMO_BACKGROUND_DETECTION"] = "true"

            sdk_cfg = EcoTraceConfig.from_env()
            self.assertEqual(sdk_cfg.api_key, "et_live_adomo_alias_key")
            self.assertEqual(sdk_cfg.endpoint, "https://adomo.example.com")
            self.assertEqual(sdk_cfg.environment, "production")

            dep_cfg = DeploymentConfig.from_env()
            self.assertEqual(dep_cfg.mode, "saas")
            self.assertTrue(dep_cfg.background_detection)

            # Verify ECOTRACE_* overrides ADOMO_* when both are set
            os.environ["ECOTRACE_API_KEY"] = "et_live_ecotrace_override"
            self.assertEqual(EcoTraceConfig.from_env().api_key, "et_live_ecotrace_override")
        finally:
            os.environ.clear()
            os.environ.update(old)

        with patch("ecotrace.client.atexit.register") as atexit_reg:
            eco = EcoTrace(
                api_key="et_live_client_test",
                endpoint="https://cloud.example.com",
                cloud_send_fn=lambda _u, _h, _b, _t: TransportResponse(200, '{"accepted_count": 1}'),
            )
            try:
                self.assertEqual(atexit_reg.call_count, 1)
                eco.track(provider="openai", model="gpt-4o-mini", prompt="atexit test")
            finally:
                eco.close(timeout=2.0)
                eco.close(timeout=2.0)  # Idempotent close check


class TestPhase85ApiCorrectnessAndQuality(unittest.TestCase):
    """Regression suite for Phase 8.5 findings F-11 and F-12."""

    def test_f11_f12_malformed_trace_inputs_return_422_and_admin_bearer_parity(self) -> None:
        tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        db_path = tmp.name
        tmp.close()
        cfg = DeploymentConfig(
            mode="saas",
            sqlite_path=db_path,
            admin_token="phase85-admin-secret",
            rate_limit_requests=500,
        )
        app = create_app(db_path=db_path, deployment_config=cfg)
        client = TestClient(app)
        try:
            # 1. Admin Bearer token works consistently on /api/v1/organizations & /api/v1/projects & /api/overview
            org_res = client.post(
                "/api/v1/organizations",
                headers={"Authorization": "Bearer phase85-admin-secret"},
                json={"name": "Bearer Org"},
            )
            self.assertEqual(org_res.status_code, 200)
            org_id = org_res.json()["organization"]["org_id"]
            key = org_res.json()["api_key"]

            proj_res = client.post(
                "/api/v1/projects",
                headers={"Authorization": "Bearer phase85-admin-secret"},
                json={"name": "Bearer Proj", "tenant_id": org_id},
            )
            self.assertEqual(proj_res.status_code, 200)
            self.assertEqual(
                client.post(
                    "/api/v1/organizations",
                    headers={"Authorization": "Bearer wrong-admin"},
                    json={"name": "Denied Org"},
                ).status_code,
                403,
            )

            # 2. Malformed payloads on POST /api/v1/telemetry/traces return 422 cleanly (never 500)
            bad_payloads = [
                {"trace_id": "tr_bad_att", "spans": [{"attempts": [{"attempt_number": "not-an-int"}]}]},
                {"trace_id": "tr_zero_att", "spans": [{"attempts": [{"attempt_number": 0}]}]},
                {"trace_id": "tr_bool_att", "spans": [{"attempts": [{"attempt_number": True}]}]},
                {"trace_id": "tr_bad_spans", "spans": "not-a-list"},
                {"trace_id": "tr_bad_ts", "started_at": "not-a-timestamp"},
                {"trace_id": "tr_bad_dur", "duration_ms": "fast"},
            ]
            for bad in bad_payloads:
                r = client.post(
                    "/api/v1/telemetry/traces",
                    headers={"X-API-Key": key},
                    json=bad,
                )
                self.assertEqual(r.status_code, 422, f"Expected 422 for {bad}, got {r.status_code}: {r.text}")
        finally:
            _cleanup_app(app, db_path)

    def test_f11_proxy_default_providers_and_adomo_sanitization(self) -> None:
        from ecotrace.platform.proxy import DEFAULT_PROVIDER_UPSTREAMS, _resolve_upstream_target
        from ecotrace.utils.sanitization import redact_secrets, sanitize_error_message

        for prov in ("openai", "openrouter", "groq", "anthropic", "gemini"):
            self.assertIn(prov, DEFAULT_PROVIDER_UPSTREAMS)
            t = _resolve_upstream_target(
                provider=prov,
                headers={},
                default_upstream_url=None,
                allowlist_rules=(),
                require_https=True,
            )
            self.assertTrue(t.canonical_url.startswith("https://"))

        # Expanded ADOMO credential, session, libpq, and query token redaction
        samples = [
            "ADOMO_API_KEY=secret_value_123",
            "ADOMO_ADMIN_TOKEN=admin_tok_456",
            "ADOMO_DATABASE_URL=postgresql://u:pw@db.example.com/app",
            "Session failed for adomo_sess_abcdefghijklmnopqrstuvwx",
            "GET https://api.example.com/v1?token=xyz789&ok=1",
            "host=127.0.0.1 dbname=app user=u password='pw@123'",
        ]
        for s in samples:
            cleaned = sanitize_error_message(s)
            self.assertNotIn("secret_value_123", cleaned)
            self.assertNotIn("admin_tok_456", cleaned)
            self.assertNotIn("pw@123", cleaned)
            self.assertNotIn("xyz789", cleaned)
            self.assertNotIn("adomo_sess_abcdefghijklmnopqrstuvwx", cleaned)

        # Preserves token metrics
        safe_dict = redact_secrets(
            {"total_tokens": 120, "prompt_tokens": 80, "api_key": "sk-secret1234567890123456"}
        )
        self.assertEqual(safe_dict["total_tokens"], 120)
        self.assertEqual(safe_dict["prompt_tokens"], 80)
        self.assertEqual(safe_dict["api_key"], "[REDACTED]")

    def test_f12_cli_entrypoint_smoke(self) -> None:
        from ecotrace import cli

        with patch("sys.argv", ["ecotrace"]), self.assertRaises(SystemExit) as cm:
            cli.main()
        self.assertEqual(cm.exception.code, 0)


class TestPhase86Stage1Remediation(unittest.TestCase):
    """Targeted Stage 1 regression tests for H-01, H-02, and L-02."""

    def test_h01_provider_model_latency_accuracy_over_20k_cloud_and_legacy(self) -> None:
        from fastapi.testclient import TestClient

        from ecotrace.dashboard.app import create_app
        from ecotrace.platform.deployment import DeploymentConfig
        from ecotrace.storage.models import ProviderAttempt, Span, Trace

        tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        db_path = tmp.name
        tmp.close()
        cfg = DeploymentConfig(
            mode="saas",
            sqlite_path=db_path,
            admin_token="phase86-h01-admin",
            require_dashboard_auth=True,
            allow_open_registration=False,
        )
        app = create_app(db_path=db_path, deployment_config=cfg)
        client = TestClient(app)
        try:
            org = client.post(
                "/api/v1/organizations",
                headers={"X-Admin-Token": "phase86-h01-admin"},
                json={"name": "Stage1 H01 Org"},
            ).json()
            org_id = org["organization"]["org_id"]
            proj_id = org["project"]["project_id"]

            base_dt = datetime(2026, 2, 1, 0, 0, tzinfo=timezone.utc)
            base_iso = base_dt.isoformat()
            rows_to_insert = []
            # High-volume model (> 20,000): 20,030 rows with deterministic latencies 100..299
            openai_lats = []
            for i in range(20_030):
                lat = float(100 + (i % 200))
                openai_lats.append(lat)
                rows_to_insert.append(
                    (
                        f"row_oai_{i}",
                        f"evt_oai_{i}",
                        "1.0",
                        org_id,
                        proj_id,
                        "openai",
                        "gpt-4o",
                        "sdk",
                        base_iso,
                        "success",
                        lat,
                        "{}",
                        "[]",
                        "{}",
                        0,
                        base_iso,
                    )
                )
            # Low-volume touched model: 15 rows (exact <= 20,000)
            ant_lats = [float(50 + i * 10) for i in range(15)]
            for i, lat in enumerate(ant_lats):
                rows_to_insert.append(
                    (
                        f"row_ant_{i}",
                        f"evt_ant_{i}",
                        "1.0",
                        org_id,
                        proj_id,
                        "anthropic",
                        "claude-3-5-sonnet",
                        "sdk",
                        base_iso,
                        "success",
                        lat,
                        "{}",
                        "[]",
                        "{}",
                        0,
                        base_iso,
                    )
                )
            # Low-volume untouched model: 5 rows
            groq_lats = [10.0, 20.0, 30.0, 40.0, 50.0]
            for i, lat in enumerate(groq_lats):
                rows_to_insert.append(
                    (
                        f"row_groq_{i}",
                        f"evt_groq_{i}",
                        "1.0",
                        org_id,
                        proj_id,
                        "groq",
                        "llama-3.1-8b",
                        "sdk",
                        base_iso,
                        "success",
                        lat,
                        "{}",
                        "[]",
                        "{}",
                        0,
                        base_iso,
                    )
                )

            with app.state.db.connection() as conn:
                conn.executemany(
                    """
                    INSERT INTO unified_events (
                        id, event_id, schema_version, tenant_id, project_id,
                        provider, model, integration_source, timestamp, request_status,
                        latency_ms, prompt_metadata_json, tags_json, metadata_json,
                        content_captured, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    rows_to_insert,
                )

            leg_oai_1 = Trace(
                trace_id="tr_h01_oai_1",
                project=proj_id,
                started_at=base_dt,
                duration_ms=500.0,
                status="success",
                spans=[
                    Span(
                        name="oai1",
                        started_at=base_dt,
                        attempts=[
                            ProviderAttempt(
                                provider="openai",
                                model="gpt-4o",
                                started_at=base_dt,
                                latency_ms=500.0,
                            )
                        ],
                    )
                ],
            )
            leg_oai_2 = Trace(
                trace_id="tr_h01_oai_2",
                project=proj_id,
                started_at=base_dt,
                duration_ms=50.0,
                status="success",
                spans=[
                    Span(
                        name="oai2",
                        started_at=base_dt,
                        attempts=[
                            ProviderAttempt(
                                provider="openai",
                                model="gpt-4o",
                                started_at=base_dt,
                                latency_ms=50.0,
                            )
                        ],
                    )
                ],
            )
            leg_ant = Trace(
                trace_id="tr_h01_ant_1",
                project=proj_id,
                started_at=base_dt,
                duration_ms=300.0,
                status="success",
                spans=[
                    Span(
                        name="ant1",
                        started_at=base_dt,
                        attempts=[
                            ProviderAttempt(
                                provider="anthropic",
                                model="claude-3-5-sonnet",
                                started_at=base_dt,
                                latency_ms=300.0,
                            )
                        ],
                    )
                ],
            )

            merged = app.state.analytics_engine.get_reconciled_analytics(
                tenant_id=org_id,
                project_id=proj_id,
                legacy_traces=[leg_oai_1, leg_oai_2, leg_ant],
            )

            self.assertTrue(merged["latency_distribution"]["sampled_merge"])
            self.assertTrue(merged["latency_distribution"]["percentiles_estimated"])
            self.assertTrue(merged["observed"]["latency_percentiles_estimated"])
            self.assertEqual(merged["observed"]["latency_sample_count"], 20_053)

            prov_by_name = {p["provider"]: p for p in merged["provider_usage"]}
            mod_by_key = {(m["provider"], m["model"]): m for m in merged["model_usage"]}

            # Untouched low-volume provider/model keeps exact SQL numbers
            groq_p = prov_by_name["groq"]
            groq_m = mod_by_key[("groq", "llama-3.1-8b")]
            self.assertEqual(groq_p["latency_sample_count"], 5)
            self.assertEqual(groq_m["latency_sample_count"], 5)
            self.assertAlmostEqual(groq_p["avg_latency_ms"], 30.0, places=2)
            self.assertFalse(groq_p["latency_sampled"])
            self.assertFalse(groq_m["percentiles_estimated"])

            # Low-volume touched provider/model computes exact merged stats (no sampling!)
            ant_all = ant_lats + [300.0]
            ant_p = prov_by_name["anthropic"]
            ant_m = mod_by_key[("anthropic", "claude-3-5-sonnet")]
            self.assertEqual(ant_p["latency_sample_count"], 16)
            self.assertEqual(ant_m["latency_sample_count"], 16)
            self.assertAlmostEqual(ant_p["avg_latency_ms"], round(sum(ant_all) / len(ant_all), 2), places=2)
            self.assertEqual(ant_p["min_latency_ms"], min(ant_all))
            self.assertEqual(ant_p["max_latency_ms"], max(ant_all))
            self.assertFalse(ant_p["latency_sampled"])
            self.assertFalse(ant_m["latency_sampled"])

            # High-volume touched provider/model preserves exact count/avg/min/max and flags estimated percentiles
            oai_all = openai_lats + [500.0, 50.0]
            oai_p = prov_by_name["openai"]
            oai_m = mod_by_key[("openai", "gpt-4o")]
            self.assertEqual(oai_p["latency_sample_count"], 20_032)
            self.assertEqual(oai_m["latency_sample_count"], 20_032)
            self.assertAlmostEqual(oai_p["avg_latency_ms"], round(sum(oai_all) / len(oai_all), 2), places=2)
            self.assertEqual(oai_p["min_latency_ms"], 50.0)
            self.assertEqual(oai_p["max_latency_ms"], 500.0)
            self.assertTrue(oai_p["latency_sampled"])
            self.assertTrue(oai_p["percentiles_estimated"])
            self.assertTrue(oai_m["latency_sampled"])
            self.assertTrue(oai_m["percentiles_estimated"])

            # Compatible report propagates estimation flags cleanly
            compat_oai = merged["analytics"]["provider_distribution"]["openai"]
            self.assertTrue(compat_oai["latency_sampled"])
            self.assertEqual(compat_oai["latency_sample_count"], 20_032)
        finally:
            _cleanup_app(app, db_path)

    def test_h02_sqlite_trace_and_usage_ledger_atomicity(self) -> None:
        from fastapi.testclient import TestClient

        from ecotrace.dashboard.app import create_app
        from ecotrace.exceptions import StorageError
        from ecotrace.platform.deployment import DeploymentConfig
        from ecotrace.storage.sqlite import SQLiteStorage

        tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        db_path = tmp.name
        tmp.close()
        cfg = DeploymentConfig(
            mode="saas",
            sqlite_path=db_path,
            admin_token="phase86-h02-admin",
            require_dashboard_auth=True,
            allow_open_registration=False,
        )
        app = create_app(db_path=db_path, deployment_config=cfg)
        client = TestClient(app)
        try:
            org = client.post(
                "/api/v1/organizations",
                headers={"X-Admin-Token": "phase86-h02-admin"},
                json={"name": "Stage1 H02 Org"},
            ).json()
            key = org["api_key"]
            proj_id = org["project"]["project_id"]

            trace_payload = {
                "trace_id": "tr_h02_rollback",
                "name": "atomic-check",
                "started_at": "2026-02-01T12:00:00Z",
                "status": "success",
                "spans": [
                    {
                        "span_id": "sp_h02_1",
                        "name": "llm",
                        "started_at": "2026-02-01T12:00:00Z",
                        "status": "success",
                        "attempts": [
                            {
                                "attempt_id": "att_h02_1",
                                "provider": "openai",
                                "model": "gpt-4o-mini",
                                "attempt_number": 1,
                                "started_at": "2026-02-01T12:00:00Z",
                                "status": "success",
                                "usage_available": True,
                                "reported_input_tokens": 10,
                                "reported_output_tokens": 5,
                                "reported_total_tokens": 15,
                            }
                        ],
                    }
                ],
            }

            with patch.object(
                app.state.usage_ledger,
                "record_trace_ingestion",
                side_effect=StorageError("simulated ledger failure"),
            ):
                fail_resp = client.post(
                    "/api/v1/telemetry/traces",
                    headers={"X-API-Key": key},
                    json=trace_payload,
                )
            self.assertEqual(fail_resp.status_code, 503)

            # Verify full atomic rollback: neither trace/span/attempt nor usage_ledger committed
            self.assertIsNone(app.state.service.storage.get_trace("tr_h02_rollback"))
            self.assertEqual(app.state.service.storage.count_traces(project=proj_id), 0)
            self.assertEqual(app.state.usage_ledger.get_project_usage(proj_id)["logical_requests"], 0)
            fresh_sqlite = SQLiteStorage(db_path)
            try:
                self.assertIsNone(fresh_sqlite.get_trace("tr_h02_rollback"))
            finally:
                fresh_sqlite.close()

            # Valid ingestion commits both trace and ledger atomically
            ok_resp = client.post(
                "/api/v1/telemetry/traces",
                headers={"X-API-Key": key},
                json=trace_payload,
            )
            self.assertEqual(ok_resp.status_code, 200)
            self.assertIsNotNone(app.state.service.storage.get_trace("tr_h02_rollback"))
            self.assertEqual(app.state.usage_ledger.get_project_usage(proj_id)["logical_requests"], 1)
        finally:
            _cleanup_app(app, db_path)

    def test_l02_ci_workflow_strict_diff_check_and_valid_yaml(self) -> None:
        ci_path = os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            ".github",
            "workflows",
            "ci.yml",
        )
        with open(ci_path, "r", encoding="utf-8") as fh:
            raw = fh.read()
        self.assertNotIn("git diff --check || true", raw)
        self.assertIn("git diff --check", raw)
        self.assertIn("jobs:", raw)
        self.assertNotIn("\t", raw)
        try:
            import yaml  # type: ignore[import-untyped]
        except ImportError:
            yaml = None
        if yaml is not None:
            parsed = yaml.safe_load(raw)
            self.assertIsInstance(parsed, dict)
            self.assertIn("jobs", parsed)


class TestPhase86Stage2Remediation(unittest.TestCase):
    """Targeted Stage 2 regression tests for M-01, M-02, M-03, and M-05."""

    def test_m01_rate_limit_before_buffering_and_unauthenticated_fast_reject(self) -> None:
        from fastapi.testclient import TestClient

        from ecotrace.dashboard.app import create_app
        from ecotrace.platform.deployment import DeploymentConfig

        tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        db_path = tmp.name
        tmp.close()
        cfg = DeploymentConfig(
            mode="saas",
            sqlite_path=db_path,
            admin_token="phase86-m01-admin",
            rate_limit_requests=3,
            rate_limit_window_seconds=60,
            max_request_bytes=128,
        )
        app = create_app(db_path=db_path, deployment_config=cfg)
        client = TestClient(app)
        try:
            # 1. Unauthenticated chunked write fails fast with 401 before buffering body
            unauth_chunks_read = 0

            def _unauth_stream():  # type: ignore[no-untyped-def]
                nonlocal unauth_chunks_read
                unauth_chunks_read += 1
                yield b'{"provider":"openai","prompt":"'
                unauth_chunks_read += 1
                yield b"a" * 512 + b'"}'

            r_unauth = client.post(
                "/api/v1/ingest/events",
                headers={"Transfer-Encoding": "chunked"},
                content=_unauth_stream(),
            )
            self.assertEqual(r_unauth.status_code, 401)
            self.assertEqual(unauth_chunks_read, 0)

            # 2. Authenticated oversized chunked payload -> 413 cleanly
            org = client.post(
                "/api/v1/organizations",
                headers={"X-Admin-Token": "phase86-m01-admin"},
                json={"name": "Stage2 M01 Org"},
            ).json()
            key = org["api_key"]

            def _oversized_stream():  # type: ignore[no-untyped-def]
                yield b'{"provider":"openai","model":"gpt-4o-mini","prompt":"'
                yield b"x" * 256
                yield b'"}'

            r_big = client.post(
                "/api/v1/ingest/events",
                headers={"X-API-Key": key, "Transfer-Encoding": "chunked"},
                content=_oversized_stream(),
            )
            self.assertEqual(r_big.status_code, 413)

            # Exhaust remaining quota (requests #2 and #3 for key bucket)
            client.post("/api/v1/ingest/events", headers={"X-API-Key": key}, json={"provider": "openai", "model": "gpt-4o-mini"})
            client.post("/api/v1/ingest/events", headers={"X-API-Key": key}, json={"provider": "openai", "model": "gpt-4o-mini"})

            # 3. 4th request hits rate limit (429) BEFORE reading chunked stream
            rl_chunks_read = 0

            def _rl_stream():  # type: ignore[no-untyped-def]
                nonlocal rl_chunks_read
                rl_chunks_read += 1
                yield b'{"provider":"openai","model":"gpt-4o-mini"}'

            r_429 = client.post(
                "/api/v1/ingest/events",
                headers={"X-API-Key": key, "Transfer-Encoding": "chunked"},
                content=_rl_stream(),
            )
            self.assertEqual(r_429.status_code, 429)
            self.assertEqual(rl_chunks_read, 0)
        finally:
            _cleanup_app(app, db_path)

    def test_m02_retention_scheduler_startup_and_multiworker_coordination(self) -> None:
        from ecotrace.platform.deployment import RetentionScheduler
        from ecotrace.platform.event_store import CloudTelemetryRepository
        from ecotrace.platform.store import PlatformStore
        from ecotrace.storage.database import DatabaseAdapter
        from ecotrace.storage.sqlite import SQLiteStorage

        tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        db_path = tmp.name
        tmp.close()
        db = DatabaseAdapter(backend="sqlite", db_path=db_path)
        storage = SQLiteStorage(db_path=db_path, db=db)
        store = PlatformStore(db_path=db_path, db=db)
        repo = CloudTelemetryRepository(db)
        try:
            # 1. Startup sweep runs quickly after initial_delay_seconds without waiting 1800s
            sched_a = RetentionScheduler(
                platform_store=store,
                repo=repo,
                storage=storage,
                interval_seconds=60.0,
                initial_delay_seconds=0.05,
            )
            sched_b = RetentionScheduler(
                platform_store=store,
                repo=repo,
                storage=storage,
                interval_seconds=60.0,
                initial_delay_seconds=0.05,
            )
            sched_a.start()
            sched_b.start()
            deadline = time.monotonic() + 2.0
            sweeps = 0
            while time.monotonic() < deadline:
                row = db.fetchone(
                    "SELECT COUNT(*) AS cnt FROM audit_logs WHERE tenant_id = '__system__' AND action = 'retention.scheduler_sweep'"
                )
                sweeps = int(row["cnt"]) if row else 0
                if sweeps >= 1:
                    time.sleep(0.15)
                    break
                time.sleep(0.02)
            sched_a.stop()
            sched_b.stop()

            final_row = db.fetchone(
                "SELECT COUNT(*) AS cnt FROM audit_logs WHERE tenant_id = '__system__' AND action = 'retention.scheduler_sweep'"
            )
            self.assertEqual(int(final_row["cnt"]), 1)

            # Back-to-back run_once within cooldown is skipped cleanly, while force=True executes
            skipped = sched_b.run_once()
            self.assertTrue(skipped["skipped"])
            self.assertEqual(skipped["skipped_reason"], "distributed_lock_or_cooldown")
            forced = sched_a.run_once(force=True)
            self.assertFalse(forced["skipped"])

            # Explicit PG advisory lock contention causes skip cleanly
            with patch.object(db, "try_acquire_pg_xact_lock", return_value=False):
                locked_skip = sched_a.run_once(force=True)
                self.assertTrue(locked_skip["skipped"])
                self.assertEqual(locked_skip["skipped_reason"], "distributed_lock_or_cooldown")
        finally:
            storage.close()
            db.close()
            try:
                os.unlink(db_path)
            except OSError:
                pass

    def test_m03_background_detection_queue_saturation_and_graceful_shutdown(self) -> None:
        from ecotrace.events.schema import UnifiedEvent
        from ecotrace.platform.pipeline import EventProcessingPipeline
        from ecotrace.storage.database import DatabaseAdapter

        tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        db_path = tmp.name
        tmp.close()
        db = DatabaseAdapter(backend="sqlite", db_path=db_path)
        try:
            # 1. Full queue saturation fallback + complete drain on bounded stop()
            pipeline = EventProcessingPipeline(db, background_detection=True)
            gate = threading.Event()
            processed_ids: list[str] = []

            def _gated_detect(ev: UnifiedEvent) -> int:
                gate.wait(timeout=2.0)
                processed_ids.append(ev.event_id)
                return 0

            pipeline._detection.process_event = _gated_detect  # type: ignore[method-assign]
            import queue as _q
            pipeline._queue = _q.Queue(maxsize=3)  # shrink queue for deterministic saturation
            # Wait for old worker loop to pick up from new queue? Re-start cleanly on small queue:
            pipeline._stop.set()
            if pipeline._worker is not None:
                pipeline._worker.join(timeout=1.0)
            pipeline._stop.clear()
            pipeline._closing.clear()
            pipeline._worker = threading.Thread(target=pipeline._run_worker, daemon=True)
            pipeline._worker.start()

            events = [
                UnifiedEvent(
                    event_id=f"evt_q_{i}",
                    tenant_id="org_q",
                    project_id="proj_q",
                    provider="openai",
                    model="gpt-4o-mini",
                    latency_ms=10.0,
                )
                for i in range(5)
            ]
            # First event blocks in worker, next 3 fill queue, 5th hits queue.Full -> synchronous fallback
            pipeline._dispatch_detections(events[0])
            time.sleep(0.05)
            pipeline._dispatch_detections(events[1])
            pipeline._dispatch_detections(events[2])
            pipeline._dispatch_detections(events[3])
            gate.set()
            pipeline._dispatch_detections(events[4])  # overflow fallback while/after unblocking

            summary = pipeline.stop(timeout=2.0)
            self.assertEqual(summary["pending_count"], 0)
            self.assertEqual(summary["dropped_on_shutdown"], 0)
            self.assertFalse(summary["worker_alive"])
            self.assertEqual(set(processed_ids), {f"evt_q_{i}" for i in range(5)})

            # 2. Stuck worker reaches bounded timeout without deadlock and accounts leftover items
            stuck_pipe = EventProcessingPipeline(db, background_detection=True)
            stuck_gate = threading.Event()
            stuck_pipe._detection.process_event = lambda _ev: (stuck_gate.wait(timeout=3.0), 0)[1]  # type: ignore[method-assign]
            for i in range(4):
                stuck_pipe._dispatch_detections(events[i])
            time.sleep(0.05)
            t0 = time.monotonic()
            stuck_stats = stuck_pipe.stop(timeout=0.15)
            elapsed = time.monotonic() - t0
            stuck_gate.set()
            self.assertLess(elapsed, 1.0)
            self.assertGreaterEqual(stuck_stats["dropped_on_shutdown"], 1)
        finally:
            db.close()
            try:
                os.unlink(db_path)
            except OSError:
                pass

    def test_m05_postgres_readonly_retry_and_write_no_retry(self) -> None:
        from ecotrace.storage.database import DatabaseAdapter

        class _FakeOperationalError(Exception):
            pass

        class _FakeIntegrityError(Exception):
            pass

        class _FakeCursor:
            def __init__(self, state: dict, fail_first: bool) -> None:
                self._state = state
                self._fail_first = fail_first
                self._rows: list = []
                self.description = [("ok",)]

            def execute(self, sql: str, params=()) -> None:  # type: ignore[no-untyped-def]
                self._state["exec_calls"].append(sql.strip())
                if self._fail_first and not self._state["failed_once"]:
                    self._state["failed_once"] = True
                    raise _FakeOperationalError("server closed the connection unexpectedly")
                if "INTEGRITY_BOOM" in sql:
                    raise _FakeIntegrityError("duplicate key value violates unique constraint")
                self._rows = [(1,)]

            def fetchone(self):  # type: ignore[no-untyped-def]
                return self._rows[0] if self._rows else None

            def fetchall(self):  # type: ignore[no-untyped-def]
                return list(self._rows)

        class _FakePGConn:
            def __init__(self, state: dict, fail_first: bool = False) -> None:
                self._state = state
                self._fail_first = fail_first
                self.closed = False
                self.broken = False

            def cursor(self) -> _FakeCursor:
                return _FakeCursor(self._state, self._fail_first)

            def commit(self) -> None:
                pass

            def rollback(self) -> None:
                pass

            def close(self) -> None:
                self.closed = True

        state: dict = {"exec_calls": [], "failed_once": False, "conns": 0}

        def _connect(_dsn: str) -> _FakePGConn:
            state["conns"] += 1
            # Connection #1 warms pool and fails on query (sub-5s drop); Connection #2 recovers!
            return _FakePGConn(state, fail_first=(state["conns"] == 1))

        db = DatabaseAdapter(
            backend="postgres",
            dsn="postgresql://u:p@localhost:5432/db",
            connect_fn=_connect,
            pool_pre_ping_interval=5.0,
            run_migrations=False,
        )
        try:
            # 1. Read-only SELECT retries once cleanly when pooled conn drops sub-5s
            row = db.fetchone("SELECT 1 AS ok")
            self.assertEqual(int(row["ok"]), 1)
            self.assertEqual(state["conns"], 2)

            # 2. Read-only WITH ... SELECT also recovers cleanly on transient failure
            state["failed_once"] = False
            dead_conn = _FakePGConn(state, fail_first=True)
            db._pg_pool.get_nowait()  # discard healthy conn #2 temporarily
            db._pg_pool.put((dead_conn, time.monotonic(), time.monotonic()))
            rows = db.fetchall("WITH cte AS (SELECT 1 AS ok) SELECT ok FROM cte")
            self.assertEqual(int(rows[0]["ok"]), 1)

            # 3. Non-idempotent write / RETURNING is NEVER retried automatically
            state["exec_calls"].clear()
            state["failed_once"] = False
            bad_write_conn = _FakePGConn(state, fail_first=True)
            while not db._pg_pool.empty():
                db._pg_pool.get_nowait()
            db._pg_pool.put((bad_write_conn, time.monotonic(), time.monotonic()))
            with self.assertRaises(_FakeOperationalError):
                db.fetchone("INSERT INTO usage_ledger(entry_id) VALUES ('x') RETURNING entry_id")
            self.assertEqual(len(state["exec_calls"]), 1)

            # 4. Integrity/constraint error on read/SQL is NEVER retried
            state["exec_calls"].clear()
            with self.assertRaises(_FakeIntegrityError):
                db.fetchone("SELECT 1 AS INTEGRITY_BOOM")
            self.assertEqual(len(state["exec_calls"]), 1)
        finally:
            db.close()


class TestPhase86Stage3Remediation(unittest.TestCase):
    """Targeted Stage 3 regression tests for M-04, M-06, and L-01."""

    def test_m04_dashboard_session_cleanup_and_cookie_expiry_cap(self) -> None:
        from fastapi.testclient import TestClient

        from ecotrace.dashboard.app import create_app
        from ecotrace.platform.deployment import DeploymentConfig

        tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        db_path = tmp.name
        tmp.close()
        cfg = DeploymentConfig(
            mode="saas",
            sqlite_path=db_path,
            admin_token="phase86-m04-admin",
            require_dashboard_auth=True,
            allow_open_registration=False,
        )
        app = create_app(db_path=db_path, deployment_config=cfg)
        client = TestClient(app)
        try:
            org = client.post(
                "/api/v1/organizations",
                headers={"X-Admin-Token": "phase86-m04-admin"},
                json={"name": "Stage3 M04 Org"},
            ).json()
            proj_id = org["project"]["project_id"]
            # Issue a short-lived key (1 day) and tighten its expiry to 900 seconds in DB
            key_res = client.post(
                "/api/v1/projects/keys",
                headers={"X-API-Key": org["api_key"]},
                json={"project_id": proj_id, "name": "short-key", "scopes": ["dashboard"], "expires_in_days": 1},
            ).json()
            short_key = key_res["api_key"]
            key_id = key_res["key_record"]["key_id"]
            soon_exp = (datetime.now(timezone.utc) + timedelta(seconds=900)).isoformat()
            app.state.db.execute(
                "UPDATE api_keys SET expires_at = ? WHERE key_id = ?",
                (soon_exp, key_id),
            )

            # Seed an expired session row for the same key and verify opportunistic cleanup on login
            old_exp = (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat()
            app.state.db.execute(
                """
                INSERT INTO dashboard_sessions (
                    session_id, session_token_hash, key_id, tenant_id, project_id,
                    csrf_token, created_at, expires_at, revoked
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0)
                """,
                ("sess_stale_1", "stale_hash_1", key_id, org["organization"]["org_id"], proj_id, "csrf", old_exp, old_exp),
            )

            login = client.post("/api/v1/auth/session", json={"api_key": short_key})
            self.assertEqual(login.status_code, 200)
            set_cookie = login.headers.get("set-cookie", "").lower()
            # Max-Age reflects capped key expiry (~900s), not hardcoded 43200s
            self.assertIn("max-age=", set_cookie)
            self.assertNotIn("max-age=43200", set_cookie)

            stale_rem = app.state.db.fetchone(
                "SELECT COUNT(*) AS cnt FROM dashboard_sessions WHERE session_id = 'sess_stale_1'"
            )
            self.assertEqual(int(stale_rem["cnt"]), 0)
        finally:
            _cleanup_app(app, db_path)

    def test_m06_analytics_single_pass_trends_indexes_and_modulo_cast(self) -> None:
        from fastapi.testclient import TestClient

        from ecotrace.dashboard.app import create_app
        from ecotrace.platform.deployment import DeploymentConfig

        tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        db_path = tmp.name
        tmp.close()
        cfg = DeploymentConfig(
            mode="saas",
            sqlite_path=db_path,
            admin_token="phase86-m06-admin",
        )
        app = create_app(db_path=db_path, deployment_config=cfg)
        client = TestClient(app)
        try:
            # 1. Migration 107 indexes exist and /api/v1/ready passes
            self.assertIn(107, app.state.db.get_applied_versions())
            self.assertEqual(client.get("/api/v1/ready").status_code, 200)
            idx_rows = app.state.db.fetchall(
                "SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'unified_events'"
            )
            idx_names = {r["name"] for r in idx_rows}
            self.assertIn("idx_ue_tenant_proj_latency", idx_names)
            self.assertIn("idx_ue_tenant_latency", idx_names)

            # 2. EXPLAIN QUERY PLAN utilizes composite tenant/project/latency index
            plan = app.state.db.fetchall(
                """
                EXPLAIN QUERY PLAN
                SELECT latency_ms FROM unified_events
                WHERE tenant_id = ? AND project_id = ? AND latency_ms IS NOT NULL AND latency_ms >= 0
                """,
                ("org_x", "proj_x"),
            )
            plan_text = " ".join(str(dict(r)) for r in plan)
            self.assertIn("idx_ue_tenant_proj_latency", plan_text)

            # 3. Single-pass hour_model_rows rolls up hourly, daily, and weekly trends accurately
            org = client.post(
                "/api/v1/organizations",
                headers={"X-Admin-Token": "phase86-m06-admin"},
                json={"name": "Stage3 M06 Org"},
            ).json()
            key = org["api_key"]
            org_id = org["organization"]["org_id"]
            proj_id = org["project"]["project_id"]

            events = [
                {
                    "event_id": "evt_t1",
                    "provider": "openai",
                    "model": "gpt-4o-mini",
                    "timestamp": "2026-03-02T10:00:00Z",
                    "prompt": "dup prompt",
                    "input_tokens": 100,
                    "output_tokens": 50,
                    "latency_ms": 100.0,
                },
                {
                    "event_id": "evt_t2",
                    "provider": "openai",
                    "model": "gpt-4o-mini",
                    "timestamp": "2026-03-02T11:00:00Z",
                    "prompt": "dup prompt",
                    "input_tokens": 100,
                    "output_tokens": 50,
                    "latency_ms": 200.0,
                },
            ]
            self.assertEqual(
                client.post("/api/v1/ingest/batch", headers={"X-API-Key": key}, json={"events": events}).status_code,
                200,
            )
            an = client.get("/api/v1/analytics", headers={"X-API-Key": key}).json()
            self.assertEqual(len(an["hourly_trends"]), 2)
            self.assertEqual(len(an["daily_trends"]), 1)
            self.assertEqual(an["daily_trends"][0]["requests"], 2)
            self.assertEqual(an["daily_trends"][0]["unique_requests"], 1)
            self.assertEqual(an["daily_trends"][0]["repeated_requests"], 1)
            self.assertEqual(an["daily_trends"][0]["avg_latency_ms"], 150.0)
            self.assertEqual(len(an["weekly_trends"]), 1)
            self.assertEqual(an["weekly_trends"][0]["avg_latency_ms"], 150.0)

            # 4. Modulo cast syntax differs cleanly by dialect without SQL errors
            captured_sql: list[str] = []
            orig_fetchall = app.state.db.fetchall

            def _capture(sql: str, params=()):  # type: ignore[no-untyped-def]
                captured_sql.append(sql)
                return orig_fetchall(sql, params)

            with patch.object(app.state.db, "fetchall", side_effect=_capture):
                rows = app.state.analytics_engine._fetch_cloud_latency_rows(
                    "tenant_id = ? AND project_id = ?",
                    [org_id, proj_id],
                    total_count=25_000,
                )
            self.assertGreater(len(rows), 0)
            self.assertIn("((rn - 1) % CAST(? AS INTEGER)) = 0", captured_sql[0])
            self.assertNotIn("%%", captured_sql[0])

            # 5. PostgreSQL dialect escapes '%' as '%%' for psycopg while keeping CAST(%s AS BIGINT)
            from ecotrace.platform.analytics import CloudAnalyticsEngine
            from ecotrace.storage.database import _translate_placeholders

            pg_recorded: list[tuple[str, tuple]] = []

            class _CapturePGCursor:
                description = [("provider",), ("model",), ("latency_ms",)]

                def execute(self, sql: str, params=()) -> None:  # type: ignore[no-untyped-def]
                    pg_recorded.append((sql, tuple(params)))

                def fetchall(self):  # type: ignore[no-untyped-def]
                    return [("openai", "gpt-4o-mini", 100.0)]

                def fetchone(self):  # type: ignore[no-untyped-def]
                    return ("ok",)

            class _CapturePGConn:
                closed = False
                broken = False

                def cursor(self) -> _CapturePGCursor:
                    return _CapturePGCursor()

                def commit(self) -> None:
                    pass

                def rollback(self) -> None:
                    pass

                def close(self) -> None:
                    pass

            pg_db = DatabaseAdapter(
                backend="postgres",
                dsn="postgresql://u:p@localhost:5432/db",
                connect_fn=lambda _d: _CapturePGConn(),
                run_migrations=False,
            )
            try:
                pg_engine = CloudAnalyticsEngine(pg_db)
                pg_rows = pg_engine._fetch_cloud_latency_rows(
                    "tenant_id = ? AND project_id = ?",
                    [org_id, proj_id],
                    total_count=25_000,
                )
                self.assertEqual(pg_rows, [("openai", "gpt-4o-mini", 100.0)])
                pg_sql, pg_params = pg_recorded[-1]
                self.assertEqual(pg_sql, _translate_placeholders(pg_sql, "postgres"))
                self.assertIn("((rn - 1) %% CAST(%s AS BIGINT)) = 0", pg_sql)
                self.assertEqual(pg_params, (org_id, proj_id, 2))
                try:
                    from psycopg.adapt import Transformer
                    from psycopg._queries import PostgresClientQuery

                    pq = PostgresClientQuery(Transformer())
                    pq.convert(pg_sql, pg_params)
                    self.assertIn(b"% CAST(", pq.query)
                except ImportError:
                    pass
            finally:
                pg_db.close()
        finally:
            _cleanup_app(app, db_path)

    def test_l01_historical_null_system_prompt_hash_safe_handling(self) -> None:
        from fastapi.testclient import TestClient

        from ecotrace.dashboard.app import create_app
        from ecotrace.platform.deployment import DeploymentConfig

        tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        db_path = tmp.name
        tmp.close()
        cfg = DeploymentConfig(mode="saas", sqlite_path=db_path, admin_token="phase86-l01-admin")
        app = create_app(db_path=db_path, deployment_config=cfg)
        client = TestClient(app)
        try:
            org = client.post(
                "/api/v1/organizations",
                headers={"X-Admin-Token": "phase86-l01-admin"},
                json={"name": "Stage3 L01 Org"},
            ).json()
            key = org["api_key"]
            org_id = org["organization"]["org_id"]
            proj_id = org["project"]["project_id"]

            # Pre-106 legacy events without content capture retain NULL system_prompt_hash safely
            ts = "2026-01-10T00:00:00Z"
            for i in range(4):
                app.state.db.execute(
                    """
                    INSERT INTO unified_events (
                        id, event_id, schema_version, tenant_id, project_id,
                        provider, model, integration_source, timestamp, request_status,
                        latency_ms, prompt_metadata_json, tags_json, metadata_json,
                        content_captured, system_prompt_hash, created_at
                    ) VALUES (?, ?, '1.0', ?, ?, 'openai', 'gpt-4o-mini', 'sdk', ?, 'success', 20.0, '{}', '[]', '{}', 0, NULL, ?)
                    """,
                    (f"hist_{i}", f"evt_hist_{i}", org_id, proj_id, ts, ts),
                )
            # Ingest one new event without system prompt -> historical NULL rows are never grouped into false detections
            r = client.post(
                "/api/v1/ingest/events",
                headers={"X-API-Key": key},
                json={"provider": "openai", "model": "gpt-4o-mini", "prompt": "hello"},
            )
            self.assertEqual(r.status_code, 200)
            dets = client.get("/api/v1/detections", headers={"X-API-Key": key}).json()
            sys_dets = [d for d in dets["detections"] if d["detection_type"] == "context_efficiency"]
            self.assertEqual(sys_dets, [])
        finally:
            _cleanup_app(app, db_path)


class TestPhase9MigrationPreflightAndIsolation(unittest.TestCase):
    """Regression tests for SQLite test isolation and Migration 100 pre-flight users checks."""

    def test_sqlite_test_isolation_ignores_postgres_env_vars(self) -> None:
        tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        db_path = tmp.name
        tmp.close()
        with patch.dict(
            os.environ,
            {
                "ECOTRACE_STORAGE_BACKEND": "postgres",
                "ADOMO_STORAGE_BACKEND": "postgres",
                "ECOTRACE_DATABASE_URL": "postgresql://bad:invalid@127.0.0.1:1/never_called",
                "ADOMO_DATABASE_URL": "postgresql://bad:invalid@127.0.0.1:1/never_called",
            },
        ):
            cfg = DeploymentConfig(
                mode="self_hosted",
                storage_backend="sqlite",
                sqlite_path=db_path,
            )
            app = create_app(db_path=db_path, deployment_config=cfg)
            client = TestClient(app)
            try:
                self.assertEqual(app.state.db.dialect, "sqlite")
                res = client.get("/api/v1/ready")
                self.assertEqual(res.status_code, 200)
                body = res.json()
                self.assertEqual(body["dialect"], "sqlite")
                self.assertEqual(body["checks"]["migrations"], "ok")
            finally:
                _cleanup_app(app, db_path)

    def test_migration_100_preflight_rejects_incompatible_sqlite_users_without_mutation(self) -> None:
        from ecotrace.exceptions import StorageError

        tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        db_path = tmp.name
        tmp.close()
        try:
            raw = sqlite3.connect(db_path)
            raw.execute(
                """
                CREATE TABLE users (
                    id TEXT PRIMARY KEY,
                    email TEXT NOT NULL,
                    full_name TEXT,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL
                )
                """
            )
            raw.execute(
                "INSERT INTO users (id, email, full_name, password_hash, role) VALUES (?, ?, ?, ?, ?)",
                ("ext-1", "ext@example.com", "External User", "bcrypt$hash", "admin"),
            )
            raw.commit()
            raw.close()

            with self.assertRaises(StorageError) as ctx:
                DatabaseAdapter(backend="sqlite", db_path=db_path)
            msg = str(ctx.exception)
            self.assertIn("incompatible pre-existing 'users' table", msg)
            self.assertIn("org_id", msg)
            self.assertIn("user_id", msg)

            # Verify existing foreign table/row and schema remain completely unmutated
            verify = sqlite3.connect(db_path)
            try:
                cols = [r[1] for r in verify.execute("PRAGMA table_info(users)").fetchall()]
                self.assertEqual(cols, ["id", "email", "full_name", "password_hash", "role"])
                row = verify.execute("SELECT id, email FROM users").fetchone()
                self.assertEqual(tuple(row), ("ext-1", "ext@example.com"))
                tables = {
                    r[0]
                    for r in verify.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()
                }
                self.assertNotIn("organizations", tables)
                self.assertNotIn("projects", tables)
                self.assertNotIn("schema_migrations", tables)
            finally:
                verify.close()
        finally:
            for suffix in ("", "-wal", "-shm"):
                if os.path.exists(db_path + suffix):
                    os.remove(db_path + suffix)

    def test_migration_100_preflight_rejects_incompatible_postgres_users_and_rolls_back(self) -> None:
        from ecotrace.exceptions import StorageError

        # 1. SQLite-backed _FakePGConn with pre-existing incompatible users table
        fake_conn = _FakePGConn()
        fake_conn._db.execute(
            "CREATE TABLE users (id TEXT PRIMARY KEY, email TEXT NOT NULL, password_hash TEXT)"
        )
        fake_conn._db.commit()
        fake_conn.close = lambda: None  # type: ignore[method-assign]
        with self.assertRaises(StorageError) as ctx:
            DatabaseAdapter(
                backend="postgres",
                dsn="postgresql://fake/preflight",
                connect_fn=lambda _d: fake_conn,
            )
        self.assertIn("incompatible pre-existing 'users' table", str(ctx.exception))
        fake_tables = {
            r[0]
            for r in fake_conn._db.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()
        }
        self.assertNotIn("organizations", fake_tables)
        self.assertNotIn("schema_migrations", fake_tables)
        fake_conn._db.close()

        # 2. Native PostgreSQL information_schema + pg_index inspection SQL path
        pg_log: list[str] = []
        pg_state = {"rollbacks": 0}

        class _NativeInspectCursor:
            def __init__(self) -> None:
                self._rows: list[tuple] = []

            def execute(self, sql: str, params=()) -> None:  # type: ignore[no-untyped-def]
                pg_log.append(sql.strip())
                if "SELECT version FROM schema_migrations" in sql:
                    self._rows = []
                elif "FROM information_schema.tables" in sql:
                    self._rows = [(1,)]
                elif "SELECT column_name FROM information_schema.columns" in sql:
                    # External table has email & role only, missing user_id, org_id, name, created_at
                    col = params[1]
                    self._rows = [(col,)] if col in ("email", "role") else []
                elif "FROM pg_index" in sql:
                    self._rows = [("id",)]
                elif "CREATE TABLE IF NOT EXISTS organizations" in sql:
                    raise AssertionError("Migration 100 DDL must not execute when pre-flight fails")
                else:
                    self._rows = []

            def fetchone(self):  # type: ignore[no-untyped-def]
                return self._rows[0] if self._rows else None

            def fetchall(self):  # type: ignore[no-untyped-def]
                return list(self._rows)

        class _NativeInspectPGConn:
            closed = False
            broken = False

            def cursor(self) -> _NativeInspectCursor:
                return _NativeInspectCursor()

            def commit(self) -> None:
                raise AssertionError("Failed migration must never commit")

            def rollback(self) -> None:
                pg_state["rollbacks"] += 1

            def close(self) -> None:
                self.closed = True

        with self.assertRaises(StorageError) as pg_ctx:
            DatabaseAdapter(
                backend="postgres",
                dsn="postgresql://fake/native_preflight",
                connect_fn=lambda _d: _NativeInspectPGConn(),
            )
        pg_msg = str(pg_ctx.exception)
        self.assertIn("missing required columns", pg_msg)
        self.assertIn("user_id", pg_msg)
        self.assertIn("org_id", pg_msg)
        self.assertIn("primary key is ['id'], expected ['user_id']", pg_msg)
        self.assertGreaterEqual(pg_state["rollbacks"], 1)
        self.assertFalse(any("CREATE TABLE IF NOT EXISTS organizations" in s for s in pg_log))

    def test_migration_100_preflight_allows_clean_and_compatible_databases(self) -> None:
        # Clean SQLite DB and clean _FakePGConn Postgres DB succeed cleanly
        tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        db_path = tmp.name
        tmp.close()
        try:
            clean_sqlite = DatabaseAdapter(backend="sqlite", db_path=db_path)
            try:
                self.assertEqual(clean_sqlite.get_applied_versions(), [100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110])
            finally:
                clean_sqlite.close()

            # Pre-existing compatible ADOMO users table passes pre-flight cleanly
            compat_path = db_path + ".compat"
            raw = sqlite3.connect(compat_path)
            raw.execute(
                """
                CREATE TABLE users (
                    user_id    TEXT PRIMARY KEY,
                    org_id     TEXT NOT NULL,
                    email      TEXT NOT NULL UNIQUE,
                    name       TEXT NOT NULL DEFAULT '',
                    role       TEXT NOT NULL DEFAULT 'member',
                    created_at TEXT NOT NULL
                )
                """
            )
            raw.commit()
            raw.close()
            compat_db = DatabaseAdapter(backend="sqlite", db_path=compat_path)
            try:
                self.assertEqual(compat_db.get_applied_versions(), [100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110])
            finally:
                compat_db.close()
                for suffix in ("", "-wal", "-shm"):
                    if os.path.exists(compat_path + suffix):
                        os.remove(compat_path + suffix)

            clean_pg = DatabaseAdapter(
                backend="postgres",
                dsn="postgresql://fake/clean_pg",
                connect_fn=lambda _d: _FakePGConn(),
            )
            try:
                self.assertEqual(clean_pg.get_applied_versions(), [100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110])
            finally:
                clean_pg.close()
        finally:
            for suffix in ("", "-wal", "-shm"):
                if os.path.exists(db_path + suffix):
                    os.remove(db_path + suffix)


if __name__ == "__main__":
    unittest.main()
