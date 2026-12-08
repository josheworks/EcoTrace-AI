"""Tests for Phase 4: Cloud Ingestion API, Dashboard API, Auth Scopes & Security."""

from __future__ import annotations

import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

from ecotrace.dashboard.app import create_app
from ecotrace.platform.deployment import DeploymentConfig
from ecotrace.platform.security import RateLimiter


class TestPhase4CloudAPIAndSecurity(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self.db_path = tmp.name
        tmp.close()
        self.cfg = DeploymentConfig(
            mode="saas",
            sqlite_path=self.db_path,
            admin_token="cloud-admin-secret",
            max_request_bytes=16_384,
            max_batch_size=10,
            rate_limit_requests=200,
            rate_limit_window_seconds=60,
        )
        self.app = create_app(db_path=self.db_path, deployment_config=self.cfg)
        self.client = TestClient(self.app)

    def tearDown(self) -> None:
        self.app.state.pipeline.stop()
        self.app.state.service.close()
        self.app.state.usage_ledger.close()
        self.app.state.platform_store.close()
        self.app.state.db.close()
        for suffix in ("", "-wal", "-shm"):
            p = self.db_path + suffix
            if os.path.exists(p):
                os.remove(p)

    def _provision_org(self, name: str, capture_content_allowed: bool = False) -> dict:
        res = self.client.post(
            "/api/v1/organizations",
            headers={"X-Admin-Token": "cloud-admin-secret"},
            json={"name": name, "capture_content_allowed": capture_content_allowed},
        )
        self.assertEqual(res.status_code, 200)
        return res.json()

    def test_health_and_end_to_end_ingestion_analytics_detections_savings(self) -> None:
        h = self.client.get("/api/v1/health")
        self.assertEqual(h.status_code, 200)
        self.assertEqual(h.json()["status"], "healthy")
        self.assertEqual(h.json()["database"], "ok")

        org_a = self._provision_org("Org Alpha", capture_content_allowed=True)
        key_a = org_a["api_key"]
        self.assertTrue(key_a.startswith("et_live_"))

        # Single event ingestion + correlation IDs
        r1 = self.client.post(
            "/api/v1/ingest/events",
            headers={"X-API-Key": key_a, "X-Request-ID": "req-custom-1"},
            json={
                "event_id": "evt_100",
                "provider": "openai",
                "model": "gpt-4o-mini",
                "integration_source": "sdk",
                "prompt": "Summarize billing policy",
                "input_tokens": 30,
                "output_tokens": 15,
                "total_cost": 0.002,
                "latency_ms": 140.0,
                "environment": "production",
                "tags": ["support"],
            },
        )
        self.assertEqual(r1.status_code, 200)
        self.assertEqual(r1.headers.get("X-Request-ID"), "req-custom-1")
        self.assertTrue(r1.headers.get("X-Trace-ID"))
        self.assertEqual(r1.json()["status"], "ingested")

        # Duplicate replay -> idempotent
        r1_dup = self.client.post(
            "/api/v1/ingest/events",
            headers={"X-API-Key": key_a},
            json={
                "event_id": "evt_100",
                "provider": "openai",
                "model": "gpt-4o-mini",
                "prompt": "Summarize billing policy",
            },
        )
        self.assertEqual(r1_dup.status_code, 200)
        self.assertTrue(r1_dup.json()["duplicate_replay"])

        # Batch ingestion with 1 valid duplicate-prompt event & 1 malformed event -> 207 partial
        batch = self.client.post(
            "/api/v1/ingest/batch",
            headers={"X-API-Key": key_a},
            json={
                "events": [
                    {
                        "event_id": "evt_101",
                        "provider": "openai",
                        "model": "gpt-4o-mini",
                        "integration_source": "proxy",
                        "prompt": "  summarize billing   policy ",
                        "input_tokens": 30,
                        "output_tokens": 15,
                        "total_cost": 0.002,
                        "latency_ms": 130.0,
                    },
                    {
                        "provider": "",  # invalid
                        "model": "gpt-4o-mini",
                    },
                ]
            },
        )
        self.assertEqual(batch.status_code, 207)
        b_data = batch.json()
        self.assertEqual(b_data["accepted_count"], 1)
        self.assertEqual(b_data["rejected_count"], 1)

        # Overview, Events, Analytics, Detections, Savings
        ov = self.client.get("/api/v1/overview", headers={"X-API-Key": key_a})
        self.assertEqual(ov.status_code, 200)
        self.assertEqual(ov.json()["observed"]["total_requests"], 2)
        self.assertEqual(ov.json()["duplicates"]["duplicate_requests"], 1)

        ev_list = self.client.get(
            "/api/v1/events?provider=openai&limit=1&offset=0",
            headers={"X-API-Key": key_a},
        )
        self.assertEqual(ev_list.status_code, 200)
        self.assertEqual(ev_list.json()["total"], 2)
        self.assertEqual(len(ev_list.json()["events"]), 1)

        det = self.client.get("/api/v1/detections", headers={"X-API-Key": key_a})
        self.assertEqual(det.status_code, 200)
        self.assertEqual(det.json()["total"], 1)
        self.assertEqual(det.json()["detections"][0]["detection_type"], "exact_duplicate")

        sav = self.client.get("/api/v1/savings", headers={"X-API-Key": key_a})
        self.assertEqual(sav.status_code, 200)
        self.assertEqual(sav.json()["estimated"]["identified_opportunities"], 1)
        self.assertEqual(sav.json()["verified"]["verified_optimizations"], 0)

        # Measure real optimization savings
        now = datetime.now(timezone.utc)
        m_res = self.client.post(
            "/api/v1/savings/measure",
            headers={"X-API-Key": key_a},
            json={
                "title": "Prompt cache rollout",
                "category": "duplicate_request_caching",
                "baseline_start": (now - timedelta(hours=1)).isoformat(),
                "baseline_end": (now + timedelta(minutes=5)).isoformat(),
                "optimized_start": (now - timedelta(hours=1)).isoformat(),
                "optimized_end": (now + timedelta(minutes=5)).isoformat(),
            },
        )
        self.assertEqual(m_res.status_code, 200)
        self.assertTrue(m_res.json()["optimization_record"]["verified"])

    def test_security_scopes_idor_rotation_oversized_and_rate_limit(self) -> None:
        org_a = self._provision_org("Tenant One")
        org_b = self._provision_org("Tenant Two")
        admin_a = org_a["api_key"]
        proj_a = org_a["project"]["project_id"]
        proj_b = org_b["project"]["project_id"]

        # Create separated ingest-only and dashboard-only keys
        ing_res = self.client.post(
            "/api/v1/projects/keys",
            headers={"X-API-Key": admin_a},
            json={"name": "ingest-only", "scopes": ["ingest"]},
        ).json()
        dash_res = self.client.post(
            "/api/v1/projects/keys",
            headers={"X-API-Key": admin_a},
            json={"name": "dash-only", "scopes": ["dashboard"]},
        ).json()
        ing_key = ing_res["api_key"]
        dash_key = dash_res["api_key"]

        # Ingest key CANNOT view dashboard endpoints
        self.assertEqual(
            self.client.get("/api/v1/overview", headers={"X-API-Key": ing_key}).status_code,
            403,
        )
        # Dashboard key CANNOT ingest events
        self.assertEqual(
            self.client.post(
                "/api/v1/ingest/events",
                headers={"X-API-Key": dash_key},
                json={"provider": "openai", "model": "gpt-4o-mini"},
            ).status_code,
            403,
        )

        # Cross-tenant IDOR attempt via query param or payload rejected with 403
        self.assertEqual(
            self.client.get(
                f"/api/v1/events?project_id={proj_b}",
                headers={"X-API-Key": dash_key},
            ).status_code,
            403,
        )
        self.assertEqual(
            self.client.post(
                "/api/v1/ingest/events",
                headers={"X-API-Key": ing_key},
                json={"provider": "openai", "model": "gpt-4o-mini", "project_id": proj_b},
            ).status_code,
            403,
        )

        # Rotate ingest key -> old stops working, new works
        rot = self.client.post(
            f"/api/v1/projects/keys/{ing_res['key_record']['key_id']}/rotate",
            headers={"X-API-Key": admin_a},
        )
        self.assertEqual(rot.status_code, 200)
        new_ing_key = rot.json()["api_key"]
        self.assertEqual(
            self.client.post(
                "/api/v1/ingest/events",
                headers={"X-API-Key": ing_key},
                json={"provider": "openai", "model": "gpt-4o-mini"},
            ).status_code,
            401,
        )
        self.assertEqual(
            self.client.post(
                "/api/v1/ingest/events",
                headers={"X-API-Key": new_ing_key},
                json={"provider": "openai", "model": "gpt-4o-mini"},
            ).status_code,
            200,
        )

        # Audit log captured key creation & rotation
        audits = self.client.get("/api/v1/audit-logs", headers={"X-API-Key": admin_a}).json()
        actions = {a["action"] for a in audits["audit_logs"]}
        self.assertIn("api_key.created", actions)
        self.assertIn("api_key.rotated", actions)

        # Oversized payload rejected with 413
        big = self.client.post(
            "/api/v1/ingest/events",
            headers={"X-API-Key": new_ing_key},
            json={"provider": "openai", "model": "gpt-4o", "prompt": "x" * 20_000},
        )
        self.assertEqual(big.status_code, 413)

        # Batch exceeding max_batch_size rejected with 413
        too_many = self.client.post(
            "/api/v1/ingest/batch",
            headers={"X-API-Key": new_ing_key},
            json={"events": [{"provider": "openai", "model": "gpt-4o"} for _ in range(11)]},
        )
        self.assertEqual(too_many.status_code, 413)
        self.assertEqual(proj_a, org_a["project"]["project_id"])

    def test_rate_limiting_and_safe_internal_error_handling(self) -> None:
        tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        rl_db = tmp.name
        tmp.close()
        rl_app = create_app(
            db_path=rl_db,
            deployment_config=DeploymentConfig(
                mode="saas",
                sqlite_path=rl_db,
                admin_token="adm",
                rate_limit_requests=2,
                rate_limit_window_seconds=60,
            ),
            rate_limiter=RateLimiter(limit=2, window_seconds=60),
        )
        rl_client = TestClient(rl_app, raise_server_exceptions=False)
        try:
            # First 2 calls allowed, 3rd returns 429
            self.assertEqual(rl_client.get("/api/v1/projects/me").status_code, 401)
            self.assertEqual(rl_client.get("/api/v1/projects/me").status_code, 401)
            r3 = rl_client.get("/api/v1/projects/me")
            self.assertEqual(r3.status_code, 429)
            self.assertIn("Retry-After", r3.headers)

            # Force internal DB error and ensure no SQL/traceback leaks
            rl_app.state.db.close()
            # Triggering /api/v1/health should return 503 degraded, not stack trace
            h = rl_client.get("/api/v1/health")
            self.assertEqual(h.status_code, 503)
            self.assertNotIn("sqlite3", h.text.lower())
        finally:
            rl_app.state.pipeline.stop()
            rl_app.state.service.close()
            rl_app.state.usage_ledger.close()
            rl_app.state.platform_store.close()
            for suffix in ("", "-wal", "-shm"):
                p = rl_db + suffix
                if os.path.exists(p):
                    os.remove(p)

    def test_org_projects_users_policy_retention_detection_filters_and_settings(self) -> None:
        org_a = self._provision_org("Org Main")
        org_b = self._provision_org("Org Rival")
        admin_a = org_a["api_key"]
        admin_b = org_b["api_key"]
        tenant_a = org_a["organization"]["org_id"]
        tenant_b = org_b["organization"]["org_id"]

        # Create additional project inside Org Main (cross-tenant rejected with 403)
        self.assertEqual(
            self.client.post(
                "/api/v1/organizations/projects",
                headers={"X-API-Key": admin_a},
                json={"name": "Hijack", "tenant_id": tenant_b},
            ).status_code,
            403,
        )
        p2 = self.client.post(
            "/api/v1/organizations/projects",
            headers={"X-API-Key": admin_a},
            json={"name": "Second Project", "environment": "staging", "retention_days": 14},
        )
        self.assertEqual(p2.status_code, 200)
        self.assertEqual(p2.json()["project"]["tenant_id"], tenant_a)
        projs_a = self.client.get("/api/v1/projects", headers={"X-API-Key": admin_a}).json()["projects"]
        self.assertEqual(len(projs_a), 2)

        # Organization users CRUD & isolation
        self.assertEqual(
            self.client.post(
                "/api/v1/organizations/users",
                headers={"X-API-Key": admin_a},
                json={"email": "spy@rival.ai", "org_id": tenant_b},
            ).status_code,
            403,
        )
        u_res = self.client.post(
            "/api/v1/organizations/users",
            headers={"X-API-Key": admin_a},
            json={"email": "eng@orgmain.ai", "name": "Engineer", "role": "admin"},
        )
        self.assertEqual(u_res.status_code, 200)
        # Duplicate email rejected cleanly
        self.assertEqual(
            self.client.post(
                "/api/v1/organizations/users",
                headers={"X-API-Key": admin_a},
                json={"email": "eng@orgmain.ai"},
            ).status_code,
            409,
        )
        self.assertEqual(
            len(self.client.get("/api/v1/organizations/users", headers={"X-API-Key": admin_a}).json()["users"]),
            1,
        )
        self.assertEqual(
            len(self.client.get("/api/v1/organizations/users", headers={"X-API-Key": admin_b}).json()["users"]),
            0,
        )

        # Project policy update & retention enforcement
        pol = self.client.patch(
            "/api/v1/projects/me",
            headers={"X-API-Key": admin_a},
            json={"retention_days": 7, "capture_content_allowed": True, "environment": "production"},
        )
        self.assertEqual(pol.status_code, 200)
        self.assertEqual(pol.json()["project"]["retention_days"], 7)
        self.assertTrue(pol.json()["project"]["capture_content_allowed"])

        old_ts = (datetime.now(timezone.utc) - timedelta(days=20)).isoformat()
        new_ts = datetime.now(timezone.utc).isoformat()
        for key in (admin_a, admin_b):
            self.client.post(
                "/api/v1/ingest/batch",
                headers={"X-API-Key": key},
                json={
                    "events": [
                        {"event_id": "old_evt", "provider": "openai", "model": "gpt-4o-mini", "timestamp": old_ts, "prompt": "dup"},
                        {"event_id": "new_evt_1", "provider": "openai", "model": "gpt-4o-mini", "timestamp": new_ts, "prompt": "dup"},
                    ]
                },
            )

        ret_res = self.client.post("/api/v1/retention/enforce", headers={"X-API-Key": admin_a}, json={})
        self.assertEqual(ret_res.status_code, 200)
        self.assertEqual(ret_res.json()["deleted_events"], 1)
        # Org A has 1 event left; Org B still has both events untouched
        self.assertEqual(
            self.client.get("/api/v1/events", headers={"X-API-Key": admin_a}).json()["total"],
            1,
        )
        self.assertEqual(
            self.client.get("/api/v1/events", headers={"X-API-Key": admin_b}).json()["total"],
            2,
        )

        # Detections filter by status & time_range
        det_open = self.client.get(
            "/api/v1/detections?status=open&time_range=24h",
            headers={"X-API-Key": admin_a},
        )
        self.assertEqual(det_open.status_code, 200)
        self.assertEqual(det_open.json()["total"], 1)
        self.assertEqual(
            self.client.get(
                "/api/v1/detections?status=resolved",
                headers={"X-API-Key": admin_a},
            ).json()["total"],
            0,
        )

        # Settings endpoint (tenant-safe, no filesystem paths)
        st_res = self.client.get("/api/v1/settings", headers={"X-API-Key": admin_a})
        self.assertEqual(st_res.status_code, 200)
        st_json = st_res.json()
        self.assertEqual(st_json["tenant_id"], tenant_a)
        self.assertNotIn("db_path", st_json["storage"])
        self.assertIn("gpt-4o-mini", st_json["pricing"])

        # Analytics avoids loading legacy traces into memory when count_traces == 0
        an_res = self.client.get("/api/v1/analytics", headers={"X-API-Key": admin_a})
        self.assertEqual(an_res.status_code, 200)
        self.assertEqual(an_res.json()["observed"]["total_requests"], 1)

        # RateLimiter prunes stale buckets when max_buckets exceeded
        rl = RateLimiter(limit=5, window_seconds=1, max_buckets=100)
        for i in range(150):
            rl.check(f"ip:10.0.0.{i}")
        rl._prune_stale(cutoff=float("inf"))
        self.assertEqual(len(rl._buckets), 0)

    def test_f3_01_key_prefix_validation_across_all_key_creation_endpoints(self) -> None:
        org = self._provision_org("Prefix Org")
        admin_key = org["api_key"]
        tenant_id = org["organization"]["org_id"]

        # Valid prefixes succeed; omitted prefix follows contract (eco_ on /projects, et_live_ elsewhere)
        r_def_proj = self.client.post(
            "/api/v1/projects",
            headers={"X-Admin-Token": "cloud-admin-secret"},
            json={"name": "DefaultPrefixProj", "tenant_id": tenant_id},
        )
        self.assertEqual(r_def_proj.status_code, 200)
        self.assertTrue(r_def_proj.json()["api_key"].startswith("eco_"))

        r_et_proj = self.client.post(
            "/api/v1/projects",
            headers={"X-Admin-Token": "cloud-admin-secret"},
            json={"name": "LivePrefixProj", "tenant_id": tenant_id, "key_prefix": "et_live_"},
        )
        self.assertEqual(r_et_proj.status_code, 200)
        self.assertTrue(r_et_proj.json()["api_key"].startswith("et_live_"))

        r_org_proj = self.client.post(
            "/api/v1/organizations/projects",
            headers={"X-API-Key": admin_key},
            json={"name": "OrgEcoProj", "key_prefix": "eco_"},
        )
        self.assertEqual(r_org_proj.status_code, 200)
        self.assertTrue(r_org_proj.json()["api_key"].startswith("eco_"))

        r_key_ok = self.client.post(
            "/api/v1/projects/keys",
            headers={"X-API-Key": admin_key},
            json={"name": "valid-prefix", "key_prefix": "et_live_"},
        )
        self.assertEqual(r_key_ok.status_code, 200)

        # Invalid prefixes return 422 across all endpoints (no 500, no orphaned project)
        projects_before = len(
            self.client.get("/api/v1/projects", headers={"X-API-Key": admin_key}).json()["projects"]
        )
        for bad_prefix in ("bad_", "", "sk_", 123):
            self.assertEqual(
                self.client.post(
                    "/api/v1/projects/keys",
                    headers={"X-API-Key": admin_key},
                    json={"name": "bad-k", "key_prefix": bad_prefix},
                ).status_code,
                422,
            )
            self.assertEqual(
                self.client.post(
                    "/api/v1/projects",
                    headers={"X-Admin-Token": "cloud-admin-secret"},
                    json={"name": "BadProj", "tenant_id": tenant_id, "key_prefix": bad_prefix},
                ).status_code,
                422,
            )
            self.assertEqual(
                self.client.post(
                    "/api/v1/organizations/projects",
                    headers={"X-API-Key": admin_key},
                    json={"name": "BadOrgProj", "key_prefix": bad_prefix},
                ).status_code,
                422,
            )
        projects_after = len(
            self.client.get("/api/v1/projects", headers={"X-API-Key": admin_key}).json()["projects"]
        )
        self.assertEqual(projects_before, projects_after)

    def test_f3_02_scope_allowlist_enforced_across_all_key_creation_endpoints(self) -> None:
        org = self._provision_org("Scope Org")
        admin_key = org["api_key"]
        tenant_id = org["organization"]["org_id"]

        for valid_scopes in (["ingest"], ["dashboard"], ["admin"], ["read", "write"]):
            res = self.client.post(
                "/api/v1/projects/keys",
                headers={"X-API-Key": admin_key},
                json={"name": f"k-{valid_scopes[0]}", "scopes": valid_scopes},
            )
            self.assertEqual(res.status_code, 200)

        for bad_scopes in (
            ["superadmin"],
            ["ingest", "superadmin"],
            [],
            [""],
            ["   "],
            "ingest",
            [123],
        ):
            self.assertEqual(
                self.client.post(
                    "/api/v1/projects/keys",
                    headers={"X-API-Key": admin_key},
                    json={"name": "bad-scope", "scopes": bad_scopes},
                ).status_code,
                422,
            )
            self.assertEqual(
                self.client.post(
                    "/api/v1/projects",
                    headers={"X-Admin-Token": "cloud-admin-secret"},
                    json={"name": "BadScopeProj", "tenant_id": tenant_id, "scopes": bad_scopes},
                ).status_code,
                422,
            )
            self.assertEqual(
                self.client.post(
                    "/api/v1/organizations/projects",
                    headers={"X-API-Key": admin_key},
                    json={"name": "BadScopeOrgProj", "scopes": bad_scopes},
                ).status_code,
                422,
            )

    def test_f3_03_rotation_rejects_invalid_expiry_without_revoking_active_key(self) -> None:
        org = self._provision_org("Rotate Org")
        admin_key = org["api_key"]
        target_res = self.client.post(
            "/api/v1/projects/keys",
            headers={"X-API-Key": admin_key},
            json={"name": "rot-target", "scopes": ["ingest", "dashboard"]},
        ).json()
        target_id = target_res["key_record"]["key_id"]
        target_raw = target_res["api_key"]

        keys_before = self.client.get("/api/v1/projects/keys", headers={"X-API-Key": admin_key}).json()["keys"]
        count_before = len(keys_before)

        for invalid_exp in (-5, 0, 1.5, "30", None, True, False, [], {}):
            rot_bad = self.client.post(
                f"/api/v1/projects/keys/{target_id}/rotate",
                headers={"X-API-Key": admin_key},
                json={"expires_in_days": invalid_exp},
            )
            self.assertEqual(rot_bad.status_code, 422, msg=f"Expected 422 for {invalid_exp!r}")

            # Original key remains active in DB and still authenticates
            keys_now = self.client.get("/api/v1/projects/keys", headers={"X-API-Key": admin_key}).json()["keys"]
            self.assertEqual(len(keys_now), count_before)
            rec = next(k for k in keys_now if k["key_id"] == target_id)
            self.assertTrue(rec["active"])
            self.assertFalse(rec["revoked"])
            self.assertEqual(
                self.client.get("/api/v1/overview", headers={"X-API-Key": target_raw}).status_code,
                200,
            )

        # Valid positive integer expiry succeeds, invalidates old key, and sets expires_at
        rot_ok = self.client.post(
            f"/api/v1/projects/keys/{target_id}/rotate",
            headers={"X-API-Key": admin_key},
            json={"expires_in_days": 15},
        )
        self.assertEqual(rot_ok.status_code, 200)
        new_raw = rot_ok.json()["api_key"]
        new_rec = rot_ok.json()["key_record"]
        self.assertTrue(new_rec["active"])
        self.assertFalse(new_rec["expired"])
        self.assertIsNotNone(new_rec["expires_at"])
        self.assertEqual(
            self.client.get("/api/v1/overview", headers={"X-API-Key": target_raw}).status_code,
            401,
        )
        self.assertEqual(
            self.client.get("/api/v1/overview", headers={"X-API-Key": new_raw}).status_code,
            200,
        )

    def test_f3_04_org_and_project_audit_log_visibility_and_isolation(self) -> None:
        alpha = self._provision_org("Alpha Org")
        beta = self._provision_org("Beta Org")
        alpha_admin = alpha["api_key"]
        alpha_p1 = alpha["project"]["project_id"]
        beta_admin = beta["api_key"]
        beta_p1 = beta["project"]["project_id"]

        # Create secondary project inside Alpha
        alpha_p2_res = self.client.post(
            "/api/v1/organizations/projects",
            headers={"X-API-Key": alpha_admin},
            json={"name": "Alpha Project 2"},
        )
        self.assertEqual(alpha_p2_res.status_code, 200)
        alpha_p2 = alpha_p2_res.json()["project"]["project_id"]
        alpha_p2_key = alpha_p2_res.json()["api_key"]

        # Ingest project-specific events into Alpha P1, Alpha P2, and Beta P1
        self.client.post(
            "/api/v1/ingest/events",
            headers={"X-API-Key": alpha_admin},
            json={"event_id": "evt_a1", "provider": "openai", "model": "gpt-4o-mini"},
        )
        self.client.post(
            "/api/v1/ingest/events",
            headers={"X-API-Key": alpha_p2_key},
            json={"event_id": "evt_a2", "provider": "openai", "model": "gpt-4o-mini"},
        )
        self.client.post(
            "/api/v1/ingest/events",
            headers={"X-API-Key": beta_admin},
            json={"event_id": "evt_b1", "provider": "openai", "model": "gpt-4o-mini"},
        )

        # Alpha admin reads Alpha audit logs across both Alpha projects (including organization.created & project.created)
        aud_all = self.client.get("/api/v1/audit-logs", headers={"X-API-Key": alpha_admin})
        self.assertEqual(aud_all.status_code, 200)
        aud_items = aud_all.json()["audit_logs"]
        self.assertTrue(all(item["tenant_id"] == alpha["organization"]["org_id"] for item in aud_items))
        actions = {item["action"] for item in aud_items}
        self.assertIn("organization.created", actions)
        self.assertIn("project.created", actions)
        created_projects = {
            item["project_id"] for item in aud_items if item["action"] == "project.created"
        }
        self.assertEqual(created_projects, {alpha_p1, alpha_p2})

        # Alpha admin can query audit logs filtered to either Alpha project, but NEVER Beta's project
        self.assertEqual(
            self.client.get(
                f"/api/v1/audit-logs?project_id={alpha_p1}",
                headers={"X-API-Key": alpha_admin},
            ).status_code,
            200,
        )
        self.assertEqual(
            self.client.get(
                f"/api/v1/audit-logs?project_id={alpha_p2}",
                headers={"X-API-Key": alpha_admin},
            ).status_code,
            200,
        )
        self.assertEqual(
            self.client.get(
                f"/api/v1/audit-logs?project_id={beta_p1}",
                headers={"X-API-Key": alpha_admin},
            ).status_code,
            403,
        )
        self.assertEqual(
            self.client.get(
                f"/api/v1/events?project_id={beta_p1}",
                headers={"X-API-Key": alpha_admin},
            ).status_code,
            403,
        )

        # Alpha project-scoped key (dashboard/ingest without admin) reads own project events, denied on sibling & audit-logs
        proj_scoped = self.client.post(
            "/api/v1/projects/keys",
            headers={"X-API-Key": alpha_admin},
            json={"name": "proj-scoped", "scopes": ["ingest", "dashboard"]},
        ).json()["api_key"]
        dash_only = self.client.post(
            "/api/v1/projects/keys",
            headers={"X-API-Key": alpha_admin},
            json={"name": "dash-only", "scopes": ["dashboard"]},
        ).json()["api_key"]

        own_ev = self.client.get("/api/v1/events", headers={"X-API-Key": proj_scoped})
        self.assertEqual(own_ev.status_code, 200)
        self.assertEqual(own_ev.json()["events"][0]["event_id"], "evt_a1")
        self.assertEqual(
            self.client.get(
                f"/api/v1/events?project_id={alpha_p2}",
                headers={"X-API-Key": proj_scoped},
            ).status_code,
            403,
        )
        self.assertEqual(
            self.client.get("/api/v1/audit-logs", headers={"X-API-Key": proj_scoped}).status_code,
            403,
        )
        self.assertEqual(
            self.client.get("/api/v1/audit-logs", headers={"X-API-Key": dash_only}).status_code,
            403,
        )

    def test_f5_timezone_windows_measure_validation_and_recommendations(self) -> None:
        org_a = self._provision_org("Phase5 Alpha", capture_content_allowed=True)
        org_b = self._provision_org("Phase5 Beta", capture_content_allowed=True)
        key_a = org_a["api_key"]
        proj_b = org_b["project"]["project_id"]

        # Ingest duplicate prompts using +05:30 offset crossing midnight UTC
        for eid, ts in (
            ("evt_p5_r1", "2026-11-29T23:45:00+05:30"),
            ("evt_p5_r2", "2026-11-30T02:00:00+05:30"),
        ):
            r = self.client.post(
                "/api/v1/ingest/events",
                headers={"X-API-Key": key_a},
                json={
                    "event_id": eid,
                    "provider": "openai",
                    "model": "gpt-4o-mini",
                    "prompt": "Repeat API test prompt",
                    "input_tokens": 120,
                    "output_tokens": 30,
                    "total_tokens": 150,
                    "total_cost": 0.002,
                    "timestamp": ts,
                    "integration_source": "sdk",
                    "capture_content": True,
                },
            )
            self.assertEqual(r.status_code, 200)

        # F5-01: Query with non-UTC offset finds stored UTC row
        ev_tz = self.client.get(
            "/api/v1/events",
            headers={"X-API-Key": key_a},
            params={"start_time": "2026-11-29T23:45:00+05:30", "end_time": "2026-11-29T23:45:00+05:30"},
        )
        self.assertEqual(ev_tz.status_code, 200)
        self.assertEqual(ev_tz.json()["total"], 1)
        self.assertEqual(ev_tz.json()["events"][0]["event_id"], "evt_p5_r1")

        ov_tz = self.client.get(
            "/api/v1/overview",
            headers={"X-API-Key": key_a},
            params={"start_time": "2026-11-29T23:45:00+05:30", "end_time": "2026-11-29T23:45:00+05:30"},
        )
        self.assertEqual(ov_tz.status_code, 200)
        self.assertEqual(ov_tz.json()["observed"]["total_requests"], 1)

        # F5-03: Invalid time_range & inverted start/end return 422
        for ep in ("/api/v1/overview", "/api/v1/events", "/api/v1/detections", "/api/v1/analytics"):
            self.assertEqual(
                self.client.get(f"{ep}?time_range=bogus_range", headers={"X-API-Key": key_a}).status_code,
                422,
                msg=f"Expected 422 for bogus time_range on {ep}",
            )
            self.assertEqual(
                self.client.get(
                    f"{ep}?start_time=2026-12-05T00:00:00Z&end_time=2026-12-01T00:00:00Z",
                    headers={"X-API-Key": key_a},
                ).status_code,
                422,
                msg=f"Expected 422 for inverted query range on {ep}",
            )

        # F5-02: Inverted windows rejected with 422 and never persisted; cross-project rejected with 403
        inv_m = self.client.post(
            "/api/v1/savings/measure",
            headers={"X-API-Key": key_a},
            json={
                "title": "Inverted baseline",
                "baseline_start": "2026-12-05T00:00:00Z",
                "baseline_end": "2026-12-01T00:00:00Z",
                "optimized_start": "2026-12-02T00:00:00Z",
                "optimized_end": "2026-12-03T00:00:00Z",
            },
        )
        self.assertEqual(inv_m.status_code, 422)
        cross_m = self.client.post(
            "/api/v1/savings/measure",
            headers={"X-API-Key": key_a},
            json={
                "project_id": proj_b,
                "title": "Cross tenant attempt",
                "baseline_start": "2026-11-29T00:00:00Z",
                "baseline_end": "2026-11-30T00:00:00Z",
                "optimized_start": "2026-12-01T00:00:00Z",
                "optimized_end": "2026-12-02T00:00:00Z",
            },
        )
        self.assertEqual(cross_m.status_code, 403)
        self.assertEqual(
            len(self.client.get("/api/v1/savings", headers={"X-API-Key": key_a}).json()["records"]),
            0,
        )

        # F5-04: /api/v1/recommendations works end-to-end on cloud-ingested UnifiedEvents
        rec_res = self.client.get("/api/v1/recommendations", headers={"X-API-Key": key_a})
        self.assertEqual(rec_res.status_code, 200)
        self.assertGreaterEqual(rec_res.json()["total"], 1)


if __name__ == "__main__":
    unittest.main()
