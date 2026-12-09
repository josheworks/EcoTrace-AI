"""Regression tests for Multi-Project Mutation Scope authorization and UI wiring."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

from ecotrace.dashboard.app import create_app
from ecotrace.platform.deployment import DeploymentConfig


class TestMultiProjectMutationScope(unittest.TestCase):
    """Verify org-admin same-tenant cross-project mutations and strict isolation."""

    def _make_app(self) -> tuple[tuple[object, str], TestClient]:
        tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        db_path = tmp.name
        tmp.close()
        cfg = DeploymentConfig(
            mode="saas",
            sqlite_path=db_path,
            admin_token="mp-admin-secret",
            rate_limit_requests=500,
        )
        app = create_app(db_path=db_path, deployment_config=cfg)
        client = TestClient(app, raise_server_exceptions=False)
        return (app, db_path), client

    def _cleanup_app(self, handle: tuple[object, str]) -> None:
        app, db_path = handle
        app.state.pipeline.stop()
        app.state.service.close()
        app.state.usage_ledger.close()
        app.state.platform_store.close()
        app.state.db.close()
        for suffix in ("", "-wal", "-shm"):
            p = db_path + suffix
            if os.path.exists(p):
                os.remove(p)

    def _setup_tenants(self, client: TestClient) -> dict[str, str]:
        alpha = client.post(
            "/api/v1/organizations",
            headers={"X-Admin-Token": "mp-admin-secret"},
            json={"name": "Alpha Org", "project_name": "Alpha P1"},
        ).json()
        beta = client.post(
            "/api/v1/organizations",
            headers={"X-Admin-Token": "mp-admin-secret"},
            json={"name": "Beta Org", "project_name": "Beta P1"},
        ).json()

        alpha_admin = alpha["api_key"]
        alpha_p1 = alpha["project"]["project_id"]
        alpha_p1_key_id = alpha["key_record"]["key_id"]

        alpha_p2_res = client.post(
            "/api/v1/organizations/projects",
            headers={"X-API-Key": alpha_admin},
            json={"name": "Alpha P2", "environment": "staging"},
        ).json()
        alpha_p2 = alpha_p2_res["project"]["project_id"]
        alpha_p2_admin = alpha_p2_res["api_key"]
        alpha_p2_key_id = alpha_p2_res["key_record"]["key_id"]

        non_admin_res = client.post(
            "/api/v1/projects/keys",
            headers={"X-API-Key": alpha_admin},
            json={
                "name": "non-admin-writer",
                "scopes": ["ingest", "dashboard", "read", "write"],
            },
        ).json()

        return {
            "alpha_admin": alpha_admin,
            "alpha_p1": alpha_p1,
            "alpha_p1_key_id": alpha_p1_key_id,
            "alpha_p2": alpha_p2,
            "alpha_p2_admin": alpha_p2_admin,
            "alpha_p2_key_id": alpha_p2_key_id,
            "alpha_non_admin": non_admin_res["api_key"],
            "beta_admin": beta["api_key"],
            "beta_p1": beta["project"]["project_id"],
            "beta_p1_key_id": beta["key_record"]["key_id"],
        }

    def test_org_admin_can_mutate_sibling_project_in_same_org(self) -> None:
        handle, client = self._make_app()
        try:
            ctx = self._setup_tenants(client)
            adm = ctx["alpha_admin"]
            p1 = ctx["alpha_p1"]
            p2 = ctx["alpha_p2"]

            # 1. PATCH /api/v1/projects/me (via query param and via body)
            patch_q = client.patch(
                f"/api/v1/projects/me?project_id={p2}",
                headers={"X-API-Key": adm},
                json={
                    "retention_days": 14,
                    "capture_content_allowed": True,
                    "environment": "qa",
                },
            )
            self.assertEqual(patch_q.status_code, 200, patch_q.text)
            self.assertEqual(patch_q.json()["project"]["project_id"], p2)
            self.assertEqual(patch_q.json()["project"]["retention_days"], 14)
            self.assertTrue(patch_q.json()["project"]["capture_content_allowed"])
            self.assertEqual(patch_q.json()["project"]["environment"], "qa")

            # Verify P1 remains unchanged
            p1_me = client.get("/api/v1/projects/me", headers={"X-API-Key": adm}).json()["project"]
            self.assertIsNone(p1_me["retention_days"])
            self.assertFalse(p1_me["capture_content_allowed"])
            self.assertEqual(p1_me["environment"], "production")

            # Body project_id also supported
            patch_b = client.patch(
                "/api/v1/projects/me",
                headers={"X-API-Key": adm},
                json={"project_id": p2, "retention_days": 7},
            )
            self.assertEqual(patch_b.status_code, 200)
            self.assertEqual(patch_b.json()["project"]["project_id"], p2)
            self.assertEqual(patch_b.json()["project"]["retention_days"], 7)

            # 2. POST /api/v1/projects/keys (via query param and via body)
            k_q = client.post(
                f"/api/v1/projects/keys?project_id={p2}",
                headers={"X-API-Key": adm},
                json={"name": "p2-sdk-q", "scopes": ["ingest", "dashboard"]},
            )
            self.assertEqual(k_q.status_code, 200, k_q.text)
            k_q_rec = k_q.json()["key_record"]
            self.assertEqual(k_q_rec["project_id"], p2)

            k_b = client.post(
                "/api/v1/projects/keys",
                headers={"X-API-Key": adm},
                json={"project_id": p2, "name": "p2-sdk-b", "scopes": ["ingest"]},
            )
            self.assertEqual(k_b.status_code, 200, k_b.text)
            k_b_rec = k_b.json()["key_record"]
            self.assertEqual(k_b_rec["project_id"], p2)

            p1_keys = client.get(f"/api/v1/projects/keys?project_id={p1}", headers={"X-API-Key": adm}).json()["keys"]
            p2_keys = client.get(f"/api/v1/projects/keys?project_id={p2}", headers={"X-API-Key": adm}).json()["keys"]
            self.assertNotIn(k_q_rec["key_id"], {k["key_id"] for k in p1_keys})
            self.assertIn(k_q_rec["key_id"], {k["key_id"] for k in p2_keys})
            self.assertIn(k_b_rec["key_id"], {k["key_id"] for k in p2_keys})

            # 3. POST /api/v1/projects/keys/{key_id}/rotate
            # Mismatched project (default P1 or explicit P1) must NOT rotate a P2 key
            self.assertEqual(
                client.post(
                    f"/api/v1/projects/keys/{k_q_rec['key_id']}/rotate",
                    headers={"X-API-Key": adm},
                    json={},
                ).status_code,
                404,
            )
            # Rotating with P2 query param succeeds and issues replacement in P2
            rot_p2 = client.post(
                f"/api/v1/projects/keys/{k_q_rec['key_id']}/rotate?project_id={p2}",
                headers={"X-API-Key": adm},
                json={},
            )
            self.assertEqual(rot_p2.status_code, 200, rot_p2.text)
            self.assertEqual(rot_p2.json()["key_record"]["project_id"], p2)
            # Old P2 key revoked, new P2 key authenticates
            self.assertEqual(
                client.get("/api/v1/overview", headers={"X-API-Key": k_q.json()["api_key"]}).status_code,
                401,
            )
            self.assertEqual(
                client.get("/api/v1/overview", headers={"X-API-Key": rot_p2.json()["api_key"]}).status_code,
                200,
            )

            # Rotating via body project_id also works
            rot_b = client.post(
                f"/api/v1/projects/keys/{k_b_rec['key_id']}/rotate",
                headers={"X-API-Key": adm},
                json={"project_id": p2},
            )
            self.assertEqual(rot_b.status_code, 200, rot_b.text)
            self.assertEqual(rot_b.json()["key_record"]["project_id"], p2)

            # 4. DELETE /api/v1/projects/keys/{key_id}
            # Mismatched project must NOT revoke a P1 key when targeting P2
            self.assertEqual(
                client.delete(
                    f"/api/v1/projects/keys/{ctx['alpha_p1_key_id']}?project_id={p2}",
                    headers={"X-API-Key": adm},
                ).status_code,
                404,
            )
            # Revoking P2 key with P2 scope succeeds
            del_p2 = client.delete(
                f"/api/v1/projects/keys/{rot_p2.json()['key_record']['key_id']}?project_id={p2}",
                headers={"X-API-Key": adm},
            )
            self.assertEqual(del_p2.status_code, 200, del_p2.text)
            self.assertEqual(
                client.get("/api/v1/overview", headers={"X-API-Key": rot_p2.json()["api_key"]}).status_code,
                401,
            )

            # 5. POST /api/v1/savings/measure (query param & body)
            now = datetime.now(timezone.utc)
            old_ts = (now - timedelta(days=30)).isoformat()
            base_s = (now - timedelta(days=10)).isoformat()
            base_e = (now - timedelta(days=5)).isoformat()
            opt_s = (now - timedelta(days=4)).isoformat()
            opt_e = (now - timedelta(days=1)).isoformat()

            # Ingest old & recent events into P1 and P2
            for eid, key_hdr, ts in (
                ("p1_old", adm, old_ts),
                ("p2_old", ctx["alpha_p2_admin"], old_ts),
                ("p2_base", ctx["alpha_p2_admin"], (now - timedelta(days=6)).isoformat()),
                ("p2_opt", ctx["alpha_p2_admin"], (now - timedelta(days=2)).isoformat()),
            ):
                r_ing = client.post(
                    "/api/v1/ingest/events",
                    headers={"X-API-Key": key_hdr},
                    json={
                        "event_id": eid,
                        "provider": "openai",
                        "model": "gpt-4o-mini",
                        "timestamp": ts,
                        "input_tokens": 100,
                        "output_tokens": 20,
                    },
                )
                self.assertEqual(r_ing.status_code, 200, r_ing.text)

            meas_q = client.post(
                f"/api/v1/savings/measure?project_id={p2}",
                headers={"X-API-Key": adm},
                json={
                    "title": "P2 Cache Rollout",
                    "baseline_start": base_s,
                    "baseline_end": base_e,
                    "optimized_start": opt_s,
                    "optimized_end": opt_e,
                },
            )
            self.assertEqual(meas_q.status_code, 200, meas_q.text)
            self.assertEqual(meas_q.json()["optimization_record"]["project_id"], p2)
            self.assertEqual(meas_q.json()["optimization_record"]["status"], "verified")

            meas_b = client.post(
                "/api/v1/savings/measure",
                headers={"X-API-Key": adm},
                json={
                    "project_id": p2,
                    "title": "P2 Cache Rollout Body",
                    "baseline_start": base_s,
                    "baseline_end": base_e,
                    "optimized_start": opt_s,
                    "optimized_end": opt_e,
                },
            )
            self.assertEqual(meas_b.status_code, 200, meas_b.text)
            self.assertEqual(meas_b.json()["optimization_record"]["project_id"], p2)

            p1_sav = client.get(f"/api/v1/savings?project_id={p1}", headers={"X-API-Key": adm}).json()["records"]
            p2_sav = client.get(f"/api/v1/savings?project_id={p2}", headers={"X-API-Key": adm}).json()["records"]
            self.assertEqual(len(p1_sav), 0)
            self.assertEqual(len(p2_sav), 2)

            # 6. POST /api/v1/retention/enforce (uses P2 policy retention_days=7, deletes P2 old only)
            ret_p2 = client.post(
                f"/api/v1/retention/enforce?project_id={p2}",
                headers={"X-API-Key": adm},
                json={},
            )
            self.assertEqual(ret_p2.status_code, 200, ret_p2.text)
            self.assertEqual(ret_p2.json()["project_id"], p2)
            self.assertEqual(ret_p2.json()["retention_days"], 7)
            self.assertEqual(ret_p2.json()["deleted_events"], 1)
            self.assertEqual(ret_p2.json()["status"], "enforced")

            # Verify P1's old event was NOT deleted and P2's old event WAS deleted
            p1_events = client.get(f"/api/v1/events?project_id={p1}", headers={"X-API-Key": adm}).json()["events"]
            p2_events = client.get(f"/api/v1/events?project_id={p2}", headers={"X-API-Key": adm}).json()["events"]
            self.assertEqual([e["event_id"] for e in p1_events], ["p1_old"])
            self.assertNotIn("p2_old", {e["event_id"] for e in p2_events})

            # Verify audit logs were attributed to P2 for all sibling mutations
            aud_p2 = client.get(f"/api/v1/audit-logs?project_id={p2}&limit=50", headers={"X-API-Key": adm}).json()["audit_logs"]
            actions_p2 = {entry["action"] for entry in aud_p2}
            for expected_action in (
                "project.policy_updated",
                "api_key.created",
                "api_key.rotated",
                "api_key.revoked",
                "optimization.measured",
                "retention.enforced",
            ):
                self.assertIn(expected_action, actions_p2)
        finally:
            self._cleanup_app(handle)

    def test_cross_tenant_and_non_admin_mutations_rejected(self) -> None:
        handle, client = self._make_app()
        try:
            ctx = self._setup_tenants(client)
            adm = ctx["alpha_admin"]
            non_adm = ctx["alpha_non_admin"]
            p1 = ctx["alpha_p1"]
            p2 = ctx["alpha_p2"]
            beta_p1 = ctx["beta_p1"]
            beta_key_id = ctx["beta_p1_key_id"]
            p2_key_id = ctx["alpha_p2_key_id"]

            now = datetime.now(timezone.utc)
            measure_body = {
                "title": "Unauthorized Measure",
                "baseline_start": (now - timedelta(days=4)).isoformat(),
                "baseline_end": (now - timedelta(days=3)).isoformat(),
                "optimized_start": (now - timedelta(days=2)).isoformat(),
                "optimized_end": (now - timedelta(days=1)).isoformat(),
            }

            # 1. Non-admin API key cannot mutate sibling project (or any admin mutation)
            for target_proj in (p2, p1, beta_p1):
                self.assertEqual(
                    client.patch(
                        f"/api/v1/projects/me?project_id={target_proj}",
                        headers={"X-API-Key": non_adm},
                        json={"retention_days": 5},
                    ).status_code,
                    403,
                )
                self.assertEqual(
                    client.post(
                        f"/api/v1/projects/keys?project_id={target_proj}",
                        headers={"X-API-Key": non_adm},
                        json={"name": "unauth", "scopes": ["ingest"]},
                    ).status_code,
                    403,
                )
                self.assertEqual(
                    client.post(
                        f"/api/v1/projects/keys/{p2_key_id}/rotate?project_id={target_proj}",
                        headers={"X-API-Key": non_adm},
                        json={},
                    ).status_code,
                    403,
                )
                self.assertEqual(
                    client.delete(
                        f"/api/v1/projects/keys/{p2_key_id}?project_id={target_proj}",
                        headers={"X-API-Key": non_adm},
                    ).status_code,
                    403,
                )
                self.assertEqual(
                    client.post(
                        f"/api/v1/savings/measure?project_id={target_proj}",
                        headers={"X-API-Key": non_adm},
                        json=measure_body,
                    ).status_code,
                    403,
                )
                self.assertEqual(
                    client.post(
                        f"/api/v1/retention/enforce?project_id={target_proj}",
                        headers={"X-API-Key": non_adm},
                        json={"retention_days": 1},
                    ).status_code,
                    403,
                )

            # 2. Alpha org admin CANNOT mutate Beta project (query param OR body)
            for url, method, body in (
                (f"/api/v1/projects/me?project_id={beta_p1}", "PATCH", {"retention_days": 3}),
                ("/api/v1/projects/me", "PATCH", {"project_id": beta_p1, "retention_days": 3}),
                (f"/api/v1/projects/keys?project_id={beta_p1}", "POST", {"name": "x", "scopes": ["ingest"]}),
                ("/api/v1/projects/keys", "POST", {"project_id": beta_p1, "name": "x", "scopes": ["ingest"]}),
                (f"/api/v1/projects/keys/{beta_key_id}/rotate?project_id={beta_p1}", "POST", {}),
                (f"/api/v1/projects/keys/{beta_key_id}/rotate", "POST", {"project_id": beta_p1}),
                (f"/api/v1/projects/keys/{beta_key_id}?project_id={beta_p1}", "DELETE", None),
                (f"/api/v1/savings/measure?project_id={beta_p1}", "POST", measure_body),
                ("/api/v1/savings/measure", "POST", {**measure_body, "project_id": beta_p1}),
                (f"/api/v1/retention/enforce?project_id={beta_p1}", "POST", {"retention_days": 1}),
                ("/api/v1/retention/enforce", "POST", {"project_id": beta_p1, "retention_days": 1}),
            ):
                req_kwargs: dict[str, object] = {"headers": {"X-API-Key": adm}}
                if body is not None:
                    req_kwargs["json"] = body
                res = client.request(method, url, **req_kwargs)
                self.assertEqual(res.status_code, 403, f"Expected 403 for {method} {url} {body}: {res.text}")

            # 3. Conflicting query vs body project_id rejected cleanly
            self.assertEqual(
                client.patch(
                    f"/api/v1/projects/me?project_id={p1}",
                    headers={"X-API-Key": adm},
                    json={"project_id": beta_p1, "retention_days": 5},
                ).status_code,
                403,
            )
            self.assertEqual(
                client.patch(
                    f"/api/v1/projects/me?project_id={p1}",
                    headers={"X-API-Key": adm},
                    json={"project_id": p2, "retention_days": 5},
                ).status_code,
                422,
            )
            self.assertEqual(
                client.post(
                    "/api/v1/projects/keys",
                    headers={"X-API-Key": adm},
                    json={"project_id": 123, "name": "bad", "scopes": ["ingest"]},
                ).status_code,
                422,
            )

            # Verify Beta project state remained completely untouched
            beta_me = client.get("/api/v1/projects/me", headers={"X-API-Key": ctx["beta_admin"]}).json()["project"]
            self.assertIsNone(beta_me["retention_days"])
            beta_keys = client.get("/api/v1/projects/keys", headers={"X-API-Key": ctx["beta_admin"]}).json()["keys"]
            self.assertEqual(len(beta_keys), 1)
            self.assertTrue(beta_keys[0]["active"])
        finally:
            self._cleanup_app(handle)

    def test_single_project_defaults_and_dashboard_ui_wiring(self) -> None:
        handle, client = self._make_app()
        try:
            ctx = self._setup_tenants(client)
            adm = ctx["alpha_admin"]
            p1 = ctx["alpha_p1"]

            # Omitting project_id preserves single-project default behavior on P1
            self.assertEqual(
                client.patch(
                    "/api/v1/projects/me",
                    headers={"X-API-Key": adm},
                    json={"retention_days": 90},
                ).json()["project"]["project_id"],
                p1,
            )
            created = client.post(
                "/api/v1/projects/keys",
                headers={"X-API-Key": adm},
                json={"name": "p1-default-key", "scopes": ["ingest"]},
            )
            self.assertEqual(created.status_code, 200)
            k1_id = created.json()["key_record"]["key_id"]
            self.assertEqual(created.json()["key_record"]["project_id"], p1)

            rotated = client.post(
                f"/api/v1/projects/keys/{k1_id}/rotate",
                headers={"X-API-Key": adm},
                json={},
            )
            self.assertEqual(rotated.status_code, 200)
            k2_id = rotated.json()["key_record"]["key_id"]
            self.assertEqual(rotated.json()["key_record"]["project_id"], p1)

            revoked = client.delete(f"/api/v1/projects/keys/{k2_id}", headers={"X-API-Key": adm})
            self.assertEqual(revoked.status_code, 200)

            ret = client.post("/api/v1/retention/enforce", headers={"X-API-Key": adm}, json={})
            self.assertEqual(ret.status_code, 200)
            self.assertEqual(ret.json()["project_id"], p1)
            self.assertEqual(ret.json()["retention_days"], 90)

            # Dashboard HTML includes appendCloudProjectParam for all 6 mutation calls
            html = client.get("/ecotrace/").text
            for marker in (
                "appendCloudProjectParam('/api/v1/savings/measure')",
                "appendCloudProjectParam('/api/v1/projects/me')",
                "appendCloudProjectParam('/api/v1/retention/enforce')",
                "appendCloudProjectParam('/api/v1/projects/keys')",
                "appendCloudProjectParam(`/api/v1/projects/keys/${encodeURIComponent(keyId)}/rotate`)",
                "appendCloudProjectParam(`/api/v1/projects/keys/${encodeURIComponent(keyId)}`)",
            ):
                self.assertIn(marker, html)

            node_bin = shutil.which("node")
            if node_bin:
                scripts = re.findall(r"<script>(.*?)</script>", html, flags=re.DOTALL)
                self.assertEqual(len(scripts), 1)
                with tempfile.NamedTemporaryFile(suffix=".js", mode="w", delete=False) as js_file:
                    js_file.write(scripts[0])
                    js_path = js_file.name
                try:
                    proc = subprocess.run(
                        [node_bin, "--check", js_path],
                        capture_output=True,
                        text=True,
                        timeout=10,
                    )
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                finally:
                    os.remove(js_path)
        finally:
            self._cleanup_app(handle)


if __name__ == "__main__":
    unittest.main()
