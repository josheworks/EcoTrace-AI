"""Phase 10C Regression Tests: Organization Membership, Context Switching & Self-Service Projects."""

from __future__ import annotations

import os
import tempfile
import unittest
from typing import Any

from fastapi.testclient import TestClient

from ecotrace.dashboard.app import create_app
from ecotrace.platform.deployment import DeploymentConfig


class TestPhase10COrgAndProjects(unittest.TestCase):
    """Verify org membership authorization, org switching, and self-service project CRUD/isolation."""

    def _make_app(self) -> tuple[Any, str, TestClient]:
        tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        db_path = tmp.name
        tmp.close()
        cfg = DeploymentConfig(
            mode="saas",
            sqlite_path=db_path,
            admin_token="phase10c-admin-secret",
            require_dashboard_auth=True,
            allow_open_registration=False,
            rate_limit_requests=500,
            auth_rate_limit_requests=100,
        )
        app = create_app(db_path=db_path, deployment_config=cfg)
        client = TestClient(app)
        return app, db_path, client

    def _cleanup_app(self, app: Any, db_path: str) -> None:
        app.state.pipeline.stop()
        app.state.service.close()
        app.state.usage_ledger.close()
        app.state.platform_store.close()
        app.state.db.close()
        for ext in ("", "-wal", "-shm"):
            p = f"{db_path}{ext}"
            if os.path.exists(p):
                try:
                    os.unlink(p)
                except OSError:
                    pass

    def _signup(self, client: TestClient, email: str, org_name: str) -> dict[str, Any]:
        res = client.post(
            "/api/v1/auth/signup",
            json={
                "email": email,
                "password": "Password123",
                "name": email.split("@")[0].title(),
                "organization_name": org_name,
            },
        )
        self.assertEqual(res.status_code, 200, res.text)
        return res.json()

    def test_organization_details_members_switching_and_admin_guard(self) -> None:
        app, db_path, client = self._make_app()
        try:
            u1 = self._signup(client, "owner1@acme.ai", "Acme Primary")
            csrf1 = u1["csrf_token"]
            org1_id = u1["active_organization"]["org_id"]
            user1_id = u1["user"]["user_id"]

            # Ordinary customer session cannot call admin-only /api/v1/organizations provisioning
            self.assertEqual(
                client.post("/api/v1/organizations", json={"name": "Unauthorized Admin Org"}).status_code,
                403,
            )

            # View org details and members
            org_me = client.get("/api/v1/organizations/me")
            self.assertEqual(org_me.status_code, 200)
            self.assertEqual(org_me.json()["organization"]["org_id"], org1_id)
            self.assertEqual(org_me.json()["membership"]["role"], "owner")
            self.assertEqual(len(org_me.json()["members"]), 1)
            self.assertEqual(org_me.json()["members"][0]["email"], "owner1@acme.ai")

            mem_res = client.get("/api/v1/organizations/members")
            self.assertEqual(mem_res.status_code, 200)
            self.assertEqual(len(mem_res.json()["members"]), 1)

            # Create a rival org (no membership for user1) and a secondary org (with membership for user1)
            rival_org = app.state.platform_store.create_organization("Rival Org")
            second_org = app.state.platform_store.create_organization("Acme Secondary")
            app.state.db.execute(
                "INSERT INTO organization_memberships (membership_id, organization_id, user_id, role, created_at) VALUES (?, ?, ?, ?, ?)",
                ("mem_second_u1", second_org.org_id, user1_id, "admin", "2026-01-01T00:00:00+00:00"),
            )

            # Switching to non-member org is rejected with 403
            r_deny = client.post(
                "/api/v1/organizations/switch",
                headers={"X-CSRF-Token": csrf1},
                json={"organization_id": rival_org.org_id},
            )
            self.assertEqual(r_deny.status_code, 403)

            # Switching without CSRF rejected with 403
            self.assertEqual(
                client.post(
                    "/api/v1/organizations/switch",
                    json={"organization_id": second_org.org_id},
                ).status_code,
                403,
            )

            # Switching to member org succeeds and updates active_organization
            r_ok = client.post(
                "/api/v1/organizations/switch",
                headers={"X-CSRF-Token": csrf1},
                json={"organization_id": second_org.org_id},
            )
            self.assertEqual(r_ok.status_code, 200, r_ok.text)
            self.assertEqual(r_ok.json()["active_organization"]["org_id"], second_org.org_id)
            self.assertEqual(r_ok.json()["active_membership"]["role"], "admin")
            self.assertEqual(len(r_ok.json()["memberships"]), 2)
        finally:
            self._cleanup_app(app, db_path)

    def test_self_service_project_crud_slug_uniqueness_isolation_and_roles(self) -> None:
        app, db_path, client = self._make_app()
        try:
            # Sign up Tenant B first, store cookie, then sign up Tenant A
            b_data = self._signup(client, "ownerb@beta.ai", "Beta Corp")
            b_cookie = client.cookies.get("adomo_user_session", "")
            b_csrf = b_data["csrf_token"]
            b_org_id = b_data["active_organization"]["org_id"]

            client.cookies.clear()
            a_data = self._signup(client, "ownera@alpha.ai", "Alpha Corp")
            a_cookie = client.cookies.get("adomo_user_session", "")
            a_csrf = a_data["csrf_token"]
            a_org_id = a_data["active_organization"]["org_id"]

            # 1. Tenant spoofing in body rejected with 403
            r_spoof = client.post(
                "/api/v1/projects",
                headers={"X-CSRF-Token": a_csrf},
                json={"name": "Spoof", "tenant_id": b_org_id},
            )
            self.assertEqual(r_spoof.status_code, 403)

            # 2. Customer creates project without auto-creating API key
            r_p1 = client.post(
                "/api/v1/projects",
                headers={"X-CSRF-Token": a_csrf},
                json={"name": "Alpha App", "slug": "core-app", "environment": "staging", "language": "python"},
            )
            self.assertEqual(r_p1.status_code, 200, r_p1.text)
            p1 = r_p1.json()["project"]
            self.assertNotIn("api_key", r_p1.json())
            self.assertEqual(p1["tenant_id"], a_org_id)
            self.assertEqual(p1["slug"], "core-app")
            self.assertEqual(p1["environment"], "staging")
            self.assertEqual(p1["language"], "python")
            self.assertEqual(app.state.db.fetchall("SELECT * FROM api_keys WHERE project_id = ?", (p1["project_id"],)), [])

            # Onboarding step progressed from create_project -> generate_key
            me_after = client.get("/api/v1/auth/me").json()
            self.assertEqual(me_after["onboarding"]["step"], "generate_key")
            self.assertEqual(me_after["active_project_id"], p1["project_id"])

            # 3. Duplicate explicit slug in same org rejected with 409; same slug in Beta Corp allowed!
            r_dup_slug = client.post(
                "/api/v1/projects",
                headers={"X-CSRF-Token": a_csrf},
                json={"name": "Alpha App 2", "slug": "core-app"},
            )
            self.assertEqual(r_dup_slug.status_code, 409)

            client.cookies.clear()
            client.cookies.set("adomo_user_session", b_cookie)
            r_b_p1 = client.post(
                "/api/v1/projects",
                headers={"X-CSRF-Token": b_csrf},
                json={"name": "Beta App", "slug": "core-app"},
            )
            self.assertEqual(r_b_p1.status_code, 200)
            b_proj_id = r_b_p1.json()["project"]["project_id"]

            # Cross-org project GET/PATCH/DELETE rejected with 404
            client.cookies.clear()
            client.cookies.set("adomo_user_session", a_cookie)
            self.assertEqual(client.get(f"/api/v1/projects/{b_proj_id}").status_code, 404)
            self.assertEqual(
                client.patch(
                    f"/api/v1/projects/{b_proj_id}",
                    headers={"X-CSRF-Token": a_csrf},
                    json={"name": "Hacked"},
                ).status_code,
                404,
            )
            self.assertEqual(
                client.delete(
                    f"/api/v1/projects/{b_proj_id}",
                    headers={"X-CSRF-Token": a_csrf},
                ).status_code,
                404,
            )

            # 4. Update & list own project
            r_list = client.get("/api/v1/projects")
            self.assertEqual(r_list.status_code, 200)
            self.assertEqual(len(r_list.json()["projects"]), 1)

            r_upd = client.patch(
                f"/api/v1/projects/{p1['project_id']}",
                headers={"X-CSRF-Token": a_csrf},
                json={"name": "Alpha App Prod", "environment": "production", "retention_days": 30},
            )
            self.assertEqual(r_upd.status_code, 200)
            self.assertEqual(r_upd.json()["project"]["name"], "Alpha App Prod")
            self.assertEqual(r_upd.json()["project"]["environment"], "production")
            self.assertEqual(r_upd.json()["project"]["retention_days"], 30)

            # 5. Role enforcement: member cannot delete; viewer cannot create or update
            app.state.db.execute(
                "UPDATE organization_memberships SET role = 'member' WHERE user_id = ?",
                (a_data["user"]["user_id"],),
            )
            self.assertEqual(
                client.delete(
                    f"/api/v1/projects/{p1['project_id']}",
                    headers={"X-CSRF-Token": a_csrf},
                ).status_code,
                403,
            )

            app.state.db.execute(
                "UPDATE organization_memberships SET role = 'viewer' WHERE user_id = ?",
                (a_data["user"]["user_id"],),
            )
            self.assertEqual(
                client.post(
                    "/api/v1/projects",
                    headers={"X-CSRF-Token": a_csrf},
                    json={"name": "Viewer Denied"},
                ).status_code,
                403,
            )
            self.assertEqual(
                client.patch(
                    f"/api/v1/projects/{p1['project_id']}",
                    headers={"X-CSRF-Token": a_csrf},
                    json={"name": "Viewer Denied"},
                ).status_code,
                403,
            )

            # Restore owner -> delete succeeds atomically and preserves project.deleted audit log
            app.state.db.execute(
                "UPDATE organization_memberships SET role = 'owner' WHERE user_id = ?",
                (a_data["user"]["user_id"],),
            )
            r_del = client.delete(
                f"/api/v1/projects/{p1['project_id']}?confirm=true",
                headers={"X-CSRF-Token": a_csrf},
            )
            self.assertEqual(r_del.status_code, 200)
            self.assertEqual(client.get("/api/v1/projects").json()["projects"], [])
            auds = app.state.platform_store.list_audit_logs(a_org_id)
            self.assertTrue(any(a.action == "project.deleted" and a.resource_id == p1["project_id"] for a in auds))

            # 6. Admin token provisioning on POST /api/v1/projects remains backward compatible
            client.cookies.clear()
            r_adm = client.post(
                "/api/v1/projects",
                headers={"X-Admin-Token": "phase10c-admin-secret"},
                json={"name": "Admin Provisioned"},
            )
            self.assertEqual(r_adm.status_code, 200)
            self.assertIn("api_key", r_adm.json())
        finally:
            self._cleanup_app(app, db_path)
