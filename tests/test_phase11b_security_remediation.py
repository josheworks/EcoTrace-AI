"""Phase 11B Security Remediation Regression Tests (C2, H2, H5, H7, M6)."""

from __future__ import annotations

import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from typing import Any
from unittest.mock import patch

from fastapi.testclient import TestClient

from ecotrace.dashboard.app import create_app
from ecotrace.platform.deployment import DeploymentConfig
from ecotrace.platform.proxy import _extract_proxy_auth_and_upstream_auth
from ecotrace.platform.security import DatabaseRateLimiter, RateLimiter
from ecotrace.platform.store import hash_password


class TestPhase11BSecurityRemediation(unittest.TestCase):
    """Verify server-side fixes for C2, H2, H5, H7, and M6."""

    def _make_app(
        self,
        *,
        mode: str = "saas",
        allow_open_registration: bool = True,
        admin_token: str | None = "phase11b-admin-secret",
        rate_limit_requests: int = 500,
        rate_limit_backend: str = "memory",
        auth_rate_limit_requests: int = 100,
        rate_limiter: Any = None,
        trusted_proxies: list[str] | None = None,
        upstream_allowlist: list[str] | None = None,
    ) -> tuple[Any, str, TestClient]:
        tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        db_path = tmp.name
        tmp.close()
        cfg = DeploymentConfig(
            mode=mode,
            sqlite_path=db_path,
            admin_token=admin_token,
            require_dashboard_auth=True,
            allow_open_registration=allow_open_registration,
            rate_limit_requests=rate_limit_requests,
            rate_limit_backend=rate_limit_backend,
            auth_rate_limit_requests=auth_rate_limit_requests,
            trusted_proxies=trusted_proxies or [],
            proxy_allowed_upstreams=upstream_allowlist or [],
        )
        app = create_app(db_path=db_path, deployment_config=cfg, rate_limiter=rate_limiter)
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

    @staticmethod
    def _signup(client: TestClient, email: str, org_name: str, password: str = "StrongPass123") -> dict[str, Any]:
        res = client.post(
            "/api/v1/auth/signup",
            json={
                "email": email,
                "password": password,
                "name": email.split("@")[0],
                "organization_name": org_name,
            },
        )
        assert res.status_code == 200, res.text
        return res.json()

    # --- C2: API key privilege escalation & cross-project mutations ---

    def test_c2_member_cannot_mint_rotate_or_revoke_admin_keys_or_escalate_cross_project(self) -> None:
        app, db_path, client = self._make_app()
        try:
            owner_data = self._signup(client, "owner@c2.ai", "C2 Org")
            owner_csrf = owner_data["csrf_token"]
            org_id = owner_data["active_organization"]["org_id"]

            # Owner creates Project 1 and Project 2, plus an admin-scoped key on Project 1
            p1 = client.post(
                "/api/v1/projects",
                headers={"X-CSRF-Token": owner_csrf},
                json={"name": "Project One"},
            ).json()["project"]["project_id"]
            p2 = client.post(
                "/api/v1/projects",
                headers={"X-CSRF-Token": owner_csrf},
                json={"name": "Project Two"},
            ).json()["project"]["project_id"]

            adm_key_res = client.post(
                f"/api/v1/projects/{p1}/keys",
                headers={"X-CSRF-Token": owner_csrf},
                json={"name": "owner-admin-key", "scopes": ["admin", "ingest", "dashboard"]},
            )
            self.assertEqual(adm_key_res.status_code, 200)
            adm_key_id = adm_key_res.json()["key_record"]["key_id"]

            # Create an organization 'member' and 'admin' user
            store = app.state.platform_store
            with store.transaction() as conn:
                store.create_user(
                    org_id=org_id,
                    email="member@c2.ai",
                    password_hash=hash_password("MemberPass123"),
                    role="member",
                    conn=conn,
                )
                store.create_user(
                    org_id=org_id,
                    email="orgadmin@c2.ai",
                    password_hash=hash_password("AdminPass123"),
                    role="admin",
                    conn=conn,
                )

            # Create rival org Project B for cross-tenant check
            client.cookies.clear()
            rival_data = self._signup(client, "rival@other.ai", "Rival Org")
            rival_proj = client.post(
                "/api/v1/projects",
                headers={"X-CSRF-Token": rival_data["csrf_token"]},
                json={"name": "Rival Project"},
            ).json()["project"]["project_id"]

            # Log in as member
            client.cookies.clear()
            m_login = client.post(
                "/api/v1/auth/login",
                json={"email": "member@c2.ai", "password": "MemberPass123"},
            )
            self.assertEqual(m_login.status_code, 200)
            m_csrf = m_login.json()["csrf_token"]

            # 1. Member MUST NOT be able to mint admin-scoped API keys (via either route)
            for url in (f"/api/v1/projects/{p1}/keys", f"/api/v1/projects/keys?project_id={p1}"):
                for bad_scopes in (["admin"], ["ingest", "admin"]):
                    r_esc = client.post(
                        url,
                        headers={"X-CSRF-Token": m_csrf},
                        json={"name": "escalate", "scopes": bad_scopes},
                    )
                    self.assertEqual(r_esc.status_code, 403, r_esc.text)

            # 2. Member MUST NOT be able to rotate or revoke an existing admin-scoped key
            r_rot_adm = client.post(
                f"/api/v1/projects/{p1}/keys/{adm_key_id}/rotate",
                headers={"X-CSRF-Token": m_csrf},
                json={"revoke_old": True},
            )
            self.assertEqual(r_rot_adm.status_code, 403)
            r_rev_adm = client.delete(
                f"/api/v1/projects/{p1}/keys/{adm_key_id}",
                headers={"X-CSRF-Token": m_csrf},
            )
            self.assertEqual(r_rev_adm.status_code, 403)

            # 3. Policy 3: Member CANNOT mint dashboard-scoped keys, but CAN create ingest-only SDK key on Project 1,
            #    and that key CANNOT mutate Project 2 or org resources
            m_dash_res = client.post(
                f"/api/v1/projects/{p1}/keys",
                headers={"X-CSRF-Token": m_csrf},
                json={"name": "member-dash-denied", "scopes": ["ingest", "dashboard"]},
            )
            self.assertEqual(m_dash_res.status_code, 403, m_dash_res.text)
            m_sdk_res = client.post(
                f"/api/v1/projects/{p1}/keys",
                headers={"X-CSRF-Token": m_csrf},
                json={"name": "member-sdk", "scopes": ["ingest"]},
            )
            self.assertEqual(m_sdk_res.status_code, 200, m_sdk_res.text)
            m_sdk_key = m_sdk_res.json()["api_key"]

            self.assertEqual(
                client.patch(
                    f"/api/v1/projects/{p2}",
                    headers={"X-API-Key": m_sdk_key},
                    json={"name": "Cross Project Hijack"},
                ).status_code,
                403,
            )
            self.assertEqual(
                client.delete(
                    f"/api/v1/projects/{p2}",
                    headers={"X-API-Key": m_sdk_key},
                ).status_code,
                403,
            )
            self.assertEqual(
                client.post(
                    "/api/v1/organizations/projects",
                    headers={"X-API-Key": m_sdk_key},
                    json={"name": "Unauthorized Org Proj"},
                ).status_code,
                403,
            )
            self.assertEqual(
                client.post(
                    "/api/v1/organizations/users",
                    headers={"X-API-Key": m_sdk_key},
                    json={"email": "rogue@c2.ai", "role": "owner"},
                ).status_code,
                403,
            )

            # 4. Member user session cannot delete projects or touch cross-org projects
            self.assertEqual(
                client.delete(
                    f"/api/v1/projects/{p1}",
                    headers={"X-CSRF-Token": m_csrf},
                ).status_code,
                403,
            )
            self.assertEqual(
                client.patch(
                    f"/api/v1/projects/{rival_proj}",
                    headers={"X-CSRF-Token": m_csrf},
                    json={"name": "Cross Org Hijack"},
                ).status_code,
                403,
            )

            # 5. Authorized org 'admin' CAN create, rotate, and revoke admin-scoped keys
            client.cookies.clear()
            a_login = client.post(
                "/api/v1/auth/login",
                json={"email": "orgadmin@c2.ai", "password": "AdminPass123"},
            )
            self.assertEqual(a_login.status_code, 200)
            a_csrf = a_login.json()["csrf_token"]

            a_create = client.post(
                f"/api/v1/projects/{p1}/keys",
                headers={"X-CSRF-Token": a_csrf},
                json={"name": "admin-created", "scopes": ["admin", "ingest"]},
            )
            self.assertEqual(a_create.status_code, 200, a_create.text)
            a_kid = a_create.json()["key_record"]["key_id"]

            a_rot = client.post(
                f"/api/v1/projects/{p1}/keys/{a_kid}/rotate",
                headers={"X-CSRF-Token": a_csrf},
                json={"revoke_old": True},
            )
            self.assertEqual(a_rot.status_code, 200, a_rot.text)
            a_new_kid = a_rot.json()["key_record"]["key_id"]

            a_rev = client.delete(
                f"/api/v1/projects/{p1}/keys/{a_new_kid}",
                headers={"X-CSRF-Token": a_csrf},
            )
            self.assertEqual(a_rev.status_code, 200, a_rev.text)
        finally:
            self._cleanup_app(app, db_path)

    # --- H2: Rate limiter bypass & bucket exhaustion ---

    def test_h2_unauthenticated_credential_rotation_cannot_bypass_rate_limit(self) -> None:
        app, db_path, client = self._make_app(
            rate_limit_requests=3,
            rate_limit_backend="database",
        )
        try:
            with patch("ecotrace.platform.security.time.time", return_value=1_700_000_010.0):
                # Provision a real project/key via admin token (consumes admin:token bucket, not ip bucket)
                org = client.post(
                    "/api/v1/organizations",
                    headers={"X-Admin-Token": "phase11b-admin-secret"},
                    json={"name": "RL Org"},
                ).json()
                valid_key = org["api_key"]

                # Rotating fake API keys, bearer tokens, admin tokens, and session cookies
                # MUST all fall back to the same client IP bucket and trigger 429 on the 4th attempt
                fake_attempts = [
                    {"headers": {"X-API-Key": "et_live_fake_key_attempt_1"}},
                    {"headers": {"X-EcoTrace-Key": "et_live_fake_key_attempt_2"}},
                    {"headers": {"Authorization": "Bearer et_live_fake_key_attempt_3"}},
                    {"headers": {"X-Adomo-Key": "et_live_fake_key_attempt_4"}},
                    {"headers": {"X-Admin-Token": "wrong-admin-token-5"}},
                ]
                statuses = []
                for idx, req_kw in enumerate(fake_attempts):
                    if idx == 4:
                        client.cookies.set("adomo_session", "adomo_sess_forged_cookie_5")
                    r = client.get("/api/v1/projects/me", **req_kw)
                    statuses.append(r.status_code)

                self.assertEqual(statuses[:3], [401, 401, 401])
                self.assertEqual(statuses[3], 429)
                self.assertEqual(statuses[4], 429)

                # Ensure unverified fake keys did NOT pollute rate_limit_buckets with "key:..." rows
                rows = app.state.db.fetchall("SELECT bucket_key FROM rate_limit_buckets")
                bucket_keys = {r["bucket_key"] for r in rows}
                self.assertIn("ip:testclient", bucket_keys)
                self.assertFalse(any(bk.startswith("key:") for bk in bucket_keys))

                # Legitimate validated API key gets its own authenticated bucket and succeeds
                client.cookies.clear()
                r_valid = client.get("/api/v1/projects/me", headers={"X-API-Key": valid_key})
                self.assertEqual(r_valid.status_code, 200)

                rows_after = app.state.db.fetchall("SELECT bucket_key FROM rate_limit_buckets")
                bucket_keys_after = {r["bucket_key"] for r in rows_after}
                key_id = org["key_record"]["key_id"]
                self.assertIn(f"key:{key_id}", bucket_keys_after)
        finally:
            self._cleanup_app(app, db_path)

    def test_h2_in_memory_rate_limiter_caps_active_window_buckets(self) -> None:
        rl = RateLimiter(limit=5, window_seconds=60, max_buckets=100)
        overflow_results = []
        for i in range(250):
            allowed, _rem, _rst = rl.check(f"ip:198.51.100.{i}")
            if i < 100:
                self.assertTrue(allowed)
            else:
                overflow_results.append(allowed)
        self.assertLessEqual(len(rl._buckets), 100)
        self.assertEqual(overflow_results[:5], [True] * 5)
        self.assertTrue(all(not res for res in overflow_results[5:]))

    # --- H5: Dual session cookie conflict & login/CSRF/logout ---

    def test_h5_dual_session_cookies_consistent_resolution_csrf_and_logout(self) -> None:
        app, db_path, client = self._make_app()
        try:
            # Provision legacy API key & create adomo_session cookie
            org = client.post(
                "/api/v1/organizations",
                headers={"X-Admin-Token": "phase11b-admin-secret"},
                json={"name": "Legacy Dash Org"},
            ).json()
            legacy_api_key = org["api_key"]

            dash_sess_res = client.post("/api/v1/auth/session", headers={"X-API-Key": legacy_api_key})
            self.assertEqual(dash_sess_res.status_code, 200)
            dash_csrf = dash_sess_res.json()["csrf_token"]
            dash_cookie = client.cookies.get("adomo_session", "")
            self.assertTrue(dash_cookie)

            # Legacy dashboard compatibility works with adomo_session alone
            self.assertEqual(client.get("/api/v1/auth/session").json()["session_type"], "api_key")
            self.assertEqual(client.get("/api/v1/projects/me").status_code, 200)

            # Sign up customer in same browser (now adomo_user_session AND adomo_session coexist!)
            user_signup = self._signup(client, "dual@example.com", "Dual Cookie Org")
            user_csrf = user_signup["csrf_token"]
            user_cookie = client.cookies.get("adomo_user_session", "")
            self.assertTrue(user_cookie)

            # Explicitly ensure BOTH cookies exist simultaneously (without duplicate cookie names)
            client.cookies.clear()
            client.cookies.set("adomo_session", dash_cookie)
            client.cookies.set("adomo_user_session", user_cookie)

            # /auth/me and /auth/session MUST agree on session_type='user' and the same csrf_token
            me = client.get("/api/v1/auth/me").json()
            sess = client.get("/api/v1/auth/session").json()
            self.assertEqual(sess["session_type"], "user")
            self.assertEqual(sess["csrf_token"], me["csrf_token"])
            self.assertEqual(sess["csrf_token"], user_csrf)

            # State-changing request rejects legacy dash_csrf (403) and accepts user_csrf (200)
            r_wrong_csrf = client.post(
                "/api/v1/projects",
                headers={"X-CSRF-Token": dash_csrf},
                json={"name": "Wrong CSRF"},
            )
            self.assertEqual(r_wrong_csrf.status_code, 403)

            r_ok_proj = client.post(
                "/api/v1/projects",
                headers={"X-CSRF-Token": user_csrf},
                json={"name": "Dual Cookie Proj"},
            )
            self.assertEqual(r_ok_proj.status_code, 200)
            self.assertEqual(
                r_ok_proj.json()["project"]["tenant_id"],
                user_signup["active_organization"]["org_id"],
            )

            # Logout via POST /auth/logout with user_csrf revokes BOTH sessions and clears BOTH cookies
            r_out = client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": user_csrf})
            self.assertEqual(r_out.status_code, 200)
            self.assertTrue(r_out.json()["revoked"])

            # Replaying either old cookie fails
            client.cookies.clear()
            client.cookies.set("adomo_user_session", user_cookie)
            self.assertEqual(client.get("/api/v1/auth/me").status_code, 401)

            client.cookies.clear()
            client.cookies.set("adomo_session", dash_cookie)
            self.assertEqual(client.get("/api/v1/projects/me").status_code, 401)

            # Also verify DELETE /api/v1/auth/session works when both cookies coexist
            client.cookies.clear()
            l_res = client.post(
                "/api/v1/auth/login",
                json={"email": "dual@example.com", "password": "StrongPass123"},
            )
            self.assertEqual(l_res.status_code, 200)
            user_csrf2 = l_res.json()["csrf_token"]
            user_cookie2 = client.cookies.get("adomo_user_session", "")
            d_res2 = client.post("/api/v1/auth/session", headers={"X-API-Key": legacy_api_key})
            self.assertEqual(d_res2.status_code, 200)
            dash_cookie2 = client.cookies.get("adomo_session", "")
            client.cookies.clear()
            client.cookies.set("adomo_user_session", user_cookie2)
            client.cookies.set("adomo_session", dash_cookie2)

            del_res = client.delete("/api/v1/auth/session", headers={"X-CSRF-Token": user_csrf2})
            self.assertEqual(del_res.status_code, 200)
            self.assertFalse(client.get("/api/v1/auth/session").json()["authenticated"])
        finally:
            self._cleanup_app(app, db_path)

    # --- H7: Open registration restriction in self_hosted mode ---

    def test_h7_self_hosted_open_registration_enforcement(self) -> None:
        # 1. self_hosted + allow_open_registration=False -> /auth/signup returns 403, admin provisioning works
        app_closed, db_closed, client_closed = self._make_app(
            mode="self_hosted",
            allow_open_registration=False,
        )
        try:
            r_signup = client_closed.post(
                "/api/v1/auth/signup",
                json={
                    "email": "blocked@selfhosted.local",
                    "password": "StrongPassword123",
                    "organization_name": "Unauthorized Org",
                },
            )
            self.assertEqual(r_signup.status_code, 403)
            self.assertIn("disabled", r_signup.text.lower())

            # Admin provisioning remains functional
            r_adm_org = client_closed.post(
                "/api/v1/organizations",
                headers={"X-Admin-Token": "phase11b-admin-secret"},
                json={"name": "Admin Provisioned Org"},
            )
            self.assertEqual(r_adm_org.status_code, 200)
            r_adm_proj = client_closed.post(
                "/api/v1/projects",
                headers={"X-Admin-Token": "phase11b-admin-secret"},
                json={"name": "Admin Provisioned Proj"},
            )
            self.assertEqual(r_adm_proj.status_code, 200)
        finally:
            self._cleanup_app(app_closed, db_closed)

        # 2. self_hosted + allow_open_registration=True -> /auth/signup allowed
        app_open, db_open, client_open = self._make_app(
            mode="self_hosted",
            allow_open_registration=True,
        )
        try:
            r_open = client_open.post(
                "/api/v1/auth/signup",
                json={
                    "email": "allowed@selfhosted.local",
                    "password": "StrongPassword123",
                    "organization_name": "Allowed Org",
                },
            )
            self.assertEqual(r_open.status_code, 200)
        finally:
            self._cleanup_app(app_open, db_open)

        # 3. Policy 6: saas + allow_open_registration=False -> customer /auth/signup is blocked (403)
        app_saas, db_saas, client_saas = self._make_app(
            mode="saas",
            allow_open_registration=False,
        )
        try:
            r_saas = client_saas.post(
                "/api/v1/auth/signup",
                json={
                    "email": "customer@saas.ai",
                    "password": "StrongPassword123",
                    "organization_name": "SaaS Customer Org",
                },
            )
            self.assertEqual(r_saas.status_code, 403)
            self.assertIn("disabled", r_saas.text.lower())
        finally:
            self._cleanup_app(app_saas, db_saas)

    # --- M6: Audit log authorization & consistent API key extraction ---

    def test_m6_audit_log_role_restriction_and_consistent_key_headers(self) -> None:
        app, db_path, client = self._make_app()
        try:
            owner_data = self._signup(client, "owner@m6.ai", "M6 Org")
            owner_csrf = owner_data["csrf_token"]
            org_id = owner_data["active_organization"]["org_id"]

            proj_id = client.post(
                "/api/v1/projects",
                headers={"X-CSRF-Token": owner_csrf},
                json={"name": "M6 Project"},
            ).json()["project"]["project_id"]

            adm_key = client.post(
                f"/api/v1/projects/{proj_id}/keys",
                headers={"X-CSRF-Token": owner_csrf},
                json={"name": "m6-admin-key", "scopes": ["admin", "ingest", "dashboard"]},
            ).json()["api_key"]

            store = app.state.platform_store
            with store.transaction() as conn:
                for email, role in (
                    ("admin@m6.ai", "admin"),
                    ("member@m6.ai", "member"),
                    ("viewer@m6.ai", "viewer"),
                ):
                    store.create_user(
                        org_id=org_id,
                        email=email,
                        password_hash=hash_password("UserPass123"),
                        role=role,
                        conn=conn,
                    )

            # Owner can read audit logs
            self.assertEqual(client.get("/api/v1/audit-logs").status_code, 200)

            # Admin can read audit logs
            client.cookies.clear()
            self.assertEqual(
                client.post(
                    "/api/v1/auth/login",
                    json={"email": "admin@m6.ai", "password": "UserPass123"},
                ).status_code,
                200,
            )
            self.assertEqual(client.get("/api/v1/audit-logs").status_code, 200)

            # Member and Viewer MUST be denied (403)
            for email in ("member@m6.ai", "viewer@m6.ai"):
                client.cookies.clear()
                self.assertEqual(
                    client.post(
                        "/api/v1/auth/login",
                        json={"email": email, "password": "UserPass123"},
                    ).status_code,
                    200,
                )
                r_deny = client.get("/api/v1/audit-logs")
                self.assertEqual(r_deny.status_code, 403, f"Expected 403 for {email}, got {r_deny.status_code}")

            # Consistent API key header extraction across X-API-Key, X-EcoTrace-Key, X-Adomo-Key, Bearer
            client.cookies.clear()
            for hdr_name, hdr_val in (
                ("X-API-Key", adm_key),
                ("X-EcoTrace-Key", adm_key),
                ("X-Adomo-Key", adm_key),
                ("Authorization", f"Bearer {adm_key}"),
            ):
                self.assertEqual(
                    client.get("/api/v1/audit-logs", headers={hdr_name: hdr_val}).status_code,
                    200,
                )
                self.assertEqual(
                    client.get(f"/api/v1/projects/{proj_id}/keys", headers={hdr_name: hdr_val}).status_code,
                    200,
                )
                self.assertEqual(
                    client.post("/api/v1/sdk/verify", headers={hdr_name: hdr_val}).status_code,
                    200,
                )
                self.assertEqual(
                    client.get("/api/v1/overview", headers={hdr_name: hdr_val}).status_code,
                    200,
                )
        finally:
            self._cleanup_app(app, db_path)

    # --- Read-only rate-limit session verification ---

    def test_verify_user_session_cleanup_invalid_flag_controls_revocation(self) -> None:
        app, db_path, client = self._make_app()
        try:
            store = app.state.platform_store
            # 1. Inactive backing user
            signup1 = self._signup(client, "user1@ro.ai", "RO Org 1")
            tok1 = client.cookies.get("adomo_user_session", "")
            uid1 = signup1["user"]["user_id"]
            sid1 = signup1["session_id"]

            app.state.db.execute("UPDATE users SET is_active = 0 WHERE user_id = ?", (uid1,))

            # cleanup_invalid=False must return None WITHOUT revoking user_sessions row
            self.assertIsNone(store.verify_user_session(tok1, cleanup_invalid=False))
            row_ro = app.state.db.fetchone(
                "SELECT revoked FROM user_sessions WHERE session_id = ?", (sid1,)
            )
            self.assertEqual(int(row_ro["revoked"]), 0)

            # Default verify_user_session() retains automatic revocation
            self.assertIsNone(store.verify_user_session(tok1))
            row_def = app.state.db.fetchone(
                "SELECT revoked FROM user_sessions WHERE session_id = ?", (sid1,)
            )
            self.assertEqual(int(row_def["revoked"]), 1)

            # 2. Missing org membership
            client.cookies.clear()
            signup2 = self._signup(client, "user2@ro.ai", "RO Org 2")
            tok2 = client.cookies.get("adomo_user_session", "")
            uid2 = signup2["user"]["user_id"]
            sid2 = signup2["session_id"]

            app.state.db.execute(
                "DELETE FROM organization_memberships WHERE user_id = ?", (uid2,)
            )

            self.assertIsNone(store.verify_user_session(tok2, cleanup_invalid=False))
            row2_ro = app.state.db.fetchone(
                "SELECT revoked FROM user_sessions WHERE session_id = ?", (sid2,)
            )
            self.assertEqual(int(row2_ro["revoked"]), 0)

            self.assertIsNone(store.verify_user_session(tok2))
            row2_def = app.state.db.fetchone(
                "SELECT revoked FROM user_sessions WHERE session_id = ?", (sid2,)
            )
            self.assertEqual(int(row2_def["revoked"]), 1)
        finally:
            self._cleanup_app(app, db_path)

    def test_verify_dashboard_session_cleanup_invalid_flag_controls_revocation(self) -> None:
        app, db_path, client = self._make_app()
        try:
            store = app.state.platform_store
            org = client.post(
                "/api/v1/organizations",
                headers={"X-Admin-Token": "phase11b-admin-secret"},
                json={"name": "RO Dash Org"},
            ).json()
            proj_id = org["project"]["project_id"]
            key_id = org["key_record"]["key_id"]
            raw_key = org["api_key"]

            sess_res = client.post("/api/v1/auth/session", headers={"X-API-Key": raw_key})
            self.assertEqual(sess_res.status_code, 200)
            dash_tok = client.cookies.get("adomo_session", "")
            dash_sid = sess_res.json()["session_id"]

            # Expire the backing API key directly (simulating key expiry without session revocation)
            past_iso = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
            app.state.db.execute(
                "UPDATE api_keys SET expires_at = ? WHERE key_id = ? AND project_id = ?",
                (past_iso, key_id, proj_id),
            )

            # cleanup_invalid=False returns None WITHOUT modifying dashboard_sessions
            self.assertIsNone(store.verify_dashboard_session(dash_tok, cleanup_invalid=False))
            row_ro = app.state.db.fetchone(
                "SELECT revoked FROM dashboard_sessions WHERE session_id = ?", (dash_sid,)
            )
            self.assertEqual(int(row_ro["revoked"]), 0)

            # Default verify_dashboard_session() retains automatic revocation
            self.assertIsNone(store.verify_dashboard_session(dash_tok))
            row_def = app.state.db.fetchone(
                "SELECT revoked FROM dashboard_sessions WHERE session_id = ?", (dash_sid,)
            )
            self.assertEqual(int(row_def["revoked"]), 1)
        finally:
            self._cleanup_app(app, db_path)

    def test_rate_limit_session_identities_are_read_only_and_preserve_auth_csrf(self) -> None:
        app, db_path, client = self._make_app(
            rate_limit_requests=50,
            rate_limit_backend="database",
        )
        try:
            store = app.state.platform_store

            # 1. Valid user session -> stable usess:<session_id> bucket + normal auth/CSRF intact
            signup = self._signup(client, "ratelimit_user@ro.ai", "RL User Org")
            u_sid = signup["session_id"]
            u_csrf = signup["csrf_token"]
            u_uid = signup["user"]["user_id"]
            u_tok = client.cookies.get("adomo_user_session", "")

            self.assertEqual(client.get("/api/v1/projects").status_code, 200)
            self.assertEqual(
                client.post("/api/v1/projects", json={"name": "No CSRF"}).status_code,
                403,
            )
            self.assertEqual(
                client.post(
                    "/api/v1/projects",
                    headers={"X-CSRF-Token": u_csrf},
                    json={"name": "With CSRF"},
                ).status_code,
                200,
            )

            buckets = {
                r["bucket_key"]
                for r in app.state.db.fetchall("SELECT bucket_key FROM rate_limit_buckets")
            }
            self.assertIn(f"usess:{u_sid}", buckets)

            # 2. Valid dashboard session -> stable sess:<session_id> bucket + normal auth/CSRF intact
            client.cookies.clear()
            org = client.post(
                "/api/v1/organizations",
                headers={"X-Admin-Token": "phase11b-admin-secret"},
                json={"name": "RL Dash Org"},
            ).json()
            d_raw_key = org["api_key"]
            d_key_id = org["key_record"]["key_id"]
            d_sess_res = client.post("/api/v1/auth/session", headers={"X-API-Key": d_raw_key})
            self.assertEqual(d_sess_res.status_code, 200)
            d_sid = d_sess_res.json()["session_id"]
            d_csrf = d_sess_res.json()["csrf_token"]
            d_tok = client.cookies.get("adomo_session", "")

            self.assertEqual(client.get("/api/v1/projects/me").status_code, 200)
            self.assertEqual(
                client.post(
                    "/api/v1/projects/keys",
                    json={"name": "No CSRF Dash"},
                ).status_code,
                403,
            )
            self.assertEqual(
                client.post(
                    "/api/v1/projects/keys",
                    headers={"X-CSRF-Token": d_csrf},
                    json={"name": "With CSRF Dash", "scopes": ["ingest"]},
                ).status_code,
                200,
            )

            buckets2 = {
                r["bucket_key"]
                for r in app.state.db.fetchall("SELECT bucket_key FROM rate_limit_buckets")
            }
            self.assertIn(f"sess:{d_sid}", buckets2)

            # 3. Invalid cookies fall back to ip: without rate-limit-triggered DB revocation writes
            # First test /api/v1/health (unprotected path) or a non-auth-checked call?
            # Verify via a patched endpoint / middleware isolation AND direct middleware check:
            # Invalidate backing user & backing API key, then call /api/v1/auth/me and /api/v1/projects/me
            # Wait: /api/v1/auth/me calls verify_user_session() (cleanup_invalid=True) after middleware!
            # So spy on verify_user_session & verify_dashboard_session to verify middleware passes cleanup_invalid=False
            # AND verify invalid cookies hit ip: bucket without any DB writes inside _verify_rate_limit_identity.
            app.state.db.execute("UPDATE users SET is_active = 0 WHERE user_id = ?", (u_uid,))
            past_iso = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
            app.state.db.execute(
                "UPDATE api_keys SET expires_at = ? WHERE key_id = ?",
                (past_iso, d_key_id),
            )

            # On a route where auth only checks X-API-Key (e.g. /api/v1/sdk/verify) or where cookie is sent,
            # middleware runs _verify_rate_limit_identity BEFORE endpoint auth.
            # Sending invalid user cookie to POST /api/v1/sdk/verify triggers ONLY middleware verification (not endpoint cookie auth).
            app.state.db.execute("DELETE FROM rate_limit_buckets")
            client.cookies.clear()
            client.cookies.set("adomo_user_session", u_tok)
            with patch.object(
                store, "revoke_user_session", wraps=store.revoke_user_session
            ) as spy_rev_user, patch.object(
                store, "revoke_dashboard_session", wraps=store.revoke_dashboard_session
            ) as spy_rev_dash:
                r_sdk_u = client.post("/api/v1/sdk/verify")
                self.assertEqual(r_sdk_u.status_code, 401)
                self.assertEqual(spy_rev_user.call_count, 0)
                self.assertEqual(spy_rev_dash.call_count, 0)

                u_row = app.state.db.fetchone(
                    "SELECT revoked FROM user_sessions WHERE session_id = ?", (u_sid,)
                )
                self.assertEqual(int(u_row["revoked"]), 0)

                client.cookies.clear()
                client.cookies.set("adomo_session", d_tok)
                r_sdk_d = client.post("/api/v1/sdk/verify")
                self.assertEqual(r_sdk_d.status_code, 401)
                self.assertEqual(spy_rev_user.call_count, 0)
                self.assertEqual(spy_rev_dash.call_count, 0)

                d_row = app.state.db.fetchone(
                    "SELECT revoked FROM dashboard_sessions WHERE session_id = ?", (d_sid,)
                )
                self.assertEqual(int(d_row["revoked"]), 0)

            buckets_invalid = {
                r["bucket_key"]
                for r in app.state.db.fetchall("SELECT bucket_key FROM rate_limit_buckets")
            }
            self.assertEqual(buckets_invalid, {"ip:testclient"})

            # Finally, normal API authentication paths STILL automatically revoke the invalid sessions
            client.cookies.clear()
            client.cookies.set("adomo_user_session", u_tok)
            self.assertEqual(client.get("/api/v1/auth/me").status_code, 401)
            self.assertEqual(
                int(
                    app.state.db.fetchone(
                        "SELECT revoked FROM user_sessions WHERE session_id = ?", (u_sid,)
                    )["revoked"]
                ),
                1,
            )

            client.cookies.clear()
            client.cookies.set("adomo_session", d_tok)
            self.assertEqual(client.get("/api/v1/projects/me").status_code, 401)
            self.assertEqual(
                int(
                    app.state.db.fetchone(
                        "SELECT revoked FROM dashboard_sessions WHERE session_id = ?", (d_sid,)
                    )["revoked"]
                ),
                1,
            )
        finally:
            self._cleanup_app(app, db_path)

    def test_logout_and_delete_session_atomicity_and_csrf(self) -> None:
        app, db_path, client = self._make_app()
        try:
            store = app.state.platform_store
            reg = self._signup(client, "logout-owner@example.com", "Logout Org")
            user_id = reg["user"]["user_id"]
            proj_id = client.post(
                "/api/v1/projects",
                headers={"X-CSRF-Token": reg["csrf_token"]},
                json={"name": "Logout Project"},
            ).json()["project"]["project_id"]
            raw_api_key = client.post(
                f"/api/v1/projects/{proj_id}/keys",
                headers={"X-CSRF-Token": reg["csrf_token"]},
                json={"name": "dash-key", "scopes": ["admin", "ingest", "dashboard"]},
            ).json()["api_key"]

            # 1. Dashboard-only logout revokes dashboard session & clears both cookies
            client.cookies.clear()
            d_res = client.post("/api/v1/auth/session", headers={"X-API-Key": raw_api_key})
            self.assertEqual(d_res.status_code, 200)
            d_csrf = d_res.json()["csrf_token"]
            d_tok = client.cookies.get("adomo_session")
            self.assertTrue(d_tok)

            logout_dash = client.post(
                "/api/v1/auth/logout",
                headers={"X-CSRF-Token": d_csrf},
            )
            self.assertEqual(logout_dash.status_code, 200)
            set_cookie_hdrs = "\n".join(logout_dash.headers.get_list("set-cookie"))
            self.assertIn("adomo_user_session=", set_cookie_hdrs)
            self.assertIn("adomo_session=", set_cookie_hdrs)
            self.assertIsNone(store.verify_dashboard_session(d_tok))
            self.assertEqual(client.get("/api/v1/projects/me").status_code, 401)

            # 2. User-only logout revokes user session, logs audit event & clears cookies
            client.cookies.clear()
            login_res = client.post(
                "/api/v1/auth/login",
                json={"email": "logout-owner@example.com", "password": "StrongPass123"},
            )
            self.assertEqual(login_res.status_code, 200)
            u_csrf = login_res.json()["csrf_token"]
            u_tok = client.cookies.get("adomo_user_session")
            self.assertTrue(u_tok)

            logout_user = client.post(
                "/api/v1/auth/logout",
                headers={"X-CSRF-Token": u_csrf},
            )
            self.assertEqual(logout_user.status_code, 200)
            self.assertIsNone(store.verify_user_session(u_tok))
            audit_row = app.state.db.fetchone(
                "SELECT action FROM audit_logs WHERE actor_key_id = ? AND action = 'user.logged_out'",
                (user_id,),
            )
            self.assertIsNotNone(audit_row)

            # 3. Dual-session: invalid CSRF leaves both active (user-first precedence)
            client.cookies.clear()
            d_res2 = client.post("/api/v1/auth/session", headers={"X-API-Key": raw_api_key})
            self.assertEqual(d_res2.status_code, 200)
            d_csrf2 = d_res2.json()["csrf_token"]
            d_tok2 = client.cookies.get("adomo_session")
            u_res2 = client.post(
                "/api/v1/auth/login",
                json={"email": "logout-owner@example.com", "password": "StrongPass123"},
            )
            self.assertEqual(u_res2.status_code, 200)
            u_csrf2 = u_res2.json()["csrf_token"]
            u_tok2 = client.cookies.get("adomo_user_session")

            # Dashboard CSRF rejected because user session takes precedence
            bad_logout = client.post(
                "/api/v1/auth/logout",
                headers={"X-CSRF-Token": d_csrf2},
            )
            self.assertEqual(bad_logout.status_code, 403)
            self.assertIsNotNone(store.verify_user_session(u_tok2))
            self.assertIsNotNone(store.verify_dashboard_session(d_tok2))

            # Arbitrary Bearer / X-API-Key / valid API key cannot bypass CSRF on DELETE /auth/session
            for bypass_hdrs in (
                {"Authorization": "Bearer arbitrary-nonempty-token"},
                {"X-API-Key": "fake-api-key"},
                {"X-Adomo-Key": "fake-adomo-key"},
                {"X-API-Key": raw_api_key},
                {"X-CSRF-Token": d_csrf2, "Authorization": "Bearer arbitrary"},
            ):
                bad_del = client.delete("/api/v1/auth/session", headers=bypass_hdrs)
                self.assertEqual(bad_del.status_code, 403)
                self.assertIsNotNone(store.verify_user_session(u_tok2))
                self.assertIsNotNone(store.verify_dashboard_session(d_tok2))

            # 4. Atomic transaction: failure during logout rolls back both revocations
            with patch.object(
                store, "record_audit_log", side_effect=RuntimeError("simulated failure")
            ):
                with self.assertRaises(RuntimeError):
                    client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": u_csrf2})
            self.assertIsNotNone(store.verify_user_session(u_tok2))
            self.assertIsNotNone(store.verify_dashboard_session(d_tok2))

            # Store-level transaction connection test for revoke_dashboard_session
            with self.assertRaises(RuntimeError):
                with store.transaction() as tx_conn:
                    self.assertTrue(store.revoke_dashboard_session(d_tok2, conn=tx_conn))
                    raise RuntimeError("rollback test")
            self.assertIsNotNone(store.verify_dashboard_session(d_tok2))

            # 5. Dual-session POST /auth/logout revokes BOTH sessions and clears both cookies
            ok_logout = client.post(
                "/api/v1/auth/logout",
                headers={"X-CSRF-Token": u_csrf2},
            )
            self.assertEqual(ok_logout.status_code, 200)
            ok_cookies = "\n".join(ok_logout.headers.get_list("set-cookie"))
            self.assertIn("adomo_user_session=", ok_cookies)
            self.assertIn("adomo_session=", ok_cookies)
            self.assertIsNone(store.verify_user_session(u_tok2))
            self.assertIsNone(store.verify_dashboard_session(d_tok2))

            # 6. Neither valid cookie session -> logout cleans up cookies without CSRF
            client.cookies.set("adomo_user_session", "invalid-user-tok")
            client.cookies.set("adomo_session", "invalid-dash-tok")
            anon_logout = client.post("/api/v1/auth/logout")
            self.assertEqual(anon_logout.status_code, 200)
            self.assertEqual(anon_logout.json(), {"authenticated": False, "revoked": True})

            # 7. Dual-session DELETE /auth/session with valid user CSRF revokes both atomically & clears cookies
            client.cookies.clear()
            d_res3 = client.post("/api/v1/auth/session", headers={"X-API-Key": raw_api_key})
            d_tok3 = client.cookies.get("adomo_session")
            u_res3 = client.post(
                "/api/v1/auth/login",
                json={"email": "logout-owner@example.com", "password": "StrongPass123"},
            )
            u_csrf3 = u_res3.json()["csrf_token"]
            u_tok3 = client.cookies.get("adomo_user_session")

            del_ok = client.delete(
                "/api/v1/auth/session",
                headers={"X-CSRF-Token": u_csrf3},
            )
            self.assertEqual(del_ok.status_code, 200)
            self.assertEqual(del_ok.json(), {"authenticated": False, "revoked": True})
            del_cookies = "\n".join(del_ok.headers.get_list("set-cookie"))
            self.assertIn("adomo_user_session=", del_cookies)
            self.assertIn("adomo_session=", del_cookies)
            self.assertIsNone(store.verify_user_session(u_tok3))
            self.assertIsNone(store.verify_dashboard_session(d_tok3))

            # 8. Dashboard-only DELETE /auth/session compatibility + valid API-key auth intact
            client.cookies.clear()
            d_res4 = client.post("/api/v1/auth/session", headers={"X-API-Key": raw_api_key})
            self.assertEqual(d_res4.status_code, 200)
            d_csrf4 = d_res4.json()["csrf_token"]
            d_tok4 = client.cookies.get("adomo_session")
            self.assertEqual(client.get("/api/v1/projects/me").status_code, 200)

            del_dash = client.delete(
                "/api/v1/auth/session",
                headers={"X-CSRF-Token": d_csrf4},
            )
            self.assertEqual(del_dash.status_code, 200)
            self.assertIsNone(store.verify_dashboard_session(d_tok4))

            # Direct API-key authentication continues to work normally
            api_me = client.get("/api/v1/projects/me", headers={"X-API-Key": raw_api_key})
            self.assertEqual(api_me.status_code, 200)
        finally:
            self._cleanup_app(app, db_path)

    def test_logout_does_not_cleanup_invalid_sessions_before_csrf(self) -> None:
        app, db_path, client = self._make_app()
        try:
            store = app.state.platform_store
            reg = self._signup(client, "active-logout@example.com", "NoPreClean Org")
            u_tok_active = client.cookies.get("adomo_user_session", "")
            u_csrf_active = reg["csrf_token"]
            proj_id = client.post(
                "/api/v1/projects",
                headers={"X-CSRF-Token": u_csrf_active},
                json={"name": "NoPreClean Project"},
            ).json()["project"]["project_id"]

            # Create two API keys: one to deactivate (invalid dashboard session), one kept active
            inv_key_res = client.post(
                f"/api/v1/projects/{proj_id}/keys",
                headers={"X-CSRF-Token": u_csrf_active},
                json={"name": "inv-dash-key", "scopes": ["admin", "ingest", "dashboard"]},
            ).json()
            inv_raw_key = inv_key_res["api_key"]
            inv_key_id = inv_key_res["key_record"]["key_id"]

            act_key_res = client.post(
                f"/api/v1/projects/{proj_id}/keys",
                headers={"X-CSRF-Token": u_csrf_active},
                json={"name": "act-dash-key", "scopes": ["admin", "ingest", "dashboard"]},
            ).json()
            act_raw_key = act_key_res["api_key"]

            client.cookies.clear()
            d_inv_res = client.post("/api/v1/auth/session", headers={"X-API-Key": inv_raw_key})
            self.assertEqual(d_inv_res.status_code, 200)
            d_inv_sid = d_inv_res.json()["session_id"]
            d_inv_tok = client.cookies.get("adomo_session", "")
            # Expire backing API key so verify_dashboard_session(..., cleanup_invalid=True) would revoke it
            past_iso = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
            app.state.db.execute(
                "UPDATE api_keys SET expires_at = ? WHERE key_id = ?",
                (past_iso, inv_key_id),
            )

            # 1. Active user session + invalid dashboard session with missing/wrong CSRF
            client.cookies.clear()
            client.cookies.set("adomo_user_session", u_tok_active)
            client.cookies.set("adomo_session", d_inv_tok)
            with patch.object(
                store, "revoke_user_session", wraps=store.revoke_user_session
            ) as spy_rev_user, patch.object(
                store, "revoke_dashboard_session", wraps=store.revoke_dashboard_session
            ) as spy_rev_dash:
                for method, path in (
                    ("POST", "/api/v1/auth/logout"),
                    ("DELETE", "/api/v1/auth/session"),
                ):
                    res = client.request(
                        method, path, headers={"X-CSRF-Token": "wrong-csrf"}
                    )
                    self.assertEqual(res.status_code, 403)
                self.assertEqual(spy_rev_user.call_count, 0)
                self.assertEqual(spy_rev_dash.call_count, 0)

            d_inv_row = app.state.db.fetchone(
                "SELECT revoked FROM dashboard_sessions WHERE session_id = ?", (d_inv_sid,)
            )
            self.assertEqual(int(d_inv_row["revoked"]), 0)

            # 2. Active dashboard session + invalid user session with missing/wrong CSRF
            client.cookies.clear()
            inactive_reg = self._signup(
                client, "inactive-logout@example.com", "Inactive User Org"
            )
            u_inv_id = inactive_reg["user"]["user_id"]
            u_inv_sid = inactive_reg["session_id"]
            u_inv_tok = client.cookies.get("adomo_user_session", "")
            # Deactivate user so verify_user_session(..., cleanup_invalid=True) would revoke it
            app.state.db.execute(
                "UPDATE users SET is_active = 0 WHERE user_id = ?", (u_inv_id,)
            )

            client.cookies.clear()
            d_act_res = client.post("/api/v1/auth/session", headers={"X-API-Key": act_raw_key})
            self.assertEqual(d_act_res.status_code, 200)
            d_act_tok = client.cookies.get("adomo_session", "")

            client.cookies.clear()
            client.cookies.set("adomo_user_session", u_inv_tok)
            client.cookies.set("adomo_session", d_act_tok)
            with patch.object(
                store, "revoke_user_session", wraps=store.revoke_user_session
            ) as spy_rev_user, patch.object(
                store, "revoke_dashboard_session", wraps=store.revoke_dashboard_session
            ) as spy_rev_dash:
                for method, path in (
                    ("POST", "/api/v1/auth/logout"),
                    ("DELETE", "/api/v1/auth/session"),
                ):
                    res = client.request(
                        method, path, headers={"X-CSRF-Token": "wrong-csrf"}
                    )
                    self.assertEqual(res.status_code, 403)
                self.assertEqual(spy_rev_user.call_count, 0)
                self.assertEqual(spy_rev_dash.call_count, 0)

            u_inv_row = app.state.db.fetchone(
                "SELECT revoked FROM user_sessions WHERE session_id = ?", (u_inv_sid,)
            )
            self.assertEqual(int(u_inv_row["revoked"]), 0)
            self.assertIsNotNone(store.verify_dashboard_session(d_act_tok))

            # Confirm default cleanup_invalid=True would have cleaned up both invalid sessions
            self.assertIsNone(store.verify_dashboard_session(d_inv_tok))
            self.assertIsNone(store.verify_user_session(u_inv_tok))
            self.assertEqual(
                int(
                    app.state.db.fetchone(
                        "SELECT revoked FROM dashboard_sessions WHERE session_id = ?",
                        (d_inv_sid,),
                    )["revoked"]
                ),
                1,
            )
            self.assertEqual(
                int(
                    app.state.db.fetchone(
                        "SELECT revoked FROM user_sessions WHERE session_id = ?",
                        (u_inv_sid,),
                    )["revoked"]
                ),
                1,
            )
        finally:
            self._cleanup_app(app, db_path)

    def test_h2_header_extraction_whitespace_precedence_and_rate_limit_parity(self) -> None:
        app, db_path, client = self._make_app(
            rate_limit_requests=50,
            rate_limit_backend="database",
        )
        try:
            org = client.post(
                "/api/v1/organizations",
                headers={"X-Admin-Token": "phase11b-admin-secret"},
                json={"name": "Header Parity Org"},
            ).json()
            valid_key = org["api_key"]
            key_id = org["key_record"]["key_id"]

            # 1. Whitespace-only X-API-Key MUST NOT block X-EcoTrace-Key or X-Adomo-Key
            for hdr_name in ("X-EcoTrace-Key", "X-Adomo-Key"):
                app.state.db.execute("DELETE FROM rate_limit_buckets")
                res = client.get(
                    "/api/v1/projects/me",
                    headers={"X-API-Key": "   \t  ", hdr_name: f"  {valid_key}  "},
                )
                self.assertEqual(res.status_code, 200)
                buckets = {
                    r["bucket_key"]
                    for r in app.state.db.fetchall("SELECT bucket_key FROM rate_limit_buckets")
                }
                self.assertEqual(buckets, {f"key:{key_id}"})

            # 2. Invalid non-empty primary X-API-Key + valid secondary header MUST fail closed
            # and MUST NOT consume or match the secondary key's rate-limit bucket
            app.state.db.execute("DELETE FROM rate_limit_buckets")
            res_bad_primary = client.get(
                "/api/v1/projects/me",
                headers={"X-API-Key": "et_live_invalid_primary", "X-EcoTrace-Key": valid_key},
            )
            self.assertEqual(res_bad_primary.status_code, 401)
            buckets_bad = {
                r["bucket_key"]
                for r in app.state.db.fetchall("SELECT bucket_key FROM rate_limit_buckets")
            }
            self.assertEqual(buckets_bad, {"ip:testclient"})

            # 3. Proxy header extraction handles whitespace primary + conflicting headers consistently
            self.assertEqual(
                _extract_proxy_auth_and_upstream_auth(
                    {
                        "X-API-Key": "   ",
                        "X-EcoTrace-Key": f" {valid_key} ",
                        "Authorization": "Bearer sk-upstream-1",
                    }
                ),
                (valid_key, "Bearer sk-upstream-1"),
            )
            self.assertEqual(
                _extract_proxy_auth_and_upstream_auth(
                    {
                        "X-API-Key": "\t",
                        "X-Adomo-Key": valid_key,
                        "X-Upstream-Authorization": "Bearer sk-explicit-up",
                    }
                ),
                (valid_key, "Bearer sk-explicit-up"),
            )
            self.assertEqual(
                _extract_proxy_auth_and_upstream_auth(
                    {
                        "X-API-Key": "   ",
                        "Authorization": f"Bearer {valid_key}",
                    }
                ),
                (valid_key, None),
            )
            self.assertEqual(
                _extract_proxy_auth_and_upstream_auth(
                    {
                        "X-API-Key": "   ",
                        "Authorization": "Bearer sk-upstream-only",
                    }
                ),
                (None, "Bearer sk-upstream-only"),
            )
            # Proxy endpoint rejects invalid non-empty primary X-API-Key even if X-EcoTrace-Key is valid
            res_proxy_bad = client.post(
                "/v1/chat/completions",
                headers={
                    "X-API-Key": "et_live_invalid_primary",
                    "X-EcoTrace-Key": valid_key,
                    "X-Upstream-Authorization": "Bearer sk-upstream",
                },
                json={"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "hi"}]},
            )
            self.assertEqual(res_proxy_bad.status_code, 401)
        finally:
            self._cleanup_app(app, db_path)

    def test_h2_in_memory_rate_limiter_capacity_never_resets_active_quota(self) -> None:
        clock = {"now": 1000.0}
        with patch("ecotrace.platform.security.time.monotonic", side_effect=lambda: clock["now"]):
            rl = RateLimiter(limit=3, window_seconds=60, max_buckets=100)
            # Exhaust attacker's quota within the active window
            for _ in range(3):
                allowed, _rem, _rst = rl.check("ip:attacker")
                self.assertTrue(allowed)
            blocked_before, rem_before, _ = rl.check("ip:attacker")
            self.assertFalse(blocked_before)
            self.assertEqual(rem_before, 0)

            # Saturate max_buckets with distinct active identities
            clock["now"] += 1.0
            for i in range(150):
                rl.check(f"ip:flood-{i}")

            self.assertLessEqual(len(rl._buckets), 100)
            # Attacker's active bucket MUST still be tracked and remain blocked in the same window
            clock["now"] += 1.0
            blocked_after, rem_after, _ = rl.check("ip:attacker")
            self.assertFalse(blocked_after)
            self.assertEqual(rem_after, 0)

            # Once the window expires, stale buckets prune cleanly and attacker gets a new window
            clock["now"] += 61.0
            allowed_new_win, rem_new_win, _ = rl.check("ip:attacker")
            self.assertTrue(allowed_new_win)
            self.assertEqual(rem_new_win, 2)

    def test_h2_database_rate_limiter_deterministic_window_rollover(self) -> None:
        app, db_path, _client = self._make_app(rate_limit_backend="database")
        try:
            base_win = 1_700_000_040  # exact multiple of 60
            self.assertEqual(base_win % 60, 0)
            clock = {"now": float(base_win + 59)}  # 1s before exact 60s rollover
            limiter = DatabaseRateLimiter(app.state.db, limit=3, window_seconds=60)
            with patch("ecotrace.platform.security.time.time", side_effect=lambda: clock["now"]):
                # Same window: 3 requests allowed, 4th rejected
                self.assertEqual(limiter.check("key:det_1"), (True, 2, 1))
                self.assertEqual(limiter.check("key:det_1"), (True, 1, 1))
                self.assertEqual(limiter.check("key:det_1"), (True, 0, 1))
                clock["now"] = float(base_win + 59.9)
                self.assertEqual(limiter.check("key:det_1"), (False, 0, 1))

                # Exact window rollover -> fresh window with reset_after=60
                clock["now"] = float(base_win + 60)
                self.assertEqual(limiter.check("key:det_1"), (True, 2, 60))
                self.assertEqual(limiter.check("key:det_1"), (True, 1, 60))
                self.assertEqual(limiter.check("key:det_1"), (True, 0, 60))
                self.assertEqual(limiter.check("key:det_1"), (False, 0, 60))
        finally:
            self._cleanup_app(app, db_path)

    def test_h2_overflow_promotion_inherits_active_timestamps_and_recovers(self) -> None:
        clock = {"now": 100.0}
        with patch("ecotrace.platform.security.time.monotonic", side_effect=lambda: clock["now"]):
            rl = RateLimiter(limit=3, window_seconds=60, max_buckets=100)

            # 1. Normal allocation when overflow is empty fills 100 dedicated buckets
            for i in range(100):
                allowed, rem, _ = rl.check(f"ip:init-{i}")
                self.assertTrue(allowed)
                self.assertEqual(rem, 2)
            self.assertEqual(len(rl._buckets), 100)

            # 2. At t=130.0 (init buckets still active), "ip:overflower" uses _overflow and exhausts quota
            clock["now"] = 130.0
            res_130 = [rl.check("ip:overflower") for _ in range(4)]
            self.assertEqual([r[0] for r in res_130], [True, True, True, False])
            self.assertEqual(len(rl._buckets), 100)

            # 3. At t=161.0, init buckets expire and prune; "ip:overflower" is still inside [130.0, 190.0)
            # Promotion to a dedicated bucket MUST inherit active overflow timestamps and remain blocked
            clock["now"] = 161.0
            blocked_promoted = rl.check("ip:overflower")
            self.assertEqual(blocked_promoted, (False, 0, 29))
            self.assertLessEqual(len(rl._buckets), 100)
            self.assertIn("ip:overflower", rl._buckets)

            # 4. After inherited t=130.0 timestamps expire (t=191.0), "ip:overflower" regains full quota
            # and a new normal identity gets a fresh empty bucket once overflow is empty
            clock["now"] = 191.0
            self.assertEqual(rl.check("ip:overflower"), (True, 2, 60))
            self.assertEqual(rl.check("ip:overflower"), (True, 1, 60))
            self.assertEqual(rl.check("ip:overflower"), (True, 0, 60))
            self.assertEqual(rl.check("ip:overflower"), (False, 0, 60))

            self.assertEqual(rl.check("ip:fresh-after-expiry"), (True, 2, 60))
            self.assertLessEqual(len(rl._buckets), 100)

    def test_audit_f1_f2_saas_ui_contracts_keys_savings_and_latency(self) -> None:
        import json
        import re
        import shutil
        import subprocess
        from pathlib import Path

        app, db_path, client = self._make_app()
        try:
            reg = self._signup(client, "ui-contract@example.com", "UI Contract Org")
            csrf = reg["csrf_token"]
            proj = client.post(
                "/api/v1/projects",
                headers={"X-CSRF-Token": csrf},
                json={"name": "Contract Proj"},
            ).json()["project"]
            pid = proj["project_id"]

            # Create an active key, a revoked key, and an expired key
            k_active = client.post(
                f"/api/v1/projects/{pid}/keys",
                headers={"X-CSRF-Token": csrf},
                json={"name": "active-key", "scopes": ["ingest", "dashboard"]},
            ).json()
            k_revoked = client.post(
                f"/api/v1/projects/{pid}/keys",
                headers={"X-CSRF-Token": csrf},
                json={"name": "revoked-key", "scopes": ["ingest"]},
            ).json()
            self.assertEqual(
                client.delete(
                    f"/api/v1/projects/{pid}/keys/{k_revoked['key_record']['key_id']}",
                    headers={"X-CSRF-Token": csrf},
                ).status_code,
                200,
            )
            k_expired = client.post(
                f"/api/v1/projects/{pid}/keys",
                headers={"X-CSRF-Token": csrf},
                json={"name": "expired-key", "scopes": ["ingest"]},
            ).json()
            past_iso = (datetime.now(timezone.utc) - timedelta(minutes=10)).isoformat()
            app.state.db.execute(
                "UPDATE api_keys SET expires_at = ? WHERE key_id = ?",
                (past_iso, k_expired["key_record"]["key_id"]),
            )

            keys_payload = client.get(f"/api/v1/projects/{pid}/keys").json()
            by_name = {k["name"]: k for k in keys_payload["keys"]}
            self.assertIn("active", by_name["active-key"])
            self.assertNotIn("is_active", by_name["active-key"])
            self.assertTrue(by_name["active-key"]["active"])
            self.assertFalse(by_name["revoked-key"]["active"])
            self.assertTrue(by_name["revoked-key"]["revoked"])
            self.assertFalse(by_name["expired-key"]["active"])
            self.assertTrue(by_name["expired-key"]["expired"])

            # Ingest baseline & optimized events with latencies and measure verified savings
            raw_key = k_active["api_key"]
            base_t0 = datetime(2026, 1, 1, 10, 0, tzinfo=timezone.utc)
            opt_t0 = datetime(2026, 1, 1, 11, 0, tzinfo=timezone.utc)
            for idx in range(5):
                self.assertEqual(
                    client.post(
                        "/api/v1/ingest/events",
                        headers={"X-API-Key": raw_key},
                        json={
                            "event_id": f"ui_base_{idx}",
                            "provider": "openai",
                            "model": "gpt-4o-mini",
                            "timestamp": (base_t0 + timedelta(minutes=idx)).isoformat(),
                            "input_tokens": 1000,
                            "output_tokens": 500,
                            "total_cost": 0.05,
                            "latency_ms": float(100 + idx * 25),
                        },
                    ).status_code,
                    200,
                )
            for idx in range(5):
                self.assertEqual(
                    client.post(
                        "/api/v1/ingest/events",
                        headers={"X-API-Key": raw_key},
                        json={
                            "event_id": f"ui_opt_{idx}",
                            "provider": "openai",
                            "model": "gpt-4o-mini",
                            "timestamp": (opt_t0 + timedelta(minutes=idx)).isoformat(),
                            "input_tokens": 200,
                            "output_tokens": 100,
                            "total_cost": 0.01,
                            "latency_ms": float(50 + idx * 10),
                        },
                    ).status_code,
                    200,
                )

            # Measure savings via API key with admin scope
            k_admin = client.post(
                f"/api/v1/projects/{pid}/keys",
                headers={"X-CSRF-Token": csrf},
                json={"name": "adm-measure", "scopes": ["admin", "ingest", "dashboard"]},
            ).json()["api_key"]
            meas = client.post(
                "/api/v1/savings/measure",
                headers={"X-API-Key": k_admin},
                json={
                    "title": "Prompt compression",
                    "baseline_start": base_t0.isoformat(),
                    "baseline_end": (base_t0 + timedelta(minutes=10)).isoformat(),
                    "optimized_start": opt_t0.isoformat(),
                    "optimized_end": (opt_t0 + timedelta(minutes=10)).isoformat(),
                },
            )
            self.assertEqual(meas.status_code, 200, meas.text)

            sav_payload = client.get(f"/api/v1/savings?project_id={pid}").json()
            an_payload = client.get(f"/api/v1/analytics?project_id={pid}").json()
            ov_payload = client.get(f"/api/v1/overview?project_id={pid}").json()
            ev_payload = client.get(f"/api/v1/events?project_id={pid}&limit=15").json()
            proj_payload = client.get(f"/api/v1/projects/{pid}").json()

            self.assertGreater(sav_payload["verified"]["actual_cost_saved_usd"], 0)
            self.assertEqual(an_payload["latency_distribution"]["sample_count"], 10)
            self.assertNotIn("count", an_payload["latency_distribution"])

            # Verify saas.html uses the exact backend contract fields
            saas_path = Path(__file__).resolve().parents[1] / "ecotrace" / "dashboard" / "static" / "saas.html"
            saas_html = saas_path.read_text(encoding="utf-8")
            self.assertIn("savRes.verified.actual_cost_saved_usd", saas_html)
            self.assertNotIn("total_cost_saved_usd", saas_html)
            self.assertIn("lat.sample_count", saas_html)
            self.assertIn("k.active", saas_html)

            # Execute the real saas.html functions in Node against the live FastAPI responses
            node_bin = shutil.which("node")
            if node_bin:
                m_script = re.search(r"<script>(.*?)</script>", saas_html, flags=re.DOTALL)
                self.assertIsNotNone(m_script)
                assert m_script is not None
                js_src = m_script.group(1)
                harness = (
                    "const elements = {};\n"
                    "function mkEl(tag) {\n"
                    "  return {\n"
                    "    tagName: tag, className: '', style: {}, children: [], textContent: '', value: '',\n"
                    "    classList: { add(){}, remove(){}, toggle(){} },\n"
                    "    appendChild(c){ this.children.push(c); return c; },\n"
                    "    removeChild(c){ this.children = this.children.filter(x => x !== c); },\n"
                    "    get firstChild(){ return this.children[0] || null; },\n"
                    "    addEventListener(){},\n"
                    "  };\n"
                    "}\n"
                    "global.window = { location: { pathname: '/' }, history: { pushState(){}, replaceState(){} }, addEventListener(){} };\n"
                    "global.document = {\n"
                    "  getElementById(id){ return elements[id] || (elements[id] = mkEl('div')); },\n"
                    "  createElement(tag){ return mkEl(tag); },\n"
                    "  querySelectorAll(){ return []; },\n"
                    "  addEventListener(){},\n"
                    "};\n"
                    "const payloads = "
                    + json.dumps(
                        {
                            f"/api/v1/projects/{pid}": proj_payload,
                            f"/api/v1/projects/{pid}/keys": keys_payload,
                            f"/api/v1/overview?project_id={pid}": ov_payload,
                            f"/api/v1/events?project_id={pid}&limit=15": ev_payload,
                            f"/api/v1/savings?project_id={pid}": sav_payload,
                            f"/api/v1/analytics?project_id={pid}&time_range=all": an_payload,
                        }
                    )
                    + ";\n"
                    "global.fetch = async (url) => ({ ok: true, status: 200, json: async () => payloads[url] });\n"
                    + js_src
                    + "\n"
                    f"(async () => {{\n"
                    f"  await loadProjectKeysAndSettings({json.dumps(pid)});\n"
                    f"  await loadProjectOverview({json.dumps(pid)});\n"
                    f"  await loadProjectAnalytics({json.dumps(pid)});\n"
                    f"  const keyRows = elements['keys-tbody'].children.map(tr => ({{\n"
                    f"    name: tr.children[0].textContent,\n"
                    f"    status: tr.children[5].textContent,\n"
                    f"    actions: tr.children[6].children.map(b => b.textContent),\n"
                    f"  }}));\n"
                    f"  console.log(JSON.stringify({{\n"
                    f"    keyRows,\n"
                    f"    savings: elements['kpi-savings'].textContent,\n"
                    f"    latencyBox: elements['an-latency-box'].textContent,\n"
                    f"  }}));\n"
                    f"}})().catch(e => {{ console.error(e); process.exit(1); }});\n"
                )
                proc = subprocess.run(
                    [node_bin, "-e", harness],
                    capture_output=True,
                    text=True,
                    check=True,
                )
                out = json.loads(proc.stdout.strip())
                row_map = {r["name"]: r for r in out["keyRows"]}
                self.assertEqual(row_map["active-key"]["status"], "Active")
                self.assertEqual(row_map["active-key"]["actions"], ["Rotate", "Revoke"])
                self.assertEqual(row_map["revoked-key"]["status"], "Revoked")
                self.assertEqual(row_map["revoked-key"]["actions"], [])
                self.assertEqual(row_map["expired-key"]["status"], "Expired")
                self.assertEqual(row_map["expired-key"]["actions"], [])
                self.assertNotEqual(out["savings"], "$0.0000")
                self.assertIn("Count: 10", out["latencyBox"])
        finally:
            self._cleanup_app(app, db_path)

    def test_audit_f3_duplicate_auth_headers_fail_closed_in_asgi_proxy_and_api(self) -> None:
        import httpx
        from starlette.types import Receive, Scope, Send

        app, db_path, client = self._make_app(
            rate_limit_requests=50,
            rate_limit_backend="database",
            upstream_allowlist=["mock.upstream.local"],
        )
        try:
            org = client.post(
                "/api/v1/organizations",
                headers={"X-Admin-Token": "phase11b-admin-secret"},
                json={"name": "Dup Header Org"},
            ).json()
            valid_key = org["api_key"]
            key_id = org["key_record"]["key_id"]
            fake_key = "et_live_invalid_duplicate_probe_999"

            upstream_calls = 0

            async def _spy_send(
                self_client: httpx.AsyncClient, request: httpx.Request, **kwargs: Any
            ) -> httpx.Response:
                nonlocal upstream_calls
                upstream_calls += 1
                raise AssertionError("Upstream proxy MUST NOT be reached on duplicate auth headers")

            async def _raw_asgi_request(
                method: str, path: str, raw_headers: list[tuple[bytes, bytes]], body: bytes = b""
            ) -> tuple[int, dict[str, Any]]:
                import json

                scope: Scope = {
                    "type": "http",
                    "asgi": {"version": "3.0"},
                    "http_version": "1.1",
                    "method": method,
                    "scheme": "http",
                    "path": path,
                    "raw_path": path.encode("ascii"),
                    "query_string": b"",
                    "headers": raw_headers,
                    "client": ("198.51.100.42", 54321),
                    "server": ("testserver", 80),
                }
                sent_body = False

                async def _receive() -> Receive:  # type: ignore[return]
                    nonlocal sent_body
                    if not sent_body:
                        sent_body = True
                        return {"type": "http.request", "body": body, "more_body": False}  # type: ignore[return-value]
                    return {"type": "http.disconnect"}  # type: ignore[return-value]

                status_code = 0
                chunks: list[bytes] = []

                async def _send(msg: Any) -> None:
                    nonlocal status_code
                    if msg["type"] == "http.response.start":
                        status_code = int(msg["status"])
                    elif msg["type"] == "http.response.body":
                        chunks.append(msg.get("body", b""))

                await app(scope, _receive, _send)  # type: ignore[arg-type]
                return status_code, json.loads(b"".join(chunks).decode("utf-8"))

            import asyncio
            import json

            proxy_body = json.dumps(
                {"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "hi"}]}
            ).encode("utf-8")

            with (
                patch("ecotrace.platform.proxy._resolve_and_validate_ips", return_value="93.184.216.34"),
                patch.object(httpx.AsyncClient, "send", new=_spy_send),
            ):
                for hdr_name in (b"x-api-key", b"x-ecotrace-key", b"x-adomo-key", b"authorization"):
                    v_bad = b"Bearer " + fake_key.encode("ascii") if hdr_name == b"authorization" else fake_key.encode("ascii")
                    v_ok = b"Bearer " + valid_key.encode("ascii") if hdr_name == b"authorization" else valid_key.encode("ascii")

                    # Order 1: invalid followed by valid
                    # Order 2: valid followed by invalid
                    for hdr_pair in ((hdr_name, v_bad, v_ok), (hdr_name, v_ok, v_bad)):
                        h, first_v, second_v = hdr_pair
                        app.state.db.execute("DELETE FROM rate_limit_buckets")
                        raw_hdrs = [
                            (b"content-type", b"application/json"),
                            (h, first_v),
                            (h, second_v),
                            (b"x-ecotrace-upstream-url", b"https://mock.upstream.local/v1/chat/completions"),
                        ]
                        if h != b"authorization":
                            raw_hdrs.append((b"authorization", b"Bearer sk-upstream-dummy"))
                        st_proxy, body_proxy = asyncio.run(
                            _raw_asgi_request("POST", "/v1/chat/completions", raw_hdrs, proxy_body)
                        )
                        self.assertEqual(st_proxy, 400, body_proxy)
                        self.assertEqual(body_proxy["error"]["code"], "duplicate_auth_header")
                        self.assertEqual(upstream_calls, 0)

                        # Must fall back to IP bucket, NEVER charge key:{key_id}
                        buckets = {
                            r["bucket_key"]
                            for r in app.state.db.fetchall("SELECT bucket_key FROM rate_limit_buckets")
                        }
                        self.assertEqual(buckets, {"ip:198.51.100.42"})
                        self.assertNotIn(f"key:{key_id}", buckets)

                        st_api, body_api = asyncio.run(
                            _raw_asgi_request("GET", "/api/v1/projects/me", [(h, first_v), (h, second_v)])
                        )
                        self.assertEqual(st_api, 400, body_api)
                        self.assertEqual(body_api["error"]["code"], "duplicate_auth_header")

                # Duplicate X-Admin-Token also rejected cleanly
                st_adm, body_adm = asyncio.run(
                    _raw_asgi_request(
                        "POST",
                        "/api/v1/organizations",
                        [
                            (b"x-admin-token", b"wrong"),
                            (b"x-admin-token", b"phase11b-admin-secret"),
                            (b"content-type", b"application/json"),
                        ],
                        b'{"name":"Should Fail"}',
                    )
                )
                self.assertEqual(st_adm, 400, body_adm)

                # Legitimate single-header proxy call (X-EcoTrace-Key + upstream Authorization) still works
                async def _ok_send(
                    self_client: httpx.AsyncClient, request: httpx.Request, **kwargs: Any
                ) -> httpx.Response:
                    return httpx.Response(
                        200,
                        content=json.dumps(
                            {
                                "id": "chatcmpl-1",
                                "model": "gpt-4o-mini",
                                "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}],
                                "usage": {"prompt_tokens": 5, "completion_tokens": 2, "total_tokens": 7},
                            }
                        ).encode("utf-8"),
                        headers={"content-type": "application/json"},
                        request=request,
                    )

                with patch.object(httpx.AsyncClient, "send", new=_ok_send):
                    res_ok = client.post(
                        "/v1/chat/completions",
                        headers={
                            "X-EcoTrace-Key": valid_key,
                            "X-EcoTrace-Upstream-URL": "https://mock.upstream.local/v1/chat/completions",
                            "Authorization": "Bearer sk-upstream-dummy",
                        },
                        json={"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "hi"}]},
                    )
                    self.assertEqual(res_ok.status_code, 200, res_ok.text)
        finally:
            self._cleanup_app(app, db_path)

    def test_audit_f4_safe_client_ip_multi_header_xff_and_trusted_proxy_hardening(self) -> None:
        from starlette.datastructures import Headers
        from ecotrace.platform.security import _parse_trusted_networks, _safe_client_ip

        trusted = _parse_trusted_networks(["10.0.0.0/8", "172.16.0.0/12"])

        def _req(peer: str, raw_hdrs: list[tuple[bytes, bytes]]) -> Any:
            class _Client:
                def __init__(self, host: str) -> None:
                    self.host = host

            class _Req:
                def __init__(self, host: str, hdrs: list[tuple[bytes, bytes]]) -> None:
                    self.client = _Client(host)
                    self.headers = Headers(raw=hdrs)

            return _Req(peer, raw_hdrs)

        # 1. Single header from trusted proxy
        self.assertEqual(
            _safe_client_ip(_req("10.0.0.5", [(b"x-forwarded-for", b"203.0.113.10")]), trusted),
            "203.0.113.10",
        )
        # 2. Multiple X-Forwarded-For header lines (spoofed first header + proxy-appended second header)
        self.assertEqual(
            _safe_client_ip(
                _req(
                    "10.0.0.5",
                    [
                        (b"x-forwarded-for", b"198.51.100.99"),
                        (b"x-forwarded-for", b"203.0.113.20, 172.16.0.4"),
                    ],
                ),
                trusted,
            ),
            "203.0.113.20",
        )
        # 3. Comma-separated proxy chain
        self.assertEqual(
            _safe_client_ip(
                _req("10.0.0.5", [(b"x-forwarded-for", b"203.0.113.30, 172.16.0.9, 10.1.2.3")]),
                trusted,
            ),
            "203.0.113.30",
        )
        # 4. Untrusted direct client ignores X-Forwarded-For completely
        self.assertEqual(
            _safe_client_ip(
                _req("198.51.100.7", [(b"x-forwarded-for", b"203.0.113.40")]),
                trusted,
            ),
            "198.51.100.7",
        )
        # 5. Malformed addresses fail safely to peer IP
        self.assertEqual(
            _safe_client_ip(
                _req("10.0.0.5", [(b"x-forwarded-for", b"203.0.113.10, not-an-ip")]),
                trusted,
            ),
            "10.0.0.5",
        )
        # 6. Trusted ingress followed by untrusted client-supplied values (left-to-right order in XFF:
        # client spoofed 198.51.100.1, ingress saw real client 203.0.113.50, inner proxy 10.0.0.9)
        self.assertEqual(
            _safe_client_ip(
                _req("10.0.0.5", [(b"x-forwarded-for", b"198.51.100.1, 203.0.113.50, 10.0.0.9")]),
                trusted,
            ),
            "203.0.113.50",
        )

        # End-to-end rate limiter cannot be bypassed by injecting extra X-Forwarded-For lines
        app, db_path, _ = self._make_app(
            rate_limit_requests=2,
            rate_limit_backend="database",
            trusted_proxies=["127.0.0.1/32"],
        )
        try:
            cli = TestClient(app, client=("127.0.0.1", 50000))
            with patch("ecotrace.platform.security.time.time", return_value=1_800_000_010.0):
                r1 = cli.get(
                    "/api/v1/projects/me",
                    headers=[("X-Forwarded-For", "198.51.100.1"), ("X-Forwarded-For", "203.0.113.77")],
                )
                r2 = cli.get(
                    "/api/v1/projects/me",
                    headers=[("X-Forwarded-For", "198.51.100.2"), ("X-Forwarded-For", "203.0.113.77")],
                )
                r3 = cli.get(
                    "/api/v1/projects/me",
                    headers=[("X-Forwarded-For", "198.51.100.3"), ("X-Forwarded-For", "203.0.113.77")],
                )
                self.assertEqual([r1.status_code, r2.status_code, r3.status_code], [401, 401, 429])
        finally:
            self._cleanup_app(app, db_path)

    def test_audit_f6_f7_rate_limit_alignment_and_admin_project_errors(self) -> None:
        app, db_path, client = self._make_app(
            rate_limit_requests=50,
            rate_limit_backend="database",
        )
        try:
            with patch("ecotrace.platform.security.time.time", return_value=1_800_000_020.0):
                # F7: Admin-token POST /projects and org-admin API-key POST /organizations/projects
                # return 409 on duplicate slug and 422 on ValidationError (never 500)
                org = client.post(
                    "/api/v1/organizations",
                    headers={"X-Admin-Token": "phase11b-admin-secret"},
                    json={"name": "F7 Org"},
                ).json()
                org_id = org["organization"]["org_id"]
                adm_key = org["api_key"]
                adm_kid = org["key_record"]["key_id"]

                p_adm = client.post(
                    "/api/v1/projects",
                    headers={"X-Admin-Token": "phase11b-admin-secret"},
                    json={"name": "Slug One", "tenant_id": org_id, "slug": "shared-slug"},
                )
                self.assertEqual(p_adm.status_code, 200, p_adm.text)

                p_adm_dup = client.post(
                    "/api/v1/projects",
                    headers={"X-Admin-Token": "phase11b-admin-secret"},
                    json={"name": "Slug Two", "tenant_id": org_id, "slug": "shared-slug"},
                )
                self.assertEqual(p_adm_dup.status_code, 409, p_adm_dup.text)

                p_org_dup = client.post(
                    "/api/v1/organizations/projects",
                    headers={"X-API-Key": adm_key},
                    json={"name": "Org Dup", "slug": "shared-slug"},
                )
                self.assertEqual(p_org_dup.status_code, 409, p_org_dup.text)

                from ecotrace.exceptions import ValidationError

                with patch.object(
                    app.state.platform_store,
                    "create_project",
                    side_effect=ValidationError("invalid slug"),
                ):
                    self.assertEqual(
                        client.post(
                            "/api/v1/projects",
                            headers={"X-Admin-Token": "phase11b-admin-secret"},
                            json={"name": "Valid Name", "tenant_id": org_id},
                        ).status_code,
                        422,
                    )
                    self.assertEqual(
                        client.post(
                            "/api/v1/organizations/projects",
                            headers={"X-API-Key": adm_key},
                            json={"name": "Valid Name"},
                        ).status_code,
                        422,
                    )

                # F6 Case 1: Invalid API key + valid X-Admin-Token
                # -> admin route bills admin:token; API-key route bills ip:
                app.state.db.execute("DELETE FROM rate_limit_buckets")
                r_adm_mixed = client.post(
                    "/api/v1/organizations",
                    headers={
                        "X-API-Key": "et_live_invalid_mixed",
                        "X-Admin-Token": "phase11b-admin-secret",
                    },
                    json={"name": "F6 Mixed Admin Org"},
                )
                self.assertEqual(r_adm_mixed.status_code, 200)
                buckets = {
                    r["bucket_key"]
                    for r in app.state.db.fetchall("SELECT bucket_key FROM rate_limit_buckets")
                }
                self.assertEqual(buckets, {"admin:token"})

                app.state.db.execute("DELETE FROM rate_limit_buckets")
                r_api_mixed = client.get(
                    "/api/v1/projects/me",
                    headers={
                        "X-API-Key": "et_live_invalid_mixed",
                        "X-Admin-Token": "phase11b-admin-secret",
                    },
                )
                self.assertEqual(r_api_mixed.status_code, 401)
                buckets_api_mixed = {
                    r["bucket_key"]
                    for r in app.state.db.fetchall("SELECT bucket_key FROM rate_limit_buckets")
                }
                self.assertEqual(buckets_api_mixed, {"ip:testclient"})

                # Provision user + dashboard session
                d_sess = client.post("/api/v1/auth/session", headers={"X-API-Key": adm_key})
                self.assertEqual(d_sess.status_code, 200)
                d_sid = d_sess.json()["session_id"]
                d_tok = client.cookies.get("adomo_session", "")

                # F6 Case 4: POST /api/v1/auth/session with body api_key -> ip:, with header -> key:
                app.state.db.execute("DELETE FROM rate_limit_buckets")
                client.cookies.clear()
                self.assertEqual(
                    client.post("/api/v1/auth/session", json={"api_key": adm_key}).status_code,
                    200,
                )
                d_sid = client.get("/api/v1/auth/session").json()["session_id"]
                d_tok = client.cookies.get("adomo_session", "")
                buckets_body = {
                    r["bucket_key"]
                    for r in app.state.db.fetchall("SELECT bucket_key FROM rate_limit_buckets")
                }
                self.assertIn("ip:testclient", buckets_body)
                self.assertNotIn(f"key:{adm_kid}", buckets_body)

                app.state.db.execute("DELETE FROM rate_limit_buckets")
                client.cookies.clear()
                d_hdr = client.post("/api/v1/auth/session", headers={"X-API-Key": adm_key})
                self.assertEqual(d_hdr.status_code, 200)
                d_sid = d_hdr.json()["session_id"]
                d_tok = client.cookies.get("adomo_session", "")
                buckets_hdr = {
                    r["bucket_key"]
                    for r in app.state.db.fetchall("SELECT bucket_key FROM rate_limit_buckets")
                }
                self.assertEqual(buckets_hdr, {f"key:{adm_kid}", "auth_ip:testclient"})

                # F6 Case 3: Both valid cookies
                # -> /api/v1/projects bills usess:<u_sid>; /api/v1/projects/me bills sess:<d_sid>
                u_signup = self._signup(client, "f6-user@example.com", "F6 User Org")
                u_sid = u_signup["session_id"]
                u_tok = client.cookies.get("adomo_user_session", "")

                client.cookies.clear()
                client.cookies.set("adomo_user_session", u_tok)
                client.cookies.set("adomo_session", d_tok)

                app.state.db.execute("DELETE FROM rate_limit_buckets")
                self.assertEqual(client.get("/api/v1/projects").status_code, 200)
                self.assertEqual(
                    {
                        r["bucket_key"]
                        for r in app.state.db.fetchall("SELECT bucket_key FROM rate_limit_buckets")
                    },
                    {f"usess:{u_sid}"},
                )

                app.state.db.execute("DELETE FROM rate_limit_buckets")
                self.assertEqual(client.get("/api/v1/projects/me").status_code, 200)
                self.assertEqual(
                    {
                        r["bucket_key"]
                        for r in app.state.db.fetchall("SELECT bucket_key FROM rate_limit_buckets")
                    },
                    {f"sess:{d_sid}"},
                )

                # F6 Case 2: Stale user cookie + valid dashboard cookie
                # -> /api/v1/projects fails 401 -> ip:; /api/v1/auth/session & /projects/me fall through -> sess:
                client.cookies.clear()
                client.cookies.set("adomo_user_session", "adomo_usess_stale_invalid")
                client.cookies.set("adomo_session", d_tok)

                app.state.db.execute("DELETE FROM rate_limit_buckets")
                self.assertEqual(client.get("/api/v1/projects").status_code, 401)
                self.assertEqual(
                    {
                        r["bucket_key"]
                        for r in app.state.db.fetchall("SELECT bucket_key FROM rate_limit_buckets")
                    },
                    {"ip:testclient"},
                )

                app.state.db.execute("DELETE FROM rate_limit_buckets")
                r_sess_fall = client.get("/api/v1/auth/session")
                self.assertEqual(r_sess_fall.status_code, 200)
                self.assertEqual(r_sess_fall.json()["session_type"], "api_key")
                self.assertEqual(
                    {
                        r["bucket_key"]
                        for r in app.state.db.fetchall("SELECT bucket_key FROM rate_limit_buckets")
                    },
                    {f"sess:{d_sid}"},
                )
        finally:
            self._cleanup_app(app, db_path)

    def test_audit_f5_tight_pg_pool_no_nested_checkout_deadlock(self) -> None:
        import sqlite3
        from concurrent.futures import ThreadPoolExecutor
        from ecotrace.storage.database import DatabaseAdapter

        tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        db_path = tmp.name
        tmp.close()
        try:
            # Simulate a PostgreSQL DatabaseAdapter with max 2 pooled connections over a thread-safe SQLite DB
            class _SQLiteAsPGCursor:
                def __init__(self, inner: Any) -> None:
                    self._inner = inner

                def execute(self, sql: str, params: Any = ()) -> Any:
                    return self._inner.execute(sql.replace("%s", "?"), params)

                def fetchone(self) -> Any:
                    return self._inner.fetchone()

                def fetchall(self) -> list[Any]:
                    return self._inner.fetchall()

                def close(self) -> None:
                    self._inner.close()

                def __getattr__(self, name: str) -> Any:
                    return getattr(self._inner, name)

            class _SQLiteAsPGConn:
                def __init__(self, inner: Any) -> None:
                    self._inner = inner
                    self.closed = False
                    self.broken = False

                def cursor(self) -> _SQLiteAsPGCursor:
                    return _SQLiteAsPGCursor(self._inner.cursor())

                def commit(self) -> None:
                    self._inner.commit()

                def rollback(self) -> None:
                    self._inner.rollback()

                def close(self) -> None:
                    self.closed = True
                    self._inner.close()

            def _connect_sqlite(_dsn: str) -> Any:
                c = sqlite3.connect(db_path, check_same_thread=False, timeout=5.0)
                c.row_factory = sqlite3.Row
                c.execute("PRAGMA journal_mode=WAL;")
                return _SQLiteAsPGConn(c)

            tight_db = DatabaseAdapter(
                backend="postgres",
                dsn="postgresql://user:pass@localhost:5432/tightpool",
                connect_fn=_connect_sqlite,
                pool_size=1,
                max_overflow=1,
                pool_timeout=2.0,
                pool_pre_ping_interval=0.0,
                run_migrations=False,
            )
            # Initialize schema using normal SQLite adapter, then run app against tight_db
            init_db = DatabaseAdapter(backend="sqlite", db_path=db_path)
            init_db.close()

            from ecotrace.storage.sqlite import SQLiteStorage

            storage = SQLiteStorage(db_path=db_path)
            cfg = DeploymentConfig(
                mode="saas",
                sqlite_path=db_path,
                admin_token="pool-admin",
                require_dashboard_auth=True,
                rate_limit_requests=500,
                rate_limit_backend="memory",
            )
            with patch.object(tight_db, "acquire_pg_xact_lock", return_value=None), patch.object(
                tight_db, "set_pg_statement_timeout", return_value=None
            ):
                app = create_app(
                    db_path=db_path,
                    storage=storage,
                    deployment_config=cfg,
                    db=tight_db,
                )
                client = TestClient(app)
                try:
                    org = client.post(
                        "/api/v1/organizations",
                        headers={"X-Admin-Token": "pool-admin"},
                        json={"name": "Pool Org"},
                    ).json()
                    adm_key = org["api_key"]
                    proj_id = org["project"]["project_id"]

                    def _worker(idx: int) -> list[int]:
                        c_res = client.post(
                            f"/api/v1/projects/{proj_id}/keys",
                            headers={"X-API-Key": adm_key},
                            json={"name": f"pool-k-{idx}", "scopes": ["ingest"]},
                        )
                        if c_res.status_code != 200:
                            return [c_res.status_code]
                        kid = c_res.json()["key_record"]["key_id"]
                        r_res = client.post(
                            f"/api/v1/projects/{proj_id}/keys/{kid}/rotate",
                            headers={"X-API-Key": adm_key},
                            json={"revoke_old": True},
                        )
                        if r_res.status_code != 200:
                            return [c_res.status_code, r_res.status_code]
                        new_kid = r_res.json()["key_record"]["key_id"]
                        d_res = client.delete(
                            f"/api/v1/projects/{proj_id}/keys/{new_kid}",
                            headers={"X-API-Key": adm_key},
                        )
                        t_res = client.post(
                            "/api/v1/telemetry/traces",
                            headers={"X-API-Key": adm_key},
                            json={
                                "trace_id": f"tr_pool_{idx}",
                                "name": "pool_trace",
                                "spans": [],
                            },
                        )
                        return [c_res.status_code, r_res.status_code, d_res.status_code, t_res.status_code]

                    with ThreadPoolExecutor(max_workers=6) as pool:
                        results = list(pool.map(_worker, range(6)))
                    for r in results:
                        self.assertEqual(r, [200, 200, 200, 200], results)

                    # Simulate failure inside transaction and confirm pool semaphore fully released
                    with patch.object(
                        app.state.platform_store,
                        "record_audit_log",
                        side_effect=RuntimeError("boom"),
                    ):
                        with self.assertRaises(RuntimeError):
                            client.post(
                                f"/api/v1/projects/{proj_id}/keys",
                                headers={"X-API-Key": adm_key},
                                json={"name": "fail-k", "scopes": ["ingest"]},
                            )
                    assert tight_db._pg_semaphore is not None
                    self.assertEqual(tight_db._pg_semaphore._value, 2)
                finally:
                    app.state.pipeline.stop()
                    app.state.service.close()
                    app.state.usage_ledger.close()
                    app.state.platform_store.close()
                    tight_db.close()
        finally:
            for ext in ("", "-wal", "-shm"):
                p = f"{db_path}{ext}"
                if os.path.exists(p):
                    try:
                        os.unlink(p)
                    except OSError:
                        pass

    def test_phase12b_p0_ready_exempt_from_rate_limit_and_preserves_protections(self) -> None:
        import asyncio
        import httpx

        app, db_path, client = self._make_app(
            mode="saas",
            admin_token="phase12b-admin",
            rate_limit_requests=2,
            rate_limit_backend="database",
        )
        try:
            # 1-2. Exhaust IP rate limit on an ordinary protected endpoint
            self.assertEqual(client.get("/api/v1/projects").status_code, 401)
            self.assertEqual(client.get("/api/v1/projects").status_code, 401)
            r_limited = client.get("/api/v1/projects")
            self.assertEqual(r_limited.status_code, 429)

            # 3-4. /api/v1/ready and /api/v1/health remain exempt from IP throttling
            r_ready = client.get("/api/v1/ready")
            self.assertEqual(r_ready.status_code, 200)
            self.assertEqual(r_ready.json()["status"], "ready")
            self.assertEqual(r_ready.json()["checks"]["migrations"], "ok")

            r_health = client.get("/api/v1/health")
            self.assertEqual(r_health.status_code, 200)
            self.assertEqual(r_health.json()["status"], "healthy")

            # 5. Ordinary endpoints stay rate-limited (did not bypass or reset bucket)
            self.assertEqual(client.get("/api/v1/projects").status_code, 429)

            # Middleware protections (duplicate auth headers, security headers) still apply to /ready
            async def _call_dup_ready() -> tuple[int, dict[str, Any]]:
                async with httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=app),
                    base_url="http://testserver",
                ) as raw_cli:
                    resp = await raw_cli.get(
                        "/api/v1/ready",
                        headers=[("x-api-key", "k1"), ("x-api-key", "k2")],
                    )
                    return resp.status_code, resp.json()

            dup_code, dup_body = asyncio.run(_call_dup_ready())
            self.assertEqual(dup_code, 400)
            self.assertEqual(dup_body["error"]["code"], "duplicate_auth_header")

            self.assertEqual(r_ready.headers.get("x-content-type-options"), "nosniff")
            self.assertEqual(r_ready.headers.get("cache-control"), "no-store")

            # 6. Unavailable DB or incomplete migrations still produce 503 not_ready
            with patch.object(app.state.db, "get_applied_versions", return_value=[100, 108, 109]):
                r_pending = client.get("/api/v1/ready")
                self.assertEqual(r_pending.status_code, 503)
                self.assertEqual(r_pending.json()["status"], "not_ready")
                self.assertEqual(r_pending.json()["checks"]["migrations"], "pending")

            with patch.object(app.state.db, "ping", return_value=False):
                r_down = client.get("/api/v1/ready")
                self.assertEqual(r_down.status_code, 503)
                self.assertEqual(r_down.json()["status"], "not_ready")
                self.assertEqual(r_down.json()["checks"]["database"], "unavailable")
        finally:
            self._cleanup_app(app, db_path)

    def test_phase12b_p0_configurable_pg_pool_sizing_validation_and_worker_isolation(self) -> None:
        from ecotrace.dashboard.app import create_asgi_app
        from ecotrace.exceptions import ConfigurationError, StorageError
        from ecotrace.storage.database import DatabaseAdapter

        # 1. Defaults preserved
        default_cfg = DeploymentConfig()
        self.assertEqual(default_cfg.db_pool_size, 5)
        self.assertEqual(default_cfg.db_max_overflow, 10)

        def _fake_pg_conn_factory() -> Any:
            class _MinPGConn:
                closed = False
                broken = False

                def cursor(self) -> Any:
                    class _C:
                        def execute(self, _sql: str, _params: Any = ()) -> None:
                            return None

                        def fetchone(self) -> Any:
                            return None

                        def fetchall(self) -> list[Any]:
                            return []

                    return _C()

                def commit(self) -> None:
                    return None

                def rollback(self) -> None:
                    return None

                def close(self) -> None:
                    self.closed = True

            return _MinPGConn()

        def _env_with(**updates: str) -> dict[str, str]:
            base = dict(os.environ)
            for k in (
                "ECOTRACE_DB_POOL_SIZE",
                "ECOTRACE_DB_MAX_OVERFLOW",
                "ADOMO_DB_POOL_SIZE",
                "ADOMO_DB_MAX_OVERFLOW",
            ):
                base.pop(k, None)
            base.update(updates)
            return base

        # 2. Custom ECOTRACE_* values applied and wired into PG DatabaseAdapter
        with patch.dict(
            os.environ,
            _env_with(
                ECOTRACE_MODE="saas",
                ECOTRACE_STORAGE_BACKEND="postgres",
                ECOTRACE_DATABASE_URL="postgresql://u:p@localhost:5432/ecotrace",
                ECOTRACE_ADMIN_TOKEN="tok",
                ECOTRACE_DB_POOL_SIZE="3",
                ECOTRACE_DB_MAX_OVERFLOW="4",
            ),
            clear=True,
        ):
            cfg = DeploymentConfig.from_env()
            self.assertEqual(cfg.db_pool_size, 3)
            self.assertEqual(cfg.db_max_overflow, 4)

            with patch("ecotrace.storage.database.DatabaseAdapter.run_migrations", return_value=None), patch(
                "ecotrace.dashboard.app.PostgresStorage", return_value=self._dummy_storage()
            ):
                app = create_app(
                    deployment_config=cfg,
                    pg_connect_fn=lambda _dsn: _fake_pg_conn_factory(),
                )
                try:
                    self.assertEqual(app.state.db._pool_size, 3)
                    self.assertEqual(app.state.db._max_overflow, 4)
                    assert app.state.db._pg_semaphore is not None
                    self.assertEqual(app.state.db._pg_semaphore._value, 7)
                finally:
                    app.state.pipeline.stop()
                    app.state.service.close()
                    app.state.usage_ledger.close()
                    app.state.platform_store.close()
                    app.state.db.close()

        # 3. ADOMO_* aliases work when ECOTRACE_* are absent
        with patch.dict(
            os.environ,
            _env_with(ADOMO_DB_POOL_SIZE="6", ADOMO_DB_MAX_OVERFLOW="2"),
            clear=True,
        ):
            cfg_alias = DeploymentConfig.from_env()
            self.assertEqual(cfg_alias.db_pool_size, 6)
            self.assertEqual(cfg_alias.db_max_overflow, 2)

        # 4. ECOTRACE_* takes precedence over ADOMO_* aliases
        with patch.dict(
            os.environ,
            _env_with(
                ECOTRACE_DB_POOL_SIZE="7",
                ECOTRACE_DB_MAX_OVERFLOW="0",
                ADOMO_DB_POOL_SIZE="9",
                ADOMO_DB_MAX_OVERFLOW="9",
            ),
            clear=True,
        ):
            cfg_prec = DeploymentConfig.from_env()
            self.assertEqual(cfg_prec.db_pool_size, 7)
            self.assertEqual(cfg_prec.db_max_overflow, 0)

        # 5-6. Invalid pool_size & negative/invalid max_overflow rejected clearly
        for bad_pool in (0, -2, True):
            with self.assertRaises(ConfigurationError):
                DeploymentConfig(db_pool_size=bad_pool)  # type: ignore[arg-type]
            with self.assertRaises(StorageError):
                DatabaseAdapter(backend="sqlite", db_path=":memory:", pool_size=bad_pool)  # type: ignore[arg-type]

        for bad_overflow in (-1, -5, False):
            with self.assertRaises(ConfigurationError):
                DeploymentConfig(db_max_overflow=bad_overflow)  # type: ignore[arg-type]
            with self.assertRaises(StorageError):
                DatabaseAdapter(backend="sqlite", db_path=":memory:", max_overflow=bad_overflow)  # type: ignore[arg-type]

        for env_key, bad_val in (
            ("ECOTRACE_DB_POOL_SIZE", "0"),
            ("ECOTRACE_DB_POOL_SIZE", "-1"),
            ("ECOTRACE_DB_POOL_SIZE", "abc"),
            ("ECOTRACE_DB_POOL_SIZE", "2.5"),
            ("ECOTRACE_DB_MAX_OVERFLOW", "-1"),
            ("ECOTRACE_DB_MAX_OVERFLOW", "nan"),
        ):
            with patch.dict(os.environ, _env_with(**{env_key: bad_val}), clear=True):
                with self.assertRaises(ConfigurationError):
                    DeploymentConfig.from_env()

        # 7. SQLite-only initialization unaffected by pool config
        tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        sqlite_path = tmp.name
        tmp.close()
        try:
            sq_cfg = DeploymentConfig(
                mode="self_hosted",
                storage_backend="sqlite",
                sqlite_path=sqlite_path,
                db_pool_size=4,
                db_max_overflow=0,
            )
            sq_app = create_app(db_path=sqlite_path, deployment_config=sq_cfg)
            try:
                self.assertEqual(sq_app.state.db.dialect, "sqlite")
                self.assertIsNone(sq_app.state.db._pg_pool)
                self.assertTrue(sq_app.state.db.ping())
            finally:
                self._cleanup_app(sq_app, sqlite_path)

            # 8. Multiple worker factory calls produce independent DatabaseAdapter / PG pools
            with patch.dict(
                os.environ,
                _env_with(
                    ECOTRACE_MODE="saas",
                    ECOTRACE_STORAGE_BACKEND="postgres",
                    ECOTRACE_DATABASE_URL="postgresql://u:p@localhost:5432/ecotrace",
                    ECOTRACE_ADMIN_TOKEN="tok",
                    ECOTRACE_DB_POOL_SIZE="2",
                    ECOTRACE_DB_MAX_OVERFLOW="1",
                    ECOTRACE_WORKERS="2",
                ),
                clear=True,
            ), patch(
                "ecotrace.storage.database.DatabaseAdapter.run_migrations", return_value=None
            ), patch(
                "ecotrace.storage.database._default_pg_connect",
                side_effect=lambda _dsn, **_kw: _fake_pg_conn_factory(),
            ), patch(
                "ecotrace.dashboard.app.PostgresStorage",
                side_effect=lambda *a, **kw: self._dummy_storage(),
            ):
                w1 = create_asgi_app()
                w2 = create_asgi_app()
                try:
                    self.assertIsNot(w1.state.db, w2.state.db)
                    self.assertIsNot(w1.state.db._pg_pool, w2.state.db._pg_pool)
                    self.assertIsNot(w1.state.db._pg_semaphore, w2.state.db._pg_semaphore)
                finally:
                    for w in (w1, w2):
                        w.state.pipeline.stop()
                        w.state.service.close()
                        w.state.usage_ledger.close()
                        w.state.platform_store.close()
                        w.state.db.close()
        finally:
            for ext in ("", "-wal", "-shm"):
                p = f"{sqlite_path}{ext}"
                if os.path.exists(p):
                    os.unlink(p)

    @staticmethod
    def _dummy_storage() -> Any:
        class _DummyStorage:
            def count_traces(self, **_kw: Any) -> int:
                return 0

            def get_traces(self, **_kw: Any) -> list[Any]:
                return []

            def close(self) -> None:
                return None

        return _DummyStorage()

    def test_phase12b_p1_python_runtime_pin_and_docs_alignment(self) -> None:
        from pathlib import Path

        repo_root = Path(__file__).resolve().parent.parent
        pin_file = repo_root / ".python-version"
        self.assertTrue(pin_file.exists(), ".python-version pin file is missing")
        pinned = pin_file.read_text(encoding="utf-8").strip()
        self.assertEqual(pinned, "3.12")

        dockerfile = (repo_root / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("FROM python:3.12-slim", dockerfile)

        pyproject = (repo_root / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn('requires-python = ">=3.10"', pyproject)

        dep_doc = (repo_root / "docs" / "DEPLOYMENT.md").read_text(encoding="utf-8")
        self.assertIn("ECOTRACE_DB_POOL_SIZE", dep_doc)
        self.assertIn("ECOTRACE_DB_MAX_OVERFLOW", dep_doc)
        self.assertIn("ECOTRACE_WORKERS * (ECOTRACE_DB_POOL_SIZE + ECOTRACE_DB_MAX_OVERFLOW)", dep_doc)
        self.assertIn("SHOW max_connections", dep_doc)
        self.assertIn("Python 3.12", dep_doc)

    def test_phase12b_p1_org_slug_conflict_409_rollback_and_server_error_separation(self) -> None:
        from ecotrace.exceptions import StorageError

        app, db_path, _client = self._make_app(
            mode="saas",
            admin_token="phase12b-admin",
            rate_limit_requests=200,
        )
        try:
            client = TestClient(app, raise_server_exceptions=False)
            headers = {"X-Admin-Token": "phase12b-admin"}

            # 1. Valid organization creation with explicit slug succeeds
            r_ok = client.post(
                "/api/v1/organizations",
                headers=headers,
                json={"name": "Acme Org One", "slug": "acme-shared-slug"},
            )
            self.assertEqual(r_ok.status_code, 200)
            org_id = r_ok.json()["organization"]["org_id"]
            self.assertEqual(r_ok.json()["organization"]["slug"], "acme-shared-slug")

            pre_orgs = app.state.db.fetchone("SELECT COUNT(*) FROM organizations")[0]
            pre_projs = app.state.db.fetchone("SELECT COUNT(*) FROM projects")[0]
            pre_keys = app.state.db.fetchone("SELECT COUNT(*) FROM api_keys")[0]
            pre_audits = app.state.db.fetchone("SELECT COUNT(*) FROM audit_logs")[0]

            # 2. Duplicate organization slug returns 409 safely and rolls back cleanly
            r_dup = client.post(
                "/api/v1/organizations",
                headers=headers,
                json={"name": "Acme Org Two", "slug": "acme-shared-slug"},
            )
            self.assertEqual(r_dup.status_code, 409)
            detail_lower = r_dup.json()["detail"].lower()
            self.assertIn("slug", detail_lower)
            self.assertNotIn("sqlite", detail_lower)
            self.assertNotIn("postgres", detail_lower)
            self.assertEqual(app.state.db.fetchone("SELECT COUNT(*) FROM organizations")[0], pre_orgs)
            self.assertEqual(app.state.db.fetchone("SELECT COUNT(*) FROM projects")[0], pre_projs)
            self.assertEqual(app.state.db.fetchone("SELECT COUNT(*) FROM api_keys")[0], pre_keys)
            self.assertEqual(app.state.db.fetchone("SELECT COUNT(*) FROM audit_logs")[0], pre_audits)

            # Even without pre-check (simulated concurrent DB unique race), DB unique constraint maps to 409
            with patch.object(
                app.state.platform_store,
                "_fetchone",
                return_value=None,
            ):
                r_race = client.post(
                    "/api/v1/organizations",
                    headers=headers,
                    json={"name": "Acme Race", "slug": "acme-shared-slug"},
                )
                self.assertEqual(r_race.status_code, 409)

            # 3. Unrelated DB errors remain 500 server errors without raw error leaks
            with patch.object(
                app.state.platform_store,
                "_exec",
                side_effect=RuntimeError("postgresql://secret:pw@internal:5432/db FATAL connection lost"),
            ):
                with self.assertRaises(StorageError):
                    app.state.platform_store.create_organization("Err Org", slug="err-org-1")

                r_err = client.post(
                    "/api/v1/organizations",
                    headers=headers,
                    json={"name": "Err Org", "slug": "err-org-2"},
                )
                self.assertEqual(r_err.status_code, 500)
                self.assertNotIn("secret", r_err.text)
                self.assertNotIn("FATAL", r_err.text)
                self.assertEqual(r_err.json()["error"]["code"], "internal_error")

            # 4. Existing project slug conflict behavior remains 409
            p_ok = client.post(
                "/api/v1/projects",
                headers=headers,
                json={"name": "P1", "tenant_id": org_id, "slug": "proj-dup-slug"},
            )
            self.assertEqual(p_ok.status_code, 200)
            p_dup = client.post(
                "/api/v1/projects",
                headers=headers,
                json={"name": "P2", "tenant_id": org_id, "slug": "proj-dup-slug"},
            )
            self.assertEqual(p_dup.status_code, 409)
        finally:
            self._cleanup_app(app, db_path)
