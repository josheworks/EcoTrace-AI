"""Phase 10B Regression Tests: Customer Authentication, Memberships & User Sessions."""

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


class TestPhase10BCustomerAuth(unittest.TestCase):
    """Verify atomic customer signup, login, session rotation, CSRF, rate limits, and legacy auth compatibility."""

    def _make_app(
        self,
        *,
        rate_limit_requests: int = 500,
        auth_rate_limit_requests: int = 20,
        raise_server_exceptions: bool = True,
    ) -> tuple[Any, str, TestClient]:
        tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        db_path = tmp.name
        tmp.close()
        cfg = DeploymentConfig(
            mode="saas",
            sqlite_path=db_path,
            admin_token="phase10b-admin-secret",
            require_dashboard_auth=True,
            allow_open_registration=True,
            rate_limit_requests=rate_limit_requests,
            auth_rate_limit_requests=auth_rate_limit_requests,
        )
        app = create_app(db_path=db_path, deployment_config=cfg)
        client = TestClient(app, raise_server_exceptions=raise_server_exceptions)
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

    def test_atomic_signup_creates_user_org_owner_membership_session_without_project_or_key(self) -> None:
        app, db_path, client = self._make_app()
        try:
            res = client.post(
                "/api/v1/auth/signup",
                json={
                    "email": "  Founder@AcmeAI.com ",
                    "password": "StrongPassword123",
                    "name": "Ada Lovelace",
                    "organization_name": "Acme AI",
                },
            )
            self.assertEqual(res.status_code, 200, res.text)
            data = res.json()
            self.assertTrue(data["authenticated"])
            self.assertEqual(data["session_type"], "user")
            self.assertEqual(data["user"]["email"], "founder@acmeai.com")
            self.assertEqual(data["user"]["name"], "Ada Lovelace")
            self.assertNotIn("password_hash", data["user"])
            self.assertNotIn("StrongPassword123", res.text)
            self.assertEqual(data["active_organization"]["name"], "Acme AI")
            self.assertEqual(data["active_membership"]["role"], "owner")
            self.assertEqual(len(data["memberships"]), 1)
            self.assertIsNone(data["active_project_id"])
            self.assertEqual(data["onboarding"], {"step": "create_project", "completed": False})
            self.assertIn("adomo_user_session=", res.headers.get("set-cookie", ""))
            self.assertIn("HttpOnly", res.headers.get("set-cookie", ""))

            # Signup MUST NOT create a project or API key
            org_id = data["active_organization"]["org_id"]
            self.assertEqual(app.state.platform_store.list_projects(tenant_id=org_id), [])
            rows_keys = app.state.db.fetchall("SELECT * FROM api_keys WHERE tenant_id = ?", (org_id,))
            self.assertEqual(rows_keys, [])

            # Password stored securely with scrypt (never plaintext)
            u_row = app.state.db.fetchone(
                "SELECT password_hash FROM users WHERE user_id = ?", (data["user"]["user_id"],)
            )
            self.assertIsNotNone(u_row)
            self.assertTrue(str(u_row["password_hash"]).startswith("scrypt$16384$"))
            self.assertNotIn("StrongPassword123", str(u_row["password_hash"]))

            # GET /auth/me and GET /auth/session reflect active user session
            me_res = client.get("/api/v1/auth/me")
            self.assertEqual(me_res.status_code, 200)
            self.assertEqual(me_res.json()["user"]["email"], "founder@acmeai.com")

            sess_res = client.get("/api/v1/auth/session")
            self.assertEqual(sess_res.status_code, 200)
            self.assertTrue(sess_res.json()["authenticated"])
            self.assertEqual(sess_res.json()["session_type"], "user")
        finally:
            self._cleanup_app(app, db_path)

    def test_signup_validation_and_atomic_rollback_on_failure(self) -> None:
        app, db_path, client = self._make_app(raise_server_exceptions=False)
        try:
            # Invalid email & weak passwords rejected cleanly
            self.assertEqual(
                client.post(
                    "/api/v1/auth/signup",
                    json={"email": "not-an-email", "password": "StrongPassword1"},
                ).status_code,
                422,
            )
            for weak_pw in ("short1a", "alllettersonly", "1234567890", "a" * 129 + "1"):
                self.assertEqual(
                    client.post(
                        "/api/v1/auth/signup",
                        json={"email": "valid@example.com", "password": weak_pw},
                    ).status_code,
                    422,
                )

            # Successful signup, followed by case-insensitive duplicate rejection
            ok = client.post(
                "/api/v1/auth/signup",
                json={"email": "dup@example.com", "password": "Password123"},
            )
            self.assertEqual(ok.status_code, 200)
            dup = client.post(
                "/api/v1/auth/signup",
                json={"email": "DUP@example.com", "password": "Password123"},
            )
            self.assertEqual(dup.status_code, 409)

            # Atomic rollback if audit log or session insertion fails mid-signup
            orgs_before = len(app.state.platform_store.list_organizations())
            users_before = len(app.state.db.fetchall("SELECT user_id FROM users"))
            mems_before = len(app.state.db.fetchall("SELECT membership_id FROM organization_memberships"))
            sess_before = len(app.state.db.fetchall("SELECT session_id FROM user_sessions"))

            with patch.object(
                app.state.platform_store,
                "record_audit_log",
                side_effect=RuntimeError("simulated audit failure"),
            ):
                fail_res = client.post(
                    "/api/v1/auth/signup",
                    json={"email": "rollback@example.com", "password": "Password123", "organization_name": "Fail Org"},
                )
                self.assertEqual(fail_res.status_code, 500)

            self.assertEqual(len(app.state.platform_store.list_organizations()), orgs_before)
            self.assertEqual(len(app.state.db.fetchall("SELECT user_id FROM users")), users_before)
            self.assertEqual(
                len(app.state.db.fetchall("SELECT membership_id FROM organization_memberships")),
                mems_before,
            )
            self.assertEqual(len(app.state.db.fetchall("SELECT session_id FROM user_sessions")), sess_before)
        finally:
            self._cleanup_app(app, db_path)

    def test_login_session_rotation_expiration_logout_csrf_and_inactive_user(self) -> None:
        app, db_path, client = self._make_app()
        try:
            s_res = client.post(
                "/api/v1/auth/signup",
                json={"email": "alice@example.com", "password": "Password123", "name": "Alice"},
            )
            self.assertEqual(s_res.status_code, 200)
            s_data = s_res.json()
            first_cookie = s_res.cookies.get("adomo_user_session", "")
            first_csrf = s_data["csrf_token"]
            user_id = s_data["user"]["user_id"]

            # Wrong password & unknown email return identical generic 401 message
            bad_pw = client.post(
                "/api/v1/auth/login",
                json={"email": "alice@example.com", "password": "WrongPassword1"},
            )
            bad_email = client.post(
                "/api/v1/auth/login",
                json={"email": "nobody@example.com", "password": "WrongPassword1"},
            )
            self.assertEqual(bad_pw.status_code, 401)
            self.assertEqual(bad_email.status_code, 401)
            self.assertEqual(bad_pw.json()["detail"], bad_email.json()["detail"])
            self.assertEqual(bad_pw.json()["detail"], "Invalid email or password")

            # Re-login rotates session: previous token is revoked immediately
            login_res = client.post(
                "/api/v1/auth/login",
                json={"email": "ALICE@example.com", "password": "Password123"},
            )
            self.assertEqual(login_res.status_code, 200)
            second_cookie = login_res.cookies.get("adomo_user_session", "")
            second_csrf = login_res.json()["csrf_token"]
            self.assertNotEqual(first_cookie, second_cookie)
            self.assertNotEqual(login_res.json()["session_id"], s_data["session_id"])

            # Old rotated cookie rejected
            client.cookies.clear()
            client.cookies.set("adomo_user_session", first_cookie)
            self.assertEqual(client.get("/api/v1/auth/me").status_code, 401)

            # New cookie accepted
            client.cookies.clear()
            client.cookies.set("adomo_user_session", second_cookie)
            self.assertEqual(client.get("/api/v1/auth/me").status_code, 200)

            # Logout rejects missing/bad CSRF, then succeeds with valid CSRF
            self.assertEqual(client.post("/api/v1/auth/logout").status_code, 403)
            self.assertEqual(
                client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": first_csrf}).status_code,
                403,
            )
            out_res = client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": second_csrf})
            self.assertEqual(out_res.status_code, 200)
            self.assertTrue(out_res.json()["revoked"])

            # Revoked session rejected
            client.cookies.set("adomo_user_session", second_cookie)
            self.assertEqual(client.get("/api/v1/auth/me").status_code, 401)
            self.assertFalse(client.get("/api/v1/auth/session").json()["authenticated"])

            # Expired session rejected
            client.cookies.clear()
            login2 = client.post(
                "/api/v1/auth/login",
                json={"email": "alice@example.com", "password": "Password123"},
            )
            self.assertEqual(login2.status_code, 200)
            sess2_id = login2.json()["session_id"]
            past_iso = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
            app.state.db.execute(
                "UPDATE user_sessions SET expires_at = ? WHERE session_id = ?",
                (past_iso, sess2_id),
            )
            self.assertEqual(client.get("/api/v1/auth/me").status_code, 401)

            # Inactive account rejected (wrong password still 401 generic; right password 403)
            app.state.db.execute("UPDATE users SET is_active = 0 WHERE user_id = ?", (user_id,))
            self.assertEqual(
                client.post(
                    "/api/v1/auth/login",
                    json={"email": "alice@example.com", "password": "WrongPassword1"},
                ).status_code,
                401,
            )
            self.assertEqual(
                client.post(
                    "/api/v1/auth/login",
                    json={"email": "alice@example.com", "password": "Password123"},
                ).status_code,
                403,
            )
        finally:
            self._cleanup_app(app, db_path)

    def test_auth_rate_limiting_and_legacy_api_key_session_compatibility(self) -> None:
        app, db_path, client = self._make_app(rate_limit_requests=100, auth_rate_limit_requests=3)
        try:
            # First 3 auth attempts allowed (even if failing 401); 4th is rate-limited 429
            for _ in range(3):
                r = client.post(
                    "/api/v1/auth/login",
                    json={"email": "x@example.com", "password": "Password123"},
                )
                self.assertEqual(r.status_code, 401)
            r4 = client.post(
                "/api/v1/auth/login",
                json={"email": "x@example.com", "password": "Password123"},
            )
            self.assertEqual(r4.status_code, 429)
            self.assertIn("Retry-After", r4.headers)

            # SEC-05: POST /api/v1/auth/session shares auth_rate_limiter protection per IP
            org = client.post(
                "/api/v1/organizations",
                headers={"X-Admin-Token": "phase10b-admin-secret"},
                json={"name": "Legacy Compat Org"},
            )
            self.assertEqual(org.status_code, 200)
            api_key = org.json()["api_key"]
            self.assertEqual(
                client.post("/api/v1/auth/session", headers={"X-API-Key": api_key}).status_code,
                429,
            )

            # Existing admin provisioning + API-key session flow remains intact for non-throttled clients
            app2, db_path2, client2 = self._make_app(
                rate_limit_requests=100, auth_rate_limit_requests=3
            )
            try:
                org2 = client2.post(
                    "/api/v1/organizations",
                    headers={"X-Admin-Token": "phase10b-admin-secret"},
                    json={"name": "Legacy Compat Org 2"},
                )
                self.assertEqual(org2.status_code, 200)
                api_key2 = org2.json()["api_key"]
                api_sess = client2.post(
                    "/api/v1/auth/session", headers={"X-API-Key": api_key2}
                )
                self.assertEqual(api_sess.status_code, 200)
                self.assertEqual(api_sess.json()["session_type"], "api_key")
                self.assertTrue(client2.get("/api/v1/auth/session").json()["authenticated"])
            finally:
                self._cleanup_app(app2, db_path2)
        finally:
            self._cleanup_app(app, db_path)
