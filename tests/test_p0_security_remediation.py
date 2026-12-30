"""P0 Security Remediation Regression Tests (F-01, F-05, F-06)."""

from __future__ import annotations

import os
import tempfile
import unittest
from typing import Any
from unittest.mock import patch

from fastapi.testclient import TestClient

from ecotrace.dashboard.app import create_app
from ecotrace.platform.deployment import DeploymentConfig
from ecotrace.platform.security import find_duplicate_auth_cookie
from ecotrace.platform.store import hash_password


class TestP0SecurityRemediation(unittest.TestCase):
    """Verify F-01 (RBAC), F-05 (duplicate auth cookies), and F-06 (fallback & RL alignment)."""

    def _make_app(
        self,
        *,
        admin_token: str | None = "p0-admin-secret-token",
        rate_limit_requests: int = 100,
        rate_limit_backend: str = "database",
    ) -> tuple[Any, str, TestClient]:
        tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        db_path = tmp.name
        tmp.close()
        cfg = DeploymentConfig(
            mode="saas",
            sqlite_path=db_path,
            admin_token=admin_token,
            require_dashboard_auth=True,
            allow_open_registration=True,
            rate_limit_requests=rate_limit_requests,
            rate_limit_backend=rate_limit_backend,
            auth_rate_limit_requests=100,
        )
        app = create_app(db_path=db_path, deployment_config=cfg)
        client = TestClient(app)
        return app, db_path, client

    @staticmethod
    def _cleanup_app(app: Any, db_path: str) -> None:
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
    def _signup(
        client: TestClient,
        email: str,
        org_name: str,
        password: str = "StrongPass123",
    ) -> dict[str, Any]:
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

    @staticmethod
    def _buckets(app: Any) -> set[str]:
        return {
            r["bucket_key"]
            for r in app.state.db.fetchall("SELECT bucket_key FROM rate_limit_buckets")
        }

    # --- F-01: RBAC enforcement on admin-scoped operations ---

    def test_f01_rbac_member_denied_all_admin_operations_even_if_project_owner(self) -> None:
        app, db_path, client = self._make_app()
        try:
            owner_data = self._signup(client, "owner@f01.ai", "F01 Org")
            owner_csrf = owner_data["csrf_token"]
            org_id = owner_data["active_organization"]["org_id"]

            # Owner creates project 1 & project 2 and keys
            p1 = client.post(
                "/api/v1/projects",
                headers={"X-CSRF-Token": owner_csrf},
                json={"name": "Prod Project"},
            ).json()["project"]["project_id"]
            p2 = client.post(
                "/api/v1/projects",
                headers={"X-CSRF-Token": owner_csrf},
                json={"name": "Second Project"},
            ).json()["project"]["project_id"]

            prod_key_res = client.post(
                f"/api/v1/projects/{p1}/keys",
                headers={"X-CSRF-Token": owner_csrf},
                json={"name": "prod-ingest-key", "scopes": ["ingest", "dashboard"]},
            )
            self.assertEqual(prod_key_res.status_code, 200, prod_key_res.text)
            prod_key_id = prod_key_res.json()["key_record"]["key_id"]
            prod_raw_key = prod_key_res.json()["api_key"]

            adm_key_res = client.post(
                f"/api/v1/projects/{p1}/keys",
                headers={"X-CSRF-Token": owner_csrf},
                json={"name": "prod-admin-key", "scopes": ["admin", "ingest", "dashboard"]},
            )
            self.assertEqual(adm_key_res.status_code, 200, adm_key_res.text)
            adm_key_id = adm_key_res.json()["key_record"]["key_id"]

            # Create admin, member, and viewer in Org 1
            store = app.state.platform_store
            with store.transaction() as conn:
                store.create_user(
                    org_id=org_id,
                    email="admin@f01.ai",
                    password_hash=hash_password("AdminPass123"),
                    role="admin",
                    conn=conn,
                )
                member_user = store.create_user(
                    org_id=org_id,
                    email="member@f01.ai",
                    password_hash=hash_password("MemberPass123"),
                    role="member",
                    conn=conn,
                )
                store.create_user(
                    org_id=org_id,
                    email="viewer@f01.ai",
                    password_hash=hash_password("ViewerPass123"),
                    role="viewer",
                    conn=conn,
                )

            # Set member as project owner_id on p1 to verify ownership never grants org-admin privileges
            app.state.db.execute(
                "UPDATE projects SET owner_id = ? WHERE project_id = ?",
                (member_user.user_id, p1),
            )

            # Create rival org project for cross-org assertions
            client.cookies.clear()
            rival = self._signup(client, "rival@f01.ai", "Rival F01 Org")
            rival_proj = client.post(
                "/api/v1/projects",
                headers={"X-CSRF-Token": rival["csrf_token"]},
                json={"name": "Rival Proj"},
            ).json()["project"]["project_id"]

            # 1. Log in as MEMBER
            client.cookies.clear()
            m_login = client.post(
                "/api/v1/auth/login",
                json={"email": "member@f01.ai", "password": "MemberPass123"},
            )
            self.assertEqual(m_login.status_code, 200)
            m_csrf = m_login.json()["csrf_token"]

            savings_payload = {
                "title": "Fake Savings",
                "category": "duplicate_request_caching",
                "baseline_start": "2026-01-01T00:00:00Z",
                "baseline_end": "2026-01-02T00:00:00Z",
                "optimized_start": "2026-01-02T00:00:00Z",
                "optimized_end": "2026-01-03T00:00:00Z",
            }

            # All admin-scoped operations MUST be denied (403) for member
            self.assertEqual(
                client.delete(
                    f"/api/v1/data?project_id={p1}",
                    headers={"X-CSRF-Token": m_csrf},
                ).status_code,
                403,
            )
            self.assertEqual(
                client.post(
                    f"/api/v1/retention/enforce?project_id={p1}",
                    headers={"X-CSRF-Token": m_csrf},
                    json={"retention_days": 1},
                ).status_code,
                403,
            )
            for patch_body in (
                {"capture_content_allowed": True},
                {"retention_days": 1},
                {"max_logical_requests": 1},
                {"max_reported_tokens": 1},
                {"name": "Member Rename"},
            ):
                self.assertEqual(
                    client.patch(
                        f"/api/v1/projects/{p1}",
                        headers={"X-CSRF-Token": m_csrf},
                        json=patch_body,
                    ).status_code,
                    403,
                    f"Member should not patch {patch_body}",
                )
            self.assertEqual(
                client.get(f"/api/v1/projects/{p1}/keys").status_code, 403
            )
            self.assertEqual(
                client.get(f"/api/v1/projects/keys?project_id={p1}").status_code, 403
            )
            # Member MUST NOT rotate or revoke even non-admin production keys
            self.assertEqual(
                client.post(
                    f"/api/v1/projects/{p1}/keys/{prod_key_id}/rotate",
                    headers={"X-CSRF-Token": m_csrf},
                    json={"revoke_old": True},
                ).status_code,
                403,
            )
            self.assertEqual(
                client.delete(
                    f"/api/v1/projects/{p1}/keys/{prod_key_id}",
                    headers={"X-CSRF-Token": m_csrf},
                ).status_code,
                403,
            )
            # Nor admin-scoped keys
            self.assertEqual(
                client.post(
                    f"/api/v1/projects/{p1}/keys/{adm_key_id}/rotate",
                    headers={"X-CSRF-Token": m_csrf},
                    json={"revoke_old": True},
                ).status_code,
                403,
            )
            self.assertEqual(
                client.delete(
                    f"/api/v1/projects/{p1}/keys/{adm_key_id}",
                    headers={"X-CSRF-Token": m_csrf},
                ).status_code,
                403,
            )
            # Nor mint admin-scoped keys (including case/whitespace variations)
            for bad_scopes in (["admin", "ingest"], ["  ADMIN  "], ["Admin"]):
                self.assertEqual(
                    client.post(
                        f"/api/v1/projects/{p1}/keys",
                        headers={"X-CSRF-Token": m_csrf},
                        json={"name": "esc", "scopes": bad_scopes},
                    ).status_code,
                    403,
                )
            # Nor rotate/revoke via query-param key routes
            self.assertEqual(
                client.post(
                    f"/api/v1/projects/keys/{prod_key_id}/rotate?project_id={p1}",
                    headers={"X-CSRF-Token": m_csrf},
                    json={"revoke_old": True},
                ).status_code,
                403,
            )
            self.assertEqual(
                client.delete(
                    f"/api/v1/projects/keys/{prod_key_id}?project_id={p1}",
                    headers={"X-CSRF-Token": m_csrf},
                ).status_code,
                403,
            )
            self.assertEqual(
                client.post(
                    f"/api/v1/savings/measure?project_id={p1}",
                    headers={"X-CSRF-Token": m_csrf},
                    json=savings_payload,
                ).status_code,
                403,
            )
            self.assertEqual(
                client.delete(
                    f"/api/v1/projects/{p1}",
                    headers={"X-CSRF-Token": m_csrf},
                ).status_code,
                403,
            )
            self.assertEqual(client.get("/api/v1/audit-logs").status_code, 403)
            # Cross-org access denied
            self.assertEqual(
                client.patch(
                    f"/api/v1/projects/{rival_proj}",
                    headers={"X-CSRF-Token": m_csrf},
                    json={"name": "Cross Org"},
                ).status_code,
                403,
            )
            self.assertEqual(client.get(f"/api/v1/projects/{rival_proj}").status_code, 404)

            # Member RETAINS read-only dashboard access
            self.assertEqual(client.get("/api/v1/projects").status_code, 200)
            self.assertEqual(client.get(f"/api/v1/projects/{p1}").status_code, 200)
            self.assertEqual(client.get(f"/api/v1/overview?project_id={p1}").status_code, 200)
            self.assertEqual(client.get(f"/api/v1/analytics?project_id={p1}").status_code, 200)
            self.assertEqual(client.get(f"/api/v1/projects/{p1}/sdk-setup").status_code, 200)
            self.assertEqual(
                client.get(f"/api/v1/projects/{p1}/connection-status").status_code, 200
            )
            # Verify non-admin production key was NOT revoked
            self.assertIsNotNone(store.verify_api_key(prod_raw_key, update_last_used=False))

            # Non-admin key scoped to p1 cannot touch p2
            self.assertEqual(
                client.get(
                    f"/api/v1/projects/{p2}/keys",
                    headers={"X-API-Key": prod_raw_key},
                ).status_code,
                403,
            )

            # 2. VIEWER denied all admin ops, retains read-only access
            client.cookies.clear()
            v_login = client.post(
                "/api/v1/auth/login",
                json={"email": "viewer@f01.ai", "password": "ViewerPass123"},
            )
            self.assertEqual(v_login.status_code, 200)
            v_csrf = v_login.json()["csrf_token"]
            self.assertEqual(client.get(f"/api/v1/overview?project_id={p1}").status_code, 200)
            self.assertEqual(client.get(f"/api/v1/projects/{p1}/keys").status_code, 403)
            self.assertEqual(
                client.delete(
                    f"/api/v1/data?project_id={p1}",
                    headers={"X-CSRF-Token": v_csrf},
                ).status_code,
                403,
            )
            self.assertEqual(
                client.post(
                    f"/api/v1/projects/{p1}/keys",
                    headers={"X-CSRF-Token": v_csrf},
                    json={"name": "vkey", "scopes": ["ingest"]},
                ).status_code,
                403,
            )

            # 3. ORG ADMIN CAN perform legitimate admin operations
            client.cookies.clear()
            a_login = client.post(
                "/api/v1/auth/login",
                json={"email": "admin@f01.ai", "password": "AdminPass123"},
            )
            self.assertEqual(a_login.status_code, 200)
            a_csrf = a_login.json()["csrf_token"]
            self.assertEqual(client.get(f"/api/v1/projects/{p1}/keys").status_code, 200)
            self.assertEqual(
                client.patch(
                    f"/api/v1/projects/{p1}",
                    headers={"X-CSRF-Token": a_csrf},
                    json={"retention_days": 30, "capture_content_allowed": True},
                ).status_code,
                200,
            )
            self.assertEqual(
                client.post(
                    f"/api/v1/savings/measure?project_id={p1}",
                    headers={"X-CSRF-Token": a_csrf},
                    json=savings_payload,
                ).status_code,
                200,
            )
            self.assertEqual(
                client.post(
                    f"/api/v1/retention/enforce?project_id={p1}",
                    headers={"X-CSRF-Token": a_csrf},
                    json={"retention_days": 30},
                ).status_code,
                200,
            )
            self.assertEqual(
                client.delete(
                    f"/api/v1/data?project_id={p1}",
                    headers={"X-CSRF-Token": a_csrf},
                ).status_code,
                200,
            )
            rot_res = client.post(
                f"/api/v1/projects/{p1}/keys/{prod_key_id}/rotate",
                headers={"X-CSRF-Token": a_csrf},
                json={"revoke_old": True},
            )
            self.assertEqual(rot_res.status_code, 200, rot_res.text)
            new_kid = rot_res.json()["key_record"]["key_id"]
            self.assertEqual(
                client.delete(
                    f"/api/v1/projects/{p1}/keys/{new_kid}",
                    headers={"X-CSRF-Token": a_csrf},
                ).status_code,
                200,
            )

            # 4. OWNER also retains full admin access
            client.cookies.clear()
            o_login = client.post(
                "/api/v1/auth/login",
                json={"email": "owner@f01.ai", "password": "StrongPass123"},
            )
            self.assertEqual(o_login.status_code, 200)
            o_csrf = o_login.json()["csrf_token"]
            self.assertEqual(client.get(f"/api/v1/projects/{p1}/keys").status_code, 200)
            self.assertEqual(
                client.delete(
                    f"/api/v1/projects/{p2}?confirm=true",
                    headers={"X-CSRF-Token": o_csrf},
                ).status_code,
                200,
            )
        finally:
            self._cleanup_app(app, db_path)

    # --- F-05: Duplicate authentication cookie rejection ---

    def test_f05_duplicate_auth_cookie_helper(self) -> None:
        self.assertIsNone(find_duplicate_auth_cookie({}))
        self.assertIsNone(
            find_duplicate_auth_cookie(
                {"cookie": "theme=dark; theme=light; adomo_user_session=a; adomo_session=b"}
            )
        )
        self.assertEqual(
            find_duplicate_auth_cookie(
                {"cookie": "adomo_user_session=valid; adomo_user_session=stale"}
            ),
            "adomo_user_session",
        )
        self.assertEqual(
            find_duplicate_auth_cookie(
                {"cookie": "adomo_session=same; adomo_session=same"}
            ),
            "adomo_session",
        )
        self.assertEqual(
            find_duplicate_auth_cookie(
                {"cookie": "adomo_user_session=; adomo_user_session=abc"}
            ),
            "adomo_user_session",
        )

    def test_f05_duplicate_session_cookies_rejected_across_orderings_and_headers(self) -> None:
        app, db_path, client = self._make_app()
        try:
            with patch("ecotrace.platform.security.time.time", return_value=1_850_000_010.0):
                # Create user session
                u_data = self._signup(client, "dup@f05.ai", "F05 Org")
                u_tok = client.cookies.get("adomo_user_session", "")
                u_sid = u_data["session_id"]

                # Create dashboard session
                org = client.post(
                    "/api/v1/organizations",
                    headers={"X-Admin-Token": "p0-admin-secret-token"},
                    json={"name": "F05 Dash Org"},
                ).json()
                d_res = client.post(
                    "/api/v1/auth/session",
                    headers={"X-API-Key": org["api_key"]},
                )
                self.assertEqual(d_res.status_code, 200)
                d_tok = client.cookies.get("adomo_session", "")
                d_sid = d_res.json()["session_id"]

                client.cookies.clear()

                # Single valid user cookie + duplicate non-auth cookies -> 200
                r_single_u = client.get(
                    "/api/v1/projects",
                    headers={"Cookie": f"theme=dark; theme=light; adomo_user_session={u_tok}"},
                )
                self.assertEqual(r_single_u.status_code, 200)

                # Single valid dashboard cookie -> 200
                r_single_d = client.get(
                    "/api/v1/projects/me",
                    headers={"Cookie": f"adomo_session={d_tok}"},
                )
                self.assertEqual(r_single_d.status_code, 200)

                # Valid user + valid dashboard cookie (one of each) -> 200
                r_dual = client.get(
                    "/api/v1/auth/session",
                    headers={"Cookie": f"adomo_user_session={u_tok}; adomo_session={d_tok}"},
                )
                self.assertEqual(r_dual.status_code, 200)
                self.assertEqual(r_dual.json()["session_type"], "user")

                # Duplicate adomo_user_session in BOTH orderings & identical values -> 400 + ip: bucket
                bad_user_cookie_headers = [
                    f"adomo_user_session={u_tok}; adomo_user_session=adomo_usess_stale",
                    f"adomo_user_session=adomo_usess_stale; adomo_user_session={u_tok}",
                    f"adomo_user_session={u_tok}; adomo_user_session={u_tok}",
                ]
                for hdr in bad_user_cookie_headers:
                    app.state.db.execute("DELETE FROM rate_limit_buckets")
                    for path in (
                        "/api/v1/projects",
                        "/api/v1/auth/me",
                        "/api/v1/auth/session",
                        "/api/v1/overview",
                    ):
                        r = client.get(path, headers={"Cookie": hdr})
                        self.assertEqual(r.status_code, 400, f"{path} {hdr}: {r.text}")
                        self.assertEqual(r.json()["error"]["code"], "duplicate_auth_cookie")
                    self.assertEqual(self._buckets(app), {"ip:testclient"})
                    self.assertNotIn(f"usess:{u_sid}", self._buckets(app))

                # Duplicate adomo_session in BOTH orderings & identical values -> 400 + ip: bucket
                bad_dash_cookie_headers = [
                    f"adomo_session={d_tok}; adomo_session=adomo_sess_stale",
                    f"adomo_session=adomo_sess_stale; adomo_session={d_tok}",
                    f"adomo_session={d_tok}; adomo_session={d_tok}",
                ]
                for hdr in bad_dash_cookie_headers:
                    app.state.db.execute("DELETE FROM rate_limit_buckets")
                    for path in ("/api/v1/projects/me", "/api/v1/auth/session", "/api/v1/overview"):
                        r = client.get(path, headers={"Cookie": hdr})
                        self.assertEqual(r.status_code, 400, f"{path} {hdr}: {r.text}")
                        self.assertEqual(r.json()["error"]["code"], "duplicate_auth_cookie")
                    self.assertEqual(self._buckets(app), {"ip:testclient"})
                    self.assertNotIn(f"sess:{d_sid}", self._buckets(app))

                # Duplicate cookies across separate HTTP Cookie header lines (HTTP/2 style) -> 400
                r_multi = client.get(
                    "/api/v1/projects",
                    headers=[
                        ("Cookie", f"adomo_user_session={u_tok}"),
                        ("Cookie", "adomo_user_session=adomo_usess_other"),
                    ],
                )
                self.assertEqual(r_multi.status_code, 400)
                self.assertEqual(r_multi.json()["error"]["code"], "duplicate_auth_cookie")

                # Duplicate cookies on auth mutation & proxy routes fail 400 and leave active session intact
                for method, path in (
                    ("POST", "/api/v1/auth/login"),
                    ("POST", "/api/v1/auth/logout"),
                    ("DELETE", "/api/v1/auth/session"),
                    ("POST", "/v1/chat/completions"),
                ):
                    app.state.db.execute("DELETE FROM rate_limit_buckets")
                    r_edge = client.request(
                        method,
                        path,
                        headers={
                            "Cookie": f"adomo_user_session={u_tok}; adomo_user_session=adomo_usess_dup"
                        },
                        json={"email": "dup@f05.ai", "password": "StrongPass123"} if path.endswith("/login") else {},
                    )
                    self.assertEqual(r_edge.status_code, 400, f"{method} {path}: {r_edge.text}")
                    self.assertEqual(r_edge.json()["error"]["code"], "duplicate_auth_cookie")
                    self.assertIn("ip:testclient", self._buckets(app))
                    self.assertNotIn(f"usess:{u_sid}", self._buckets(app))
                self.assertIsNotNone(app.state.platform_store.verify_user_session(u_tok))

                # Invalid & revoked single sessions still return 401
                self.assertEqual(
                    client.get(
                        "/api/v1/projects",
                        headers={"Cookie": "adomo_user_session=adomo_usess_invalid"},
                    ).status_code,
                    401,
                )
                app.state.platform_store.revoke_user_session(u_tok)
                self.assertEqual(
                    client.get(
                        "/api/v1/projects",
                        headers={"Cookie": f"adomo_user_session={u_tok}"},
                    ).status_code,
                    401,
                )
                app.state.platform_store.revoke_dashboard_session(d_tok)
                self.assertEqual(
                    client.get(
                        "/api/v1/projects/me",
                        headers={"Cookie": f"adomo_session={d_tok}"},
                    ).status_code,
                    401,
                )
        finally:
            self._cleanup_app(app, db_path)

    # --- F-06: Auth fallback & rate-limit bucket alignment ---

    def test_f06_mixed_credentials_fail_closed_and_rate_limit_buckets_aligned(self) -> None:
        app, db_path, client = self._make_app()
        try:
            with patch("ecotrace.platform.security.time.time", return_value=1_860_000_010.0):
                u_data = self._signup(client, "user@f06.ai", "F06 User Org")
                u_sid = u_data["session_id"]
                u_csrf = u_data["csrf_token"]
                u_tok = client.cookies.get("adomo_user_session", "")

                org = client.post(
                    "/api/v1/organizations",
                    headers={"X-Admin-Token": "p0-admin-secret-token"},
                    json={"name": "F06 API Org"},
                ).json()
                api_key = org["api_key"]
                key_id = org["key_record"]["key_id"]

                client.cookies.clear()
                d_res = client.post(
                    "/api/v1/auth/session",
                    headers={"X-API-Key": api_key},
                )
                self.assertEqual(d_res.status_code, 200)
                d_sid = d_res.json()["session_id"]
                d_tok = client.cookies.get("adomo_session", "")
                client.cookies.clear()

                # 1. POST /api/v1/projects: invalid Bearer + valid user cookie -> 403 + ip: (no silent fallback)
                app.state.db.execute("DELETE FROM rate_limit_buckets")
                r_bad_bearer = client.post(
                    "/api/v1/projects",
                    headers={
                        "Authorization": "Bearer wrong-admin-token",
                        "X-CSRF-Token": u_csrf,
                        "Cookie": f"adomo_user_session={u_tok}",
                    },
                    json={"name": "Should Fail"},
                )
                self.assertEqual(r_bad_bearer.status_code, 403)
                self.assertEqual(self._buckets(app), {"ip:testclient"})

                # 2. POST /api/v1/projects: invalid X-Admin-Token + valid user cookie -> 403 + ip:
                app.state.db.execute("DELETE FROM rate_limit_buckets")
                r_bad_adm = client.post(
                    "/api/v1/projects",
                    headers={
                        "X-Admin-Token": "wrong-admin",
                        "X-CSRF-Token": u_csrf,
                        "Cookie": f"adomo_user_session={u_tok}",
                    },
                    json={"name": "Should Fail"},
                )
                self.assertEqual(r_bad_adm.status_code, 403)
                self.assertEqual(self._buckets(app), {"ip:testclient"})

                # 3. POST /api/v1/projects: X-API-Key (valid or invalid) + valid user cookie -> 403 + ip:
                for k_val in (api_key, "et_live_invalid_key"):
                    app.state.db.execute("DELETE FROM rate_limit_buckets")
                    r_key_mix = client.post(
                        "/api/v1/projects",
                        headers={
                            "X-API-Key": k_val,
                            "X-CSRF-Token": u_csrf,
                            "Cookie": f"adomo_user_session={u_tok}",
                        },
                        json={"name": "Should Fail"},
                    )
                    self.assertEqual(r_key_mix.status_code, 403)
                    self.assertEqual(self._buckets(app), {"ip:testclient"})

                # 4. POST /api/v1/projects: valid Bearer admin token + valid user cookie -> 200 + admin:token
                app.state.db.execute("DELETE FROM rate_limit_buckets")
                r_good_bearer = client.post(
                    "/api/v1/projects",
                    headers={
                        "Authorization": "Bearer p0-admin-secret-token",
                        "Cookie": f"adomo_user_session={u_tok}",
                    },
                    json={"name": "Admin Bearer Project"},
                )
                self.assertEqual(r_good_bearer.status_code, 200)
                self.assertEqual(self._buckets(app), {"admin:token"})

                # 5. POST /api/v1/projects: valid adomo_session alone -> 403 + ip: (no sess: bucket)
                app.state.db.execute("DELETE FROM rate_limit_buckets")
                r_dash_only = client.post(
                    "/api/v1/projects",
                    headers={"Cookie": f"adomo_session={d_tok}"},
                    json={"name": "Dash Cookie Project"},
                )
                self.assertEqual(r_dash_only.status_code, 403)
                self.assertEqual(self._buckets(app), {"ip:testclient"})

                # 6. POST /api/v1/projects: valid user cookie alone + CSRF -> 200 + usess:
                app.state.db.execute("DELETE FROM rate_limit_buckets")
                r_user_ok = client.post(
                    "/api/v1/projects",
                    headers={
                        "X-CSRF-Token": u_csrf,
                        "Cookie": f"adomo_user_session={u_tok}",
                    },
                    json={"name": "User Cookie Project"},
                )
                self.assertEqual(r_user_ok.status_code, 200)
                self.assertEqual(self._buckets(app), {f"usess:{u_sid}"})

                # 7. API-key-only POST /api/v1/sdk/verify never bills cookies or admin:token
                for hdrs in (
                    {"Cookie": f"adomo_user_session={u_tok}"},
                    {"Cookie": f"adomo_session={d_tok}"},
                    {"X-Admin-Token": "p0-admin-secret-token"},
                ):
                    app.state.db.execute("DELETE FROM rate_limit_buckets")
                    r = client.post("/api/v1/sdk/verify", headers=hdrs)
                    self.assertEqual(r.status_code, 401)
                    self.assertEqual(self._buckets(app), {"ip:testclient"})

                app.state.db.execute("DELETE FROM rate_limit_buckets")
                self.assertEqual(
                    client.post("/api/v1/sdk/verify", headers={"X-API-Key": api_key}).status_code,
                    200,
                )
                self.assertEqual(self._buckets(app), {f"key:{key_id}"})

                # 8. API-key-only POST /api/v1/auth/session never bills cookies or admin:token
                app.state.db.execute("DELETE FROM rate_limit_buckets")
                r_body_with_cookie = client.post(
                    "/api/v1/auth/session",
                    headers={"Cookie": f"adomo_user_session={u_tok}"},
                    json={"api_key": api_key},
                )
                self.assertEqual(r_body_with_cookie.status_code, 200)
                self.assertEqual(self._buckets(app), {"ip:testclient", "auth_ip:testclient"})
                client.cookies.clear()

                app.state.db.execute("DELETE FROM rate_limit_buckets")
                r_no_key_with_cookie = client.post(
                    "/api/v1/auth/session",
                    headers={"Cookie": f"adomo_user_session={u_tok}"},
                )
                self.assertEqual(r_no_key_with_cookie.status_code, 401)
                self.assertEqual(self._buckets(app), {"ip:testclient", "auth_ip:testclient"})

                app.state.db.execute("DELETE FROM rate_limit_buckets")
                r_hdr_key = client.post(
                    "/api/v1/auth/session",
                    headers={"X-API-Key": api_key},
                )
                self.assertEqual(r_hdr_key.status_code, 200)
                self.assertEqual(self._buckets(app), {f"key:{key_id}", "auth_ip:testclient"})
                client.cookies.clear()

                # 9. Valid X-Admin-Token cannot obtain admin:token bucket on non-admin routes
                for path in ("/api/v1/overview", "/api/v1/projects/me", "/api/v1/projects"):
                    app.state.db.execute("DELETE FROM rate_limit_buckets")
                    r = client.get(path, headers={"X-Admin-Token": "p0-admin-secret-token"})
                    self.assertEqual(r.status_code, 401)
                    self.assertEqual(self._buckets(app), {"ip:testclient"})

                # 10. User-cookie-only /api/v1/organizations/me never bills API key or dash cookie
                for hdrs in (
                    {"X-API-Key": api_key},
                    {"Cookie": f"adomo_session={d_tok}"},
                ):
                    app.state.db.execute("DELETE FROM rate_limit_buckets")
                    r = client.get("/api/v1/organizations/me", headers=hdrs)
                    self.assertEqual(r.status_code, 401)
                    self.assertEqual(self._buckets(app), {"ip:testclient"})

                # 11. Auth mutation endpoints (/auth/login) always bill ip: on general rate limiter
                app.state.db.execute("DELETE FROM rate_limit_buckets")
                r_login = client.post(
                    "/api/v1/auth/login",
                    headers={"Cookie": f"adomo_user_session={u_tok}"},
                    json={"email": "user@f06.ai", "password": "WrongPassword123"},
                )
                self.assertEqual(r_login.status_code, 401)
                self.assertEqual(
                    self._buckets(app), {"ip:testclient", "auth_ip:testclient"}
                )
                self.assertNotIn(f"usess:{u_sid}", self._buckets(app))
                self.assertNotIn(f"sess:{d_sid}", self._buckets(app))

                # 12. POST /api/v1/projects: valid API key passed as Bearer + valid user cookie -> 403 + ip:
                app.state.db.execute("DELETE FROM rate_limit_buckets")
                r_bearer_key = client.post(
                    "/api/v1/projects",
                    headers={
                        "Authorization": f"Bearer {api_key}",
                        "X-CSRF-Token": u_csrf,
                        "Cookie": f"adomo_user_session={u_tok}",
                    },
                    json={"name": "Bearer Key Should Fail"},
                )
                self.assertEqual(r_bearer_key.status_code, 403)
                self.assertEqual(self._buckets(app), {"ip:testclient"})

                # 13. Fallback-session endpoints ignore X-API-Key/Bearer headers for rate-limit identity
                for hdr_extra in ({"X-API-Key": api_key}, {"X-API-Key": "et_live_bad_key"}):
                    app.state.db.execute("DELETE FROM rate_limit_buckets")
                    r_sess_api = client.get(
                        "/api/v1/auth/session",
                        headers={**hdr_extra, "Cookie": f"adomo_user_session={u_tok}"},
                    )
                    self.assertEqual(r_sess_api.status_code, 200)
                    self.assertEqual(r_sess_api.json()["session_type"], "user")
                    self.assertEqual(self._buckets(app), {f"usess:{u_sid}"})

                # Fallback-session endpoints stay aligned with endpoint cookie fallback (invalid user + valid dash -> sess:)
                app.state.db.execute("DELETE FROM rate_limit_buckets")
                r_fb_stale = client.get(
                    "/api/v1/auth/session",
                    headers={"Cookie": f"adomo_user_session=adomo_usess_stale; adomo_session={d_tok}"},
                )
                self.assertEqual(r_fb_stale.status_code, 200)
                self.assertEqual(r_fb_stale.json()["session_type"], "api_key")
                self.assertEqual(self._buckets(app), {f"sess:{d_sid}"})
        finally:
            self._cleanup_app(app, db_path)
