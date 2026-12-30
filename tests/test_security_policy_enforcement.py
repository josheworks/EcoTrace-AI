"""Focused regression tests for Engineering Approval 06 — Security Policy Enforcement (Policies 1–6)."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
import unittest
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any
from unittest.mock import patch

from fastapi.testclient import TestClient

from ecotrace import ProviderAttempt, Span, TelemetryStatus, Trace
from ecotrace.dashboard.app import create_app
from ecotrace.exceptions import ConfigurationError
from ecotrace.platform.deployment import DeploymentConfig
from ecotrace.platform.store import hash_password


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


class TestSecurityPolicyEnforcement(unittest.TestCase):
    """Comprehensive tests for Policies 1–6 on isolated SQLite databases."""

    def _make_app(
        self,
        *,
        mode: str = "saas",
        allow_open_registration: bool = True,
        admin_token: str | None = "policy-admin-secret",
        max_projects_per_org: int | None = None,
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
            max_projects_per_org=max_projects_per_org,
            rate_limit_requests=500,
            auth_rate_limit_requests=100,
        )
        app = create_app(db_path=db_path, deployment_config=cfg)
        return app, db_path, TestClient(app)

    def _cleanup_app(self, app: Any, db_path: str) -> None:
        app.state.platform_store.close()
        if hasattr(app.state, "service") and app.state.service.storage is not None:
            app.state.service.storage.close()
        for suffix in ("", "-wal", "-shm"):
            p = Path(f"{db_path}{suffix}")
            if p.exists():
                p.unlink()

    def _signup(self, client: TestClient, email: str, org_name: str) -> dict[str, Any]:
        client.cookies.clear()
        res = client.post(
            "/api/v1/auth/signup",
            json={
                "email": email,
                "password": "StrongPassword123",
                "name": email.split("@")[0],
                "organization_name": org_name,
            },
        )
        self.assertEqual(res.status_code, 200, res.text)
        return res.json()

    def _login(self, client: TestClient, email: str, password: str) -> dict[str, Any]:
        client.cookies.clear()
        res = client.post(
            "/api/v1/auth/login",
            json={"email": email, "password": password},
        )
        self.assertEqual(res.status_code, 200, res.text)
        return res.json()

    def _add_member(
        self, app: Any, org_id: str, email: str, password: str, role: str
    ) -> str:
        store = app.state.platform_store
        user = store.create_user(
            org_id,
            email,
            name=role.title(),
            role=role,
            password_hash=hash_password(password),
        )
        return user.user_id

    # ------------------------------------------------------------------
    # POLICY 1 — Organization Project Creation & Limits
    # ------------------------------------------------------------------

    def test_policy1_project_creation_limits_and_tenant_isolation(self) -> None:
        app, db_path, client = self._make_app(max_projects_per_org=2)
        try:
            owner_a = self._signup(client, "owner@org-a.ai", "Org A")
            org_a = owner_a["active_organization"]["org_id"]

            owner_b = self._signup(client, "owner@org-b.ai", "Org B")
            org_b = owner_b["active_organization"]["org_id"]

            self._add_member(app, org_a, "member@org-a.ai", "MemberPass123", "member")
            self._add_member(app, org_a, "viewer@org-a.ai", "ViewerPass123", "viewer")

            # Viewer cannot create projects
            v_csrf = self._login(client, "viewer@org-a.ai", "ViewerPass123")["csrf_token"]
            self.assertEqual(
                client.post(
                    "/api/v1/projects",
                    headers={"X-CSRF-Token": v_csrf},
                    json={"name": "Viewer Project"},
                ).status_code,
                403,
            )

            # Member cannot create project in another organization
            m_csrf = self._login(client, "member@org-a.ai", "MemberPass123")["csrf_token"]
            self.assertEqual(
                client.post(
                    "/api/v1/projects",
                    headers={"X-CSRF-Token": m_csrf},
                    json={"name": "Cross Org Proj", "tenant_id": org_b},
                ).status_code,
                403,
            )

            # Member creates 1st project (1/2) -> allowed
            r1 = client.post(
                "/api/v1/projects",
                headers={"X-CSRF-Token": m_csrf},
                json={"name": "Org A Project 1"},
            )
            self.assertEqual(r1.status_code, 200, r1.text)
            p1_id = r1.json()["project"]["project_id"]

            # Owner creates 2nd project (2/2 — at limit) -> allowed
            self._login(client, "owner@org-a.ai", "StrongPassword123")
            o_csrf = client.get("/api/v1/auth/session").json()["csrf_token"]
            r2 = client.post(
                "/api/v1/projects",
                headers={"X-CSRF-Token": o_csrf},
                json={"name": "Org A Project 2"},
            )
            self.assertEqual(r2.status_code, 200, r2.text)

            # 3rd project beyond limit fails for owner, member, admin token, and /organizations/projects
            r3_owner = client.post(
                "/api/v1/projects",
                headers={"X-CSRF-Token": o_csrf},
                json={"name": "Org A Project 3"},
            )
            self.assertEqual(r3_owner.status_code, 409, r3_owner.text)
            self.assertIn("limit", r3_owner.text.lower())

            m_csrf = self._login(client, "member@org-a.ai", "MemberPass123")["csrf_token"]
            r3_member = client.post(
                "/api/v1/projects",
                headers={"X-CSRF-Token": m_csrf},
                json={"name": "Org A Project 3 Member"},
            )
            self.assertEqual(r3_member.status_code, 409, r3_member.text)

            r3_admin_tok = client.post(
                "/api/v1/projects",
                headers={"X-Admin-Token": "policy-admin-secret"},
                json={"name": "Org A Project 3 AdminTok", "tenant_id": org_a},
            )
            self.assertEqual(r3_admin_tok.status_code, 409, r3_admin_tok.text)

            # Mint owner admin key on p1 to test POST /api/v1/organizations/projects limit enforcement
            o_csrf = self._login(client, "owner@org-a.ai", "StrongPassword123")["csrf_token"]
            adm_key = client.post(
                f"/api/v1/projects/{p1_id}/keys",
                headers={"X-CSRF-Token": o_csrf},
                json={"name": "owner-admin", "scopes": ["admin", "ingest", "dashboard"]},
            ).json()["api_key"]
            self.assertEqual(
                client.post(
                    "/api/v1/organizations/projects",
                    headers={"X-API-Key": adm_key},
                    json={"name": "Org A Project 3 Via Key"},
                ).status_code,
                409,
            )

            # Separate org B is unaffected by Org A reaching its cap
            b_csrf = self._login(client, "owner@org-b.ai", "StrongPassword123")["csrf_token"]
            rb1 = client.post(
                "/api/v1/projects",
                headers={"X-CSRF-Token": b_csrf},
                json={"name": "Org B Project 1"},
            )
            self.assertEqual(rb1.status_code, 200, rb1.text)
            rb1_id = rb1.json()["project"]["project_id"]

            # Member of Org A cannot read Org B's project
            self._login(client, "member@org-a.ai", "MemberPass123")
            self.assertEqual(client.get(f"/api/v1/projects/{rb1_id}").status_code, 404)
        finally:
            self._cleanup_app(app, db_path)

    # ------------------------------------------------------------------
    # POLICY 2 & 3 — Restricted SDK Keys, Ingest-Only Default & Dashboard/Admin Restrictions
    # ------------------------------------------------------------------

    def test_policy2_and_3_default_ingest_only_and_member_scope_restrictions(self) -> None:
        app, db_path, client = self._make_app()
        try:
            owner = self._signup(client, "owner@keys.ai", "Keys Org")
            org_id = owner["active_organization"]["org_id"]
            o_csrf = owner["csrf_token"]
            p_res = client.post(
                "/api/v1/projects",
                headers={"X-CSRF-Token": o_csrf},
                json={"name": "Keys Project"},
            )
            self.assertEqual(p_res.status_code, 200)
            pid = p_res.json()["project"]["project_id"]

            # Omitted scopes MUST default to ingest-only even for owner
            default_key = client.post(
                f"/api/v1/projects/{pid}/keys",
                headers={"X-CSRF-Token": o_csrf},
                json={"name": "default-scope-key"},
            )
            self.assertEqual(default_key.status_code, 200, default_key.text)
            self.assertEqual(default_key.json()["key_record"]["scopes"], ["ingest"])
            default_raw = default_key.json()["api_key"]

            # Ingest-only key works for ingestion, fails for dashboard, admin, and /auth/session
            self.assertEqual(
                client.post(
                    "/api/v1/ingest/events",
                    headers={"X-API-Key": default_raw},
                    json={"provider": "openai", "model": "gpt-4o-mini"},
                ).status_code,
                200,
            )
            self.assertEqual(
                client.get("/api/v1/overview", headers={"X-API-Key": default_raw}).status_code, 403
            )
            self.assertEqual(
                client.get("/api/v1/events", headers={"X-API-Key": default_raw}).status_code, 403
            )
            self.assertEqual(
                client.post(
                    "/api/v1/auth/session", headers={"X-API-Key": default_raw}
                ).status_code,
                403,
            )

            # Owner and org admin CAN explicitly mint dashboard and admin keys
            self._add_member(app, org_id, "admin@keys.ai", "AdminPass123", "admin")
            a_csrf = self._login(client, "admin@keys.ai", "AdminPass123")["csrf_token"]
            a_dash = client.post(
                f"/api/v1/projects/{pid}/keys",
                headers={"X-CSRF-Token": a_csrf},
                json={"name": "admin-created-dash", "scopes": ["dashboard"]},
            )
            self.assertEqual(a_dash.status_code, 200, a_dash.text)
            a_adm = client.post(
                f"/api/v1/projects/{pid}/keys",
                headers={"X-CSRF-Token": a_csrf},
                json={"name": "admin-created-adm", "scopes": ["admin", "ingest", "dashboard"]},
            )
            self.assertEqual(a_adm.status_code, 200, a_adm.text)

            # Member: omitted scopes -> ingest-only; explicit ["ingest"] -> allowed
            self._add_member(app, org_id, "member@keys.ai", "MemberPass123", "member")
            m_csrf = self._login(client, "member@keys.ai", "MemberPass123")["csrf_token"]
            m_def = client.post(
                f"/api/v1/projects/{pid}/keys",
                headers={"X-CSRF-Token": m_csrf},
                json={"name": "member-default"},
            )
            self.assertEqual(m_def.status_code, 200, m_def.text)
            self.assertEqual(m_def.json()["key_record"]["scopes"], ["ingest"])

            m_ing = client.post(
                f"/api/v1/projects/{pid}/keys",
                headers={"X-CSRF-Token": m_csrf},
                json={"name": "member-ingest", "scopes": ["  INGEST  "]},
            )
            self.assertEqual(m_ing.status_code, 200, m_ing.text)
            self.assertEqual(m_ing.json()["key_record"]["scopes"], ["ingest"])

            # Member CANNOT escalate to dashboard, admin, read, or write via payload
            for bad_scopes in (
                ["dashboard"],
                ["  Dashboard  "],
                ["ingest", "dashboard"],
                ["admin"],
                ["  ADMIN  "],
                ["ingest", "admin"],
                ["read"],
                ["write"],
            ):
                r_bad = client.post(
                    f"/api/v1/projects/{pid}/keys",
                    headers={"X-CSRF-Token": m_csrf},
                    json={"name": "escalate", "scopes": bad_scopes},
                )
                self.assertEqual(r_bad.status_code, 403, f"scopes={bad_scopes}: {r_bad.text}")
                # Query-param route must enforce identically
                r_bad_q = client.post(
                    f"/api/v1/projects/keys?project_id={pid}",
                    headers={"X-CSRF-Token": m_csrf},
                    json={"name": "escalate-q", "scopes": bad_scopes},
                )
                self.assertEqual(r_bad_q.status_code, 403, f"query scopes={bad_scopes}: {r_bad_q.text}")

            # Viewer cannot mint even ingest-only keys
            self._add_member(app, org_id, "viewer@keys.ai", "ViewerPass123", "viewer")
            v_csrf = self._login(client, "viewer@keys.ai", "ViewerPass123")["csrf_token"]
            self.assertEqual(
                client.post(
                    f"/api/v1/projects/{pid}/keys",
                    headers={"X-CSRF-Token": v_csrf},
                    json={"name": "viewer-key", "scopes": ["ingest"]},
                ).status_code,
                403,
            )
        finally:
            self._cleanup_app(app, db_path)

    def test_policy2_and_3_saas_html_defaults_to_ingest_and_restricts_member_ui(self) -> None:
        html = Path("ecotrace/dashboard/static/saas.html").read_text(encoding="utf-8")
        self.assertIn('<option value="ingest" selected>ingest only</option>', html)
        self.assertIn('scopes: ["ingest"]', html)
        self.assertNotIn('scopes: ["ingest", "dashboard"]', html)
        self.assertIn("applyKeyScopeRoleRestrictions()", html)

        # Verify CSP single inline script & JS syntax
        scripts = re.findall(r"<script[^>]*>(.*?)</script>", html, flags=re.S | re.I)
        self.assertEqual(len(scripts), 1)
        node_bin = shutil.which("node")
        if node_bin:
            with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False) as tf:
                tf.write(scripts[0])
                js_path = tf.name
            try:
                proc = subprocess.run([node_bin, "--check", js_path], capture_output=True, text=True)
                self.assertEqual(proc.returncode, 0, proc.stderr)
            finally:
                Path(js_path).unlink(missing_ok=True)

    # ------------------------------------------------------------------
    # POLICY 4 & 5 — Raw Content Access Control & Explicit Project-Level Consent
    # ------------------------------------------------------------------

    def test_policy4_and_5_raw_content_strict_bool_consent_and_authorization(self) -> None:
        app, db_path, client = self._make_app()
        try:
            owner = self._signup(client, "owner@privacy.ai", "Privacy Org")
            org_id = owner["active_organization"]["org_id"]
            o_csrf = owner["csrf_token"]

            rival = self._signup(client, "owner@rival-privacy.ai", "Rival Privacy Org")
            r_csrf = rival["csrf_token"]
            rival_proj = client.post(
                "/api/v1/projects",
                headers={"X-CSRF-Token": r_csrf},
                json={"name": "Rival Proj"},
            ).json()["project"]["project_id"]

            self._add_member(app, org_id, "admin@privacy.ai", "AdminPass123", "admin")
            self._add_member(app, org_id, "member@privacy.ai", "MemberPass123", "member")
            self._add_member(app, org_id, "viewer@privacy.ai", "ViewerPass123", "viewer")

            # Member cannot enable consent on project creation
            m_csrf = self._login(client, "member@privacy.ai", "MemberPass123")["csrf_token"]
            self.assertEqual(
                client.post(
                    "/api/v1/projects",
                    headers={"X-CSRF-Token": m_csrf},
                    json={"name": "Member Consent Attempt", "capture_content_allowed": True},
                ).status_code,
                403,
            )

            # Invalid non-boolean consent values MUST be rejected (422) — never coerced via bool()
            o_csrf = self._login(client, "owner@privacy.ai", "StrongPassword123")["csrf_token"]
            for bad_consent in ("false", "true", "yes", 1, 0, None, ["true"], {"on": True}):
                r_bad = client.post(
                    "/api/v1/projects",
                    headers={"X-CSRF-Token": o_csrf},
                    json={"name": "Bad Consent", "capture_content_allowed": bad_consent},
                )
                self.assertEqual(r_bad.status_code, 422, f"consent={bad_consent!r}: {r_bad.text}")

            # Owner creates project WITHOUT consent (defaults False)
            p_res = client.post(
                "/api/v1/projects",
                headers={"X-CSRF-Token": o_csrf},
                json={"name": "Consent Project"},
            )
            self.assertEqual(p_res.status_code, 200)
            pid = p_res.json()["project"]["project_id"]
            self.assertFalse(p_res.json()["project"]["capture_content_allowed"])

            # Cross-org owner cannot enable consent on rival project
            self.assertEqual(
                client.patch(
                    f"/api/v1/projects/{rival_proj}",
                    headers={"X-CSRF-Token": o_csrf},
                    json={"capture_content_allowed": True},
                ).status_code,
                404,
            )

            # Mint owner keys with distinct scopes
            adm_key = client.post(
                f"/api/v1/projects/{pid}/keys",
                headers={"X-CSRF-Token": o_csrf},
                json={"name": "adm", "scopes": ["admin", "ingest", "dashboard"]},
            ).json()["api_key"]
            dash_key = client.post(
                f"/api/v1/projects/{pid}/keys",
                headers={"X-CSRF-Token": o_csrf},
                json={"name": "dash", "scopes": ["dashboard"]},
            ).json()["api_key"]
            read_key = client.post(
                f"/api/v1/projects/{pid}/keys",
                headers={"X-CSRF-Token": o_csrf},
                json={"name": "read", "scopes": ["read"]},
            ).json()["api_key"]

            # Seed legacy trace WITH prompt/response to verify /export redacts it when include_content=false
            trace = Trace(name="legacy_raw", project=pid)
            span = Span(trace_id=trace.trace_id, name="llm_call")
            span.attempts.append(
                ProviderAttempt(
                    trace_id=trace.trace_id,
                    span_id=span.span_id,
                    provider="openai",
                    model="gpt-4o-mini",
                    status=TelemetryStatus.SUCCESS.value,
                    prompt="TOP_SECRET_LEGACY_PROMPT",
                    response="TOP_SECRET_LEGACY_RESPONSE",
                    content_captured=True,
                )
            )
            trace.spans.append(span)
            app.state.service.storage.save_trace(trace)

            # Invalid include_content query values MUST be rejected (422); duplicates rejected (400)
            for ep in (f"/api/v1/events?project_id={pid}", f"/api/v1/export?project_id={pid}"):
                for bad_val in ("1", "0", "yes", "no", "on", "off", "t", "y", "abc", "", " true "):
                    r_bad = client.get(f"{ep}&include_content={bad_val}")
                    self.assertEqual(r_bad.status_code, 422, f"{ep} val={bad_val!r}: {r_bad.text}")
                r_dup = client.get(f"{ep}&include_content=false&include_content=true")
                self.assertEqual(r_dup.status_code, 400, f"dup {ep}: {r_dup.text}")

            # While consent is FALSE: even owner / admin key cannot pass include_content=true
            for ep in (f"/api/v1/events?project_id={pid}&include_content=true", f"/api/v1/export?project_id={pid}&include_content=true"):
                self.assertEqual(client.get(ep).status_code, 403)
                self.assertEqual(client.get(ep, headers={"X-API-Key": adm_key}).status_code, 403)

            # Enable consent (owner) and ingest raw event
            self.assertEqual(
                client.patch(
                    f"/api/v1/projects/{pid}",
                    headers={"X-CSRF-Token": o_csrf},
                    json={"capture_content_allowed": True},
                ).status_code,
                200,
            )
            self.assertEqual(
                client.post(
                    "/api/v1/ingest/events",
                    headers={"X-API-Key": adm_key},
                    json={
                        "event_id": "evt_policy_raw",
                        "provider": "openai",
                        "model": "gpt-4o-mini",
                        "prompt": "SENSITIVE_PROMPT_123",
                        "response": "SENSITIVE_RESPONSE_456",
                        "capture_content": True,
                    },
                ).status_code,
                200,
            )

            # Default reads (consent enabled, include_content omitted/false) MUST redact BOTH cloud events and legacy traces
            ev_def = client.get(f"/api/v1/events?project_id={pid}").json()
            self.assertFalse(ev_def["content_included"])
            self.assertIsNone(ev_def["events"][0].get("prompt"))
            self.assertIsNone(ev_def["events"][0].get("response"))

            exp_def = client.get(f"/api/v1/export?project_id={pid}").json()
            self.assertFalse(exp_def["content_included"])
            self.assertIsNone(exp_def["events"][0].get("prompt"))
            self.assertNotIn("TOP_SECRET_LEGACY_PROMPT", str(exp_def["traces"]))
            self.assertNotIn("TOP_SECRET_LEGACY_RESPONSE", str(exp_def["traces"]))
            self.assertFalse(exp_def["traces"][0]["spans"][0]["attempts"][0]["content_captured"])

            # Authorized owner + admin key CAN read include_content=true when consent is True
            ev_ok = client.get(f"/api/v1/events?project_id={pid}&include_content=true")
            self.assertEqual(ev_ok.status_code, 200)
            self.assertEqual(ev_ok.json()["events"][0]["prompt"], "SENSITIVE_PROMPT_123")

            exp_ok = client.get(
                f"/api/v1/export?project_id={pid}&include_content=true",
                headers={"X-API-Key": adm_key},
            )
            self.assertEqual(exp_ok.status_code, 200)
            self.assertEqual(exp_ok.json()["events"][0]["response"], "SENSITIVE_RESPONSE_456")

            # Unauthorized dashboard/read keys, member, and viewer MUST be denied (403) even with consent=True
            for bad_key in (dash_key, read_key):
                self.assertEqual(
                    client.get(
                        f"/api/v1/events?project_id={pid}&include_content=true",
                        headers={"X-API-Key": bad_key},
                    ).status_code,
                    403,
                )
                self.assertEqual(
                    client.get(
                        f"/api/v1/export?project_id={pid}&include_content=true",
                        headers={"X-API-Key": bad_key},
                    ).status_code,
                    403,
                )
            for u_email, u_pass in (
                ("member@privacy.ai", "MemberPass123"),
                ("viewer@privacy.ai", "ViewerPass123"),
            ):
                self._login(client, u_email, u_pass)
                self.assertEqual(
                    client.get(f"/api/v1/events?project_id={pid}&include_content=true").status_code,
                    403,
                )
                self.assertEqual(
                    client.get(f"/api/v1/export?project_id={pid}&include_content=true").status_code,
                    403,
                )

            # Admin user CAN read with consent=True
            a_csrf = self._login(client, "admin@privacy.ai", "AdminPass123")["csrf_token"]
            self.assertEqual(
                client.get(f"/api/v1/events?project_id={pid}&include_content=true").status_code,
                200,
            )

            # Revoke consent -> immediate 403 even for admin/owner/admin key on previously stored raw events
            self.assertEqual(
                client.patch(
                    f"/api/v1/projects/{pid}",
                    headers={"X-CSRF-Token": a_csrf},
                    json={"capture_content_allowed": False},
                ).status_code,
                200,
            )
            self.assertEqual(
                client.get(f"/api/v1/events?project_id={pid}&include_content=true").status_code,
                403,
            )
            self.assertEqual(
                client.get(
                    f"/api/v1/export?project_id={pid}&include_content=true",
                    headers={"X-API-Key": adm_key},
                ).status_code,
                403,
            )
        finally:
            self._cleanup_app(app, db_path)

    # ------------------------------------------------------------------
    # SP-01 & SP-02 — Legacy Telemetry Trace Raw-Content Redaction, Consent & Metadata
    # ------------------------------------------------------------------

    def test_sp01_and_sp02_telemetry_traces_raw_content_and_consent_enforcement(self) -> None:
        app, db_path, client = self._make_app()
        try:
            owner = self._signup(client, "owner@traces.ai", "Traces Org")
            org_id = owner["active_organization"]["org_id"]
            o_csrf = owner["csrf_token"]

            p_res = client.post(
                "/api/v1/projects",
                headers={"X-CSRF-Token": o_csrf},
                json={"name": "Traces Project"},
            )
            self.assertEqual(p_res.status_code, 200)
            pid = p_res.json()["project"]["project_id"]
            self.assertFalse(p_res.json()["project"]["capture_content_allowed"])

            rival = self._signup(client, "owner@rival-traces.ai", "Rival Traces Org")
            r_csrf = rival["csrf_token"]
            rival_proj = client.post(
                "/api/v1/projects",
                headers={"X-CSRF-Token": r_csrf},
                json={"name": "Rival Traces Proj", "capture_content_allowed": True},
            ).json()["project"]["project_id"]

            rival_trace = Trace(name="rival_raw_trace", project=rival_proj)
            r_span = Span(trace_id=rival_trace.trace_id, name="rival_llm")
            r_span.attempts.append(
                ProviderAttempt(
                    trace_id=rival_trace.trace_id,
                    span_id=r_span.span_id,
                    provider="openai",
                    model="gpt-4o-mini",
                    status=TelemetryStatus.SUCCESS.value,
                    prompt="RIVAL_SECRET_PROMPT",
                    response="RIVAL_SECRET_RESPONSE",
                    content_captured=True,
                )
            )
            rival_trace.spans.append(r_span)
            app.state.service.storage.save_trace(rival_trace)

            # Seed nested legacy trace (2 spans, 2 attempts) WITH raw prompt/response & content_captured=True
            trace = Trace(name="legacy_sp01_trace", project=pid)
            sp1 = Span(trace_id=trace.trace_id, name="span_1")
            sp1.attempts.append(
                ProviderAttempt(
                    trace_id=trace.trace_id,
                    span_id=sp1.span_id,
                    provider="openai",
                    model="gpt-4o-mini",
                    attempt_number=1,
                    status=TelemetryStatus.SUCCESS.value,
                    prompt="SP01_SECRET_PROMPT_1",
                    response="SP01_SECRET_RESPONSE_1",
                    content_captured=True,
                )
            )
            sp2 = Span(trace_id=trace.trace_id, name="span_2")
            sp2.attempts.append(
                ProviderAttempt(
                    trace_id=trace.trace_id,
                    span_id=sp2.span_id,
                    provider="anthropic",
                    model="claude-3-5-haiku",
                    attempt_number=1,
                    status=TelemetryStatus.SUCCESS.value,
                    prompt="SP01_SECRET_PROMPT_2",
                    response="SP01_SECRET_RESPONSE_2",
                    content_captured=True,
                )
            )
            trace.spans.extend([sp1, sp2])
            app.state.service.storage.save_trace(trace)

            self._add_member(app, org_id, "admin@traces.ai", "AdminPass123", "admin")
            self._add_member(app, org_id, "member@traces.ai", "MemberPass123", "member")
            self._add_member(app, org_id, "viewer@traces.ai", "ViewerPass123", "viewer")

            o_csrf = self._login(client, "owner@traces.ai", "StrongPassword123")["csrf_token"]
            adm_key = client.post(
                f"/api/v1/projects/{pid}/keys",
                headers={"X-CSRF-Token": o_csrf},
                json={"name": "adm", "scopes": ["admin", "ingest", "dashboard"]},
            ).json()["api_key"]
            dash_key = client.post(
                f"/api/v1/projects/{pid}/keys",
                headers={"X-CSRF-Token": o_csrf},
                json={"name": "dash", "scopes": ["dashboard"]},
            ).json()["api_key"]
            read_key = client.post(
                f"/api/v1/projects/{pid}/keys",
                headers={"X-CSRF-Token": o_csrf},
                json={"name": "read", "scopes": ["read"]},
            ).json()["api_key"]

            list_ep = f"/api/v1/telemetry/traces?project_id={pid}"
            item_ep = f"/api/v1/telemetry/traces/{trace.trace_id}"

            def _assert_redacted(trace_obj: dict[str, Any]) -> None:
                self.assertNotIn("SP01_SECRET_PROMPT_", str(trace_obj))
                self.assertNotIn("SP01_SECRET_RESPONSE_", str(trace_obj))
                self.assertEqual(len(trace_obj["spans"]), 2)
                for sp in trace_obj["spans"]:
                    for att in sp["attempts"]:
                        self.assertIsNone(att["prompt"])
                        self.assertIsNone(att["response"])
                        self.assertFalse(att["content_captured"])

            def _assert_unredacted(trace_obj: dict[str, Any]) -> None:
                self.assertEqual(trace_obj["spans"][0]["attempts"][0]["prompt"], "SP01_SECRET_PROMPT_1")
                self.assertEqual(trace_obj["spans"][0]["attempts"][0]["response"], "SP01_SECRET_RESPONSE_1")
                self.assertTrue(trace_obj["spans"][0]["attempts"][0]["content_captured"])
                self.assertEqual(trace_obj["spans"][1]["attempts"][0]["prompt"], "SP01_SECRET_PROMPT_2")
                self.assertEqual(trace_obj["spans"][1]["attempts"][0]["response"], "SP01_SECRET_RESPONSE_2")
                self.assertTrue(trace_obj["spans"][1]["attempts"][0]["content_captured"])

            # 1. Invalid include_content values (422) and duplicates (400) on BOTH endpoints
            for ep in (list_ep, item_ep):
                sep = "&" if "?" in ep else "?"
                for bad_val in ("1", "0", "yes", "no", "on", "off", "t", "y", "abc", "", " true "):
                    r_bad = client.get(f"{ep}{sep}include_content={bad_val}")
                    self.assertEqual(r_bad.status_code, 422, f"{ep} val={bad_val!r}: {r_bad.text}")
                r_dup = client.get(f"{ep}{sep}include_content=false&include_content=true")
                self.assertEqual(r_dup.status_code, 400, f"dup {ep}: {r_dup.text}")

            # 2. Cross-tenant single-trace access denied (403) even with include_content=true on rival consented project
            self.assertEqual(
                client.get(f"/api/v1/telemetry/traces/{rival_trace.trace_id}?include_content=true").status_code,
                403,
            )
            self.assertEqual(
                client.get(
                    f"/api/v1/telemetry/traces/{rival_trace.trace_id}?include_content=true",
                    headers={"X-API-Key": adm_key},
                ).status_code,
                403,
            )

            # 3. Default (omitted) & include_content=false preserve dashboard reads with redaction + content_captured=False
            for hdrs in ({}, {"X-API-Key": dash_key}, {"X-API-Key": read_key}, {"X-API-Key": adm_key}):
                for qs in ("", "&include_content=false"):
                    r_list = client.get(f"{list_ep}{qs}", headers=hdrs)
                    self.assertEqual(r_list.status_code, 200, r_list.text)
                    self.assertFalse(r_list.json()["content_included"])
                    _assert_redacted(r_list.json()["traces"][0])

                    item_qs = "?include_content=false" if qs else ""
                    r_item = client.get(f"{item_ep}{item_qs}", headers=hdrs)
                    self.assertEqual(r_item.status_code, 200, r_item.text)
                    _assert_redacted(r_item.json())

            # 4. Consent missing/false -> include_content=true fails closed (403) even for owner & admin key
            self.assertEqual(client.get(f"{list_ep}&include_content=true").status_code, 403)
            self.assertEqual(client.get(f"{item_ep}?include_content=true").status_code, 403)
            self.assertEqual(
                client.get(f"{list_ep}&include_content=true", headers={"X-API-Key": adm_key}).status_code,
                403,
            )
            self.assertEqual(
                client.get(f"{item_ep}?include_content=true", headers={"X-API-Key": adm_key}).status_code,
                403,
            )

            # 5. Enable project-level consent (owner)
            self.assertEqual(
                client.patch(
                    f"/api/v1/projects/{pid}",
                    headers={"X-CSRF-Token": o_csrf},
                    json={"capture_content_allowed": True},
                ).status_code,
                200,
            )

            # 6. Consent enabled + unauthorized roles/keys -> include_content=true STILL denied (403); redacted reads still 200
            for bad_key in (dash_key, read_key):
                self.assertEqual(
                    client.get(f"{list_ep}&include_content=true", headers={"X-API-Key": bad_key}).status_code,
                    403,
                )
                self.assertEqual(
                    client.get(f"{item_ep}?include_content=true", headers={"X-API-Key": bad_key}).status_code,
                    403,
                )
                _assert_redacted(client.get(list_ep, headers={"X-API-Key": bad_key}).json()["traces"][0])
                _assert_redacted(client.get(item_ep, headers={"X-API-Key": bad_key}).json())

            for u_email, u_pass in (
                ("member@traces.ai", "MemberPass123"),
                ("viewer@traces.ai", "ViewerPass123"),
            ):
                self._login(client, u_email, u_pass)
                self.assertEqual(client.get(f"{list_ep}&include_content=true").status_code, 403)
                self.assertEqual(client.get(f"{item_ep}?include_content=true").status_code, 403)
                _assert_redacted(client.get(list_ep).json()["traces"][0])
                _assert_redacted(client.get(item_ep).json())

            # 7. Consent enabled + authorized owner/admin/admin key -> include_content=true succeeds consistently on BOTH endpoints
            for hdrs in ({}, {"X-API-Key": adm_key}):
                if not hdrs:
                    self._login(client, "admin@traces.ai", "AdminPass123")
                r_list_ok = client.get(f"{list_ep}&include_content=true", headers=hdrs)
                self.assertEqual(r_list_ok.status_code, 200, r_list_ok.text)
                self.assertTrue(r_list_ok.json()["content_included"])
                _assert_unredacted(r_list_ok.json()["traces"][0])

                r_item_ok = client.get(f"{item_ep}?include_content=true", headers=hdrs)
                self.assertEqual(r_item_ok.status_code, 200, r_item_ok.text)
                _assert_unredacted(r_item_ok.json())

            # 8. Revoke consent -> immediate 403 for include_content=true even for owner/admin/admin key
            a_csrf = self._login(client, "admin@traces.ai", "AdminPass123")["csrf_token"]
            self.assertEqual(
                client.patch(
                    f"/api/v1/projects/{pid}",
                    headers={"X-CSRF-Token": a_csrf},
                    json={"capture_content_allowed": False},
                ).status_code,
                200,
            )
            self.assertEqual(client.get(f"{list_ep}&include_content=true").status_code, 403)
            self.assertEqual(client.get(f"{item_ep}?include_content=true").status_code, 403)
            self.assertEqual(
                client.get(f"{list_ep}&include_content=true", headers={"X-API-Key": adm_key}).status_code,
                403,
            )
            self.assertEqual(
                client.get(f"{item_ep}?include_content=true", headers={"X-API-Key": adm_key}).status_code,
                403,
            )
            # Redacted read still works with content_captured=False
            _assert_redacted(client.get(list_ep, headers={"X-API-Key": adm_key}).json()["traces"][0])
            _assert_redacted(client.get(item_ep, headers={"X-API-Key": adm_key}).json())
        finally:
            self._cleanup_app(app, db_path)

    # ------------------------------------------------------------------
    # POLICY 6 — SaaS & Self-Hosted Open Registration Enforcement & Env Precedence
    # ------------------------------------------------------------------

    def test_policy6_open_registration_enforced_in_saas_and_self_hosted(self) -> None:
        for mode in ("saas", "self_hosted"):
            app_c, db_c, c_closed = self._make_app(mode=mode, allow_open_registration=False)
            try:
                r_block = c_closed.post(
                    "/api/v1/auth/signup",
                    json={
                        "email": f"blocked@{mode}.local",
                        "password": "StrongPassword123",
                        "organization_name": "Blocked Org",
                    },
                )
                self.assertEqual(r_block.status_code, 403, f"mode={mode}: {r_block.text}")
                self.assertIn("disabled", r_block.text.lower())

                # Authorized admin provisioning & existing user login still work
                r_org = c_closed.post(
                    "/api/v1/organizations",
                    headers={"X-Admin-Token": "policy-admin-secret"},
                    json={"name": f"Admin Org {mode}"},
                )
                self.assertEqual(r_org.status_code, 200, r_org.text)
                org_id = r_org.json()["organization"]["org_id"]
                adm_key = r_org.json()["api_key"]
                r_user = c_closed.post(
                    "/api/v1/organizations/users",
                    headers={"X-API-Key": adm_key},
                    json={"email": f"invited@{mode}.local", "role": "member", "name": "Invited"},
                )
                self.assertEqual(r_user.status_code, 200, r_user.text)
                app_c.state.platform_store.create_user(
                    org_id,
                    f"existing@{mode}.local",
                    name="Existing",
                    role="owner",
                    password_hash=hash_password("ExistingPassword123"),
                )
                self.assertEqual(
                    c_closed.post(
                        "/api/v1/auth/login",
                        json={"email": f"existing@{mode}.local", "password": "ExistingPassword123"},
                    ).status_code,
                    200,
                )
            finally:
                self._cleanup_app(app_c, db_c)

            app_o, db_o, c_open = self._make_app(mode=mode, allow_open_registration=True)
            try:
                self.assertEqual(
                    c_open.post(
                        "/api/v1/auth/signup",
                        json={
                            "email": f"open@{mode}.local",
                            "password": "StrongPassword123",
                            "organization_name": "Open Org",
                        },
                    ).status_code,
                    200,
                )
            finally:
                self._cleanup_app(app_o, db_o)

        # Even when admin_token=None and allow_open_registration=True, junk admin header fails closed
        app_no_adm, db_no_adm, c_no_adm = self._make_app(
            mode="self_hosted", allow_open_registration=True, admin_token=None
        )
        try:
            self.assertEqual(
                c_no_adm.post(
                    "/api/v1/projects",
                    headers={"X-Admin-Token": "invalid-junk"},
                    json={"name": "Should Fail Closed"},
                ).status_code,
                403,
            )
            self.assertEqual(
                c_no_adm.post(
                    "/api/v1/projects",
                    headers={"Authorization": "Bearer invalid-junk"},
                    json={"name": "Should Fail Closed Too"},
                ).status_code,
                403,
            )
        finally:
            self._cleanup_app(app_no_adm, db_no_adm)

    def test_policy1_and_6_env_alias_precedence_and_validation(self) -> None:
        base_env = {
            k: v
            for k, v in os.environ.items()
            if not k.startswith(("ECOTRACE_", "ADOMO_"))
        }
        # Defaults fail closed
        with patch.dict(os.environ, base_env, clear=True):
            cfg = DeploymentConfig.from_env()
            self.assertFalse(cfg.allow_open_registration)
            self.assertIsNone(cfg.max_projects_per_org)

        # ADOMO_* aliases work when ECOTRACE_* unset
        with patch.dict(
            os.environ,
            {
                **base_env,
                "ADOMO_MODE": "saas",
                "ADOMO_ALLOW_OPEN_REGISTRATION": "true",
                "ADOMO_MAX_PROJECTS_PER_ORG": "5",
            },
            clear=True,
        ):
            cfg = DeploymentConfig.from_env()
            self.assertEqual(cfg.mode, "saas")
            self.assertTrue(cfg.allow_open_registration)
            self.assertEqual(cfg.max_projects_per_org, 5)

        # ECOTRACE_* takes precedence over ADOMO_* (including explicit false and empty string failing closed)
        with patch.dict(
            os.environ,
            {
                **base_env,
                "ECOTRACE_ALLOW_OPEN_REGISTRATION": "false",
                "ADOMO_ALLOW_OPEN_REGISTRATION": "true",
                "ECOTRACE_MAX_PROJECTS_PER_ORG": "3",
                "ADOMO_MAX_PROJECTS_PER_ORG": "99",
            },
            clear=True,
        ):
            cfg = DeploymentConfig.from_env()
            self.assertFalse(cfg.allow_open_registration)
            self.assertEqual(cfg.max_projects_per_org, 3)

        with patch.dict(
            os.environ,
            {
                **base_env,
                "ECOTRACE_ALLOW_OPEN_REGISTRATION": "",
                "ADOMO_ALLOW_OPEN_REGISTRATION": "true",
            },
            clear=True,
        ):
            self.assertFalse(DeploymentConfig.from_env().allow_open_registration)

        # Typos / non-true fail closed
        for raw_val in ("1", "yes", "treu", "FALSE", "0"):
            with patch.dict(
                os.environ,
                {**base_env, "ECOTRACE_ALLOW_OPEN_REGISTRATION": raw_val},
                clear=True,
            ):
                self.assertFalse(DeploymentConfig.from_env().allow_open_registration)

        # Invalid max_projects_per_org rejected
        for bad_max in ("0", "-2", "abc"):
            with patch.dict(
                os.environ,
                {**base_env, "ECOTRACE_MAX_PROJECTS_PER_ORG": bad_max},
                clear=True,
            ):
                with self.assertRaises(ConfigurationError):
                    DeploymentConfig.from_env()


@unittest.skipUnless(
    _LIVE_PG_READY,
    "Live PostgreSQL policy tests require ECOTRACE_DATABASE_URL and psycopg/psycopg2",
)
class TestSecurityPolicyLivePostgres(unittest.TestCase):
    """Verify PostgreSQL 16 row-locking enforcement of org project limits and SaaS closed signup."""

    def test_live_pg_concurrent_project_creation_respects_limit(self) -> None:
        tag = uuid.uuid4().hex[:8]
        cfg = DeploymentConfig(
            mode="saas",
            storage_backend="postgres",
            database_url=_PG_DSN,
            admin_token="pg-policy-admin",
            require_dashboard_auth=True,
            allow_open_registration=False,
            max_projects_per_org=2,
            workers=1,
            rate_limit_requests=500,
        )
        app = create_app(deployment_config=cfg)
        store = app.state.platform_store
        org_id: str | None = None
        try:
            org = store.create_organization(name=f"PG Limit Org {tag}")
            org_id = org.org_id
            user = store.create_user(
                org_id,
                f"limit-{tag}@policy.local",
                name="Limit",
                role="member",
                password_hash=hash_password("StrongPassword123"),
            )

            def _attempt(idx: int) -> int:
                c = TestClient(app)
                l_res = c.post(
                    "/api/v1/auth/login",
                    json={"email": f"limit-{tag}@policy.local", "password": "StrongPassword123"},
                )
                assert l_res.status_code == 200, l_res.text
                csrf = l_res.json()["csrf_token"]
                return c.post(
                    "/api/v1/projects",
                    headers={"X-CSRF-Token": csrf},
                    json={"name": f"Concurrent Proj {tag}-{idx}"},
                ).status_code

            with ThreadPoolExecutor(max_workers=5) as pool:
                codes = list(pool.map(_attempt, range(5)))

            self.assertEqual(codes.count(200), 2, f"Expected exactly 2 created projects, got {codes}")
            self.assertEqual(codes.count(409), 3, f"Expected exactly 3 limit denials, got {codes}")
            self.assertEqual(store.count_projects(org_id), 2)
        finally:
            if org_id:
                for p in store.list_projects(tenant_id=org_id):
                    store.delete_project(p.project_id, tenant_id=org_id)
                store.db.execute("DELETE FROM organization_memberships WHERE organization_id = ?", (org_id,))
                store.db.execute("DELETE FROM user_sessions WHERE active_org_id = ?", (org_id,))
                store.db.execute("DELETE FROM audit_logs WHERE tenant_id = ?", (org_id,))
                store.db.execute("DELETE FROM organizations WHERE org_id = ?", (org_id,))
            store.db.execute("DELETE FROM users WHERE email = ?", (f"limit-{tag}@policy.local",))
            store.close()
            if hasattr(app.state, "storage") and app.state.storage is not None:
                app.state.storage.close()
