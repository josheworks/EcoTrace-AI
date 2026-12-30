"""P1 Remediation Regression Tests (F-02, F-03, F-04, F-07, F-11)."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from unittest.mock import patch

from fastapi.testclient import TestClient

from ecotrace.dashboard.app import create_app
from ecotrace.exceptions import ConfigurationError
from ecotrace.platform.deployment import DeploymentConfig
from ecotrace.platform.usage import QuotaPolicy

SAAS_HTML_PATH = (
    Path(__file__).resolve().parent.parent
    / "ecotrace"
    / "dashboard"
    / "static"
    / "saas.html"
)


class TestP1Remediation(unittest.TestCase):
    """Verify F-02, F-03, F-04, F-07, and F-11 fixes without regressing P0 protections."""

    def _make_app(
        self,
        *,
        mode: str = "saas",
        public_base_url: str | None = None,
        cors_origins: list[str] | None = None,
        trusted_proxies: list[str] | None = None,
        admin_token: str | None = "p1-admin-secret-token",
    ) -> tuple[Any, str, TestClient]:
        tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        db_path = tmp.name
        tmp.close()
        cfg = DeploymentConfig(
            mode=mode,
            sqlite_path=db_path,
            admin_token=admin_token,
            require_dashboard_auth=True,
            allow_open_registration=True,
            rate_limit_requests=500,
            auth_rate_limit_requests=100,
            public_base_url=public_base_url,
            cors_origins=cors_origins or [],
            trusted_proxies=trusted_proxies or [],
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
    def _signup_and_project(
        client: TestClient, email: str, org_name: str, proj_name: str = "P1 App"
    ) -> tuple[str, str, str]:
        s = client.post(
            "/api/v1/auth/signup",
            json={
                "email": email,
                "password": "StrongPass123",
                "organization_name": org_name,
            },
        )
        assert s.status_code == 200, s.text
        csrf = s.json()["csrf_token"]
        org_id = s.json()["active_organization"]["org_id"]
        p = client.post(
            "/api/v1/projects",
            headers={"X-CSRF-Token": csrf},
            json={"name": proj_name},
        )
        assert p.status_code == 200, p.text
        return csrf, org_id, p.json()["project"]["project_id"]

    # --- F-02: Reaped pending reservations free quota while preserving real cancelled streaming usage ---

    def test_f02_reaped_reservations_free_quota_while_preserving_real_cancelled_and_pending(
        self,
    ) -> None:
        app, db_path, client = self._make_app()
        try:
            _csrf, _org_id, proj_id = self._signup_and_project(
                client, "quota@f02.ai", "F02 Org"
            )
            ledger = app.state.usage_ledger
            policy = QuotaPolicy(max_logical_requests=1)
            old_iso = (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat()
            now_iso = datetime.now(timezone.utc).isoformat()

            # 1. Insert stale pending reservation -> blocks quota while still pending
            app.state.db.execute(
                """
                INSERT INTO usage_ledger
                    (entry_id, project_id, trace_id, recorded_at, trace_started_at,
                     logical_requests, provider_attempts, retry_attempts, fallback_attempts,
                     usage_available, status, metadata)
                VALUES (?, ?, ?, ?, ?, 1, 1, 0, 0, 0, 'pending', ?)
                """,
                ("ldg_stale", proj_id, "evt_stale_1", old_iso, old_iso, json.dumps({"reserved": True})),
            )
            with ledger.atomic_project_transaction(proj_id) as conn:
                already, q_status = ledger.check_quota_and_replay_on_conn(
                    conn, proj_id, "evt_new_1", policy
                )
            self.assertFalse(already)
            assert q_status is not None
            self.assertFalse(q_status.allowed)

            # 2. Reap stale pending reservation -> status stays 'cancelled', counts zeroed, quota restored
            reaped = ledger.reap_stale_pending_reservations(max_age_seconds=600)
            self.assertEqual(reaped, 1)
            row = app.state.db.fetchone(
                "SELECT status, logical_requests, provider_attempts, metadata FROM usage_ledger WHERE entry_id = 'ldg_stale'"
            )
            self.assertEqual(row["status"], "cancelled")
            self.assertEqual(int(row["logical_requests"]), 0)
            self.assertEqual(int(row["provider_attempts"]), 0)
            self.assertTrue(json.loads(row["metadata"]).get("reaped"))

            self.assertEqual(ledger.get_project_usage(proj_id)["logical_requests"], 0)
            self.assertEqual(ledger.get_project_usage(proj_id)["provider_attempts"], 0)
            with ledger.atomic_project_transaction(proj_id) as conn:
                already2, q_status2 = ledger.check_quota_and_replay_on_conn(
                    conn, proj_id, "evt_new_1", policy
                )
            self.assertFalse(already2)
            assert q_status2 is not None
            self.assertTrue(q_status2.allowed)

            # 3. Legacy pre-fix reaped row (status='cancelled' with {"reserved": true}, logical_requests=1) also excluded
            app.state.db.execute(
                """
                INSERT INTO usage_ledger
                    (entry_id, project_id, trace_id, recorded_at, trace_started_at,
                     logical_requests, provider_attempts, retry_attempts, fallback_attempts,
                     usage_available, status, metadata)
                VALUES (?, ?, ?, ?, ?, 1, 1, 0, 0, 0, 'cancelled', ?)
                """,
                ("ldg_legacy_reaped", proj_id, "evt_legacy_reaped", old_iso, old_iso, json.dumps({"reserved": True})),
            )
            self.assertEqual(ledger.get_project_usage(proj_id)["logical_requests"], 0)
            with ledger.atomic_project_transaction(proj_id) as conn:
                _, q_status_leg = ledger.check_quota_and_replay_on_conn(
                    conn, proj_id, "evt_new_2", policy
                )
            assert q_status_leg is not None
            self.assertTrue(q_status_leg.allowed)

            # 4. Real client-disconnected streaming request (status='cancelled', no reserved/reaped flag) STILL counts!
            app.state.db.execute(
                """
                INSERT INTO usage_ledger
                    (entry_id, project_id, trace_id, recorded_at, trace_started_at,
                     logical_requests, provider_attempts, retry_attempts, fallback_attempts,
                     reported_total_tokens, usage_available, status, metadata)
                VALUES (?, ?, ?, ?, ?, 1, 1, 0, 0, 42, 1, 'cancelled', ?)
                """,
                (
                    "ldg_real_cancel",
                    proj_id,
                    "evt_real_cancel",
                    now_iso,
                    now_iso,
                    json.dumps({"final_provider": "openai", "final_model": "gpt-4o-mini", "integration_source": "proxy"}),
                ),
            )
            usage_after = ledger.get_project_usage(proj_id)
            self.assertEqual(usage_after["logical_requests"], 1)
            self.assertEqual(usage_after["provider_attempts"], 1)
            self.assertEqual(usage_after["reported_total_tokens"], 42)
            with ledger.atomic_project_transaction(proj_id) as conn:
                _, q_status_real = ledger.check_quota_and_replay_on_conn(
                    conn, proj_id, "evt_new_3", policy
                )
            assert q_status_real is not None
            self.assertFalse(q_status_real.allowed)
        finally:
            self._cleanup_app(app, db_path)

    # --- F-03: Recommendations contract matches saas.html ---

    def test_f03_recommendations_contract_matches_saas_html(self) -> None:
        app, db_path, client = self._make_app()
        try:
            csrf, _org_id, proj_id = self._signup_and_project(
                client, "recs@f03.ai", "F03 Org"
            )
            key_res = client.post(
                f"/api/v1/projects/{proj_id}/keys",
                headers={"X-CSRF-Token": csrf},
                json={"name": "f03-key", "scopes": ["ingest", "dashboard"]},
            )
            api_key = key_res.json()["api_key"]

            # Ingest identical prompts to trigger at least one recommendation
            for i in range(4):
                r = client.post(
                    "/api/v1/ingest/events",
                    headers={"X-API-Key": api_key},
                    json={
                        "event_id": f"evt_f03_{i}",
                        "provider": "openai",
                        "model": "gpt-4o-mini",
                        "prompt": "Repeat exact billing FAQ answer please",
                        "input_tokens": 100,
                        "output_tokens": 50,
                        "total_tokens": 150,
                        "latency_ms": 200.0,
                    },
                )
                self.assertEqual(r.status_code, 200, r.text)

            rec_res = client.get(f"/api/v1/recommendations?project_id={proj_id}")
            self.assertEqual(rec_res.status_code, 200)
            recs = rec_res.json()["recommendations"]
            self.assertGreaterEqual(len(recs), 1)
            self.assertIn("finding", recs[0])
            self.assertIn("explanation", recs[0])
            self.assertNotIn("description", recs[0])
            self.assertNotIn("summary", recs[0])

            html = SAAS_HTML_PATH.read_text(encoding="utf-8")
            self.assertIn("r.finding", html)
            self.assertIn("r.explanation", html)
            self.assertIn("r.expected_benefit", html)
            self.assertIn("r.confidence_label", html)
            self.assertIn("No optimization recommendations generated yet.", html)
        finally:
            self._cleanup_app(app, db_path)

    # --- F-04: Scoped one-time API key & zero cross-org/project leakage in saas.html ---

    def test_f04_one_time_api_key_scoped_and_cleared_in_saas_html(self) -> None:
        html = SAAS_HTML_PATH.read_text(encoding="utf-8")
        # Scoping helpers exist and replace unscoped state.oneTimeApiKey reads
        self.assertIn("function setOneTimeApiKey(rawKey, projectId, orgId)", html)
        self.assertIn("function getScopedOneTimeKey(projectId)", html)
        self.assertIn("function clearOneTimeApiKey()", html)
        self.assertIn("getScopedOneTimeKey(projectId || state.selectedProjectId)", html)
        self.assertNotIn("state.oneTimeApiKey || \"your_project_api_key\"", html)
        self.assertIn("renderSdkSnippets($(\"onb-sdk-snippets\"), setup, pid);", html)
        self.assertIn("renderSdkSnippets($(\"setup-snippets-box\"), setup, pid);", html)
        # Verify clearing hooks on org switch, project switch, logout, new project, delete
        self.assertGreaterEqual(html.count("clearOneTimeApiKey()"), 6)

        # Behavior check via Node.js if available
        node_bin = shutil.which("node")
        if node_bin:
            js_test = r"""
const fs = require("fs");
const html = fs.readFileSync(process.argv[1], "utf8");
const m = html.match(/<script>([\s\S]*?)<\/script>/);
if (!m) process.exit(2);
const src = m[1];
const helperSrc = src.slice(src.indexOf("function getCurrentOrgId()"), src.indexOf("function resetDeleteProjectConfirm()"));
const els = {
  "onb-once-key-box": { classList: { add(){}, remove(){} } },
  "onb-once-key-value": { textContent: "" },
  "keys-once-box": { classList: { add(){}, remove(){} } },
  "keys-once-value": { textContent: "" },
};
const state = { organization: { org_id: "org_a" }, oneTimeApiKey: null };
const $ = (id) => els[id] || null;
eval(helperSrc);
setOneTimeApiKey("et_live_secret_a1", "proj_a1", "org_a");
if (getScopedOneTimeKey("proj_a1") !== "et_live_secret_a1") process.exit(10);
if (getScopedOneTimeKey("proj_a2") !== null) process.exit(11);
state.organization = { org_id: "org_b" };
if (getScopedOneTimeKey("proj_a1") !== null) process.exit(12);
clearOneTimeApiKey();
state.organization = { org_id: "org_a" };
if (getScopedOneTimeKey("proj_a1") !== null) process.exit(13);
console.log("NODE_F04_OK");
"""
            proc = subprocess.run(
                [node_bin, "-e", js_test, str(SAAS_HTML_PATH)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("NODE_F04_OK", proc.stdout)

    # --- F-07: Public base URL validation & Host header injection guard ---

    def test_f07_public_base_url_validation_and_env_alias(self) -> None:
        cfg = DeploymentConfig(public_base_url="https://api.adomo.cloud/")
        self.assertEqual(cfg.public_base_url, "https://api.adomo.cloud")

        with patch.dict(os.environ, {"ADOMO_PUBLIC_BASE_URL": "https://cloud.example.com/"}, clear=False):
            os.environ.pop("ECOTRACE_PUBLIC_BASE_URL", None)
            self.assertEqual(DeploymentConfig.from_env().public_base_url, "https://cloud.example.com")

        with patch.dict(
            os.environ,
            {
                "ECOTRACE_PUBLIC_BASE_URL": "https://primary.example.com",
                "ADOMO_PUBLIC_BASE_URL": "https://alias.example.com",
            },
            clear=False,
        ):
            self.assertEqual(DeploymentConfig.from_env().public_base_url, "https://primary.example.com")

        for bad_url in (
            "ftp://bad.example.com",
            "https://user:pass@adomo.cloud",
            "https://adomo.cloud/subpath",
            "https://adomo.cloud?foo=bar",
            "https://adomo.cloud#frag",
            "https://adomo.cloud\r\nX-Injected: 1",
            "https://adomo.cloud:99999",
        ):
            with self.assertRaises(ConfigurationError, msg=bad_url):
                DeploymentConfig(public_base_url=bad_url)

    def test_f07_sdk_setup_blocks_spoofed_and_malformed_host_headers(self) -> None:
        # 1. Explicit public_base_url always wins over spoofed Host / X-Forwarded-Proto
        app, db_path, client = self._make_app(public_base_url="https://api.adomo.example")
        try:
            _csrf, _org_id, proj_id = self._signup_and_project(
                client, "host1@f07.ai", "F07 Org 1"
            )
            res = client.get(
                f"/api/v1/projects/{proj_id}/sdk-setup",
                headers={"Host": "evil.attacker.invalid", "X-Forwarded-Proto": "http"},
            )
            self.assertEqual(res.status_code, 200)
            body = res.json()
            self.assertEqual(body["endpoint"], "https://api.adomo.example")
            self.assertIn("ADOMO_ENDPOINT=https://api.adomo.example", body["env_vars"])
            self.assertNotIn("evil.attacker.invalid", json.dumps(body))
        finally:
            self._cleanup_app(app, db_path)

        # 2. Without public_base_url in SaaS mode: spoofed/malformed -> https://adomo.cloud; CORS/loopback allowed
        app2, db_path2, client2 = self._make_app(cors_origins=["https://portal.adomo.cloud"])
        try:
            _csrf2, _org_id2, proj_id2 = self._signup_and_project(
                client2, "host2@f07.ai", "F07 Org 2"
            )
            for bad_host in (
                "evil.example",
                "attacker.example:8443",
                "user@adomo.cloud",
                "adomo.cloud/injected",
                "adomo.cloud?x=1",
                "adomo.cloud:99999",
            ):
                r = client2.get(
                    f"/api/v1/projects/{proj_id2}/sdk-setup",
                    headers={"Host": bad_host},
                )
                self.assertEqual(r.status_code, 200, bad_host)
                self.assertEqual(r.json()["endpoint"], "https://adomo.cloud", bad_host)
                self.assertNotIn("evil.example", json.dumps(r.json()))
                self.assertNotIn("attacker.example", json.dumps(r.json()))

            # Untrusted peer cannot elevate scheme via X-Forwarded-Proto
            r_untrusted_xfp = client2.get(
                f"/api/v1/projects/{proj_id2}/sdk-setup",
                headers={"Host": "portal.adomo.cloud", "X-Forwarded-Proto": "https"},
            )
            self.assertEqual(r_untrusted_xfp.status_code, 200)
            self.assertEqual(r_untrusted_xfp.json()["endpoint"], "http://portal.adomo.cloud")

            r_local = client2.get(f"/api/v1/projects/{proj_id2}/sdk-setup")
            self.assertEqual(r_local.status_code, 200)
            self.assertEqual(r_local.json()["endpoint"], "http://testserver")
        finally:
            self._cleanup_app(app2, db_path2)

        # 3. Trusted proxy peer honors X-Forwarded-Proto=https
        app3, db_path3, client3 = self._make_app(
            cors_origins=["https://portal.adomo.cloud"],
            trusted_proxies=["10.0.0.0/8"],
        )
        try:
            import asyncio
            import httpx

            csrf3, _org_id3, proj_id3 = self._signup_and_project(
                client3, "host3@f07.ai", "F07 Org 3"
            )
            k3 = client3.post(
                f"/api/v1/projects/{proj_id3}/keys",
                headers={"X-CSRF-Token": csrf3},
                json={"name": "dash", "scopes": ["dashboard"]},
            ).json()["api_key"]

            async def _check_trusted() -> None:
                transport = httpx.ASGITransport(app=app3, client=("10.0.0.5", 44321))
                async with httpx.AsyncClient(transport=transport, base_url="http://portal.adomo.cloud") as ac:
                    r_allowed = await ac.get(
                        f"/api/v1/projects/{proj_id3}/sdk-setup",
                        headers={
                            "Host": "portal.adomo.cloud",
                            "X-API-Key": k3,
                            "X-Forwarded-Proto": "https",
                        },
                    )
                    self.assertEqual(r_allowed.status_code, 200)
                    self.assertEqual(r_allowed.json()["endpoint"], "https://portal.adomo.cloud")

            asyncio.run(_check_trusted())
        finally:
            self._cleanup_app(app3, db_path3)

    # --- F-11: Destructive UI confirmations & clearable retention_days ---

    def test_f11_nullable_retention_and_delete_confirm_semantics(self) -> None:
        app, db_path, client = self._make_app()
        try:
            csrf, _org_id, proj_id = self._signup_and_project(
                client, "ret@f11.ai", "F11 Org", proj_name="Ret Project"
            )
            # Set retention_days=30, then clear to null
            r_set = client.patch(
                f"/api/v1/projects/{proj_id}",
                headers={"X-CSRF-Token": csrf},
                json={"retention_days": 30},
            )
            self.assertEqual(r_set.status_code, 200)
            self.assertEqual(r_set.json()["project"]["retention_days"], 30)

            r_clear = client.patch(
                f"/api/v1/projects/{proj_id}",
                headers={"X-CSRF-Token": csrf},
                json={"retention_days": None},
            )
            self.assertEqual(r_clear.status_code, 200)
            self.assertIsNone(r_clear.json()["project"]["retention_days"])

            # Invalid confirm rejected; matching project_id confirm succeeds
            r_bad_del = client.delete(
                f"/api/v1/projects/{proj_id}?confirm=wrong",
                headers={"X-CSRF-Token": csrf},
            )
            self.assertEqual(r_bad_del.status_code, 422)
            r_ok_del = client.delete(
                f"/api/v1/projects/{proj_id}?confirm={proj_id}",
                headers={"X-CSRF-Token": csrf},
            )
            self.assertEqual(r_ok_del.status_code, 200)
            self.assertEqual(r_ok_del.json()["status"], "deleted")

            # Verify saas.html UI confirmation controls, ?confirm=<pid>, retention_days=null, & CSP hygiene
            html = SAAS_HTML_PATH.read_text(encoding="utf-8")
            self.assertIn("id=\"delete-project-confirm-box\"", html)
            self.assertIn("id=\"delete-project-confirm-input\"", html)
            self.assertIn("id=\"btn-confirm-delete-project\" disabled", html)
            self.assertIn("id=\"btn-cancel-delete-project\"", html)
            self.assertIn("\"?confirm=\" + encodeURIComponent(pid)", html)
            self.assertIn("pendingRevokeKeyId", html)
            self.assertIn("Confirm Revoke", html)
            self.assertIn("body.retention_days = null;", html)
            self.assertNotIn("localStorage.", html)
            self.assertNotIn("sessionStorage.", html)
            self.assertIsNone(
                re.search(r"\bon(?:click|change|input|submit)=", html, flags=re.IGNORECASE)
            )
            self.assertEqual(len(re.findall(r"<script>(.*?)</script>", html, flags=re.DOTALL)), 1)
        finally:
            self._cleanup_app(app, db_path)
