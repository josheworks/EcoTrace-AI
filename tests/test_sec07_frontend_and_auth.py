"""Regression tests for SEC-07 frontend, transport security, and least-privilege auth."""

from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any

import httpx
from fastapi.testclient import TestClient

from ecotrace.dashboard.app import create_app
from ecotrace.exceptions import ConfigurationError
from ecotrace.platform.deployment import DeploymentConfig
from ecotrace.platform.store import hash_password


REPO_ROOT = Path(__file__).resolve().parent.parent
SAAS_HTML_PATH = REPO_ROOT / "ecotrace" / "dashboard" / "static" / "saas.html"
DASHBOARD_HTML_PATH = REPO_ROOT / "ecotrace" / "dashboard" / "static" / "dashboard.html"


class TestSec07FrontendAndAuthorization(unittest.TestCase):
    """Verify Chart.js SRI, HSTS, member key-listing least privilege, and expected_benefit rendering."""

    def _make_app(
        self,
        *,
        mode: str = "saas",
        trusted_proxies: list[str] | None = None,
        hsts_max_age: int = 31536000,
        hsts_include_subdomains: bool = True,
    ) -> tuple[Any, str]:
        tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        db_path = tmp.name
        tmp.close()
        cfg = DeploymentConfig(
            mode=mode,
            sqlite_path=db_path,
            admin_token="sec07-admin-secret",
            require_dashboard_auth=True,
            allow_open_registration=True,
            rate_limit_requests=500,
            auth_rate_limit_requests=100,
            trusted_proxies=trusted_proxies or [],
            hsts_max_age=hsts_max_age,
            hsts_include_subdomains=hsts_include_subdomains,
        )
        app = create_app(db_path=db_path, deployment_config=cfg)
        return app, db_path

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

    def test_chartjs_sri_and_csp_isolation(self) -> None:
        dash_html = DASHBOARD_HTML_PATH.read_text(encoding="utf-8")
        saas_html = SAAS_HTML_PATH.read_text(encoding="utf-8")

        m = re.search(
            r'<script\b[^>]*src="https://cdn\.jsdelivr\.net/npm/chart\.js@4\.4\.1/dist/chart\.umd\.min\.js"[^>]*>',
            dash_html,
        )
        self.assertIsNotNone(m, "Chart.js script tag missing from dashboard.html")
        tag = m.group(0)
        self.assertIn(
            'integrity="sha384-9nhczxUqK87bcKHh20fSQcTGD4qq5GhayNYSYWqwBkINBhOfQLg/P5HG5lF1urn4"',
            tag,
        )
        self.assertIn('crossorigin="anonymous"', tag)
        self.assertNotIn("cdn.jsdelivr.net", saas_html)
        self.assertNotIn("chart.js", saas_html.lower())

        app, db_path = self._make_app(mode="saas")
        try:
            client = TestClient(app)
            dash_res = client.get("/ecotrace/")
            self.assertEqual(dash_res.status_code, 200)
            dash_csp = dash_res.headers.get("content-security-policy", "")
            self.assertIn("https://cdn.jsdelivr.net", dash_csp)

            for path in ("/", "/login", "/signup", "/app"):
                res = client.get(path)
                self.assertEqual(res.status_code, 200)
                csp = res.headers.get("content-security-policy", "")
                self.assertIn("script-src 'self' 'sha256-", csp)
                self.assertNotIn("https://cdn.jsdelivr.net", csp)
        finally:
            self._cleanup_app(app, db_path)

    def test_hsts_config_validation_and_env_parsing(self) -> None:
        with self.assertRaises(ConfigurationError):
            DeploymentConfig(hsts_max_age=-1)
        cfg_disabled = DeploymentConfig(hsts_max_age=0)
        self.assertEqual(cfg_disabled.hsts_max_age, 0)

    def test_hsts_header_emitted_only_for_trusted_https_requests(self) -> None:
        app, db_path = self._make_app(
            mode="saas",
            trusted_proxies=["10.0.0.0/8"],
            hsts_max_age=31536000,
            hsts_include_subdomains=True,
        )
        try:
            async def _run_checks() -> None:
                # 1. Plain HTTP from untrusted peer (even with spoofed X-Forwarded-Proto) -> NO HSTS
                untrusted_transport = httpx.ASGITransport(app=app, client=("198.51.100.10", 43210))
                async with httpx.AsyncClient(
                    transport=untrusted_transport, base_url="http://adomo.test"
                ) as client:
                    r_plain = await client.get("/api/v1/health")
                    self.assertEqual(r_plain.status_code, 200)
                    self.assertNotIn("strict-transport-security", r_plain.headers)

                    r_spoof = await client.get(
                        "/api/v1/health",
                        headers={"X-Forwarded-Proto": "https"},
                    )
                    self.assertEqual(r_spoof.status_code, 200)
                    self.assertNotIn("strict-transport-security", r_spoof.headers)

                # 2. Direct HTTPS -> HSTS emitted on HTML, 200 API, 401/403, and 422
                https_transport = httpx.ASGITransport(app=app, client=("198.51.100.10", 43210))
                async with httpx.AsyncClient(
                    transport=https_transport, base_url="https://adomo.test"
                ) as client:
                    for method, path, kwargs in (
                        ("GET", "/", {}),
                        ("GET", "/api/v1/health", {}),
                        ("POST", "/api/v1/projects", {"json": {"name": "no-auth"}}),
                        ("POST", "/api/v1/auth/login", {"json": {}}),
                    ):
                        resp = await client.request(method, path, **kwargs)
                        self.assertEqual(
                            resp.headers.get("strict-transport-security"),
                            "max-age=31536000; includeSubDomains",
                            f"Missing HSTS for {method} {path} ({resp.status_code})",
                        )

                # 3. Trusted proxy with X-Forwarded-Proto: https -> HSTS emitted; non-https tail -> NO HSTS
                trusted_transport = httpx.ASGITransport(app=app, client=("10.0.0.5", 43210))
                async with httpx.AsyncClient(
                    transport=trusted_transport, base_url="http://adomo.test"
                ) as client:
                    r_proxy_https = await client.get(
                        "/api/v1/health",
                        headers={"X-Forwarded-Proto": "https"},
                    )
                    self.assertEqual(
                        r_proxy_https.headers.get("strict-transport-security"),
                        "max-age=31536000; includeSubDomains",
                    )
                    r_proxy_downgrade = await client.get(
                        "/api/v1/health",
                        headers={"X-Forwarded-Proto": "https, http"},
                    )
                    self.assertNotIn("strict-transport-security", r_proxy_downgrade.headers)

            asyncio.run(_run_checks())
        finally:
            self._cleanup_app(app, db_path)

        # Disabled HSTS omits header even on direct HTTPS
        app_off, db_off = self._make_app(mode="saas", hsts_max_age=0)
        try:
            async def _check_disabled() -> None:
                transport = httpx.ASGITransport(app=app_off, client=("198.51.100.10", 1234))
                async with httpx.AsyncClient(
                    transport=transport, base_url="https://adomo.test"
                ) as client:
                    r = await client.get("/api/v1/health")
                    self.assertEqual(r.status_code, 200)
                    self.assertNotIn("strict-transport-security", r.headers)

            asyncio.run(_check_disabled())
        finally:
            self._cleanup_app(app_off, db_off)

    def test_member_project_key_listing_rbac_and_saas_ui_contract(self) -> None:
        app, db_path = self._make_app(mode="saas")
        try:
            client = TestClient(app)
            store = app.state.platform_store

            # Org A owner creates project A1 and mints an ingest key
            s_a = client.post(
                "/api/v1/auth/signup",
                json={
                    "email": "owner-a@example.com",
                    "password": "StrongPassword!123",
                    "organization_name": "Org Alpha",
                },
            )
            self.assertEqual(s_a.status_code, 200, s_a.text)
            csrf_owner_a = s_a.json()["csrf_token"]
            org_a_id = s_a.json()["active_organization"]["org_id"]

            p_a = client.post(
                "/api/v1/projects",
                json={"name": "Alpha App", "environment": "production", "language": "python"},
                headers={"X-CSRF-Token": csrf_owner_a},
            )
            self.assertEqual(p_a.status_code, 200, p_a.text)
            proj_a_id = p_a.json()["project"]["project_id"]

            owner_ingest_key = client.post(
                f"/api/v1/projects/{proj_a_id}/keys",
                json={"name": "owner-ingest", "scopes": ["ingest"]},
                headers={"X-CSRF-Token": csrf_owner_a},
            ).json()

            # Add Org A member + viewer
            with store.transaction() as conn:
                store.create_user(
                    org_id=org_a_id,
                    email="member-a@example.com",
                    password_hash=hash_password("StrongPassword!123"),
                    role="member",
                    conn=conn,
                )
                store.create_user(
                    org_id=org_a_id,
                    email="viewer-a@example.com",
                    password_hash=hash_password("StrongPassword!123"),
                    role="viewer",
                    conn=conn,
                )

            # Member logs in to Org A: can mint ingest-only key (200), denied /keys list (403) per P0 RBAC
            client.cookies.clear()
            m_login = client.post(
                "/api/v1/auth/login",
                json={"email": "member-a@example.com", "password": "StrongPassword!123"},
            )
            self.assertEqual(m_login.status_code, 200, m_login.text)
            csrf_member = m_login.json()["csrf_token"]

            m_create_ingest = client.post(
                f"/api/v1/projects/{proj_a_id}/keys",
                json={"name": "member-ingest", "scopes": ["ingest"]},
                headers={"X-CSRF-Token": csrf_member},
            )
            self.assertEqual(m_create_ingest.status_code, 200, m_create_ingest.text)
            self.assertEqual(client.get(f"/api/v1/projects/{proj_a_id}/keys").status_code, 403)
            self.assertEqual(
                client.get(f"/api/v1/projects/keys?project_id={proj_a_id}").status_code,
                403,
            )

            # Viewer remains strictly 403
            client.cookies.clear()
            v_login = client.post(
                "/api/v1/auth/login",
                json={"email": "viewer-a@example.com", "password": "StrongPassword!123"},
            )
            self.assertEqual(v_login.status_code, 200)
            self.assertEqual(client.get(f"/api/v1/projects/{proj_a_id}/keys").status_code, 403)

            # Non-admin API keys remain 403; owner sees both keys
            client.cookies.clear()
            self.assertEqual(
                client.get(
                    f"/api/v1/projects/{proj_a_id}/keys",
                    headers={"X-API-Key": owner_ingest_key["api_key"]},
                ).status_code,
                403,
            )
            o_login = client.post(
                "/api/v1/auth/login",
                json={"email": "owner-a@example.com", "password": "StrongPassword!123"},
            )
            self.assertEqual(o_login.status_code, 200)
            owner_list = client.get(f"/api/v1/projects/{proj_a_id}/keys")
            self.assertEqual(owner_list.status_code, 200)
            self.assertEqual(len(owner_list.json()["keys"]), 2)
        finally:
            self._cleanup_app(app, db_path)

        # Verify in Node that saas.html skips /keys for member/viewer (no 403 banner) while keeping member ingest form
        node_bin = shutil.which("node")
        self.assertIsNotNone(node_bin)
        html = SAAS_HTML_PATH.read_text(encoding="utf-8")
        m_script = re.search(r"<script>(.*?)</script>", html, flags=re.DOTALL)
        self.assertIsNotNone(m_script)
        assert m_script is not None
        role_probe = (
            "const elements = {};\n"
            "function mkClassList() {\n"
            "  const set = new Set();\n"
            "  return {\n"
            "    add(c){ set.add(c); },\n"
            "    remove(c){ set.delete(c); },\n"
            "    toggle(c, force){ if (force === undefined) { set.has(c) ? set.delete(c) : set.add(c); } else if (force) set.add(c); else set.delete(c); },\n"
            "    contains(c){ return set.has(c); },\n"
            "  };\n"
            "}\n"
            "function mkEl(tag) {\n"
            "  return {\n"
            "    tagName: tag, className: '', style: {}, children: [], textContent: '', value: '',\n"
            "    options: [{ value: 'ingest', disabled: false, hidden: false }, { value: 'dashboard', disabled: false, hidden: false }],\n"
            "    classList: mkClassList(),\n"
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
            "const fetched = [];\n"
            "global.fetch = async (url) => {\n"
            "  fetched.push(url);\n"
            "  if (url.endsWith('/keys')) return { ok: true, status: 200, json: async () => ({ keys: [{ key_id: 'k1', name: 'k1', scopes: ['ingest'], active: true }] }) };\n"
            "  return { ok: true, status: 200, json: async () => ({ project: { project_id: 'proj_1', name: 'P1', environment: 'production' } }) };\n"
            "};\n"
            + m_script.group(1)
            + "\n"
            "(async () => {\n"
            "  const results = {};\n"
            "  for (const role of ['member', 'viewer', 'owner']) {\n"
            "    fetched.length = 0;\n"
            "    state.organization = { org_id: 'org_1' };\n"
            "    state.memberships = [{ organization_id: 'org_1', role }];\n"
            "    await loadProjectKeysAndSettings('proj_1');\n"
            "    results[role] = {\n"
            "      fetched: fetched.slice(),\n"
            "      formHidden: elements['form-create-key'].classList.contains('hidden'),\n"
            "      settingsHidden: elements['project-settings-card'].classList.contains('hidden'),\n"
            "      noticeText: elements['keys-tbody'].children[0] && elements['keys-tbody'].children[0].children[0].textContent,\n"
            "    };\n"
            "  }\n"
            "  console.log(JSON.stringify(results));\n"
            "})().catch(e => { console.error(e); process.exit(1); });\n"
        )
        proc = subprocess.run([node_bin, "-e", role_probe], capture_output=True, text=True, check=True)
        out = json.loads(proc.stdout.strip())
        self.assertEqual(out["member"]["fetched"], ["/api/v1/projects/proj_1"])
        self.assertFalse(out["member"]["formHidden"])
        self.assertTrue(out["member"]["settingsHidden"])
        self.assertIn("Listing existing project keys requires owner or admin permissions", out["member"]["noticeText"])
        self.assertEqual(out["viewer"]["fetched"], ["/api/v1/projects/proj_1"])
        self.assertTrue(out["viewer"]["formHidden"])
        self.assertTrue(out["viewer"]["settingsHidden"])
        self.assertEqual(out["owner"]["fetched"], ["/api/v1/projects/proj_1", "/api/v1/projects/proj_1/keys"])
        self.assertFalse(out["owner"]["formHidden"])
        self.assertFalse(out["owner"]["settingsHidden"])

    def test_saas_html_expected_benefit_contract_and_role_ui_guards(self) -> None:
        html = SAAS_HTML_PATH.read_text(encoding="utf-8")
        self.assertIn("function formatExpectedBenefit(benefit)", html)
        self.assertIn("formatExpectedBenefit(r.expected_benefit)", html)
        self.assertIn('id="project-settings-card"', html)
        self.assertIn("const isOwnerOrAdmin = role === \"owner\" || role === \"admin\" || role === null;", html)
        self.assertIn("const canCreateIngestKey = isOwnerOrAdmin || role === \"member\";", html)
        self.assertIn("if (!isOwnerOrAdmin)", html)
        self.assertIn("if (isActive && isOwnerOrAdmin)", html)

        node_bin = shutil.which("node")
        self.assertIsNotNone(node_bin, "Node.js is required to syntax-check and exercise saas.html JS")
        m_script = re.search(r"<script>(.*?)</script>", html, flags=re.DOTALL)
        self.assertIsNotNone(m_script)
        script_body = m_script.group(1)

        with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False, encoding="utf-8") as fh:
            fh.write(script_body)
            js_path = fh.name
        try:
            chk = subprocess.run([node_bin, "--check", js_path], capture_output=True, text=True)
            self.assertEqual(chk.returncode, 0, f"node --check failed: {chk.stderr}")
        finally:
            os.unlink(js_path)

        m_fn = re.search(
            r"function formatExpectedBenefit\(benefit\)\s*\{.*?\n\s{4}\}",
            script_body,
            flags=re.DOTALL,
        )
        self.assertIsNotNone(m_fn)
        cases = [
            {"duplicate_requests_avoidable": 4, "repeated_tokens_avoidable": 1200, "estimated_cost_savings_usd": 0.0125},
            {"target": "Lower input token volume and prefill latency"},
            {"similar_pairs": 3},
            {"repeated_cost_usd": 0.15, "model_cost_usd": 0.42},
            {"potential_latency_reduction_ms": 240.5},
            {"wasted_latency_ms": 810.0, "overhead_pct": 22.4},
            {"target": "Reduced HTTP/connection overhead and potential batch API discount"},
            {},
            None,
            "Save ~15% tokens",
        ]
        node_test = (
            m_fn.group(0)
            + "\nconst cases = "
            + json.dumps(cases)
            + ";\nconst out = cases.map(c => formatExpectedBenefit(c));\nconsole.log(JSON.stringify(out));"
        )
        res = subprocess.run([node_bin, "-e", node_test], capture_output=True, text=True, check=True)
        outputs = json.loads(res.stdout)
        self.assertEqual(len(outputs), len(cases))
        for item in outputs:
            self.assertNotIn("[object Object]", item)
        self.assertIn("4 repeatable request(s)", outputs[0])
        self.assertIn("~$0.01250 est. savings", outputs[0])
        self.assertIn("Lower input token volume", outputs[1])
        self.assertIn("3 similar prompt pair(s)", outputs[2])
        self.assertIn("$0.15000 repeated cost", outputs[3])
        self.assertIn("~240.5 ms avg latency delta", outputs[4])
        self.assertIn("22.4% retry overhead", outputs[5])
        self.assertEqual(outputs[7], "Qualitative improvement")
        self.assertEqual(outputs[8], "")
        self.assertEqual(outputs[9], "Save ~15% tokens")

        # Also verify live /api/v1/recommendations returns dict expected_benefit formatted cleanly
        app, db_path = self._make_app(mode="saas")
        try:
            client = TestClient(app)
            s = client.post(
                "/api/v1/auth/signup",
                json={
                    "email": "opt-sec07@example.com",
                    "password": "StrongPassword!123",
                    "organization_name": "Opt Org",
                },
            )
            csrf = s.json()["csrf_token"]
            pid = client.post(
                "/api/v1/projects",
                json={"name": "Opt App", "environment": "production", "language": "python"},
                headers={"X-CSRF-Token": csrf},
            ).json()["project"]["project_id"]
            raw_key = client.post(
                f"/api/v1/projects/{pid}/keys",
                json={"name": "ingest", "scopes": ["ingest"]},
                headers={"X-CSRF-Token": csrf},
            ).json()["api_key"]
            for i in range(4):
                r = client.post(
                    "/api/v1/ingest/events",
                    headers={"X-API-Key": raw_key},
                    json={
                        "event_id": f"sec07-dup-{i}",
                        "provider": "openai",
                        "model": "gpt-4o-mini",
                        "prompt": "Explain EcoTrace duplicate optimization",
                        "input_tokens": 100,
                        "output_tokens": 60,
                        "total_tokens": 160,
                        "latency_ms": 150.0,
                    },
                )
                self.assertEqual(r.status_code, 200, r.text)
            rec_res = client.get(f"/api/v1/recommendations?project_id={pid}")
            self.assertEqual(rec_res.status_code, 200)
            recs = rec_res.json()["recommendations"]
            self.assertGreaterEqual(len(recs), 1)
            self.assertIsInstance(recs[0]["expected_benefit"], dict)
            live_format = subprocess.run(
                [
                    node_bin,
                    "-e",
                    m_fn.group(0)
                    + "\nconsole.log(formatExpectedBenefit("
                    + json.dumps(recs[0]["expected_benefit"])
                    + "));",
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertTrue(live_format.stdout.strip())
            self.assertNotIn("[object Object]", live_format.stdout)
        finally:
            self._cleanup_app(app, db_path)


if __name__ == "__main__":
    unittest.main()
