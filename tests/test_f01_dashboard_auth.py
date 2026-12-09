"""Phase 6 F-01 Regression Tests: Dashboard Auth Metadata, Strict /api/* Guard, Cloud Key States & No Overview Fallback."""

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


def _extract_js_function(html: str, fn_name: str) -> str:
    """Extract a JS function block from HTML by matching braces."""
    marker = f"function {fn_name}("
    start = html.find(marker)
    assert start != -1, f"Missing JS function {fn_name}"
    brace_start = html.find("{", start)
    assert brace_start != -1, f"Missing opening brace for {fn_name}"
    depth = 0
    for idx in range(brace_start, len(html)):
        ch = html[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return html[start : idx + 1]
    raise AssertionError(f"Unclosed JS function {fn_name}")


class TestF01DashboardAuth(unittest.TestCase):
    """Focused regression tests for F-01 dashboard frontend/backend authentication."""

    def _make_app(
        self,
        *,
        mode: str = "saas",
        admin_token: str | None = "f01-admin-secret",
    ) -> tuple[tuple[object, str], TestClient]:
        tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        db_path = tmp.name
        tmp.close()
        cfg = DeploymentConfig(
            mode=mode,
            sqlite_path=db_path,
            admin_token=admin_token,
            rate_limit_requests=500,
        )
        app = create_app(db_path=db_path, deployment_config=cfg)
        client = TestClient(app)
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

    def test_01_dashboard_exposes_only_non_secret_auth_metadata(self) -> None:
        secret_tok = "ultra-secret-admin-token-do-not-leak"
        handle_saas, client_saas = self._make_app(mode="saas", admin_token=secret_tok)
        try:
            _, db_path = handle_saas
            for route in ("/ecotrace", "/ecotrace/"):
                res = client_saas.get(route)
                self.assertEqual(res.status_code, 200)
                self.assertIn(
                    'const RUNTIME_CONFIG = {"mode": "saas", "require_dashboard_auth": true};',
                    res.text,
                )
                self.assertNotIn(secret_tok, res.text)
                self.assertNotIn(db_path, res.text)
                scripts = re.findall(r"<script>(.*?)</script>", res.text, flags=re.DOTALL)
                self.assertEqual(len(scripts), 1)
        finally:
            self._cleanup_app(handle_saas)

        handle_local, client_local = self._make_app(mode="self_hosted", admin_token=secret_tok)
        try:
            res = client_local.get("/ecotrace/")
            self.assertEqual(res.status_code, 200)
            self.assertIn(
                'const RUNTIME_CONFIG = {"mode": "self_hosted", "require_dashboard_auth": false};',
                res.text,
            )
            self.assertNotIn(secret_tok, res.text)
        finally:
            self._cleanup_app(handle_local)

    def test_02_legacy_api_strict_in_saas_and_rejects_et_live_keys(self) -> None:
        handle, client = self._make_app(mode="saas", admin_token="saas-admin-tok")
        try:
            org = client.post(
                "/api/v1/organizations",
                headers={"X-Admin-Token": "saas-admin-tok"},
                json={"name": "F01 Tenant"},
            ).json()
            et_live_admin_key = org["api_key"]
            self.assertTrue(et_live_admin_key.startswith("et_live_"))

            legacy_get_routes = (
                "/api/overview",
                "/api/requests",
                "/api/fingerprints",
                "/api/models",
                "/api/analytics",
                "/api/recommendations",
                "/api/settings",
                "/api/projects",
                "/api/live-status",
                "/api/traces",
                "/api/providers",
                "/api/intelligence",
                "/api/optimizations",
            )
            for route in legacy_get_routes:
                self.assertEqual(client.get(route).status_code, 401, f"Expected 401 unauth GET {route}")
                # Project et_live_ API keys must NEVER unlock global /api/* routes
                self.assertEqual(
                    client.get(route, headers={"X-API-Key": et_live_admin_key}).status_code,
                    401,
                    f"et_live_ X-API-Key unexpectedly unlocked {route}",
                )
                self.assertEqual(
                    client.get(route, headers={"Authorization": f"Bearer {et_live_admin_key}"}).status_code,
                    401,
                    f"et_live_ Bearer unexpectedly unlocked {route}",
                )
                self.assertEqual(
                    client.get(route, headers={"X-Admin-Token": et_live_admin_key}).status_code,
                    401,
                    f"et_live_ X-Admin-Token unexpectedly unlocked {route}",
                )

            self.assertEqual(client.post("/api/clear").status_code, 401)
            self.assertEqual(
                client.post("/api/clear", headers={"X-API-Key": et_live_admin_key}).status_code,
                401,
            )
            self.assertEqual(client.post("/api/seed").status_code, 401)

            # Valid X-Admin-Token or Bearer admin token unlocks legacy /api/*
            self.assertEqual(
                client.get("/api/overview", headers={"X-Admin-Token": "saas-admin-tok"}).status_code,
                200,
            )
            self.assertEqual(
                client.get(
                    "/api/overview",
                    headers={"Authorization": "Bearer saas-admin-tok"},
                ).status_code,
                200,
            )
        finally:
            self._cleanup_app(handle)

        # SaaS mode with admin_token=None disables global /api/* with 403
        handle_no_adm, client_no_adm = self._make_app(mode="saas", admin_token=None)
        try:
            self.assertEqual(client_no_adm.get("/api/overview").status_code, 403)
            self.assertEqual(client_no_adm.get("/api/traces").status_code, 403)
        finally:
            self._cleanup_app(handle_no_adm)

    def test_03_missing_invalid_revoked_expired_and_wrong_scope_keys(self) -> None:
        handle, client = self._make_app(mode="saas", admin_token="saas-admin-tok")
        try:
            app, _ = handle
            org = client.post(
                "/api/v1/organizations",
                headers={"X-Admin-Token": "saas-admin-tok"},
                json={"name": "Key States Org"},
            ).json()
            project_id = org["project"]["project_id"]
            admin_key = org["api_key"]

            ingest_only_key = client.post(
                "/api/v1/projects/keys",
                headers={"X-API-Key": admin_key},
                json={"name": "ingest-only", "scopes": ["ingest"], "key_prefix": "et_live_"},
            ).json()["api_key"]

            dash_only_key = client.post(
                "/api/v1/projects/keys",
                headers={"X-API-Key": admin_key},
                json={"name": "dash-only", "scopes": ["dashboard"], "key_prefix": "et_live_"},
            ).json()["api_key"]

            revoked_res = client.post(
                "/api/v1/projects/keys",
                headers={"X-API-Key": admin_key},
                json={"name": "to-revoke", "scopes": ["dashboard"], "key_prefix": "et_live_"},
            ).json()
            revoked_key = revoked_res["api_key"]
            revoked_id = revoked_res["key_record"]["key_id"]
            self.assertEqual(
                client.delete(
                    f"/api/v1/projects/keys/{revoked_id}",
                    headers={"X-API-Key": admin_key},
                ).status_code,
                200,
            )

            expired_key, _ = app.state.platform_store.issue_api_key(
                project_id,
                name="expired-key",
                scopes=("dashboard", "admin"),
                key_prefix="et_live_",
                expires_at=datetime.now(timezone.utc) - timedelta(minutes=10),
            )

            cloud_dash_routes = (
                "/api/v1/overview",
                "/api/v1/analytics",
                "/api/v1/settings",
                "/api/v1/recommendations",
                "/api/v1/events",
                "/api/v1/detections",
                "/api/v1/projects",
                "/api/v1/projects/me",
            )

            # 1. Missing, invalid, revoked, expired -> 401
            for bad_label, hdrs in (
                ("missing", {}),
                ("bad-prefix", {"X-API-Key": "invalid_key_123"}),
                ("unknown-et_live", {"X-API-Key": "et_live_unknown_secret_value"}),
                ("revoked-x-api-key", {"X-API-Key": revoked_key}),
                ("revoked-bearer", {"Authorization": f"Bearer {revoked_key}"}),
                ("expired-x-api-key", {"X-API-Key": expired_key}),
                ("expired-bearer", {"Authorization": f"Bearer {expired_key}"}),
            ):
                for route in cloud_dash_routes:
                    r = client.get(route, headers=hdrs)
                    self.assertEqual(r.status_code, 401, f"{bad_label} on {route} returned {r.status_code}")

            # 2. Wrong-scope ingest-only key on Cloud dashboard routes -> 403
            for route in cloud_dash_routes:
                self.assertEqual(
                    client.get(route, headers={"X-API-Key": ingest_only_key}).status_code,
                    403,
                )
                self.assertEqual(
                    client.get(route, headers={"Authorization": f"Bearer {ingest_only_key}"}).status_code,
                    403,
                )

            # 3. Dashboard-only key works for read endpoints (200), blocked on admin/write (403)
            for route in cloud_dash_routes:
                self.assertEqual(
                    client.get(route, headers={"X-API-Key": dash_only_key}).status_code,
                    200,
                )
            self.assertEqual(
                client.get("/api/v1/projects/keys", headers={"X-API-Key": dash_only_key}).status_code,
                403,
            )
            self.assertEqual(
                client.patch(
                    "/api/v1/projects/me",
                    headers={"X-API-Key": dash_only_key},
                    json={"capture_content_allowed": True},
                ).status_code,
                403,
            )
            self.assertEqual(
                client.post(
                    "/api/v1/ingest/events",
                    headers={"X-API-Key": dash_only_key},
                    json={"provider": "openai", "model": "gpt-4o-mini"},
                ).status_code,
                403,
            )

            # 4. Admin et_live_ key works on all Cloud UI routes (200)
            for route in cloud_dash_routes + ("/api/v1/projects/keys",):
                self.assertEqual(
                    client.get(route, headers={"X-API-Key": admin_key}).status_code,
                    200,
                )
        finally:
            self._cleanup_app(handle)

    def test_04_self_hosted_local_dashboard_preserved(self) -> None:
        handle, client = self._make_app(mode="self_hosted", admin_token=None)
        try:
            for route in (
                "/ecotrace/",
                "/api/overview",
                "/api/requests",
                "/api/fingerprints",
                "/api/models",
                "/api/analytics",
                "/api/recommendations",
                "/api/settings",
                "/api/projects",
                "/api/live-status",
                "/api/traces",
                "/api/providers",
                "/api/intelligence",
                "/api/optimizations",
            ):
                res = client.get(route)
                self.assertEqual(res.status_code, 200, f"Local route {route} failed with {res.status_code}")

            seed_res = client.post("/api/seed")
            self.assertEqual(seed_res.status_code, 200)
            seed_data = seed_res.json()
            self.assertEqual(seed_data.get("status"), "success")
            self.assertGreater(seed_data.get("seeded_events", 0), 0)

            after_seed = client.get("/api/overview").json()
            self.assertGreater(after_seed.get("total_stored_events", 0), 0)

            clear_res = client.post("/api/clear")
            self.assertEqual(clear_res.status_code, 200)
            self.assertEqual(clear_res.json().get("status"), "success")

            after_clear = client.get("/api/overview").json()
            self.assertEqual(after_clear.get("total_stored_events"), 0)
        finally:
            self._cleanup_app(handle)

    def test_05_frontend_no_silent_overview_fallback_and_gates_local_views(self) -> None:
        handle, client = self._make_app(mode="saas", admin_token="saas-admin-tok")
        try:
            html = client.get("/ecotrace/").text

            for marker in (
                "cloudAuthErrorBanner",
                "isAuthRequiredMode",
                "isCloudOrSaasMode",
                "clearCloudTenantData",
                "showCloudAuthError",
                "clearCloudAuthError",
                "handleCloudApiFailure",
                "handleCloudMutationFailure",
                "LOCAL_ONLY_PAGES",
                "overviewModelsBtn",
            ):
                self.assertIn(marker, html)

            # Verify fetchOverview Cloud/SaaS branch returns on missing key & !res.ok without falling back to /api/overview
            fn_overview = _extract_js_function(html, "fetchOverview")
            split_idx = fn_overview.find("appendProjectParam(`/api/overview")
            self.assertGreater(split_idx, 0)
            cloud_branch = fn_overview[:split_idx]
            self.assertIn("if (isCloudOrSaasMode())", cloud_branch)
            self.assertIn("if (!state.cloudApiKey)", cloud_branch)
            self.assertIn("if (!res.ok)", cloud_branch)
            self.assertIn("await handleCloudApiFailure(res", cloud_branch)
            self.assertNotIn("/api/overview", cloud_branch)
            self.assertGreaterEqual(cloud_branch.count("return;"), 3)

            # Verify analytics, settings, optimization center, and pollDashboard handle 401/403 explicitly
            fn_analytics = _extract_js_function(html, "fetchAnalytics")
            self.assertIn("if (isCloudOrSaasMode())", fn_analytics)
            self.assertIn("await handleCloudApiFailure(cRes", fn_analytics)

            fn_settings = _extract_js_function(html, "fetchSettings")
            self.assertIn("if (isCloudOrSaasMode())", fn_settings)
            self.assertIn("await handleCloudApiFailure(res", fn_settings)

            fn_opt = _extract_js_function(html, "fetchOptimizationCenter")
            self.assertIn("if (isCloudOrSaasMode())", fn_opt)
            self.assertIn("if (!res.ok)", fn_opt)
            self.assertIn("await handleCloudApiFailure(res", fn_opt)

            fn_poll = _extract_js_function(html, "pollDashboard")
            self.assertIn("if (isCloudOrSaasMode() && state.cloudAuthErrorActive)", fn_poll)
            self.assertIn("if (res.status === 401 || res.status === 403)", fn_poll)
            self.assertIn("await handleCloudApiFailure(res", fn_poll)

            fn_refresh = _extract_js_function(html, "refreshCurrentPage")
            self.assertIn("if (isCloudOrSaasMode() && state.cloudAuthErrorActive) return;", fn_refresh)
            self.assertIn("if (isManual && !state.cloudAuthErrorActive)", fn_refresh)

            fn_fail = _extract_js_function(html, "handleCloudApiFailure")
            self.assertGreaterEqual(fn_fail.count("clearCloudTenantData()"), 2)

            fn_save = _extract_js_function(html, "saveCloudApiKey")
            self.assertIn("clearCloudTenantData()", fn_save)

            for mut_fn in (
                "measureCloudOptimization",
                "updateCloudProjectPolicy",
                "enforceCloudRetention",
                "createCloudApiKey",
                "rotateCloudKey",
                "revokeCloudKey",
            ):
                mut_body = _extract_js_function(html, mut_fn)
                self.assertIn("if (!state.cloudApiKey)", mut_body, f"{mut_fn} missing missing-key guard")
                self.assertIn("if (!res.ok)", mut_body, f"{mut_fn} missing !res.ok guard")
                self.assertIn("handleCloudMutationFailure(res", mut_body, f"{mut_fn} not using handleCloudMutationFailure")

            # Verify local-only fetchers & navigation gate against Cloud/SaaS mode
            for local_fn in (
                "fetchRequests",
                "openRequestDetails",
                "fetchFingerprints",
                "fetchModels",
                "fetchRecommendations",
                "fetchTraces",
                "inspectTrace",
                "fetchProviderAnalytics",
                "fetchIntelligence",
                "seedSampleData",
                "clearDatabase",
            ):
                body = _extract_js_function(html, local_fn)
                self.assertIn("if (isCloudOrSaasMode())", body, f"{local_fn} missing Cloud/SaaS guard")

            fn_sync = _extract_js_function(html, "syncCloudModeUI")
            self.assertIn("LOCAL_ONLY_PAGES.has(page)", fn_sync)
            self.assertIn("localActions", fn_sync)
            self.assertIn("seedBtn", fn_sync)
            self.assertIn("overviewModelsBtn", fn_sync)

            # Verify valid JS syntax whenever node is present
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
