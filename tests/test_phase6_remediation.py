"""Phase 6 Remediation Regression Tests covering F-03, F-04, F-06, F-07, F-08, F-09, F-10, and F-11."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient
from starlette.requests import Request

from ecotrace.dashboard.app import create_app
from ecotrace.dashboard.service import DashboardService
from ecotrace.exceptions import ConfigurationError
from ecotrace.platform.deployment import DeploymentConfig
from ecotrace.platform.security import RateLimiter, _parse_trusted_networks, _safe_client_ip
from ecotrace.storage.models import ProviderAttempt, Span, TelemetryStatus, Trace
from ecotrace.storage.sqlite import SQLiteStorage


class TestPhase6Remediation(unittest.TestCase):
    """Comprehensive verification for remaining Phase 6 findings F-03 through F-11."""

    def _make_app(
        self,
        *,
        mode: str = "saas",
        admin_token: str | None = "p6-admin-secret",
        cors_origins: list[str] | None = None,
        trusted_proxies: list[str] | None = None,
        rate_limit_requests: int = 200,
        rate_limiter: RateLimiter | None = None,
    ) -> tuple[tuple[object, str], TestClient]:
        tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        db_path = tmp.name
        tmp.close()
        cfg = DeploymentConfig(
            mode=mode,
            sqlite_path=db_path,
            admin_token=admin_token,
            cors_origins=list(cors_origins or []),
            trusted_proxies=list(trusted_proxies or []),
            rate_limit_requests=rate_limit_requests,
        )
        app = create_app(
            db_path=db_path,
            deployment_config=cfg,
            rate_limiter=rate_limiter,
        )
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

    def test_f03_cors_patch_preflight_and_safe_origins(self) -> None:
        with self.assertRaises(ConfigurationError):
            DeploymentConfig(
                mode="saas",
                cors_origins=["*"],
                cors_allow_credentials=True,
            )

        handle, client = self._make_app(
            mode="saas",
            cors_origins=["https://app.ecotrace.example"],
        )
        try:
            ok_preflight = client.options(
                "/api/v1/projects/me",
                headers={
                    "Origin": "https://app.ecotrace.example",
                    "Access-Control-Request-Method": "PATCH",
                },
            )
            self.assertEqual(ok_preflight.status_code, 200)
            self.assertEqual(
                ok_preflight.headers.get("access-control-allow-origin"),
                "https://app.ecotrace.example",
            )
            self.assertIn(
                "PATCH",
                ok_preflight.headers.get("access-control-allow-methods", ""),
            )

            bad_preflight = client.options(
                "/api/v1/projects/me",
                headers={
                    "Origin": "https://evil.attacker.test",
                    "Access-Control-Request-Method": "PATCH",
                },
            )
            self.assertEqual(bad_preflight.status_code, 400)
            self.assertNotIn(
                "access-control-allow-origin",
                {k.lower() for k in bad_preflight.headers.keys()},
            )
        finally:
            self._cleanup_app(handle)

    def test_f04_rate_limiter_ignores_untrusted_xff_and_honors_trusted_proxy_right_to_left(self) -> None:
        # 1. Config validation
        with self.assertRaises(ConfigurationError):
            DeploymentConfig(mode="saas", trusted_proxies=["not-a-cidr"])

        old_env = dict(os.environ)
        try:
            os.environ["ECOTRACE_TRUSTED_PROXIES"] = "127.0.0.1,10.0.0.0/8"
            cfg = DeploymentConfig.from_env()
            self.assertEqual(cfg.trusted_proxies, ["127.0.0.1", "10.0.0.0/8"])
        finally:
            os.environ.clear()
            os.environ.update(old_env)

        # 2. Direct _safe_client_ip verification
        def _fake_req(peer_host: str, xff: str | None = None) -> Request:
            headers = []
            if xff is not None:
                headers.append((b"x-forwarded-for", xff.encode("latin-1")))
            scope = {
                "type": "http",
                "method": "GET",
                "path": "/api/v1/overview",
                "headers": headers,
                "client": (peer_host, 12345),
            }
            return Request(scope)

        no_trust = _parse_trusted_networks([])
        self.assertEqual(_safe_client_ip(_fake_req("198.51.100.10", "1.2.3.4"), no_trust), "198.51.100.10")

        trusted = _parse_trusted_networks(["127.0.0.1/32", "10.0.0.0/8"])
        # Spoofed leftmost XFF entry must NOT override the rightmost untrusted client hop
        self.assertEqual(
            _safe_client_ip(_fake_req("127.0.0.1", "9.9.9.9, 203.0.113.5, 10.1.2.3"), trusted),
            "203.0.113.5",
        )
        # Non-trusted peer cannot spoof XFF even when trusted_proxies is configured
        self.assertEqual(
            _safe_client_ip(_fake_req("198.51.100.25", "203.0.113.99"), trusted),
            "198.51.100.25",
        )

        # 3. End-to-end middleware: varying X-Forwarded-For cannot bypass 429 when peer is untrusted
        handle, client = self._make_app(
            mode="saas",
            trusted_proxies=[],
            rate_limiter=RateLimiter(limit=2, window_seconds=60),
        )
        try:
            r1 = client.get("/api/v1/overview", headers={"X-Forwarded-For": "1.1.1.1"})
            r2 = client.get("/api/v1/overview", headers={"X-Forwarded-For": "2.2.2.2"})
            r3 = client.get("/api/v1/overview", headers={"X-Forwarded-For": "3.3.3.3"})
            self.assertEqual(r1.status_code, 401)
            self.assertEqual(r2.status_code, 401)
            self.assertEqual(r3.status_code, 429)
            self.assertIn("Retry-After", r3.headers)
        finally:
            self._cleanup_app(handle)

    def test_f06_security_headers_applied_across_api_and_dashboard(self) -> None:
        handle, client = self._make_app(mode="saas", admin_token="sec-hdr-admin")
        try:
            org = client.post(
                "/api/v1/organizations",
                headers={"X-Admin-Token": "sec-hdr-admin"},
                json={"name": "Headers Org"},
            ).json()
            key = org["api_key"]

            for res in (
                client.get("/health"),
                client.get("/api/v1/health"),
                client.get("/api/v1/overview"),
                client.get("/api/v1/overview", headers={"X-API-Key": key}),
            ):
                self.assertEqual(res.headers.get("x-content-type-options"), "nosniff")
                self.assertEqual(res.headers.get("x-frame-options"), "DENY")
                self.assertEqual(res.headers.get("referrer-policy"), "no-referrer")
                self.assertTrue(res.headers.get("permissions-policy"))

            for api_ep in ("/api/v1/overview", "/api/overview"):
                api_res = client.get(api_ep)
                self.assertEqual(api_res.headers.get("cache-control"), "no-store")

            ui_res = client.get("/ecotrace/")
            self.assertEqual(ui_res.status_code, 200)
            self.assertEqual(ui_res.headers.get("x-content-type-options"), "nosniff")
            self.assertEqual(ui_res.headers.get("x-frame-options"), "DENY")
            csp = ui_res.headers.get("content-security-policy", "")
            self.assertIn("frame-ancestors 'none'", csp)
            self.assertIn("https://cdn.jsdelivr.net", csp)
            self.assertIn("https://fonts.googleapis.com", csp)
        finally:
            self._cleanup_app(handle)

    def test_f07_and_f11_org_admin_cross_project_consistency_and_ui_filter(self) -> None:
        handle, client = self._make_app(mode="saas", admin_token="org-adm-secret")
        try:
            alpha = client.post(
                "/api/v1/organizations",
                headers={"X-Admin-Token": "org-adm-secret"},
                json={"name": "Alpha Org"},
            ).json()
            beta = client.post(
                "/api/v1/organizations",
                headers={"X-Admin-Token": "org-adm-secret"},
                json={"name": "Beta Org"},
            ).json()

            alpha_admin = alpha["api_key"]
            alpha_p1 = alpha["project"]["project_id"]
            alpha_p2_res = client.post(
                "/api/v1/organizations/projects",
                headers={"X-API-Key": alpha_admin},
                json={"name": "Alpha Project 2", "environment": "staging"},
            ).json()
            alpha_p2 = alpha_p2_res["project"]["project_id"]
            alpha_p2_key = alpha_p2_res["api_key"]
            beta_p1 = beta["project"]["project_id"]

            proj_scoped = client.post(
                "/api/v1/projects/keys",
                headers={"X-API-Key": alpha_admin},
                json={"name": "non-admin-dash", "scopes": ["ingest", "dashboard"]},
            ).json()["api_key"]

            # Ingest distinct traffic into P1, P2, and Beta
            client.post(
                "/api/v1/ingest/events",
                headers={"X-API-Key": alpha_admin},
                json={"event_id": "e_p1_1", "provider": "openai", "model": "gpt-4o-mini", "input_tokens": 10, "output_tokens": 5},
            )
            client.post(
                "/api/v1/ingest/events",
                headers={"X-API-Key": alpha_p2_key},
                json={"event_id": "e_p2_1", "provider": "groq", "model": "llama-3.3-70b", "input_tokens": 100, "output_tokens": 20},
            )
            client.post(
                "/api/v1/ingest/events",
                headers={"X-API-Key": beta["api_key"]},
                json={"event_id": "e_beta_1", "provider": "openai", "model": "gpt-4o", "input_tokens": 500, "output_tokens": 50},
            )

            # 1. Alpha admin can inspect sibling alpha_p2 consistently across all /api/v1/* endpoints
            ov_p2 = client.get(f"/api/v1/overview?project_id={alpha_p2}", headers={"X-API-Key": alpha_admin})
            self.assertEqual(ov_p2.status_code, 200)
            self.assertEqual(ov_p2.json()["project_id"], alpha_p2)
            self.assertEqual(ov_p2.json()["observed"]["total_requests"], 1)
            self.assertEqual(ov_p2.json()["observed"]["total_tokens"], 120)

            ev_p2 = client.get(f"/api/v1/events?project_id={alpha_p2}", headers={"X-API-Key": alpha_admin})
            self.assertEqual(ev_p2.status_code, 200)
            self.assertEqual(ev_p2.json()["total"], 1)
            self.assertEqual(ev_p2.json()["events"][0]["event_id"], "e_p2_1")

            an_p2 = client.get(f"/api/v1/analytics?project_id={alpha_p2}", headers={"X-API-Key": alpha_p2_key})
            an_p2_adm = client.get(f"/api/v1/analytics?project_id={alpha_p2}", headers={"X-API-Key": alpha_admin})
            self.assertEqual(an_p2.status_code, 200)
            self.assertEqual(an_p2_adm.status_code, 200)
            self.assertEqual(an_p2_adm.json()["observed"]["total_tokens"], 120)

            for ep in (
                f"/api/v1/detections?project_id={alpha_p2}",
                f"/api/v1/savings?project_id={alpha_p2}",
                f"/api/v1/recommendations?project_id={alpha_p2}",
                f"/api/v1/settings?project_id={alpha_p2}",
                f"/api/v1/projects/me?project_id={alpha_p2}",
                f"/api/v1/projects/keys?project_id={alpha_p2}",
                f"/api/v1/audit-logs?project_id={alpha_p2}",
                f"/api/v1/usage?project_id={alpha_p2}",
                f"/api/v1/usage/audit?project_id={alpha_p2}",
                f"/api/v1/telemetry/traces?project_id={alpha_p2}",
            ):
                r_adm = client.get(ep, headers={"X-API-Key": alpha_admin})
                self.assertEqual(r_adm.status_code, 200, f"Admin failed on {ep}: {r_adm.status_code}")

            # 2. Non-admin project key CANNOT access sibling alpha_p2 (403)
            for ep in (
                f"/api/v1/overview?project_id={alpha_p2}",
                f"/api/v1/events?project_id={alpha_p2}",
                f"/api/v1/analytics?project_id={alpha_p2}",
                f"/api/v1/detections?project_id={alpha_p2}",
                f"/api/v1/savings?project_id={alpha_p2}",
                f"/api/v1/recommendations?project_id={alpha_p2}",
                f"/api/v1/settings?project_id={alpha_p2}",
                f"/api/v1/projects/me?project_id={alpha_p2}",
            ):
                r_non = client.get(ep, headers={"X-API-Key": proj_scoped})
                self.assertEqual(r_non.status_code, 403, f"Non-admin allowed on {ep}")

            # 3. Cross-tenant beta_p1 is strictly blocked (403) even for Alpha admin
            for ep in (
                f"/api/v1/overview?project_id={beta_p1}",
                f"/api/v1/events?project_id={beta_p1}",
                f"/api/v1/recommendations?project_id={beta_p1}",
                f"/api/v1/projects/me?project_id={beta_p1}",
                f"/api/v1/audit-logs?project_id={beta_p1}",
            ):
                self.assertEqual(client.get(ep, headers={"X-API-Key": alpha_admin}).status_code, 403)

            # 4. Frontend passes appendCloudProjectParam consistently across Cloud views
            html = client.get("/ecotrace/").text
            self.assertIn("function appendCloudProjectParam(", html)
            for path_ref in (
                "/api/v1/overview",
                "/api/v1/analytics",
                "/api/v1/savings",
                "/api/v1/recommendations",
                "/api/v1/settings",
                "/api/v1/projects/me",
                "/api/v1/projects/keys",
                "/api/v1/audit-logs",
            ):
                self.assertIn(f"appendCloudProjectParam('{path_ref}" if path_ref in ("/api/v1/savings", "/api/v1/recommendations", "/api/v1/settings", "/api/v1/projects/me", "/api/v1/projects/keys", "/api/v1/audit-logs") else path_ref, html)
            self.assertIn("appendCloudProjectParam(`/api/v1/overview", html)
            self.assertIn("appendCloudProjectParam(`/api/v1/analytics", html)
            self.assertIn("appendCloudProjectParam(params);", html)
            self.assertNotEqual(alpha_p1, alpha_p2)
        finally:
            self._cleanup_app(handle)

    def test_f08_fast_path_preserves_duplicates_and_complete_filter_options(self) -> None:
        tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        db_path = tmp.name
        tmp.close()
        store = SQLiteStorage(db_path)
        try:
            t0 = datetime(2026, 3, 1, 12, 0, tzinfo=timezone.utc)
            with store._conn:
                # 5 older OpenAI duplicate events + 1,000 newer Groq events = 1,005 rows (>1,000 fast-path)
                rows = [
                    (
                        f"oa-{i}",
                        "sess-oa",
                        (t0 + timedelta(seconds=i)).isoformat(),
                        "openai",
                        "gpt-4o-mini",
                        '"repeat prompt"',
                        '"ok"',
                        20,
                        10,
                        30,
                        40.0,
                        "shared-hash-f08",
                        "{}",
                    )
                    for i in range(5)
                ] + [
                    (
                        f"gq-{i}",
                        "sess-gq",
                        (t0 + timedelta(seconds=100 + i)).isoformat(),
                        "groq",
                        "llama-3.3-70b-versatile",
                        '"unique prompt"',
                        '"ok"',
                        10,
                        5,
                        15,
                        20.0,
                        f"uniq-hash-{i}",
                        "{}",
                    )
                    for i in range(1000)
                ]
                store._conn.executemany(
                    "INSERT INTO request_events "
                    "(request_id, session_id, timestamp, provider, model, prompt, response, "
                    "input_tokens, output_tokens, total_tokens, latency_ms, request_hash, metadata) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    rows,
                )

            svc = DashboardService(storage=store)
            page0 = svc.get_requests(limit=50, offset=0)
            self.assertEqual(page0["total"], 1005)
            # Page 0 rows are all groq, yet filter_options MUST include both groq and openai
            self.assertEqual(page0["filter_options"]["providers"], ["groq", "openai"])
            self.assertEqual(
                page0["filter_options"]["models"],
                ["gpt-4o-mini", "llama-3.3-70b-versatile"],
            )

            # Query openai rows under >1,000 fast-path -> real duplicate occurrences must be preserved
            oa_page = svc.get_requests(provider="openai", limit=10, offset=0)
            self.assertEqual(oa_page["total"], 5)
            self.assertEqual(oa_page["filter_options"]["providers"], ["groq", "openai"])
            oa_rows = oa_page["requests"]
            self.assertEqual(len(oa_rows), 5)
            # Sorted newest first: oa-4 (occ 5, dup True) .. oa-0 (occ 1, dup False)
            self.assertEqual([r["request_id"] for r in oa_rows], ["oa-4", "oa-3", "oa-2", "oa-1", "oa-0"])
            self.assertEqual([r["occurrence_number"] for r in oa_rows], [5, 4, 3, 2, 1])
            self.assertEqual([r["is_duplicate"] for r in oa_rows], [True, True, True, True, False])
            self.assertTrue(all(r["total_occurrences"] == 5 for r in oa_rows))
        finally:
            store.close()
            for suffix in ("", "-wal", "-shm"):
                p = db_path + suffix
                if os.path.exists(p):
                    os.remove(p)

    def test_f09_pagination_metadata_tie_breakers_and_events_bounds(self) -> None:
        handle, client = self._make_app(mode="saas", admin_token="pag-adm")
        try:
            app, _ = handle
            org = client.post(
                "/api/v1/organizations",
                headers={"X-Admin-Token": "pag-adm"},
                json={"name": "Pagination Org"},
            ).json()
            key = org["api_key"]
            proj_id = org["project"]["project_id"]

            # 1. Identical timestamp events paginate without duplicates/skips across pages
            same_ts = "2026-12-01T12:00:00+00:00"
            for i in range(6):
                r = client.post(
                    "/api/v1/ingest/events",
                    headers={"X-API-Key": key},
                    json={
                        "event_id": f"tie_evt_{i}",
                        "provider": "openai",
                        "model": "gpt-4o-mini",
                        "timestamp": same_ts,
                    },
                )
                self.assertEqual(r.status_code, 200)

            seen_ids: list[str] = []
            for offset in (0, 2, 4):
                pg = client.get(
                    f"/api/v1/events?limit=2&offset={offset}",
                    headers={"X-API-Key": key},
                ).json()
                self.assertEqual(pg["total"], 6)
                seen_ids.extend(e["event_id"] for e in pg["events"])
            self.assertEqual(len(seen_ids), 6)
            self.assertEqual(len(set(seen_ids)), 6)

            # 2. Pagination metadata present on audit-logs, usage/audit, and telemetry/traces
            client.post(
                "/api/v1/telemetry/traces",
                headers={"X-API-Key": key},
                json={"trace_id": "tr_pag_1", "name": "job", "started_at": same_ts, "spans": []},
            )
            client.post(
                "/api/v1/telemetry/traces",
                headers={"X-API-Key": key},
                json={"trace_id": "tr_pag_2", "name": "job", "started_at": same_ts, "spans": []},
            )

            aud = client.get("/api/v1/audit-logs?limit=1&offset=0", headers={"X-API-Key": key}).json()
            self.assertIn("total", aud)
            self.assertGreaterEqual(aud["total"], 2)
            self.assertEqual(aud["limit"], 1)
            self.assertEqual(aud["offset"], 0)

            usg_aud = client.get("/api/v1/usage/audit?limit=1&offset=0", headers={"X-API-Key": key}).json()
            self.assertEqual(usg_aud["total"], 2)
            self.assertEqual(usg_aud["limit"], 1)
            self.assertEqual(usg_aud["offset"], 0)
            self.assertEqual(len(usg_aud["entries"]), 1)

            tr_list = client.get("/api/v1/telemetry/traces?limit=1&offset=1", headers={"X-API-Key": key}).json()
            self.assertEqual(tr_list["total"], 2)
            self.assertEqual(tr_list["limit"], 1)
            self.assertEqual(tr_list["offset"], 1)
            self.assertEqual(len(tr_list["traces"]), 1)

            # 3. Cloud Events UI pagination controls bounded by total
            html = client.get("/ecotrace/").text
            for marker in (
                "cloudEventsPrevBtn",
                "cloudEventsNextBtn",
                "prevCloudEventPage",
                "nextCloudEventPage",
                "if (nextBtn) nextBtn.disabled = end >= total;",
            ):
                self.assertIn(marker, html)
            self.assertIsNotNone(app.state.platform_store.get_project(proj_id))
        finally:
            self._cleanup_app(handle)

    def test_f10_cloud_recommendations_schema_parity(self) -> None:
        handle, client = self._make_app(mode="saas", admin_token="rec-adm")
        try:
            org = client.post(
                "/api/v1/organizations",
                headers={"X-Admin-Token": "rec-adm"},
                json={"name": "Rec Parity Org", "capture_content_allowed": True},
            ).json()
            key = org["api_key"]

            # 1. Empty state
            empty = client.get("/api/v1/recommendations", headers={"X-API-Key": key}).json()
            self.assertEqual(empty["analysis_status"], "empty")
            self.assertEqual(empty["observation_summary"]["total_requests"], 0)
            self.assertIn("No telemetry recorded yet", empty["guidance"])

            # 2. Low-data non-triggering state (must NOT report 0 requests or empty)
            for idx in range(2):
                client.post(
                    "/api/v1/ingest/events",
                    headers={"X-API-Key": key},
                    json={
                        "event_id": f"low_evt_{idx}",
                        "provider": "openai",
                        "model": "gpt-4o-mini",
                        "prompt": f"Unique prompt number {idx}",
                        "input_tokens": 20,
                        "output_tokens": 10,
                    },
                )
            low = client.get("/api/v1/recommendations", headers={"X-API-Key": key}).json()
            self.assertEqual(low["analysis_status"], "low_data")
            self.assertEqual(low["observation_summary"]["total_requests"], 2)
            self.assertEqual(low["observation_summary"]["usage_available_requests"], 2)
            self.assertIn("Analyzed 2 request(s)", low["guidance"])

            # 3. Duplicate active state
            for idx in range(2):
                client.post(
                    "/api/v1/ingest/events",
                    headers={"X-API-Key": key},
                    json={
                        "event_id": f"dup_evt_{idx}",
                        "provider": "openai",
                        "model": "gpt-4o-mini",
                        "prompt": "Exact repeated question",
                        "input_tokens": 40,
                        "output_tokens": 10,
                    },
                )
            act = client.get("/api/v1/recommendations", headers={"X-API-Key": key}).json()
            self.assertEqual(act["analysis_status"], "active")
            self.assertGreaterEqual(act["total"], 1)
            self.assertGreaterEqual(act["observation_summary"]["duplicate_requests"], 1)
            self.assertEqual(act["observation_summary"]["total_requests"], 4)

            # Verify embedded JS syntax cleanly if node is present
            node_bin = shutil.which("node")
            if node_bin:
                html = client.get("/ecotrace/").text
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
