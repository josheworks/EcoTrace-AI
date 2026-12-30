"""Regression tests reproducing SEC-04 (legacy raw content), SEC-05 (/auth/session rate limit), and SEC-06 (trusted proxy XFP)."""

from __future__ import annotations

import os
import tempfile
import unittest
from datetime import datetime, timezone
from typing import Any

import httpx
from fastapi.testclient import TestClient

from ecotrace import EcoTrace, ProviderAttempt, RequestEvent, Span, TelemetryStatus, Trace
from ecotrace.dashboard.app import create_app
from ecotrace.platform.deployment import DeploymentConfig


def _cleanup_app(app: Any, db_path: str) -> None:
    app.state.pipeline.stop()
    app.state.service.close()
    app.state.usage_ledger.close()
    app.state.platform_store.close()
    app.state.db.close()
    for suffix in ("", "-wal", "-shm"):
        p = db_path + suffix
        if os.path.exists(p):
            os.remove(p)


class TestSec04LegacyRawContentProtection(unittest.TestCase):
    """SEC-04 Option A: consent-gated legacy raw-content access and search oracle protection."""

    def _make_saas_app(self) -> tuple[Any, str, TestClient]:
        tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        db_path = tmp.name
        tmp.close()
        cfg = DeploymentConfig(
            mode="saas",
            sqlite_path=db_path,
            admin_token="sec04-admin-secret",
            require_dashboard_auth=True,
            allow_open_registration=True,
            rate_limit_requests=500,
        )
        app = create_app(db_path=db_path, deployment_config=cfg)
        return app, db_path, TestClient(app)

    def _create_project_and_seed_legacy(
        self,
        app: Any,
        client: TestClient,
        csrf: str,
        *,
        name: str,
        capture_content_allowed: bool,
        suffix: str,
    ) -> tuple[str, str, str]:
        res = client.post(
            "/api/v1/projects",
            headers={"X-CSRF-Token": csrf},
            json={
                "name": name,
                "capture_content_allowed": capture_content_allowed,
            },
        )
        self.assertEqual(res.status_code, 200, res.text)
        pid = res.json()["project"]["project_id"]
        now = datetime.now(timezone.utc)
        req_id = f"req-{suffix}"
        trace_id = f"tr-{suffix}"
        prompt_secret = f"SECRET_PROMPT_{suffix}"
        resp_secret = f"SECRET_RESPONSE_{suffix}"

        for idx in range(3):
            app.state.service.storage.save_event(
                RequestEvent(
                    request_id=req_id if idx == 0 else f"{req_id}-{idx}",
                    project=pid,
                    timestamp=now,
                    provider="openai",
                    model="gpt-4o-mini",
                    prompt=prompt_secret,
                    response=resp_secret,
                    request_hash=f"hash-{suffix}",
                    input_tokens=10,
                    output_tokens=5,
                    total_tokens=15,
                    latency_ms=20.0,
                )
            )
        app.state.service.storage.save_trace(
            Trace(
                trace_id=trace_id,
                project=pid,
                name="chat-wf",
                started_at=now,
                ended_at=now,
                duration_ms=20.0,
                status=TelemetryStatus.SUCCESS.value,
                spans=[
                    Span(
                        span_id=f"sp-{suffix}",
                        trace_id=trace_id,
                        name="llm",
                        started_at=now,
                        ended_at=now,
                        duration_ms=20.0,
                        status=TelemetryStatus.SUCCESS.value,
                        attempts=[
                            ProviderAttempt(
                                attempt_id=f"att-{suffix}",
                                trace_id=trace_id,
                                span_id=f"sp-{suffix}",
                                provider="openai",
                                model="gpt-4o-mini",
                                started_at=now,
                                ended_at=now,
                                latency_ms=20.0,
                                status=TelemetryStatus.SUCCESS.value,
                                prompt=f"TRACE_SECRET_PROMPT_{suffix}",
                                response=f"TRACE_SECRET_RESPONSE_{suffix}",
                                content_captured=True,
                            )
                        ],
                    )
                ],
            )
        )
        return pid, req_id, trace_id

    def test_saas_redacts_by_default_enforces_consent_and_closes_alternative_oracles(self) -> None:
        app, db_path, client = self._make_saas_app()
        try:
            s = client.post(
                "/api/v1/auth/signup",
                json={
                    "email": "sec04@adomo.ai",
                    "password": "StrongPassword!123",
                    "organization_name": "Sec04 Org",
                },
            )
            self.assertEqual(s.status_code, 200, s.text)
            csrf = s.json()["csrf_token"]

            pid_off, req_off, tr_off = self._create_project_and_seed_legacy(
                app,
                client,
                csrf,
                name="ConsentOff",
                capture_content_allowed=False,
                suffix="off",
            )
            pid_on, req_on, tr_on = self._create_project_and_seed_legacy(
                app,
                client,
                csrf,
                name="ConsentOn",
                capture_content_allowed=True,
                suffix="on",
            )
            adm_hdrs = {"X-Admin-Token": "sec04-admin-secret"}

            # 1. Default GET /api/requests/{id} & /api/traces/{id} redact raw content even if consented
            for req_id, trace_id, sfx in (
                (req_off, tr_off, "off"),
                (req_on, tr_on, "on"),
            ):
                r_det = client.get(f"/api/requests/{req_id}", headers=adm_hdrs)
                self.assertEqual(r_det.status_code, 200)
                self.assertFalse(r_det.json().get("content_included"))
                self.assertIsNone(r_det.json()["content"]["prompt"])
                self.assertIsNone(r_det.json()["content"]["response"])
                self.assertNotIn(f"SECRET_PROMPT_{sfx}", r_det.text)
                self.assertNotIn(f"SECRET_RESPONSE_{sfx}", r_det.text)

                t_det = client.get(f"/api/traces/{trace_id}", headers=adm_hdrs)
                self.assertEqual(t_det.status_code, 200)
                self.assertFalse(t_det.json().get("content_included"))
                att = t_det.json()["spans"][0]["attempts"][0]
                self.assertFalse(att["content_captured"])
                self.assertIsNone(att["prompt"])
                self.assertIsNone(att["response"])

            # 2. Explicit include_content=true -> 403 when consent is False; 200 with content when True
            self.assertEqual(
                client.get(f"/api/requests/{req_off}?include_content=true", headers=adm_hdrs).status_code,
                403,
            )
            self.assertEqual(
                client.get(f"/api/traces/{tr_off}?include_content=true", headers=adm_hdrs).status_code,
                403,
            )
            r_on = client.get(f"/api/requests/{req_on}?include_content=true", headers=adm_hdrs)
            self.assertEqual(r_on.status_code, 200)
            self.assertEqual(r_on.json()["content"]["prompt"], "SECRET_PROMPT_on")
            self.assertEqual(r_on.json()["content"]["response"], "SECRET_RESPONSE_on")
            t_on = client.get(f"/api/traces/{tr_on}?include_content=true", headers=adm_hdrs)
            self.assertEqual(t_on.status_code, 200)
            self.assertEqual(
                t_on.json()["spans"][0]["attempts"][0]["prompt"],
                "TRACE_SECRET_PROMPT_on",
            )

            # 3. Strict boolean validation for include_content
            for bad_val, expected in (("maybe", 422), ("1", 422)):
                self.assertEqual(
                    client.get(f"/api/requests/{req_on}?include_content={bad_val}", headers=adm_hdrs).status_code,
                    expected,
                )
                self.assertEqual(
                    client.get(f"/api/traces/{tr_on}?include_content={bad_val}", headers=adm_hdrs).status_code,
                    expected,
                )
            self.assertEqual(
                client.get(
                    f"/api/requests/{req_on}?include_content=true&include_content=false",
                    headers=adm_hdrs,
                ).status_code,
                400,
            )

            # 4. Alternative routes (/api/fingerprints, /api/recommendations) must not leak prompt snippets without consent
            fps_off = client.get(f"/api/fingerprints?project={pid_off}", headers=adm_hdrs)
            self.assertEqual(fps_off.status_code, 200)
            self.assertNotIn("SECRET_PROMPT_off", fps_off.text)

            recs_off = client.get(f"/api/recommendations?project={pid_off}", headers=adm_hdrs)
            self.assertEqual(recs_off.status_code, 200)
            self.assertNotIn("SECRET_PROMPT_off", recs_off.text)

            # 5. Search filters must not act as content-existence oracles when consent is absent
            s_req_off = client.get(
                f"/api/requests?project={pid_off}&search=SECRET_PROMPT_off",
                headers=adm_hdrs,
            )
            self.assertEqual(s_req_off.status_code, 200)
            self.assertEqual(s_req_off.json()["total"], 0)

            s_tr_off = client.get(
                f"/api/traces?project={pid_off}&search=TRACE_SECRET_PROMPT_off",
                headers=adm_hdrs,
            )
            self.assertEqual(s_tr_off.status_code, 200)
            self.assertEqual(s_tr_off.json()["total"], 0)

            s_fp_off = client.get(
                f"/api/fingerprints?project={pid_off}&search=SECRET_PROMPT_off",
                headers=adm_hdrs,
            )
            self.assertEqual(s_fp_off.status_code, 200)
            self.assertEqual(s_fp_off.json()["fingerprints"], [])

            # Consented project remains searchable when consent is enabled
            s_req_on = client.get(
                f"/api/requests?project={pid_on}&search=SECRET_PROMPT_on",
                headers=adm_hdrs,
            )
            self.assertEqual(s_req_on.status_code, 200)
            self.assertEqual(s_req_on.json()["total"], 3)
        finally:
            _cleanup_app(app, db_path)

    def test_loopback_self_hosted_without_platform_project_preserves_sdk_preview_option_a(self) -> None:
        tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        db_path = tmp.name
        tmp.close()
        with EcoTrace(
            project="local-sdk-demo",
            storage="sqlite",
            storage_path=db_path,
            capture_content=True,
        ) as eco:
            res = eco.track(
                provider="openai",
                model="gpt-4o-mini",
                prompt="Local SDK Prompt",
                response="Local SDK Reply",
                latency_ms=15,
            )
            req_id = res.event.request_id

        app = create_app(db_path=db_path)
        try:
            client = TestClient(app)
            # Option A: omitted include_content preserves local loopback preview when no platform project exists
            r_default = client.get(f"/api/requests/{req_id}")
            self.assertEqual(r_default.status_code, 200)
            self.assertEqual(r_default.json()["content"]["response"], "Local SDK Reply")

            # Explicit include_content=false still redacts cleanly
            r_redacted = client.get(f"/api/requests/{req_id}?include_content=false")
            self.assertEqual(r_redacted.status_code, 200)
            self.assertIsNone(r_redacted.json()["content"]["prompt"])
            self.assertIsNone(r_redacted.json()["content"]["response"])
        finally:
            _cleanup_app(app, db_path)


class TestSec05AuthSessionRateLimiting(unittest.TestCase):
    """SEC-05: POST /api/v1/auth/session enforcement via auth_rate_limiter."""

    def test_post_auth_session_throttled_for_valid_and_invalid_keys_while_get_delete_preserved(self) -> None:
        tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        db_path = tmp.name
        tmp.close()
        cfg = DeploymentConfig(
            mode="saas",
            sqlite_path=db_path,
            admin_token="sec05-admin-secret",
            require_dashboard_auth=True,
            allow_open_registration=True,
            rate_limit_requests=200,
            auth_rate_limit_requests=3,
            auth_rate_limit_window_seconds=60,
        )
        app = create_app(db_path=db_path, deployment_config=cfg)
        try:
            client = TestClient(app)
            org = client.post(
                "/api/v1/organizations",
                headers={"X-Admin-Token": "sec05-admin-secret"},
                json={"name": "Sec05 Org"},
            ).json()
            dash_key = org["api_key"]

            # 1. Invalid key brute-force in header hits 429 on 4th attempt with Retry-After
            client_bad = TestClient(app)
            bad_codes = [
                client_bad.post(
                    "/api/v1/auth/session",
                    headers={"X-API-Key": "et_live_invalid_brute_force_key"},
                )
                for _ in range(4)
            ]
            self.assertEqual([r.status_code for r in bad_codes[:3]], [401, 401, 401])
            self.assertEqual(bad_codes[3].status_code, 429)
            self.assertIn("retry-after", {k.lower() for k in bad_codes[3].headers.keys()})
        finally:
            _cleanup_app(app, db_path)

    def test_valid_api_key_session_creation_throttled_and_get_delete_preserved(self) -> None:
        tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        db_path = tmp.name
        tmp.close()
        cfg = DeploymentConfig(
            mode="saas",
            sqlite_path=db_path,
            admin_token="sec05-admin-secret-2",
            require_dashboard_auth=True,
            allow_open_registration=True,
            rate_limit_requests=200,
            auth_rate_limit_requests=3,
            auth_rate_limit_window_seconds=60,
        )
        app = create_app(db_path=db_path, deployment_config=cfg)
        try:
            client = TestClient(app)
            org = client.post(
                "/api/v1/organizations",
                headers={"X-Admin-Token": "sec05-admin-secret-2"},
                json={"name": "Sec05 Org 2"},
            ).json()
            dash_key = org["api_key"]

            # 1st POST creates valid session + CSRF
            r1 = client.post("/api/v1/auth/session", json={"api_key": dash_key})
            self.assertEqual(r1.status_code, 200)
            csrf = r1.json()["csrf_token"]

            # GET and DELETE session are NOT counted against POST auth_rate_limiter
            for _ in range(5):
                self.assertEqual(client.get("/api/v1/auth/session").status_code, 200)

            r2 = client.post("/api/v1/auth/session", headers={"X-API-Key": dash_key})
            r3 = client.post("/api/v1/auth/session", json={"api_key": dash_key})
            self.assertEqual(r2.status_code, 200)
            self.assertEqual(r3.status_code, 200)
            csrf3 = r3.json()["csrf_token"]

            # 4th POST exceeds auth_rate_limit_requests=3
            r4 = client.post("/api/v1/auth/session", headers={"X-API-Key": dash_key})
            self.assertEqual(r4.status_code, 429)
            self.assertTrue(int(r4.headers.get("Retry-After", "0")) >= 1)

            # Existing GET / DELETE /api/v1/auth/session still succeed even while POST is throttled
            self.assertEqual(client.get("/api/v1/auth/session").status_code, 200)
            self.assertEqual(
                client.delete("/api/v1/auth/session", headers={"X-CSRF-Token": csrf3}).status_code,
                200,
            )
            _ = csrf
        finally:
            _cleanup_app(app, db_path)


class TestSec06TrustedProxyHttpsValidation(unittest.TestCase):
    """SEC-06: X-Forwarded-Proto trusted only when direct peer matches trusted_proxies."""

    def _make_proxy_app(self, *, trusted_proxies: list[str]) -> tuple[Any, str, str, str]:
        tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        db_path = tmp.name
        tmp.close()
        cfg = DeploymentConfig(
            mode="saas",
            sqlite_path=db_path,
            admin_token="sec06-admin-secret",
            require_dashboard_auth=True,
            allow_open_registration=True,
            cors_origins=["https://portal.adomo.cloud"],
            trusted_proxies=trusted_proxies,
            rate_limit_requests=500,
        )
        app = create_app(db_path=db_path, deployment_config=cfg)
        c = TestClient(app)
        s = c.post(
            "/api/v1/auth/signup",
            json={
                "email": "sec06@adomo.ai",
                "password": "StrongPassword!123",
                "organization_name": "Sec06 Org",
            },
        )
        assert s.status_code == 200, s.text
        csrf = s.json()["csrf_token"]
        p = c.post(
            "/api/v1/projects",
            headers={"X-CSRF-Token": csrf},
            json={"name": "ProxyTest"},
        )
        assert p.status_code == 200, p.text
        pid = p.json()["project"]["project_id"]
        k = c.post(
            f"/api/v1/projects/{pid}/keys",
            headers={"X-CSRF-Token": csrf},
            json={"name": "dash", "scopes": ["dashboard"]},
        ).json()["api_key"]
        return app, db_path, pid, k

    def test_untrusted_peer_cannot_spoof_x_forwarded_proto_even_with_spoofed_xff(self) -> None:
        app, db_path, pid, dash_key = self._make_proxy_app(trusted_proxies=["10.0.0.0/8"])
        try:
            async def _run() -> None:
                # Untrusted peer 198.51.100.10 tries spoofing X-Forwarded-Proto + X-Forwarded-For
                transport = httpx.ASGITransport(app=app, client=("198.51.100.10", 54321))
                async with httpx.AsyncClient(transport=transport, base_url="http://portal.adomo.cloud") as ac:
                    r_sess = await ac.post(
                        "/api/v1/auth/session",
                        headers={
                            "X-API-Key": dash_key,
                            "X-Forwarded-Proto": "https",
                            "X-Forwarded-For": "10.0.0.5",
                        },
                    )
                    self.assertEqual(r_sess.status_code, 200)
                    cookie_hdr = r_sess.headers.get("set-cookie", "")
                    self.assertNotIn("secure", cookie_hdr.lower())

                    r_sdk = await ac.get(
                        f"/api/v1/projects/{pid}/sdk-setup",
                        headers={
                            "Host": "portal.adomo.cloud",
                            "X-API-Key": dash_key,
                            "X-Forwarded-Proto": "https",
                            "X-Forwarded-For": "10.0.0.5",
                        },
                    )
                    self.assertEqual(r_sdk.status_code, 200)
                    self.assertEqual(r_sdk.json()["endpoint"], "http://portal.adomo.cloud")

            import asyncio
            asyncio.run(_run())
        finally:
            _cleanup_app(app, db_path)

    def test_trusted_proxy_uses_rightmost_xfp_and_direct_https_preserved(self) -> None:
        app, db_path, pid, dash_key = self._make_proxy_app(trusted_proxies=["10.0.0.0/8"])
        try:
            async def _run() -> None:
                # Trusted proxy 10.0.0.5 with legitimate X-Forwarded-Proto: https
                transport_trusted = httpx.ASGITransport(app=app, client=("10.0.0.5", 44321))
                async with httpx.AsyncClient(
                    transport=transport_trusted, base_url="http://portal.adomo.cloud"
                ) as ac:
                    r_sess = await ac.post(
                        "/api/v1/auth/session",
                        headers={"X-API-Key": dash_key, "X-Forwarded-Proto": "https"},
                    )
                    self.assertEqual(r_sess.status_code, 200)
                    self.assertIn("secure", r_sess.headers.get("set-cookie", "").lower())

                    r_sdk = await ac.get(
                        f"/api/v1/projects/{pid}/sdk-setup",
                        headers={
                            "Host": "portal.adomo.cloud",
                            "X-API-Key": dash_key,
                            "X-Forwarded-Proto": "https",
                        },
                    )
                    self.assertEqual(r_sdk.status_code, 200)
                    self.assertEqual(r_sdk.json()["endpoint"], "https://portal.adomo.cloud")

                    # Multiple XFP hops: client spoofed 'https', trusted proxy appended 'http' -> rightmost is 'http'
                    r_multi = await ac.get(
                        f"/api/v1/projects/{pid}/sdk-setup",
                        headers={
                            "Host": "portal.adomo.cloud",
                            "X-API-Key": dash_key,
                            "X-Forwarded-Proto": "https, http",
                        },
                    )
                    self.assertEqual(r_multi.status_code, 200)
                    self.assertEqual(r_multi.json()["endpoint"], "http://portal.adomo.cloud")

                # Direct HTTPS (even from untrusted peer IP without XFP) is preserved
                transport_direct = httpx.ASGITransport(app=app, client=("198.51.100.99", 443))
                async with httpx.AsyncClient(
                    transport=transport_direct, base_url="https://portal.adomo.cloud"
                ) as ac_https:
                    r_direct = await ac_https.get(
                        f"/api/v1/projects/{pid}/sdk-setup",
                        headers={"Host": "portal.adomo.cloud", "X-API-Key": dash_key},
                    )
                    self.assertEqual(r_direct.status_code, 200)
                    self.assertEqual(r_direct.json()["endpoint"], "https://portal.adomo.cloud")

            import asyncio
            asyncio.run(_run())
        finally:
            _cleanup_app(app, db_path)
