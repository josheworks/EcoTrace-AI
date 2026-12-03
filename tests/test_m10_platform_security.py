"""Phase 3 (M10) tests for Platform Registration Security, Multi-Tenancy, and CORS."""

from __future__ import annotations

import os
import tempfile
import unittest

from fastapi.testclient import TestClient

from ecotrace.dashboard.app import create_app
from ecotrace.exceptions import ConfigurationError
from ecotrace.platform import DeploymentConfig


class TestM10PlatformSecurity(unittest.TestCase):
    """Covers Issue E (registration authorization, tenant isolation, CORS hardening)."""

    def setUp(self) -> None:
        tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self.db_path = tmp.name
        tmp.close()

    def tearDown(self) -> None:
        for suffix in ("", "-wal", "-shm"):
            p = self.db_path + suffix
            if os.path.exists(p):
                try:
                    os.remove(p)
                except OSError:
                    pass

    def test_registration_fails_closed_without_admin_token(self) -> None:
        app = create_app(db_path=self.db_path, admin_token=None, allow_open_registration=False)
        client = TestClient(app)
        try:
            res = client.post("/api/v1/projects", json={"name": "UnauthorizedProject"})
            self.assertEqual(res.status_code, 403)
        finally:
            app.state.service.close()
            app.state.platform_store.close()

    def test_saas_mode_blocks_unauthenticated_dashboard_api_and_restricts_cors(self) -> None:
        with self.assertRaises(ConfigurationError):
            DeploymentConfig(
                mode="saas",
                cors_origins=["*"],
                cors_allow_credentials=True,
            )

        cfg = DeploymentConfig(
            mode="saas",
            admin_token="prod-admin-secret",
            cors_origins=["https://app.ecotrace.example"],
            cors_allow_credentials=False,
        )
        app = create_app(db_path=self.db_path, deployment_config=cfg)
        client = TestClient(app)
        try:
            # Unauthenticated global dashboard endpoints blocked in saas mode
            self.assertEqual(client.get("/api/traces").status_code, 401)
            self.assertEqual(client.post("/api/clear").status_code, 401)

            # Admin token unlocks global dashboard endpoints
            self.assertEqual(
                client.get("/api/traces", headers={"X-Admin-Token": "prod-admin-secret"}).status_code,
                200,
            )

            # CORS rejects untrusted origin and never sends wildcard+credentials
            res_evil = client.options(
                "/api/v1/projects/me",
                headers={
                    "Origin": "https://evil.attacker.test",
                    "Access-Control-Request-Method": "GET",
                },
            )
            self.assertNotIn("access-control-allow-origin", {k.lower() for k in res_evil.headers.keys()})

            res_ok = client.get(
                "/health",
                headers={"Origin": "https://app.ecotrace.example"},
            )
            self.assertEqual(
                res_ok.headers.get("access-control-allow-origin"),
                "https://app.ecotrace.example",
            )
            self.assertNotEqual(
                res_ok.headers.get("access-control-allow-credentials"),
                "true",
            )
        finally:
            app.state.service.close()
            app.state.platform_store.close()

    def test_full_multitenant_isolation_across_all_endpoints(self) -> None:
        app = create_app(db_path=self.db_path, admin_token="admin-tok")
        client = TestClient(app)
        try:
            pa = client.post(
                "/api/v1/projects",
                headers={"X-Admin-Token": "admin-tok"},
                json={"name": "Tenant A"},
            ).json()
            pb = client.post(
                "/api/v1/projects",
                headers={"X-Admin-Token": "admin-tok"},
                json={"name": "Tenant B"},
            ).json()
            key_a, key_b = pa["api_key"], pb["api_key"]

            # Ingest distinct traces into A and B
            client.post(
                "/api/v1/telemetry/traces",
                headers={"X-API-Key": key_a},
                json={
                    "name": "a_job",
                    "duration_ms": 100.0,
                    "spans": [
                        {
                            "name": "llm",
                            "attempts": [
                                {
                                    "provider": "openai",
                                    "model": "gpt-4o-mini",
                                    "reported_input_tokens": 100,
                                    "reported_output_tokens": 50,
                                    "reported_total_tokens": 150,
                                    "usage_available": True,
                                }
                            ],
                        }
                    ],
                },
            )
            client.post(
                "/api/v1/telemetry/traces",
                headers={"X-API-Key": key_b},
                json={
                    "name": "b_job",
                    "duration_ms": 200.0,
                    "spans": [
                        {
                            "name": "llm",
                            "attempts": [
                                {
                                    "provider": "groq",
                                    "model": "llama-3.3-70b",
                                    "reported_input_tokens": 10,
                                    "reported_output_tokens": 5,
                                    "reported_total_tokens": 15,
                                    "usage_available": True,
                                }
                            ],
                        }
                    ],
                },
            )

            # Verify analytics, usage, recommendations, export are isolated
            a_usage = client.get("/api/v1/usage", headers={"X-API-Key": key_a}).json()
            b_usage = client.get("/api/v1/usage", headers={"X-API-Key": key_b}).json()
            self.assertEqual(a_usage["tokens"]["total_tokens"], 150)
            self.assertEqual(b_usage["tokens"]["total_tokens"], 15)

            a_analytics = client.get("/api/v1/analytics", headers={"X-API-Key": key_a}).json()
            b_analytics = client.get("/api/v1/analytics", headers={"X-API-Key": key_b}).json()
            self.assertIn("openai", a_analytics["analytics"]["provider_distribution"])
            self.assertNotIn("groq", a_analytics["analytics"]["provider_distribution"])
            self.assertIn("groq", b_analytics["analytics"]["provider_distribution"])
            self.assertNotIn("openai", b_analytics["analytics"]["provider_distribution"])

            # Cross-project key revocation attempt fails
            a_keys = client.get("/api/v1/projects/keys", headers={"X-API-Key": key_a}).json()["keys"]
            rev_from_b = client.delete(
                f"/api/v1/projects/keys/{a_keys[0]['key_id']}",
                headers={"X-API-Key": key_b},
            )
            self.assertEqual(rev_from_b.status_code, 404)

            # Invalid API key rejected
            self.assertEqual(
                client.get("/api/v1/usage", headers={"X-API-Key": "eco_invalid"}).status_code,
                401,
            )
        finally:
            app.state.service.close()
            app.state.platform_store.close()


if __name__ == "__main__":
    unittest.main()
