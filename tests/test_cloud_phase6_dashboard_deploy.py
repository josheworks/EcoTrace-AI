"""Tests for Phase 6: Cloud Dashboard Sections, Postgres App Wiring & Deployment Config."""

from __future__ import annotations

import os
import tempfile
import unittest

from fastapi.testclient import TestClient

from ecotrace.config import EcoTraceConfig
from ecotrace.dashboard.app import create_app
from ecotrace.platform.deployment import DeploymentConfig
from tests.test_cloud_phase1_phase2 import _FakePGConn


class TestPhase6DashboardAndDeployment(unittest.TestCase):
    def test_dashboard_ui_contains_all_required_cloud_sections(self) -> None:
        tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        db_path = tmp.name
        tmp.close()
        app = create_app(db_path=db_path)
        client = TestClient(app)
        try:
            res = client.get("/ecotrace/")
            self.assertEqual(res.status_code, 200)
            for marker in (
                "view-overview",
                "view-projects",
                "view-events",
                "view-analytics",
                "view-detections",
                "view-optimizations",
                "view-apikeys",
                "view-settings",
                "/api/v1/overview",
                "/api/v1/events",
                "/api/v1/detections",
                "/api/v1/savings",
                "/api/v1/projects/keys",
                "/api/v1/analytics",
                "/api/v1/settings",
                "/api/v1/projects/me",
                "/api/v1/retention/enforce",
                "/api/v1/savings/measure",
                "cloudEmptyBanner",
                "updateCloudProjectPolicy",
                "measureCloudOptimization",
            ):
                self.assertIn(marker, res.text)
        finally:
            app.state.pipeline.stop()
            app.state.service.close()
            app.state.usage_ledger.close()
            app.state.platform_store.close()
            app.state.db.close()
            for suffix in ("", "-wal", "-shm"):
                p = db_path + suffix
                if os.path.exists(p):
                    os.remove(p)

    def test_create_app_with_postgres_backend_end_to_end(self) -> None:
        cfg = DeploymentConfig(
            mode="saas",
            storage_backend="postgres",
            database_url="postgresql://fake/ecotrace_cloud",
            admin_token="pg-admin-tok",
        )
        app = create_app(
            deployment_config=cfg,
            pg_connect_fn=lambda _dsn: _FakePGConn(),
        )
        client = TestClient(app)
        try:
            health = client.get("/api/v1/health")
            self.assertEqual(health.status_code, 200)
            self.assertEqual(health.json()["dialect"], "postgres")

            org = client.post(
                "/api/v1/organizations",
                headers={"X-Admin-Token": "pg-admin-tok"},
                json={"name": "PG Cloud Org"},
            ).json()
            key = org["api_key"]
            self.assertTrue(key.startswith("et_live_"))

            ing = client.post(
                "/api/v1/ingest/events",
                headers={"X-API-Key": key},
                json={
                    "provider": "openai",
                    "model": "gpt-4o-mini",
                    "prompt": "PG test prompt",
                    "input_tokens": 10,
                    "output_tokens": 5,
                    "latency_ms": 95.0,
                },
            )
            self.assertEqual(ing.status_code, 200)
            ov = client.get("/api/v1/overview", headers={"X-API-Key": key}).json()
            self.assertEqual(ov["observed"]["total_requests"], 1)
            self.assertEqual(ov["observed"]["total_tokens"], 15)
        finally:
            app.state.pipeline.stop()
            app.state.service.close()
            app.state.usage_ledger.close()
            app.state.platform_store.close()
            app.state.db.close()

    def test_env_configuration_for_sdk_and_deployment(self) -> None:
        old = dict(os.environ)
        try:
            os.environ["ECOTRACE_API_KEY"] = "et_live_testkey1234567890"
            os.environ["ECOTRACE_ENDPOINT"] = "https://api.ecotrace.example/"
            os.environ["ECOTRACE_ENVIRONMENT"] = "staging"
            os.environ["ECOTRACE_MAX_REQUEST_BYTES"] = "524288"
            os.environ["ECOTRACE_RATE_LIMIT_REQUESTS"] = "60"
            os.environ["ECOTRACE_WORKERS"] = "4"

            sdk_cfg = EcoTraceConfig.from_env()
            self.assertEqual(sdk_cfg.api_key, "et_live_testkey1234567890")
            self.assertEqual(sdk_cfg.endpoint, "https://api.ecotrace.example")
            self.assertEqual(sdk_cfg.environment, "staging")

            dep_cfg = DeploymentConfig.from_env()
            self.assertEqual(dep_cfg.max_request_bytes, 524288)
            self.assertEqual(dep_cfg.rate_limit_requests, 60)
            self.assertEqual(dep_cfg.workers, 4)
        finally:
            os.environ.clear()
            os.environ.update(old)


if __name__ == "__main__":
    unittest.main()
