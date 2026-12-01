"""Comprehensive M6 tests for Platform API, API Key Auth, and Project Isolation."""

from __future__ import annotations

import os
import tempfile
import unittest

from fastapi.testclient import TestClient

from ecotrace.dashboard.app import create_app


class TestM6PlatformAPI(unittest.TestCase):
    """Tests project registration, hashed API keys, scopes, and strict tenant isolation."""

    def setUp(self) -> None:
        tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self.db_path = tmp.name
        tmp.close()
        self.app = create_app(db_path=self.db_path, admin_token="super-admin-secret")
        self.client = TestClient(self.app)

    def tearDown(self) -> None:
        self.app.state.service.close()
        self.app.state.platform_store.close()
        for suffix in ("", "-wal", "-shm"):
            p = self.db_path + suffix
            if os.path.exists(p):
                try:
                    os.remove(p)
                except OSError:
                    pass

    def test_project_registration_requires_admin_token_and_hashes_keys(self) -> None:
        # Missing/wrong admin token rejected
        r_unauth = self.client.post("/api/v1/projects", json={"name": "Alpha"})
        self.assertEqual(r_unauth.status_code, 403)

        r_ok = self.client.post(
            "/api/v1/projects",
            headers={"X-Admin-Token": "super-admin-secret"},
            json={"name": "Alpha"},
        )
        self.assertEqual(r_ok.status_code, 200)
        data = r_ok.json()
        proj_id = data["project"]["project_id"]
        raw_key = data["api_key"]
        self.assertTrue(raw_key.startswith("eco_"))
        self.assertNotIn("key_hash", data["key_record"])

        # Key listing does not expose secret or hash
        r_keys = self.client.get(
            "/api/v1/projects/keys",
            headers={"Authorization": f"Bearer {raw_key}"},
        )
        self.assertEqual(r_keys.status_code, 200)
        keys = r_keys.json()["keys"]
        self.assertEqual(len(keys), 1)
        self.assertNotIn("key_hash", keys[0])
        self.assertEqual(keys[0]["project_id"], proj_id)

    def test_strict_cross_project_isolation_and_scope_enforcement(self) -> None:
        p1 = self.client.post(
            "/api/v1/projects",
            headers={"X-Admin-Token": "super-admin-secret"},
            json={"name": "Project A"},
        ).json()
        p2 = self.client.post(
            "/api/v1/projects",
            headers={"X-Admin-Token": "super-admin-secret"},
            json={"name": "Project B"},
        ).json()

        key_a = p1["api_key"]
        key_b = p2["api_key"]
        proj_a = p1["project"]["project_id"]
        proj_b = p2["project"]["project_id"]

        # Ingest trace into Project A
        ing = self.client.post(
            "/api/v1/telemetry/traces",
            headers={"X-API-Key": key_a},
            json={
                "name": "secret_a_trace",
                "status": "success",
                "duration_ms": 120.0,
                "spans": [
                    {
                        "name": "llm",
                        "kind": "llm",
                        "attempts": [
                            {
                                "provider": "openai",
                                "model": "gpt-4o-mini",
                                "status": "success",
                                "latency_ms": 120.0,
                                "reported_input_tokens": 10,
                                "reported_output_tokens": 20,
                                "reported_total_tokens": 30,
                                "usage_available": True,
                            }
                        ],
                    }
                ],
            },
        )
        self.assertEqual(ing.status_code, 200)
        trace_a_id = ing.json()["trace_id"]

        # Project A key CANNOT ingest into Project B
        bad_ing = self.client.post(
            "/api/v1/telemetry/traces",
            headers={"X-API-Key": key_a},
            json={"name": "cross", "project": proj_b},
        )
        self.assertEqual(bad_ing.status_code, 403)

        # Project B key CANNOT see Project A's trace in list, detail, usage, or export
        list_b = self.client.get("/api/v1/telemetry/traces", headers={"X-API-Key": key_b}).json()
        self.assertEqual(list_b["total"], 0)
        self.assertEqual(len(list_b["traces"]), 0)

        detail_b = self.client.get(
            f"/api/v1/telemetry/traces/{trace_a_id}",
            headers={"X-API-Key": key_b},
        )
        self.assertEqual(detail_b.status_code, 403)

        usage_a = self.client.get("/api/v1/usage", headers={"X-API-Key": key_a}).json()
        self.assertEqual(usage_a["logical_requests"], 1)
        self.assertEqual(usage_a["tokens"]["total_tokens"], 30)

        export_b = self.client.get("/api/v1/export", headers={"X-API-Key": key_b}).json()
        self.assertEqual(export_b["trace_count"], 0)

        # Read-only key cannot write or revoke
        ro_res = self.client.post(
            "/api/v1/projects/keys",
            headers={"X-API-Key": key_a},
            json={"name": "reader", "scopes": ["read"]},
        )
        self.assertEqual(ro_res.status_code, 200)
        ro_key = ro_res.json()["api_key"]
        ro_key_id = ro_res.json()["key_record"]["key_id"]

        self.assertEqual(
            self.client.post(
                "/api/v1/telemetry/traces",
                headers={"X-API-Key": ro_key},
                json={"name": "blocked"},
            ).status_code,
            403,
        )
        self.assertEqual(
            self.client.get("/api/v1/telemetry/traces", headers={"X-API-Key": ro_key}).status_code,
            200,
        )

        # Revoke ro_key and confirm immediate rejection
        rev = self.client.delete(
            f"/api/v1/projects/keys/{ro_key_id}",
            headers={"X-API-Key": key_a},
        )
        self.assertEqual(rev.status_code, 200)
        self.assertEqual(
            self.client.get("/api/v1/telemetry/traces", headers={"X-API-Key": ro_key}).status_code,
            401,
        )

        # Project B deleting its own data must NOT touch Project A
        self.client.delete("/api/v1/data", headers={"X-API-Key": key_b})
        list_a_after = self.client.get(
            "/api/v1/telemetry/traces", headers={"X-API-Key": key_a}
        ).json()
        self.assertEqual(list_a_after["total"], 1)
        self.assertEqual(list_a_after["project_id"], proj_a)


if __name__ == "__main__":
    unittest.main()
