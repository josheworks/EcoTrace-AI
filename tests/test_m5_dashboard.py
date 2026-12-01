"""Comprehensive M5 tests for EcoTrace Dashboard & Trace Explorer."""

from __future__ import annotations

import os
import tempfile
import unittest

from fastapi.testclient import TestClient

from ecotrace import EcoTrace, EcoTraceConfig, TelemetryStatus
from ecotrace.dashboard.app import create_app


class TestM5Dashboard(unittest.TestCase):
    """Tests for Trace Explorer, Provider Analytics, Intelligence, and Optimization Center endpoints & UI."""

    def setUp(self) -> None:
        tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self.db_path = tmp.name
        tmp.close()

        self.eco = EcoTrace(
            config=EcoTraceConfig(
                project="dash-proj",
                storage="sqlite",
                storage_path=self.db_path,
                capture_content=True,
            )
        )

        # Populate two traces (including fallback + duplicate + slow latency)
        with self.eco.start_trace(name="chatbot") as t1:
            with t1.start_span(name="fallback", kind="fallback") as s1:
                s1.record_attempt(
                    provider="groq",
                    model="llama-3.3-70b",
                    status=TelemetryStatus.ERROR.value,
                    latency_ms=400.0,
                    error="503",
                )
                s1.record_attempt(
                    provider="openrouter",
                    model="openai/gpt-4o-mini",
                    status=TelemetryStatus.SUCCESS.value,
                    latency_ms=2100.0,
                    prompt="Explain caching",
                    input_tokens=100,
                    output_tokens=50,
                )

        with self.eco.start_trace(name="chatbot") as t2:
            with t2.start_span(name="llm", kind="llm") as s2:
                s2.record_attempt(
                    provider="openrouter",
                    model="openai/gpt-4o-mini",
                    status=TelemetryStatus.SUCCESS.value,
                    latency_ms=150.0,
                    prompt="Explain caching",
                    input_tokens=100,
                    output_tokens=50,
                )

        self.trace_ids = [t1.trace.trace_id, t2.trace.trace_id]
        self.app = create_app(db_path=self.db_path)
        self.client = TestClient(self.app)

    def tearDown(self) -> None:
        self.app.state.service.close()
        self.eco.storage.close()  # type: ignore[attr-defined]
        for suffix in ("", "-wal", "-shm"):
            p = self.db_path + suffix
            if os.path.exists(p):
                try:
                    os.remove(p)
                except OSError:
                    pass

    def test_dashboard_html_contains_m5_sections(self) -> None:
        res = self.client.get("/ecotrace/")
        self.assertEqual(res.status_code, 200)
        for marker in (
            "Trace Explorer",
            "Provider Analytics",
            "Workload Intelligence",
            "Optimization Center",
            "view-traces",
            "view-providers",
            "view-intelligence",
            "view-optimizations",
        ):
            self.assertIn(marker, res.text)

    def test_traces_list_and_detail_endpoints(self) -> None:
        res = self.client.get("/api/traces")
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["total"], 2)
        self.assertEqual(len(data["traces"]), 2)

        detail_res = self.client.get(f"/api/traces/{self.trace_ids[0]}")
        self.assertEqual(detail_res.status_code, 200)
        detail = detail_res.json()
        self.assertEqual(detail["total_attempts"], 2)
        self.assertEqual(detail["failed_attempts"], 1)
        self.assertEqual(detail["final_provider"], "openrouter")

        missing = self.client.get("/api/traces/nonexistent")
        self.assertEqual(missing.status_code, 404)

    def test_providers_intelligence_optimizations_and_compare_endpoints(self) -> None:
        prov_res = self.client.get("/api/providers")
        self.assertEqual(prov_res.status_code, 200)
        prov_data = prov_res.json()
        self.assertEqual(prov_data["total_requests"], 2)
        self.assertEqual(prov_data["total_attempts"], 3)
        self.assertIn("groq", prov_data["provider_distribution"])
        self.assertIn("openrouter", prov_data["provider_distribution"])

        intel_res = self.client.get("/api/intelligence")
        self.assertEqual(intel_res.status_code, 200)
        intel_data = intel_res.json()
        self.assertGreaterEqual(intel_data["finding_count"], 2)

        opt_res = self.client.get("/api/optimizations")
        self.assertEqual(opt_res.status_code, 200)
        opt_data = opt_res.json()
        self.assertGreaterEqual(opt_data["total"], 1)

        cmp_res = self.client.post(
            "/api/optimizations/compare",
            json={
                "baseline_trace_ids": [self.trace_ids[0]],
                "optimized_trace_ids": [self.trace_ids[1]],
            },
        )
        self.assertEqual(cmp_res.status_code, 200)
        cmp_data = cmp_res.json()
        self.assertTrue(cmp_data["valid"])


if __name__ == "__main__":
    unittest.main()
