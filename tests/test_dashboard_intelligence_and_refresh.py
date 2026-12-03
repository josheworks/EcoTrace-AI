"""Tests for Dashboard Intelligence, Trace/Event Unification, Project Filtering, Privacy, and Live Refresh."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
import unittest

from fastapi.testclient import TestClient

from ecotrace import EcoTrace, TelemetryStatus, create_app
from ecotrace.impact.cost import CostCalculator


class TestDashboardIntelligenceAndRefresh(unittest.TestCase):
    """Covers Phase 6 dashboard intelligence, low-data states, project filtering, and live refresh."""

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

    def test_empty_database_states_do_not_fabricate_findings(self) -> None:
        app = create_app(db_path=self.db_path)
        try:
            client = TestClient(app)

            projects = client.get("/api/projects").json()
            self.assertEqual(projects["projects"], [])

            live = client.get("/api/live-status").json()
            self.assertEqual(live["event_count"], 0)
            self.assertEqual(live["trace_count"], 0)

            traces = client.get("/api/traces").json()
            self.assertEqual(traces["total"], 0)
            self.assertEqual(traces["traces"], [])

            prov = client.get("/api/providers").json()
            self.assertEqual(prov["total_requests"], 0)
            self.assertEqual(prov["provider_distribution"], {})
            self.assertEqual(prov["model_distribution"], {})
            self.assertIsNone(prov["total_cost_usd"])

            intel = client.get("/api/intelligence").json()
            self.assertEqual(intel["analysis_status"], "empty")
            self.assertEqual(intel["finding_count"], 0)
            self.assertEqual(intel["observation_summary"]["total_requests"], 0)
            self.assertGreaterEqual(len(intel["data_sufficiency"]), 4)
            self.assertTrue(all(not d["sufficient"] for d in intel["data_sufficiency"]))

            opt = client.get("/api/optimizations").json()
            self.assertEqual(opt["analysis_status"], "empty")
            self.assertEqual(opt["total"], 0)
            self.assertIn("No telemetry recorded yet", opt["guidance"])
        finally:
            app.state.service.close()

    def test_low_data_state_and_privacy_respect_capture_content_false(self) -> None:
        with EcoTrace(
            project="shopeasy",
            storage="sqlite",
            storage_path=self.db_path,
            capture_content=False,
        ) as eco:
            eco.track(
                provider="openrouter",
                model="openai/gpt-4o-mini",
                prompt="Where is my order SE1001?",
                response={
                    "choices": [{"message": {"content": "Order SE1001 is shipped."}}],
                    "usage": {"prompt_tokens": 18, "completion_tokens": 7, "total_tokens": 25},
                },
                latency_ms=320.0,
            )

        app = create_app(db_path=self.db_path)
        try:
            client = TestClient(app)
            intel = client.get("/api/intelligence?project=shopeasy").json()
            self.assertEqual(intel["analysis_status"], "low_data")
            self.assertEqual(intel["observation_summary"]["total_requests"], 1)
            self.assertEqual(intel["observation_summary"]["content_captured_requests"], 0)
            self.assertIn("unavailable", intel["observation_summary"]["similarity_method"])
            self.assertEqual(intel["finding_count"], 0)

            prov = client.get("/api/providers?project=shopeasy").json()
            self.assertEqual(prov["total_requests"], 1)
            self.assertFalse(prov["data_sufficiency"]["p95_meaningful"])
            self.assertFalse(prov["data_sufficiency"]["p99_meaningful"])
            or_bucket = prov["provider_distribution"]["openrouter"]
            self.assertIsNone(or_bucket["p95_latency_ms"])
            self.assertIsNone(or_bucket["p99_latency_ms"])
            self.assertIsNone(or_bucket["cost_usd"])  # unconfigured OpenRouter model prefix

            traces = client.get("/api/traces?project=shopeasy").json()
            self.assertEqual(traces["total"], 1)
            tid = traces["traces"][0]["trace_id"]
            detail = client.get(f"/api/traces/{tid}").json()
            att = detail["spans"][0]["attempts"][0]
            self.assertFalse(att["content_captured"])
            self.assertIsNone(att["prompt"])
            self.assertIsNone(att["response"])
        finally:
            app.state.service.close()

    def test_persisted_events_populate_all_sections_project_filtering_findings_and_optimizations(self) -> None:
        with EcoTrace(
            project="shopeasy",
            storage="sqlite",
            storage_path=self.db_path,
            capture_content=True,
        ) as eco_shop:
            # 3 exact duplicate requests + 1 lexically similar + 1 large-context slow request + 1 error
            dup_resp = {
                "choices": [{"message": {"content": "AeroBuds Pro has ANC and 30h battery."}}],
                "usage": {"prompt_tokens": 120, "completion_tokens": 40, "total_tokens": 160},
            }
            for _ in range(3):
                eco_shop.track(
                    provider="openrouter",
                    model="gpt-4o-mini",
                    prompt="What features does AeroBuds Pro have?",
                    response=dup_resp,
                    latency_ms=250.0,
                    metadata={"session_tag": "support"},
                )

            eco_shop.track(
                provider="openrouter",
                model="gpt-4o-mini",
                prompt="Can you tell me what features AeroBuds Pro earbuds have?",
                response=dup_resp,
                latency_ms=280.0,
            )

            eco_shop.track(
                provider="openrouter",
                model="gpt-4o-mini",
                prompt="Summarize catalogue context: " + ("product details " * 50),
                response={
                    "choices": [{"message": {"content": "Summary."}}],
                    "usage": {"prompt_tokens": 2400, "completion_tokens": 50, "total_tokens": 2450},
                },
                latency_ms=2500.0,
            )

            eco_shop.track(
                provider="openrouter",
                model="gpt-4o-mini",
                prompt="Broken request",
                response=None,
                latency_ms=400.0,
                status=TelemetryStatus.ERROR.value,
                error="503 Upstream unavailable with Bearer sk-or-v1-secret1234567890abcdef",
            )

        with EcoTrace(
            project="other-app",
            storage="sqlite",
            storage_path=self.db_path,
            capture_content=True,
        ) as eco_other:
            eco_other.track(
                provider="groq",
                model="llama-3.3-70b",
                prompt="Hello from other app",
                response={
                    "choices": [{"message": {"content": "Hi"}}],
                    "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
                },
                latency_ms=90.0,
            )

        app = create_app(db_path=self.db_path)
        try:
            client = TestClient(app)

            # Projects list
            projects = client.get("/api/projects").json()["projects"]
            self.assertEqual(projects, ["other-app", "shopeasy"])

            # Trace Explorer filtered by project + duplicate + pagination
            shop_traces = client.get("/api/traces?project=shopeasy&limit=4&offset=0").json()
            self.assertEqual(shop_traces["total"], 6)
            self.assertEqual(len(shop_traces["traces"]), 4)
            self.assertTrue(all(t["project"] == "shopeasy" for t in shop_traces["traces"]))

            repeated_only = client.get("/api/traces?project=shopeasy&duplicate_filter=repeated").json()
            self.assertEqual(repeated_only["total"], 2)

            # Inspect event-projected trace detail with secret redaction
            err_traces = client.get("/api/traces?project=shopeasy&status=error").json()
            self.assertEqual(err_traces["total"], 1)
            err_detail = client.get(f"/api/traces/{err_traces['traces'][0]['trace_id']}").json()
            err_att = err_detail["spans"][0]["attempts"][0]
            self.assertNotIn("sk-or-v1-secret", err_att.get("error_message") or "")

            # Provider Analytics for shopeasy
            prov = client.get("/api/providers?project=shopeasy").json()
            self.assertEqual(prov["total_requests"], 6)
            self.assertIn("openrouter", prov["provider_distribution"])
            self.assertNotIn("groq", prov["provider_distribution"])
            or_stats = prov["provider_distribution"]["openrouter"]
            self.assertEqual(or_stats["attempts"], 6)
            self.assertEqual(or_stats["failed_attempts"], 1)
            self.assertGreater(or_stats["failure_rate_pct"], 0.0)
            self.assertIsNotNone(or_stats["p50_latency_ms"])
            self.assertIsNotNone(or_stats["p95_latency_ms"])  # 6 samples >= 5
            self.assertIn("gpt-4o-mini", prov["model_distribution"])

            # Workload Intelligence findings (duplicate, lexical similarity, context, latency)
            intel = client.get("/api/intelligence?project=shopeasy").json()
            self.assertEqual(intel["analysis_status"], "active")
            categories = {f["category"] for f in intel["findings"]}
            self.assertIn("duplicate", categories)
            self.assertIn("semantic_similarity", categories)
            self.assertIn("context", categories)
            self.assertIn("latency", categories)

            # Lexical similarity must honestly report non-embedding fallback
            sim_findings = [f for f in intel["findings"] if f["category"] == "semantic_similarity"]
            self.assertFalse(sim_findings[0]["evidence"]["embedding_based"])
            self.assertIn("lexical", sim_findings[0]["title"].lower())

            # Optimization Center calculations
            opt = client.get("/api/optimizations?project=shopeasy").json()
            self.assertEqual(opt["analysis_status"], "active")
            self.assertGreaterEqual(opt["total"], 2)
            dup_rec = next(
                r for r in opt["recommendations"] if r["category"] == "duplicate_request_caching"
            )
            self.assertEqual(dup_rec["recommendation_label"], "Recommended optimization")
            self.assertEqual(dup_rec["benefit_type"], "Estimated opportunity")
            self.assertEqual(dup_rec["affected_request_count"], 3)
            self.assertEqual(dup_rec["expected_benefit"]["duplicate_requests_avoidable"], 2)
            self.assertEqual(dup_rec["expected_benefit"]["repeated_tokens_avoidable"], 320)
            # gpt-4o-mini has configured pricing in CostCalculator, so savings are calculable
            self.assertIsNotNone(dup_rec["expected_benefit"]["estimated_cost_savings_usd"])
            self.assertGreater(dup_rec["expected_benefit"]["estimated_cost_savings_usd"], 0.0)
        finally:
            app.state.service.close()

    def test_live_status_changes_on_new_events_and_respects_project_filter(self) -> None:
        app = create_app(db_path=self.db_path)
        try:
            client = TestClient(app)
            s0 = client.get("/api/live-status?project=shopeasy").json()
            self.assertEqual(s0["event_count"], 0)

            with EcoTrace(project="other", storage="sqlite", storage_path=self.db_path) as eco_other:
                eco_other.track(provider="openai", model="gpt-4o-mini", prompt="Other", latency_ms=50)

            # Unchanged for shopeasy
            s1 = client.get("/api/live-status?project=shopeasy").json()
            self.assertEqual(s1["signature"], s0["signature"])

            # Changed for shopeasy when shopeasy event arrives
            with EcoTrace(project="shopeasy", storage="sqlite", storage_path=self.db_path) as eco_shop:
                eco_shop.track(provider="openrouter", model="openai/gpt-4o-mini", prompt="Order?", latency_ms=100)

            s2 = client.get("/api/live-status?project=shopeasy").json()
            self.assertEqual(s2["event_count"], 1)
            self.assertNotEqual(s2["signature"], s1["signature"])
        finally:
            app.state.service.close()

    def test_dashboard_html_contains_live_refresh_project_filter_and_valid_js(self) -> None:
        app = create_app(db_path=self.db_path)
        try:
            client = TestClient(app)
            html = client.get("/ecotrace/").text

            # Key UI & auto-refresh markers
            for marker in (
                "projectFilterSelect",
                "AUTO_REFRESH_INTERVAL_MS = 5000",
                "pollDashboard",
                "visibilitychange",
                "lastUpdatedText",
                "autoRefreshToggle",
                "manualRefreshBtn",
                "state.isPolling",
                "appendProjectParam",
                "formatCost",
                "providerModelsTableBody",
                "intelligenceSufficiencyContainer",
                "optimizationGuidanceBanner",
            ):
                self.assertIn(marker, html)

            # Verify embedded JS parses cleanly if node is available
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
            app.state.service.close()


if __name__ == "__main__":
    unittest.main()
