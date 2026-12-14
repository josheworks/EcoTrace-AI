"""Phase 7 Tests: Analytics Consistency (AUD-04), Metrics Parity (AUD-05), and Dashboard UI."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from typing import Any, List, Tuple
from unittest.mock import patch

from fastapi.testclient import TestClient

from ecotrace import EcoTrace, ProviderAttempt, Span, TelemetryStatus, Trace
from ecotrace.analysis.latency import LatencyAnalyzer
from ecotrace.dashboard.app import create_app
from ecotrace.dashboard.service import DashboardService
from ecotrace.exceptions import StorageError
from ecotrace.platform.deployment import DeploymentConfig
from ecotrace.storage.models import RequestEvent
from ecotrace.storage.sqlite import SQLiteStorage
from tests.test_phase7_proxy_live import (
    _MockUpstreamState,
    _patch_mock_upstream_network,
    _start_mock_upstream,
)


class TestPhase7AnalyticsParity(unittest.TestCase):
    def _make_app(
        self,
        *,
        mode: str = "saas",
        admin_token: str = "p7-admin-secret",
        proxy_allowed_upstreams: tuple[str, ...] = (),
        proxy_max_retries: int = 0,
    ) -> Tuple[Tuple[Any, str], TestClient]:
        tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        db_path = tmp.name
        tmp.close()
        cfg = DeploymentConfig(
            mode=mode,
            sqlite_path=db_path,
            admin_token=admin_token,
            rate_limit_requests=1000,
            proxy_allowed_upstreams=proxy_allowed_upstreams,
            proxy_max_retries=proxy_max_retries,
        )
        app = create_app(db_path=db_path, deployment_config=cfg)
        return (app, db_path), TestClient(app)

    def _cleanup(self, handle: Tuple[Any, str]) -> None:
        app, db_path = handle
        app.state.pipeline.stop()
        app.state.service.close()
        app.state.usage_ledger.close()
        app.state.platform_store.close()
        app.state.db.close()
        for suffix in ("", "-wal", "-shm"):
            p = db_path + suffix
            if os.path.exists(p):
                try:
                    os.remove(p)
                except OSError:
                    pass

    def _provision_org(
        self,
        client: TestClient,
        name: str,
        *,
        admin_token: str = "p7-admin-secret",
        capture_content_allowed: bool = True,
    ) -> dict[str, Any]:
        res = client.post(
            "/api/v1/organizations",
            headers={"X-Admin-Token": admin_token},
            json={"name": name, "capture_content_allowed": capture_content_allowed},
        )
        self.assertEqual(res.status_code, 200, res.text)
        return res.json()

    # 1 & 2 & 3. Consistency across /analytics, /overview, /usage for SDK + Proxy + Retries + Legacy reconciliation
    def test_01_analytics_overview_usage_consistency_and_reconciliation(self) -> None:
        handle, client = self._make_app(
            proxy_allowed_upstreams=("https://mock-upstream.ecotrace.test",),
            proxy_max_retries=1,
        )
        try:
            org = self._provision_org(client, "Consistency Org")
            key = org["api_key"]
            proj_id = org["project"]["project_id"]

            # A. Ingest 2 SDK events (1 repeated prompt, 1 retry replay of event_id)
            ev1 = {
                "event_id": "evt_sdk_1",
                "provider": "openai",
                "model": "gpt-4o-mini",
                "integration_source": "sdk",
                "prompt": "Explain Kubernetes pods",
                "input_tokens": 100,
                "output_tokens": 50,
                "total_cost": 0.002,
                "latency_ms": 120.0,
            }
            ev2 = {
                "event_id": "evt_sdk_2",
                "provider": "openai",
                "model": "gpt-4o-mini",
                "integration_source": "sdk",
                "prompt": "  explain kubernetes   pods ",
                "input_tokens": 100,
                "output_tokens": 50,
                "latency_ms": 140.0,
                "metadata": {"attempts": 2},
            }
            self.assertEqual(
                client.post("/api/v1/ingest/events", headers={"X-API-Key": key}, json=ev1).status_code,
                200,
            )
            # Replay same event_id -> idempotent, must NOT inflate analytics
            replay = client.post("/api/v1/ingest/events", headers={"X-API-Key": key}, json=ev1)
            self.assertEqual(replay.status_code, 200)
            self.assertTrue(replay.json()["duplicate_replay"])

            self.assertEqual(
                client.post("/api/v1/ingest/events", headers={"X-API-Key": key}, json=ev2).status_code,
                200,
            )

            # B. Ingest 1 Proxy event via /v1/chat/completions (with 1 flaky upstream retry -> still 1 logical request)
            up_state = _MockUpstreamState()
            up_state.flaky_remaining = 1
            srv, port = _start_mock_upstream(up_state)
            try:
                with _patch_mock_upstream_network(port):
                    pr = client.post(
                        "/v1/chat/completions",
                        headers={
                            "X-API-Key": key,
                            "Authorization": "Bearer up-secret",
                            "X-EcoTrace-Upstream-URL": "https://mock-upstream.ecotrace.test/v1",
                        },
                        json={
                            "model": "gpt-4o-mini",
                            "messages": [{"role": "user", "content": "Proxy health prompt"}],
                        },
                    )
                    self.assertEqual(pr.status_code, 200, pr.text)
            finally:
                srv.shutdown()
                srv.server_close()

            # Check /api/v1/analytics vs /api/v1/overview vs /api/v1/usage
            an = client.get("/api/v1/analytics", headers={"X-API-Key": key}).json()
            ov = client.get("/api/v1/overview", headers={"X-API-Key": key}).json()
            us = client.get("/api/v1/usage", headers={"X-API-Key": key}).json()

            self.assertEqual(an["observed"]["total_requests"], 3)
            self.assertEqual(an["analytics"]["total_requests"], 3)
            self.assertEqual(ov["observed"]["total_requests"], 3)
            self.assertEqual(us["logical_requests"], 3)
            self.assertEqual(us["total_attempts"], 5)  # ev1(1) + ev2(2) + proxy(2)
            self.assertEqual(us["retry_attempts"], 2)  # ev2(1) + proxy(1)

            # Tokens match across all three endpoints: 150 + 150 + 20 = 320
            self.assertEqual(an["observed"]["total_tokens"], 320)
            self.assertEqual(an["analytics"]["tokens"]["total_tokens"], 320)
            self.assertEqual(ov["observed"]["total_tokens"], 320)
            self.assertEqual(us["tokens"]["total_tokens"], 320)

            # Mixed cost (ev1 reported 0.002 + ev2 estimated + proxy estimated: 15 in, 5 out)
            expected_ev2 = (100 / 1000.0) * 0.00015 + (50 / 1000.0) * 0.0006
            expected_proxy = (15 / 1000.0) * 0.00015 + (5 / 1000.0) * 0.0006
            expected_total_cost = round(0.002 + expected_ev2 + expected_proxy, 6)
            self.assertAlmostEqual(an["observed"]["reported_cost_usd"], 0.002, places=6)
            self.assertAlmostEqual(an["estimated"]["estimated_total_cost_usd"], expected_total_cost, places=6)
            self.assertEqual(an["estimated"]["cost_completeness"], "complete")
            self.assertAlmostEqual(us["total_cost_usd"], expected_total_cost, places=6)

            # C. Reconcile legacy /api/v1/telemetry/traces without double counting
            # First ingest a legacy trace that shares trace_id with evt_sdk_1 -> must NOT double count
            dup_legacy = client.post(
                "/api/v1/telemetry/traces",
                headers={"X-API-Key": key},
                json={
                    "trace_id": "evt_sdk_1",
                    "name": "dup_legacy_trace",
                    "duration_ms": 120.0,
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
            self.assertEqual(dup_legacy.status_code, 200)
            # Ingest a genuinely new legacy trace -> should reconcile cleanly to 4 requests
            new_legacy = client.post(
                "/api/v1/telemetry/traces",
                headers={"X-API-Key": key},
                json={
                    "trace_id": "tr_legacy_only_1",
                    "name": "legacy_only_job",
                    "duration_ms": 200.0,
                    "spans": [
                        {
                            "name": "llm",
                            "attempts": [
                                {
                                    "provider": "groq",
                                    "model": "llama-3.3-70b",
                                    "reported_input_tokens": 20,
                                    "reported_output_tokens": 10,
                                    "reported_total_tokens": 30,
                                    "usage_available": True,
                                }
                            ],
                        }
                    ],
                },
            )
            self.assertEqual(new_legacy.status_code, 200)

            an_rec = client.get("/api/v1/analytics", headers={"X-API-Key": key}).json()
            ov_rec = client.get("/api/v1/overview", headers={"X-API-Key": key}).json()
            self.assertEqual(an_rec["observed"]["total_requests"], 4)
            self.assertEqual(an_rec["analytics"]["total_requests"], 4)
            self.assertEqual(ov_rec["observed"]["total_requests"], 4)
            self.assertEqual(an_rec["observed"]["total_tokens"], 350)
            self.assertIn("groq", an_rec["analytics"]["provider_distribution"])
            self.assertIn("openai", an_rec["analytics"]["provider_distribution"])
            self.assertEqual(an_rec["project_id"], proj_id)
        finally:
            self._cleanup(handle)

    # 2. SDK EcoTrace client -> CloudEventExporter -> Analytics
    def test_02_sdk_client_end_to_end_analytics(self) -> None:
        handle, client = self._make_app()
        try:
            org = self._provision_org(client, "SDK E2E Org")
            key = org["api_key"]

            from ecotrace.transport import TransportResponse

            def _send(url: str, headers: dict[str, str], payload: bytes, _timeout: float) -> TransportResponse:
                path = "/" + url.split("://", 1)[1].split("/", 1)[1]
                r = client.post(path, headers=headers, content=payload)
                return TransportResponse(status_code=r.status_code, body=r.text)

            eco = EcoTrace(
                api_key=key,
                endpoint="http://testserver",
                batch_size=2,
                flush_interval_seconds=0.05,
                cloud_send_fn=_send,
            )
            resp_payload = {
                "model": "gpt-4o-mini",
                "choices": [{"message": {"role": "assistant", "content": "Hi"}}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
            }
            eco.track(provider="openai", model="gpt-4o-mini", prompt="Hello SDK 1", response=resp_payload, latency_ms=80.0)
            eco.track(provider="openai", model="gpt-4o-mini", prompt="Hello SDK 1", response=resp_payload, latency_ms=90.0)
            eco.flush()
            eco.close()

            an = client.get("/api/v1/analytics", headers={"X-API-Key": key}).json()
            us = client.get("/api/v1/usage", headers={"X-API-Key": key}).json()
            self.assertEqual(an["observed"]["total_requests"], 2)
            self.assertEqual(us["logical_requests"], 2)
            self.assertEqual(us["sdk_events_recorded"], 2)
            self.assertEqual(an["duplicates"]["duplicate_requests"], 1)
            self.assertEqual(an["duplicates"]["duplicate_rate_pct"], 50.0)
        finally:
            self._cleanup(handle)

    # 4 & 7. Duplicate & repeated-request calculations + unhashed events never grouped as duplicates + model breakdown
    def test_03_duplicates_unhashed_non_duplication_and_model_analytics(self) -> None:
        handle, client = self._make_app()
        try:
            org = self._provision_org(client, "Dup & Model Org")
            key = org["api_key"]

            # 3 unhashed events (no prompt, no prompt_hash) -> MUST NOT be marked as duplicates
            for i in range(3):
                r = client.post(
                    "/api/v1/ingest/events",
                    headers={"X-API-Key": key},
                    json={
                        "event_id": f"evt_unhashed_{i}",
                        "provider": "openai",
                        "model": "gpt-4o",
                        "input_tokens": 50,
                        "output_tokens": 25,
                        "latency_ms": 100.0 + i * 10,
                    },
                )
                self.assertEqual(r.status_code, 200)

            # 3 hashed events on gpt-4o-mini across 2 days: 2 occurrences of hash A, 1 of hash B
            day1 = "2026-12-10T10:00:00+00:00"
            day2 = "2026-12-11T10:00:00+00:00"
            for idx, (eid, ts, prompt, lat) in enumerate([
                ("evt_h_1", day1, "Repeated billing question", 50.0),
                ("evt_h_2", day2, "  repeated billing question ", 60.0),
                ("evt_h_3", day2, "Unique billing question", 70.0),
            ]):
                r = client.post(
                    "/api/v1/ingest/events",
                    headers={"X-API-Key": key},
                    json={
                        "event_id": eid,
                        "provider": "openai",
                        "model": "gpt-4o-mini",
                        "timestamp": ts,
                        "prompt": prompt,
                        "input_tokens": 20,
                        "output_tokens": 10,
                        "latency_ms": lat,
                    },
                )
                self.assertEqual(r.status_code, 200)

            an = client.get("/api/v1/analytics", headers={"X-API-Key": key}).json()
            self.assertEqual(an["observed"]["total_requests"], 6)
            self.assertEqual(an["duplicates"]["hashed_events"], 3)
            self.assertEqual(an["duplicates"]["unhashed_events"], 3)
            self.assertEqual(an["duplicates"]["unique_prompt_hashes"], 2)
            self.assertEqual(an["duplicates"]["duplicate_requests"], 1)
            self.assertAlmostEqual(an["duplicates"]["duplicate_rate_pct"], 16.67, places=2)
            self.assertEqual(an["duplicates"]["repeated_token_consumption"], 30)

            # Daily trends show exact unique vs repeated split (day 2 has 1 unique, 1 repeated)
            by_day = {d["date"]: d for d in an["daily_trends"]}
            self.assertEqual(by_day["2026-12-10"]["unique_requests"], 1)
            self.assertEqual(by_day["2026-12-10"]["repeated_requests"], 0)
            self.assertEqual(by_day["2026-12-11"]["unique_requests"], 1)
            self.assertEqual(by_day["2026-12-11"]["repeated_requests"], 1)

            # Privacy-safe duplicate_groups omits raw prompt text
            self.assertEqual(len(an["duplicate_groups"]), 1)
            dg = an["duplicate_groups"][0]
            self.assertEqual(dg["occurrences"], 2)
            self.assertEqual(dg["duplicate_count"], 1)
            self.assertNotIn("prompt", dg)

            # Model-level breakdown
            by_model = {m["model"]: m for m in an["model_usage"]}
            self.assertEqual(by_model["gpt-4o"]["requests"], 3)
            self.assertEqual(by_model["gpt-4o"]["duplicate_requests"], 0)
            self.assertEqual(by_model["gpt-4o-mini"]["requests"], 3)
            self.assertEqual(by_model["gpt-4o-mini"]["duplicate_requests"], 1)
            self.assertAlmostEqual(by_model["gpt-4o-mini"]["duplicate_rate_pct"], 33.33, places=2)

            # Legacy DashboardService & SQLiteStorage unhashed non-duplication check
            tmp_local = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
            local_db = tmp_local.name
            tmp_local.close()
            try:
                st = SQLiteStorage(db_path=local_db)
                svc = DashboardService(storage=st, db_path=local_db)
                for idx in range(3):
                    st.save_event(
                        RequestEvent(
                            request_id=f"loc_unh_{idx}",
                            provider="openai",
                            model="gpt-4o-mini",
                            prompt=f"p{idx}",
                            request_hash=None,
                            input_tokens=10,
                            output_tokens=5,
                            total_tokens=15,
                            latency_ms=50.0,
                        )
                    )
                ov_local = svc.get_overview()
                self.assertEqual(ov_local["kpis"]["duplicate_requests"], 0)
                occ = st.get_request_hash_occurrences([None, ""])
                self.assertEqual(occ, {})
                svc.close()
            finally:
                for sfx in ("", "-wal", "-shm"):
                    if os.path.exists(local_db + sfx):
                        os.remove(local_db + sfx)
        finally:
            self._cleanup(handle)

    # 5. Cost aggregation with mixed reported + estimated + unpriced models
    def test_04_mixed_reported_estimated_and_partial_cost(self) -> None:
        handle, client = self._make_app()
        try:
            org = self._provision_org(client, "Mixed Cost Org")
            key = org["api_key"]

            # Same model (gpt-4o-mini): one reported ($0.01), one uncosted with tokens (estimated)
            client.post(
                "/api/v1/ingest/events",
                headers={"X-API-Key": key},
                json={
                    "event_id": "c_rep",
                    "provider": "openai",
                    "model": "gpt-4o-mini",
                    "input_tokens": 1000,
                    "output_tokens": 500,
                    "total_cost": 0.01,
                },
            )
            client.post(
                "/api/v1/ingest/events",
                headers={"X-API-Key": key},
                json={
                    "event_id": "c_est",
                    "provider": "openai",
                    "model": "gpt-4o-mini",
                    "input_tokens": 2000,
                    "output_tokens": 1000,
                },
            )
            an = client.get("/api/v1/analytics", headers={"X-API-Key": key}).json()
            est_c2 = (2000 / 1000.0) * 0.00015 + (1000 / 1000.0) * 0.0006  # 0.0009
            self.assertAlmostEqual(an["observed"]["reported_cost_usd"], 0.01, places=6)
            self.assertAlmostEqual(an["estimated"]["estimated_total_cost_usd"], 0.01 + est_c2, places=6)
            self.assertEqual(an["estimated"]["cost_completeness"], "complete")
            self.assertEqual(an["estimated"]["cost_coverage_pct"], 100.0)

            # Add an unpriced custom model event -> partial cost coverage
            client.post(
                "/api/v1/ingest/events",
                headers={"X-API-Key": key},
                json={
                    "event_id": "c_unpriced",
                    "provider": "custom",
                    "model": "custom-local-7b",
                    "input_tokens": 500,
                    "output_tokens": 200,
                },
            )
            an2 = client.get("/api/v1/analytics", headers={"X-API-Key": key}).json()
            self.assertAlmostEqual(an2["estimated"]["estimated_total_cost_usd"], 0.01 + est_c2, places=6)
            self.assertEqual(an2["estimated"]["cost_completeness"], "partial")
            self.assertEqual(an2["estimated"]["costed_events"], 2)
            self.assertEqual(an2["estimated"]["uncosted_events"], 1)
            self.assertAlmostEqual(an2["estimated"]["cost_coverage_pct"], 66.67, places=2)
        finally:
            self._cleanup(handle)

    # 6. Latency percentiles (missing, <5, >=5 & <20, >=20)
    def test_05_latency_percentiles_and_sample_size_gating(self) -> None:
        handle, client = self._make_app()
        try:
            org = self._provision_org(client, "Latency Org")
            key = org["api_key"]

            # A. Missing latency event -> latency metrics stay None (not 0)
            client.post(
                "/api/v1/ingest/events",
                headers={"X-API-Key": key},
                json={"event_id": "lat_none", "provider": "openai", "model": "gpt-4o-mini"},
            )
            an0 = client.get("/api/v1/analytics", headers={"X-API-Key": key}).json()
            self.assertEqual(an0["observed"]["latency_sample_count"], 0)
            self.assertIsNone(an0["observed"]["avg_latency_ms"])
            self.assertIsNone(an0["observed"]["p50_latency_ms"])
            self.assertIsNone(an0["observed"]["p95_latency_ms"])
            self.assertIsNone(an0["observed"]["p99_latency_ms"])

            # B. 3 latency samples -> avg, min, max, p50 populated; p95 & p99 gated as insufficient
            for idx, val in enumerate([100.0, 200.0, 300.0]):
                client.post(
                    "/api/v1/ingest/events",
                    headers={"X-API-Key": key},
                    json={
                        "event_id": f"lat_s1_{idx}",
                        "provider": "openai",
                        "model": "gpt-4o-mini",
                        "latency_ms": val,
                    },
                )
            an3 = client.get("/api/v1/analytics", headers={"X-API-Key": key}).json()
            self.assertEqual(an3["observed"]["latency_sample_count"], 3)
            self.assertAlmostEqual(an3["observed"]["avg_latency_ms"], 200.0, places=2)
            self.assertAlmostEqual(an3["observed"]["p50_latency_ms"], 200.0, places=2)
            self.assertAlmostEqual(an3["observed"]["min_latency_ms"], 100.0, places=2)
            self.assertAlmostEqual(an3["observed"]["max_latency_ms"], 300.0, places=2)
            self.assertFalse(an3["observed"]["p95_meaningful"])
            self.assertIsNone(an3["observed"]["p95_latency_ms"])
            self.assertFalse(an3["observed"]["p99_meaningful"])
            self.assertIsNone(an3["observed"]["p99_latency_ms"])

            # C. Add 3 more (6 total >= 5, < 20) -> p95 becomes meaningful, p99 still gated
            for idx, val in enumerate([400.0, 500.0, 600.0]):
                client.post(
                    "/api/v1/ingest/events",
                    headers={"X-API-Key": key},
                    json={
                        "event_id": f"lat_s2_{idx}",
                        "provider": "openai",
                        "model": "gpt-4o-mini",
                        "latency_ms": val,
                    },
                )
            an6 = client.get("/api/v1/analytics", headers={"X-API-Key": key}).json()
            self.assertEqual(an6["observed"]["latency_sample_count"], 6)
            self.assertTrue(an6["observed"]["p95_meaningful"])
            self.assertIsNotNone(an6["observed"]["p95_latency_ms"])
            self.assertFalse(an6["observed"]["p99_meaningful"])
            self.assertIsNone(an6["observed"]["p99_latency_ms"])

            # D. Add 14 more (20 total >= 20) -> p99 becomes meaningful
            batch_evs = [
                {
                    "event_id": f"lat_s3_{idx}",
                    "provider": "openai",
                    "model": "gpt-4o-mini",
                    "latency_ms": 700.0 + idx * 10.0,
                }
                for idx in range(14)
            ]
            self.assertEqual(
                client.post("/api/v1/ingest/batch", headers={"X-API-Key": key}, json={"events": batch_evs}).status_code,
                200,
            )
            an20 = client.get("/api/v1/analytics", headers={"X-API-Key": key}).json()
            self.assertEqual(an20["observed"]["latency_sample_count"], 20)
            self.assertTrue(an20["observed"]["p95_meaningful"])
            self.assertTrue(an20["observed"]["p99_meaningful"])
            self.assertIsNotNone(an20["observed"]["p99_latency_ms"])
        finally:
            self._cleanup(handle)

    # 8 & 9 & 10. Date-range, project filtering, tenant isolation, empty states, validation & UI checks
    def test_06_date_project_filtering_isolation_empty_and_dashboard_ui(self) -> None:
        handle, client = self._make_app()
        try:
            org_a = self._provision_org(client, "Filter Org A")
            key_a1 = org_a["api_key"]
            p2_res = client.post(
                "/api/v1/organizations/projects",
                headers={"X-API-Key": key_a1},
                json={"name": "Filter Project 2"},
            ).json()
            proj_a2 = p2_res["project"]["project_id"]
            key_a2 = p2_res["api_key"]

            org_b = self._provision_org(client, "Filter Org B")
            key_b = org_b["api_key"]

            # Empty state check on Org B
            empty_an = client.get("/api/v1/analytics", headers={"X-API-Key": key_b}).json()
            empty_us = client.get("/api/v1/usage", headers={"X-API-Key": key_b}).json()
            self.assertEqual(empty_an["observed"]["total_requests"], 0)
            self.assertIsNone(empty_an["observed"]["total_tokens"])
            self.assertIsNone(empty_an["observed"]["avg_latency_ms"])
            self.assertEqual(empty_an["daily_trends"], [])
            self.assertEqual(empty_an["model_usage"], [])
            self.assertEqual(empty_us["logical_requests"], 0)
            self.assertIsNone(empty_us["total_cost_usd"])

            # Ingest old + recent events into Project A1 and 1 event into Project A2
            now = datetime.now(timezone.utc)
            old_ts = (now - timedelta(days=10)).isoformat()
            recent_ts = (now - timedelta(minutes=30)).isoformat()
            client.post(
                "/api/v1/ingest/events",
                headers={"X-API-Key": key_a1},
                json={"event_id": "old_1", "provider": "openai", "model": "gpt-4o-mini", "timestamp": old_ts, "input_tokens": 100, "output_tokens": 50},
            )
            client.post(
                "/api/v1/ingest/events",
                headers={"X-API-Key": key_a1},
                json={"event_id": "rec_1", "provider": "openai", "model": "gpt-4o-mini", "timestamp": recent_ts, "input_tokens": 20, "output_tokens": 10},
            )
            client.post(
                "/api/v1/ingest/events",
                headers={"X-API-Key": key_a2},
                json={"event_id": "p2_1", "provider": "groq", "model": "llama-3.3-70b", "timestamp": recent_ts, "input_tokens": 40, "output_tokens": 20},
            )

            # Date-range filtering consistency across /analytics, /overview, and /usage
            an_24h = client.get("/api/v1/analytics?time_range=24h", headers={"X-API-Key": key_a1}).json()
            ov_24h = client.get("/api/v1/overview?time_range=24h", headers={"X-API-Key": key_a1}).json()
            us_24h = client.get("/api/v1/usage?time_range=24h", headers={"X-API-Key": key_a1}).json()
            self.assertEqual(an_24h["observed"]["total_requests"], 1)
            self.assertEqual(ov_24h["observed"]["total_requests"], 1)
            self.assertEqual(us_24h["logical_requests"], 1)
            self.assertEqual(us_24h["tokens"]["total_tokens"], 30)

            # Custom date range
            st_q = (now - timedelta(days=12)).isoformat()
            en_q = (now - timedelta(days=5)).isoformat()
            an_cust = client.get(
                "/api/v1/analytics",
                params={"time_range": "custom", "start_time": st_q, "end_time": en_q},
                headers={"X-API-Key": key_a1},
            ).json()
            self.assertEqual(an_cust["observed"]["total_requests"], 1)
            self.assertEqual(an_cust["observed"]["total_tokens"], 150)

            # Filter validation (SQLi / malformed values rejected with 422)
            self.assertEqual(
                client.get("/api/v1/analytics?time_range=invalid", headers={"X-API-Key": key_a1}).status_code,
                422,
            )
            self.assertEqual(
                client.get("/api/v1/analytics?interval=bad", headers={"X-API-Key": key_a1}).status_code,
                422,
            )
            self.assertEqual(
                client.get(
                    "/api/v1/usage",
                    params={"time_range": "custom", "start_time": en_q, "end_time": st_q},
                    headers={"X-API-Key": key_a1},
                ).status_code,
                422,
            )

            # Project filtering via org admin key & cross-tenant isolation
            an_p2 = client.get(f"/api/v1/analytics?project_id={proj_a2}", headers={"X-API-Key": key_a1}).json()
            self.assertEqual(an_p2["observed"]["total_requests"], 1)
            self.assertEqual(an_p2["model_usage"][0]["model"], "llama-3.3-70b")
            self.assertEqual(
                client.get(f"/api/v1/analytics?project_id={proj_a2}", headers={"X-API-Key": key_b}).status_code,
                403,
            )

            # Dashboard HTML verification: responsive CSS, Lavender/Navy & Moldie, custom date bar, restored Cloud tabs, zero hardcoded repeated_requests=0
            ui_html = client.get("/ecotrace/").text
            for marker in (
                "ADOMO Cloud",
                "EcoTrace AI",
                "Moldie",
                "--lavender:",
                "--navy:",
                "@media (max-width: 1100px)",
                "@media (max-width: 768px)",
                "@media (max-width: 480px)",
                "customDateRangeBar",
                "applyCustomDateRange",
                "cloudRetryBtn",
                "retryCurrentPage",
                "globalLoadingBar",
                "formatLatencyCell",
            ):
                self.assertIn(marker, ui_html)
            self.assertNotIn("repeated_requests: daily.map(() => 0)", ui_html)

            node_bin = shutil.which("node")
            if node_bin:
                scripts = re.findall(r"<script>(.*?)</script>", ui_html, flags=re.DOTALL)
                self.assertEqual(len(scripts), 1)
                with tempfile.NamedTemporaryFile(suffix=".js", mode="w", delete=False) as jf:
                    jf.write(scripts[0])
                    jp = jf.name
                try:
                    proc = subprocess.run([node_bin, "--check", jp], capture_output=True, text=True, timeout=10)
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                finally:
                    os.remove(jp)
        finally:
            self._cleanup(handle)

    # 7. Cloud + Legacy combined latency percentiles & sample-size gating
    def test_07_combined_cloud_and_legacy_latency_percentiles(self) -> None:
        handle, client = self._make_app()
        try:
            app, _ = handle
            org = self._provision_org(client, "Combined Latency Org")
            key = org["api_key"]
            proj_id = org["project"]["project_id"]

            base_ts = datetime(2026, 3, 10, 10, 0, tzinfo=timezone.utc)
            # 10 Cloud events with latencies [10, 20, ..., 100] (P99 not meaningful alone since n=10 < 20)
            cloud_events = [
                {
                    "event_id": f"cl_lat_{i}",
                    "provider": "openai",
                    "model": "gpt-4o-mini",
                    "timestamp": (base_ts + timedelta(minutes=i)).isoformat(),
                    "input_tokens": 50,
                    "output_tokens": 25,
                    "latency_ms": float((i + 1) * 10),
                }
                for i in range(10)
            ]
            self.assertEqual(
                client.post("/api/v1/ingest/batch", headers={"X-API-Key": key}, json={"events": cloud_events}).status_code,
                200,
            )

            # 10 non-overlapping legacy traces with latencies [200, 300, ..., 1100] + 1 legacy trace with missing latency
            for j in range(11):
                st = base_ts + timedelta(hours=1, minutes=j)
                lat = float((j + 2) * 100) if j < 10 else None
                tr = Trace(
                    trace_id=f"tr_leg_lat_{j}",
                    project=proj_id,
                    started_at=st,
                    ended_at=(st + timedelta(milliseconds=lat)) if lat is not None else st,
                    duration_ms=lat,
                    status=TelemetryStatus.SUCCESS.value,
                    spans=[
                        Span(
                            name="call",
                            kind="llm",
                            started_at=st,
                            ended_at=(st + timedelta(milliseconds=lat)) if lat is not None else st,
                            duration_ms=lat,
                            attempts=[
                                ProviderAttempt(
                                    provider="openai",
                                    model="gpt-4o-mini",
                                    attempt_number=1,
                                    started_at=st,
                                    latency_ms=lat,
                                    reported_input_tokens=40,
                                    reported_output_tokens=10,
                                    reported_total_tokens=50,
                                    usage_available=True,
                                )
                            ],
                        )
                    ],
                )
                app.state.service.storage.save_trace(tr)

            combined_sorted = sorted([float((i + 1) * 10) for i in range(10)] + [float((j + 2) * 100) for j in range(10)])
            exp_avg = round(sum(combined_sorted) / 20.0, 2)
            exp_p50 = round(LatencyAnalyzer._percentile(combined_sorted, 50), 2)
            exp_p95 = round(LatencyAnalyzer._percentile(combined_sorted, 95), 2)
            exp_p99 = round(LatencyAnalyzer._percentile(combined_sorted, 99), 2)

            an = client.get("/api/v1/analytics", headers={"X-API-Key": key}).json()
            ov = client.get("/api/v1/overview", headers={"X-API-Key": key}).json()

            for payload in (an, ov):
                self.assertEqual(payload["observed"]["total_requests"], 21)
                self.assertEqual(payload["observed"]["latency_sample_count"], 20)
                self.assertTrue(payload["observed"]["p95_meaningful"])
                self.assertTrue(payload["observed"]["p99_meaningful"])
                self.assertAlmostEqual(payload["observed"]["avg_latency_ms"], exp_avg, places=2)
                self.assertAlmostEqual(payload["observed"]["min_latency_ms"], 10.0, places=2)
                self.assertAlmostEqual(payload["observed"]["max_latency_ms"], 1100.0, places=2)
                self.assertAlmostEqual(payload["observed"]["p50_latency_ms"], exp_p50, places=2)
                self.assertAlmostEqual(payload["observed"]["p95_latency_ms"], exp_p95, places=2)
                self.assertAlmostEqual(payload["observed"]["p99_latency_ms"], exp_p99, places=2)
                m0 = payload["model_usage"][0]
                self.assertEqual(m0["latency_sample_count"], 20)
                self.assertTrue(m0["p99_meaningful"])
                self.assertAlmostEqual(m0["p50_latency_ms"], exp_p50, places=2)
                self.assertAlmostEqual(m0["p95_latency_ms"], exp_p95, places=2)
                self.assertAlmostEqual(m0["p99_latency_ms"], exp_p99, places=2)

            self.assertAlmostEqual(an["analytics"]["latency"]["median_ms"], exp_p50, places=2)
            self.assertAlmostEqual(an["analytics"]["latency"]["p95_ms"], exp_p95, places=2)
            self.assertAlmostEqual(an["analytics"]["latency"]["p99_ms"], exp_p99, places=2)
        finally:
            self._cleanup(handle)

    # 8. Hourly, daily, and weekly trend consistency for Cloud + reconciled legacy traces
    def test_08_legacy_hourly_and_daily_trend_consistency(self) -> None:
        handle, client = self._make_app()
        try:
            app, _ = handle
            org = self._provision_org(client, "Trend Parity Org")
            key = org["api_key"]
            proj_id = org["project"]["project_id"]

            d1_h1 = datetime(2026, 3, 11, 8, 15, tzinfo=timezone.utc)
            d1_h2 = datetime(2026, 3, 11, 14, 30, tzinfo=timezone.utc)
            d2_h1 = datetime(2026, 3, 12, 9, 45, tzinfo=timezone.utc)

            self.assertEqual(
                client.post(
                    "/api/v1/ingest/events",
                    headers={"X-API-Key": key},
                    json={
                        "event_id": "cl_h1",
                        "provider": "openai",
                        "model": "gpt-4o-mini",
                        "timestamp": d1_h1.isoformat(),
                        "input_tokens": 100,
                        "output_tokens": 50,
                        "total_cost": 0.004,
                        "latency_ms": 100.0,
                    },
                ).status_code,
                200,
            )

            # One legacy trace in same hour (d1_h1), one in d1_h2, one on day 2 (d2_h1)
            for idx, (ts, lat) in enumerate(((d1_h1, 200.0), (d1_h2, 300.0), (d2_h1, 400.0))):
                app.state.service.storage.save_trace(
                    Trace(
                        trace_id=f"tr_trend_{idx}",
                        project=proj_id,
                        started_at=ts,
                        ended_at=ts + timedelta(milliseconds=lat),
                        duration_ms=lat,
                        status=TelemetryStatus.SUCCESS.value,
                        spans=[
                            Span(
                                name="s",
                                kind="llm",
                                started_at=ts,
                                ended_at=ts + timedelta(milliseconds=lat),
                                duration_ms=lat,
                                attempts=[
                                    ProviderAttempt(
                                        provider="openai",
                                        model="gpt-4o-mini",
                                        attempt_number=1,
                                        started_at=ts,
                                        latency_ms=lat,
                                        reported_input_tokens=80,
                                        reported_output_tokens=20,
                                        reported_total_tokens=100,
                                        usage_available=True,
                                    )
                                ],
                            )
                        ],
                    )
                )

            an_hour = client.get("/api/v1/analytics", headers={"X-API-Key": key}).json()
            an_day = client.get("/api/v1/analytics?interval=day", headers={"X-API-Key": key}).json()
            ov = client.get("/api/v1/overview", headers={"X-API-Key": key}).json()

            hours = {h["hour"]: h for h in an_hour["hourly_trends"]}
            self.assertEqual(sorted(hours.keys()), ["2026-03-11 08:00", "2026-03-11 14:00", "2026-03-12 09:00"])
            self.assertEqual(hours["2026-03-11 08:00"]["requests"], 2)
            self.assertEqual(hours["2026-03-11 08:00"]["total_tokens"], 250)
            self.assertAlmostEqual(hours["2026-03-11 08:00"]["avg_latency_ms"], 150.0, places=2)
            self.assertEqual(hours["2026-03-11 14:00"]["requests"], 1)
            self.assertEqual(hours["2026-03-12 09:00"]["requests"], 1)

            # Default analytics response uses interval="hour" so analytics.time_series must include all 3 hours
            ts_default = {b["bucket"]: b for b in an_hour["analytics"]["time_series"]}
            self.assertEqual(sorted(ts_default.keys()), ["2026-03-11 08:00", "2026-03-11 14:00", "2026-03-12 09:00"])
            self.assertEqual(ts_default["2026-03-11 08:00"]["requests"], 2)

            days = {d["date"]: d for d in an_day["daily_trends"]}
            self.assertEqual(days["2026-03-11"]["requests"], 3)
            self.assertEqual(days["2026-03-11"]["total_tokens"], 350)
            self.assertAlmostEqual(days["2026-03-11"]["avg_latency_ms"], 200.0, places=2)
            self.assertEqual(days["2026-03-12"]["requests"], 1)
            self.assertEqual(ov["hourly_trends"], an_hour["hourly_trends"])
            self.assertEqual(ov["daily_trends"], an_day["daily_trends"])
        finally:
            self._cleanup(handle)

    # 9. Multiple logical requests with varying retry counts
    def test_09_multiple_requests_with_varying_retry_counts(self) -> None:
        handle, client = self._make_app()
        try:
            app, _ = handle
            org = self._provision_org(client, "Retries Parity Org")
            key = org["api_key"]
            proj_id = org["project"]["project_id"]

            # 5 logical requests:
            # - sdk_no_retry: 1 attempt (0 retries)
            # - sdk_1_retry: 2 attempts (1 retry)
            # - sdk_3_retries: 4 attempts (3 retries)
            # - trace_2_retries (ingested via /telemetry/traces): 3 attempts (2 retries)
            # - legacy_direct_1_retry (saved directly to storage): 2 attempts (1 retry)
            for eid, atts in (("sdk_no_retry", 1), ("sdk_1_retry", 2), ("sdk_3_retries", 4)):
                self.assertEqual(
                    client.post(
                        "/api/v1/ingest/events",
                        headers={"X-API-Key": key},
                        json={
                            "event_id": eid,
                            "provider": "openai",
                            "model": "gpt-4o-mini",
                            "input_tokens": 20,
                            "output_tokens": 10,
                            "metadata": {"attempts": atts},
                        },
                    ).status_code,
                    200,
                )

            t0 = datetime.now(timezone.utc) - timedelta(minutes=5)
            tr_payload = {
                "trace_id": "tr_api_retries",
                "started_at": t0.isoformat(),
                "ended_at": (t0 + timedelta(milliseconds=150)).isoformat(),
                "duration_ms": 150.0,
                "status": "success",
                "spans": [
                    {
                        "name": "llm",
                        "kind": "llm",
                        "started_at": t0.isoformat(),
                        "duration_ms": 150.0,
                        "attempts": [
                            {"provider": "openai", "model": "gpt-4o-mini", "attempt_number": 1, "started_at": t0.isoformat(), "status": "error", "is_retry": False},
                            {"provider": "openai", "model": "gpt-4o-mini", "attempt_number": 2, "started_at": t0.isoformat(), "status": "error", "is_retry": True},
                            {"provider": "openai", "model": "gpt-4o-mini", "attempt_number": 3, "started_at": t0.isoformat(), "status": "success", "is_retry": True, "reported_input_tokens": 20, "reported_output_tokens": 10, "reported_total_tokens": 30, "usage_available": True},
                        ],
                    }
                ],
            }
            self.assertEqual(
                client.post("/api/v1/telemetry/traces", headers={"X-API-Key": key}, json=tr_payload).status_code,
                200,
            )

            app.state.service.storage.save_trace(
                Trace(
                    trace_id="tr_direct_unledgered_retry",
                    project=proj_id,
                    started_at=t0 + timedelta(minutes=1),
                    ended_at=t0 + timedelta(minutes=1, milliseconds=90),
                    duration_ms=90.0,
                    status=TelemetryStatus.SUCCESS.value,
                    spans=[
                        Span(
                            name="llm",
                            kind="llm",
                            started_at=t0 + timedelta(minutes=1),
                            duration_ms=90.0,
                            attempts=[
                                ProviderAttempt(provider="openai", model="gpt-4o-mini", attempt_number=1, started_at=t0, status="error", is_retry=False),
                                ProviderAttempt(provider="openai", model="gpt-4o-mini", attempt_number=2, started_at=t0, status="success", is_retry=True, reported_input_tokens=20, reported_output_tokens=10, reported_total_tokens=30, usage_available=True),
                            ],
                        )
                    ],
                )
            )

            an = client.get("/api/v1/analytics", headers={"X-API-Key": key}).json()
            us = client.get("/api/v1/usage", headers={"X-API-Key": key}).json()

            # 5 total requests; 4 distinct requests experienced >= 1 retry; 0+1+3+2+1 = 7 retry attempts; 1+2+4+3+2 = 12 total attempts
            self.assertEqual(an["observed"]["total_requests"], 5)
            self.assertEqual(us["logical_requests"], 5)
            self.assertEqual(an["analytics"]["total_attempts"], 12)
            self.assertEqual(us["total_attempts"], 12)
            self.assertEqual(an["analytics"]["retry_attempts"], 7)
            self.assertEqual(us["retry_attempts"], 7)
            self.assertEqual(an["analytics"]["requests_with_retries"], 4)
            self.assertEqual(us["requests_with_retries"], 4)
            self.assertAlmostEqual(an["analytics"]["retry_rate_pct"], 80.0, places=2)
            self.assertAlmostEqual(us["retry_rate_pct"], 80.0, places=2)
        finally:
            self._cleanup(handle)

    # 10. More than 5,000 legacy traces (>5000 pagination without truncation)
    def test_10_over_5000_legacy_traces_paginated_completely(self) -> None:
        handle, client = self._make_app()
        try:
            app, _ = handle
            org = self._provision_org(client, "Large Legacy Org")
            key = org["api_key"]
            proj_id = org["project"]["project_id"]

            # 1 Cloud event matching one trace_id + 1 pure Cloud event
            base_ts = datetime(2026, 3, 15, 12, 0, tzinfo=timezone.utc)
            self.assertEqual(
                client.post(
                    "/api/v1/ingest/batch",
                    headers={"X-API-Key": key},
                    json={
                        "events": [
                            {
                                "event_id": "tr_bulk_0",
                                "trace_id": "tr_bulk_0",
                                "provider": "openai",
                                "model": "gpt-4o-mini",
                                "timestamp": base_ts.isoformat(),
                                "input_tokens": 10,
                                "output_tokens": 5,
                                "latency_ms": 50.0,
                            },
                            {
                                "event_id": "cl_bulk_only",
                                "provider": "openai",
                                "model": "gpt-4o-mini",
                                "timestamp": (base_ts + timedelta(hours=1)).isoformat(),
                                "input_tokens": 20,
                                "output_tokens": 10,
                                "latency_ms": 75.0,
                            },
                        ]
                    },
                ).status_code,
                200,
            )

            # Fast bulk insert 5,250 legacy traces into traces table (tr_bulk_0 .. tr_bulk_5249)
            rows = []
            for i in range(5250):
                ts = (base_ts + timedelta(minutes=i % 120)).isoformat()
                rows.append(
                    (
                        f"tr_bulk_{i}",
                        None,
                        proj_id,
                        "bulk_trace",
                        ts,
                        ts,
                        40.0,
                        "success",
                        None,
                        None,
                        "{}",
                        "[]",
                    )
                )
            with app.state.service.storage._lock:
                app.state.service.storage._conn.executemany(
                    "INSERT INTO traces (trace_id, session_id, project, name, started_at, ended_at, duration_ms, status, error_type, error_message, metadata, request_event_ids) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    rows,
                )
                app.state.service.storage._conn.commit()

            an = client.get("/api/v1/analytics", headers={"X-API-Key": key}).json()
            ov = client.get("/api/v1/overview", headers={"X-API-Key": key}).json()
            us = client.get("/api/v1/usage", headers={"X-API-Key": key}).json()

            # 5,250 legacy + 1 non-overlapping Cloud event (tr_bulk_0 deduplicated!) = 5,251
            for resp in (an, ov, us):
                self.assertTrue(resp["data_complete"])
                self.assertEqual(resp["warnings"], [])
                rec_meta = resp["legacy_reconciliation"]
                self.assertTrue(rec_meta["complete"])
                self.assertEqual(rec_meta["status"], "complete")
                self.assertEqual(rec_meta["total_legacy_traces"], 5250)
                self.assertEqual(rec_meta["loaded_legacy_traces"], 5250)
                self.assertEqual(rec_meta["reconciled_legacy_traces"], 5249)

            self.assertEqual(an["observed"]["total_requests"], 5251)
            self.assertEqual(an["analytics"]["total_requests"], 5251)
            self.assertEqual(ov["observed"]["total_requests"], 5251)
            self.assertEqual(us["logical_requests"], 5251)
        finally:
            self._cleanup(handle)

    # 11. Legacy storage failure handling -> explicit incomplete-data reporting
    def test_11_legacy_storage_failure_reports_incomplete_data_explicitly(self) -> None:
        handle, client = self._make_app()
        try:
            app, _ = handle
            org = self._provision_org(client, "Failure Reporting Org")
            key = org["api_key"]

            self.assertEqual(
                client.post(
                    "/api/v1/ingest/events",
                    headers={"X-API-Key": key},
                    json={
                        "event_id": "cl_survives",
                        "provider": "openai",
                        "model": "gpt-4o-mini",
                        "input_tokens": 50,
                        "output_tokens": 25,
                        "latency_ms": 110.0,
                    },
                ).status_code,
                200,
            )

            with patch.object(app.state.service.storage, "count_traces", side_effect=StorageError("legacy sqlite read failed: secret=xyz")):
                an = client.get("/api/v1/analytics", headers={"X-API-Key": key}).json()
                ov = client.get("/api/v1/overview", headers={"X-API-Key": key}).json()
                us = client.get("/api/v1/usage", headers={"X-API-Key": key}).json()

            for resp in (an, ov, us):
                self.assertFalse(resp["data_complete"])
                self.assertTrue(resp["warnings"])
                rec_meta = resp["legacy_reconciliation"]
                self.assertFalse(rec_meta["complete"])
                self.assertEqual(rec_meta["status"], "error")
                self.assertIsNotNone(rec_meta["error"])
                self.assertNotIn("secret=xyz", rec_meta["error"])
            self.assertEqual(an["observed"]["total_requests"], 1)
            self.assertEqual(ov["observed"]["total_requests"], 1)
            self.assertEqual(us["logical_requests"], 1)

            # Mid-pagination get_traces failure: preserves first-page legacy trace while reporting incomplete status
            proj_id = org["project"]["project_id"]
            first_tr = Trace(trace_id="leg_p1", project=proj_id, started_at=datetime.now(timezone.utc), ended_at=datetime.now(timezone.utc), duration_ms=50.0, status=TelemetryStatus.SUCCESS.value)
            def _paged_fail(**kwargs: Any) -> List[Trace]:
                if kwargs.get("offset", 0) == 0:
                    return [first_tr] * 500
                raise StorageError("page 2 disk error")

            with patch.object(app.state.service.storage, "count_traces", return_value=700), \
                 patch.object(app.state.service.storage, "get_traces", side_effect=_paged_fail):
                an_mid = client.get("/api/v1/analytics", headers={"X-API-Key": key}).json()
            self.assertFalse(an_mid["data_complete"])
            self.assertEqual(an_mid["legacy_reconciliation"]["status"], "error")
            self.assertEqual(an_mid["legacy_reconciliation"]["total_legacy_traces"], 700)
            self.assertEqual(an_mid["legacy_reconciliation"]["loaded_legacy_traces"], 500)
            self.assertEqual(an_mid["observed"]["total_requests"], 2)  # 1 cloud + 1 deduplicated first_tr
        finally:
            self._cleanup(handle)

    # 12. Bounded indexed deduplication & large-volume tenant/project isolation
    def test_12_bounded_indexed_dedup_and_tenant_project_isolation(self) -> None:
        handle, client = self._make_app()
        try:
            app, _ = handle
            org_a = self._provision_org(client, "Bounded Org A")
            org_b = self._provision_org(client, "Bounded Org B")
            key_a1 = org_a["api_key"]
            proj_a1 = org_a["project"]["project_id"]
            proj_a2_res = client.post(
                "/api/v1/organizations/projects",
                headers={"X-API-Key": key_a1},
                json={"name": "Bounded Project A2"},
            ).json()
            proj_a2 = proj_a2_res["project"]["project_id"]
            key_b = org_b["api_key"]
            proj_b = org_b["project"]["project_id"]

            # Seed events into A1, sibling A2, and tenant B
            for idx in range(10):
                client.post(
                    "/api/v1/ingest/events",
                    headers={"X-API-Key": key_a1},
                    json={"event_id": f"a1_ev_{idx}", "provider": "openai", "model": "gpt-4o-mini", "input_tokens": 10, "output_tokens": 5},
                )
            client.post(
                "/api/v1/ingest/events",
                headers={"X-API-Key": proj_a2_res["api_key"]},
                json={"event_id": "a2_ev_0", "provider": "openai", "model": "gpt-4o-mini", "input_tokens": 999, "output_tokens": 1},
            )
            client.post(
                "/api/v1/ingest/events",
                headers={"X-API-Key": key_b},
                json={"event_id": "b_ev_0", "provider": "openai", "model": "gpt-4o-mini", "input_tokens": 500, "output_tokens": 50},
            )

            # Save 450 legacy traces in A1 (spanning >2 dedup chunks of 200), plus 1 in sibling A2 and 1 in tenant B
            t0 = datetime(2026, 3, 16, 10, 0, tzinfo=timezone.utc)
            a1_traces = [
                Trace(trace_id=f"leg_a1_{i}" if i >= 5 else f"a1_ev_{i}", project=proj_a1, started_at=t0 + timedelta(seconds=i), ended_at=t0 + timedelta(seconds=i), duration_ms=30.0, status=TelemetryStatus.SUCCESS.value)
                for i in range(450)
            ]
            for tr in a1_traces:
                app.state.service.storage.save_trace(tr)
            app.state.service.storage.save_trace(Trace(trace_id="leg_a2_only", project=proj_a2, started_at=t0, ended_at=t0, duration_ms=500.0, status=TelemetryStatus.SUCCESS.value))
            app.state.service.storage.save_trace(Trace(trace_id="leg_b_only", project=proj_b, started_at=t0, ended_at=t0, duration_ms=900.0, status=TelemetryStatus.SUCCESS.value))

            # Spy on db.fetchall SQL queries during reconciliation: MUST NOT run unbounded SELECT event_id, trace_id
            observed_sql: List[str] = []
            orig_fetchall = app.state.db.fetchall

            def _spy_fetchall(sql: str, params: Any = ()) -> Any:
                observed_sql.append(" ".join(sql.split()))
                return orig_fetchall(sql, params)

            with patch.object(app.state.db, "fetchall", side_effect=_spy_fetchall):
                an_a1 = client.get("/api/v1/analytics", headers={"X-API-Key": key_a1}).json()
                an_a2 = client.get(f"/api/v1/analytics?project_id={proj_a2}", headers={"X-API-Key": key_a1}).json()
                an_b = client.get("/api/v1/analytics", headers={"X-API-Key": key_b}).json()

            # Verify no unbounded tenant-wide ID load happened and bounded IN (...) chunks were used
            for q in observed_sql:
                self.assertNotIn("SELECT event_id, trace_id FROM unified_events", q)
            in_queries = [q for q in observed_sql if "FROM unified_events" in q and ("event_id IN (" in q or "trace_id IN (" in q)]
            self.assertGreaterEqual(len(in_queries), 3)  # 450 A1 traces across chunk_size=200 -> 3 chunks

            # Verify exact isolated totals:
            # A1: 10 cloud + (450 - 5 overlapping) legacy = 455
            self.assertEqual(an_a1["observed"]["total_requests"], 455)
            # A2: 1 cloud + 1 legacy = 2
            self.assertEqual(an_a2["observed"]["total_requests"], 2)
            # B: 1 cloud + 1 legacy = 2
            self.assertEqual(an_b["observed"]["total_requests"], 2)
        finally:
            self._cleanup(handle)

    # 13. Short-page pagination completeness check (count_traces > loaded)
    def test_13_short_page_legacy_pagination_never_marks_complete(self) -> None:
        handle, client = self._make_app()
        try:
            app, _ = handle
            org = self._provision_org(client, "Short Page Org")
            key = org["api_key"]
            proj_id = org["project"]["project_id"]

            t0 = datetime(2026, 3, 20, 10, 0, tzinfo=timezone.utc)
            short_batch = [
                Trace(
                    trace_id=f"tr_short_{i}",
                    project=proj_id,
                    started_at=t0 + timedelta(seconds=i),
                    ended_at=t0 + timedelta(seconds=i),
                    duration_ms=45.0,
                    status=TelemetryStatus.SUCCESS.value,
                )
                for i in range(120)
            ]

            with patch.object(app.state.service.storage, "count_traces", return_value=700), \
                 patch.object(app.state.service.storage, "get_traces", return_value=short_batch):
                an = client.get("/api/v1/analytics", headers={"X-API-Key": key}).json()
                ov = client.get("/api/v1/overview", headers={"X-API-Key": key}).json()
                us = client.get("/api/v1/usage", headers={"X-API-Key": key}).json()

            for resp in (an, ov, us):
                self.assertFalse(resp["data_complete"])
                self.assertTrue(resp["warnings"])
                rec_meta = resp["legacy_reconciliation"]
                self.assertFalse(rec_meta["complete"])
                self.assertEqual(rec_meta["status"], "partial")
                self.assertEqual(rec_meta["total_legacy_traces"], 700)
                self.assertEqual(rec_meta["loaded_legacy_traces"], 120)
                self.assertEqual(rec_meta["reconciled_legacy_traces"], 120)
            # Preserved 120 already-loaded traces
            self.assertEqual(an["observed"]["total_requests"], 120)
            self.assertEqual(ov["observed"]["total_requests"], 120)
            self.assertEqual(us["logical_requests"], 120)
        finally:
            self._cleanup(handle)

    # 14. Empty-page pagination completeness check (offset=0 and mid-pagination)
    def test_14_empty_page_legacy_pagination_reports_partial_and_preserves_loaded(self) -> None:
        handle, client = self._make_app()
        try:
            app, _ = handle
            org = self._provision_org(client, "Empty Page Org")
            key = org["api_key"]
            proj_id = org["project"]["project_id"]

            # Subcase A: count_traces=10, get_traces=[] on page 1
            with patch.object(app.state.service.storage, "count_traces", return_value=10), \
                 patch.object(app.state.service.storage, "get_traces", return_value=[]):
                an_empty = client.get("/api/v1/analytics", headers={"X-API-Key": key}).json()
                ov_empty = client.get("/api/v1/overview", headers={"X-API-Key": key}).json()
            for resp in (an_empty, ov_empty):
                self.assertFalse(resp["data_complete"])
                self.assertTrue(resp["warnings"])
                self.assertFalse(resp["legacy_reconciliation"]["complete"])
                self.assertEqual(resp["legacy_reconciliation"]["status"], "partial")
                self.assertEqual(resp["legacy_reconciliation"]["total_legacy_traces"], 10)
                self.assertEqual(resp["legacy_reconciliation"]["loaded_legacy_traces"], 0)

            # Subcase B: page 1 returns 500 distinct traces, page 2 returns [] while total_count=700
            t0 = datetime(2026, 3, 21, 10, 0, tzinfo=timezone.utc)
            page1 = [
                Trace(
                    trace_id=f"tr_ep_{i}",
                    project=proj_id,
                    started_at=t0 + timedelta(seconds=i),
                    ended_at=t0 + timedelta(seconds=i),
                    duration_ms=25.0,
                    status=TelemetryStatus.SUCCESS.value,
                )
                for i in range(500)
            ]

            def _empty_page_2(**kwargs: Any) -> List[Trace]:
                return page1 if kwargs.get("offset", 0) == 0 else []

            with patch.object(app.state.service.storage, "count_traces", return_value=700), \
                 patch.object(app.state.service.storage, "get_traces", side_effect=_empty_page_2):
                an_mid = client.get("/api/v1/analytics", headers={"X-API-Key": key}).json()

            self.assertFalse(an_mid["data_complete"])
            self.assertEqual(an_mid["legacy_reconciliation"]["status"], "partial")
            self.assertEqual(an_mid["legacy_reconciliation"]["total_legacy_traces"], 700)
            self.assertEqual(an_mid["legacy_reconciliation"]["loaded_legacy_traces"], 500)
            self.assertEqual(an_mid["observed"]["total_requests"], 500)
        finally:
            self._cleanup(handle)

    # 15. Weekly weighted latency aggregation with missing latencies and ISO week boundaries
    def test_15_weekly_latency_aggregation_missing_values_and_iso_week_boundaries(self) -> None:
        handle, client = self._make_app()
        try:
            app, _ = handle
            org = self._provision_org(client, "Weekly ISO Latency Org")
            key = org["api_key"]
            proj_id = org["project"]["project_id"]

            # ISO week boundary around 2025/2026:
            # - 2025-12-28 (Sun): 2025-W52, missing latency (None) -> week avg_latency_ms must be None, sample_count=0
            # - 2025-12-29 (Mon): 2026-W01, 3 Cloud events latencies [100, 200, 300] (day avg 200, count 3)
            # - 2025-12-31 (Wed): 2026-W01, 2 Cloud events missing latency (None) -> must NOT dilute weight
            # - 2026-01-01 (Thu): 2026-W01, 1 Legacy trace latency [500] -> combined 2026-W01 weighted avg = (100+200+300+500)/4 = 275.0 (count=4)
            # - 2026-01-05 (Mon): 2026-W02, 2 Cloud events [40, 60] (avg 50.0, count 2)
            cloud_events = [
                {
                    "event_id": "w_52_missing",
                    "provider": "openai",
                    "model": "gpt-4o-mini",
                    "timestamp": "2025-12-28T12:00:00Z",
                    "latency_ms": None,
                },
                *[
                    {
                        "event_id": f"w_01_d1_{i}",
                        "provider": "openai",
                        "model": "gpt-4o-mini",
                        "timestamp": f"2025-12-29T10:0{i}:00Z",
                        "latency_ms": lat,
                    }
                    for i, lat in enumerate((100.0, 200.0, 300.0))
                ],
                *[
                    {
                        "event_id": f"w_01_d2_miss_{i}",
                        "provider": "openai",
                        "model": "gpt-4o-mini",
                        "timestamp": f"2025-12-31T11:0{i}:00Z",
                        "latency_ms": None,
                    }
                    for i in range(2)
                ],
                *[
                    {
                        "event_id": f"w_02_{i}",
                        "provider": "openai",
                        "model": "gpt-4o-mini",
                        "timestamp": f"2026-01-05T09:0{i}:00Z",
                        "latency_ms": lat,
                    }
                    for i, lat in enumerate((40.0, 60.0))
                ],
            ]
            self.assertEqual(
                client.post("/api/v1/ingest/batch", headers={"X-API-Key": key}, json={"events": cloud_events}).status_code,
                200,
            )

            ts_leg = datetime(2026, 1, 1, 15, 0, tzinfo=timezone.utc)
            app.state.service.storage.save_trace(
                Trace(
                    trace_id="tr_iso_w01",
                    project=proj_id,
                    started_at=ts_leg,
                    ended_at=ts_leg + timedelta(milliseconds=500),
                    duration_ms=500.0,
                    status=TelemetryStatus.SUCCESS.value,
                )
            )

            an = client.get("/api/v1/analytics", headers={"X-API-Key": key}).json()
            by_week = {w["week"]: w for w in an["weekly_trends"]}
            self.assertEqual(sorted(by_week.keys()), ["2025-W52", "2026-W01", "2026-W02"])

            w52 = by_week["2025-W52"]
            self.assertEqual(w52["requests"], 1)
            self.assertEqual(w52["latency_sample_count"], 0)
            self.assertIsNone(w52["avg_latency_ms"])

            w01 = by_week["2026-W01"]
            self.assertEqual(w01["requests"], 6)
            self.assertEqual(w01["latency_sample_count"], 4)
            self.assertAlmostEqual(w01["avg_latency_ms"], 275.0, places=2)

            w02 = by_week["2026-W02"]
            self.assertEqual(w02["requests"], 2)
            self.assertEqual(w02["latency_sample_count"], 2)
            self.assertAlmostEqual(w02["avg_latency_ms"], 50.0, places=2)
        finally:
            self._cleanup(handle)

    # 16. Retry ledger failure handling (direct propagation & explicit incomplete reporting)
    def test_16_retry_ledger_failures_do_not_silently_zero_or_double_count(self) -> None:
        handle, client = self._make_app()
        try:
            app, _ = handle
            org = self._provision_org(client, "Retry Failure Org")
            key = org["api_key"]
            proj_id = org["project"]["project_id"]
            tenant_id = org["organization"]["org_id"]

            # Seed one retried SDK event and one retried legacy trace saved in both traces & usage_ledger
            self.assertEqual(
                client.post(
                    "/api/v1/ingest/events",
                    headers={"X-API-Key": key},
                    json={
                        "event_id": "rf_sdk_1",
                        "provider": "openai",
                        "model": "gpt-4o-mini",
                        "input_tokens": 50,
                        "output_tokens": 25,
                        "metadata": {"attempts": 3},
                    },
                ).status_code,
                200,
            )
            t0 = datetime.now(timezone.utc) - timedelta(minutes=2)
            tr = Trace(
                trace_id="rf_leg_tr_1",
                project=proj_id,
                started_at=t0,
                ended_at=t0 + timedelta(milliseconds=80),
                duration_ms=80.0,
                status=TelemetryStatus.SUCCESS.value,
                spans=[
                    Span(
                        name="llm",
                        kind="llm",
                        started_at=t0,
                        duration_ms=80.0,
                        attempts=[
                            ProviderAttempt(provider="openai", model="gpt-4o-mini", attempt_number=1, started_at=t0, status="error", is_retry=False),
                            ProviderAttempt(provider="openai", model="gpt-4o-mini", attempt_number=2, started_at=t0, status="success", is_retry=True),
                        ],
                    )
                ],
            )
            app.state.service.storage.save_trace(tr)
            app.state.usage_ledger.record_trace_ingestion(tr)

            # 1) Direct calls to _fetch_ledger_retry_summary & _find_recorded_ledger_ids propagate StorageError without leaking secrets
            with patch.object(app.state.db, "fetchone", side_effect=RuntimeError("postgres://u:super_secret_pw@db/prod crashed")):
                with self.assertRaises(StorageError) as ctx1:
                    app.state.analytics_engine._fetch_ledger_retry_summary(
                        project_id=proj_id, start_time=None, end_time=None
                    )
                self.assertNotIn("super_secret_pw", str(ctx1.exception))

            with patch.object(app.state.db, "fetchall", side_effect=RuntimeError("Bearer sk-secret-token-9999")):
                with self.assertRaises(StorageError) as ctx2:
                    app.state.analytics_engine._find_recorded_ledger_ids(
                        project_id=proj_id, trace_ids=["rf_leg_tr_1"]
                    )
                self.assertNotIn("sk-secret-token-9999", str(ctx2.exception))

            # 2) In get_reconciled_analytics & /api/v1/analytics: DB error in _fetch_ledger_retry_summary
            # marks data_complete=False, exposes sanitized warnings, and sets retry metrics to None (never inaccurate 0s)
            with patch.object(app.state.analytics_engine, "_fetch_ledger_retry_summary", side_effect=StorageError("retry table offline: secret=abc123")):
                rec_direct = app.state.analytics_engine.get_reconciled_analytics(
                    tenant_id=tenant_id,
                    project_id=proj_id,
                    legacy_traces=[tr],
                )
            self.assertFalse(rec_direct["data_complete"])
            self.assertFalse(rec_direct["retry_reconciliation"]["complete"])
            self.assertEqual(rec_direct["retry_reconciliation"]["status"], "error")
            self.assertTrue(rec_direct["warnings"])
            self.assertNotIn("abc123", rec_direct["retry_reconciliation"]["error"])
            self.assertIsNone(rec_direct["analytics"]["requests_with_retries"])
            self.assertIsNone(rec_direct["analytics"]["retry_attempts"])
            self.assertIsNone(rec_direct["analytics"]["total_attempts"])
            self.assertIsNone(rec_direct["analytics"]["retry_rate_pct"])

            # 3) DB error in _find_recorded_ledger_ids via HTTP API -> /analytics & /usage flag error rather than double-counting
            with patch.object(app.state.analytics_engine, "_find_recorded_ledger_ids", side_effect=StorageError("ledger lookup error: token=xyz789")):
                an_err = client.get("/api/v1/analytics", headers={"X-API-Key": key}).json()
                us_err = client.get("/api/v1/usage", headers={"X-API-Key": key}).json()

            for payload in (an_err, us_err):
                self.assertFalse(payload["data_complete"])
                self.assertEqual(payload["retry_reconciliation"]["status"], "error")
                self.assertNotIn("xyz789", payload["retry_reconciliation"]["error"])
                self.assertTrue(payload["warnings"])
            self.assertIsNone(an_err["analytics"]["requests_with_retries"])
            self.assertIsNone(an_err["analytics"]["retry_rate_pct"])
            self.assertIsNone(us_err["requests_with_retries"])
            self.assertIsNone(us_err["retry_rate_pct"])

            # 4) Usage ledger read failure on /api/v1/usage -> safe 503 without internal leak;
            # on /api/v1/analytics -> graceful incomplete Cloud analytics with warnings
            with patch.object(app.state.usage_ledger, "get_project_usage", side_effect=StorageError("usage backend down: pwd=secret")):
                us_503 = client.get("/api/v1/usage", headers={"X-API-Key": key})
                an_deg = client.get("/api/v1/analytics", headers={"X-API-Key": key}).json()
            self.assertEqual(us_503.status_code, 503)
            self.assertNotIn("secret", us_503.text)
            self.assertFalse(an_deg["data_complete"])
            self.assertEqual(an_deg["retry_reconciliation"]["status"], "error")
            self.assertIsNone(an_deg["analytics"]["requests_with_retries"])
            self.assertEqual(an_deg["observed"]["total_requests"], 2)
        finally:
            self._cleanup(handle)


if __name__ == "__main__":
    unittest.main()
