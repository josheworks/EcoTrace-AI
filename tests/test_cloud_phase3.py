"""Tests for Phase 3: Event Processing Pipeline, Detection Engine & SQL Analytics."""

from __future__ import annotations

import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

from ecotrace.exceptions import ValidationError
from ecotrace.platform import PlatformStore
from ecotrace.platform.analytics import CloudAnalyticsEngine
from ecotrace.platform.event_store import CloudTelemetryRepository
from ecotrace.platform.pipeline import CloudDetectionEngine, DetectionConfig, EventProcessingPipeline
from ecotrace.storage.database import DatabaseAdapter


class TestPhase3PipelineDetectionsAndAnalytics(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self.db_path = tmp.name
        tmp.close()
        self.db = DatabaseAdapter(backend="sqlite", db_path=self.db_path)
        self.store = PlatformStore(db=self.db)
        self.repo = CloudTelemetryRepository(self.db)
        self.pipeline = EventProcessingPipeline(self.db)
        self.analytics = CloudAnalyticsEngine(self.db)

        self.org_a = self.store.create_organization("Tenant A")
        self.proj_a = self.store.create_project(
            "Proj A", tenant_id=self.org_a.org_id, capture_content_allowed=True
        )
        self.org_b = self.store.create_organization("Tenant B")
        self.proj_b = self.store.create_project(
            "Proj B", tenant_id=self.org_b.org_id, capture_content_allowed=False
        )

    def tearDown(self) -> None:
        self.pipeline.stop()
        self.db.close()
        for suffix in ("", "-wal", "-shm"):
            p = self.db_path + suffix
            if os.path.exists(p):
                os.remove(p)

    def test_idempotency_exact_duplicates_and_tenant_isolation(self) -> None:
        base_payload = {
            "event_id": "evt_fixed_1",
            "provider": "openai",
            "model": "gpt-4o-mini",
            "prompt": "What is my order status?",
            "input_tokens": 20,
            "output_tokens": 10,
            "latency_ms": 120.0,
            "integration_source": "sdk",
        }
        r1 = self.pipeline.process_raw_event(base_payload, project=self.proj_a)
        self.assertTrue(r1.accepted)
        self.assertFalse(r1.duplicate_replay)

        # Replay with same event_id -> idempotent, not double counted
        r1_replay = self.pipeline.process_raw_event(base_payload, project=self.proj_a)
        self.assertTrue(r1_replay.duplicate_replay)

        # Second distinct event with normalized-equivalent prompt -> exact duplicate detection!
        r2 = self.pipeline.process_raw_event(
            {
                "event_id": "evt_fixed_2",
                "provider": "openai",
                "model": "gpt-4o-mini",
                "prompt": "  what is my   order status?  ",
                "input_tokens": 20,
                "output_tokens": 10,
                "latency_ms": 110.0,
                "integration_source": "proxy",
            },
            project=self.proj_a,
        )
        self.assertFalse(r2.duplicate_replay)
        self.assertGreaterEqual(r2.detections_triggered, 1)

        # Tenant B sends identical prompt -> must NOT mix with Tenant A
        self.pipeline.process_raw_event(
            {
                "event_id": "evt_fixed_1",  # same event_id in different tenant is allowed
                "provider": "openai",
                "model": "gpt-4o-mini",
                "prompt": "What is my order status?",
                "input_tokens": 50,
                "output_tokens": 25,
            },
            project=self.proj_b,
        )

        dets_a, tot_a = self.repo.list_detections(
            tenant_id=self.org_a.org_id, project_id=self.proj_a.project_id
        )
        dets_b, tot_b = self.repo.list_detections(
            tenant_id=self.org_b.org_id, project_id=self.proj_b.project_id
        )
        self.assertEqual(tot_a, 1)
        self.assertEqual(dets_a[0]["detection_type"], "exact_duplicate")
        self.assertEqual(dets_a[0]["occurrence_count"], 2)
        self.assertEqual(dets_a[0]["repeated_tokens"], 30)
        self.assertEqual(tot_b, 0)

        # Analytics SQL verification
        rep_a = self.analytics.get_analytics(tenant_id=self.org_a.org_id)
        self.assertEqual(rep_a["observed"]["total_requests"], 2)
        self.assertEqual(rep_a["observed"]["total_tokens"], 60)
        self.assertEqual(rep_a["duplicates"]["duplicate_requests"], 1)
        self.assertEqual(rep_a["duplicates"]["repeated_token_consumption"], 30)
        self.assertEqual(rep_a["estimated"]["metric_type"], "estimated")

    def test_semantic_similarity_and_context_efficiency_detections(self) -> None:
        det_engine = CloudDetectionEngine(
            self.db,
            config=DetectionConfig(
                similarity_threshold=0.50,
                large_input_tokens=500,
                min_repeated_system_prompt=3,
            ),
        )
        pipe = EventProcessingPipeline(self.db, detection_engine=det_engine)

        prompts = [
            "Explain how PostgreSQL MVCC vacuum handles dead tuples in production databases.",
            "Describe how PostgreSQL MVCC autovacuum cleans dead tuples in production databases.",
        ]
        for idx, p in enumerate(prompts):
            pipe.process_raw_event(
                {
                    "provider": "openai",
                    "model": "gpt-4o",
                    "prompt": p,
                    "capture_content": True,
                    "input_tokens": 600 if idx == 0 else 100,
                    "output_tokens": 20,
                },
                project=self.proj_a,
            )

        # 3 repeated system prompts
        for i in range(3):
            pipe.process_raw_event(
                {
                    "provider": "openai",
                    "model": "gpt-4o-mini",
                    "prompt": [
                        {"role": "system", "content": "You are a strict JSON classifier for e-commerce support tickets."},
                        {"role": "user", "content": f"Ticket number {i}"},
                    ],
                },
                project=self.proj_a,
            )

        dets, _ = self.repo.list_detections(
            tenant_id=self.org_a.org_id, project_id=self.proj_a.project_id
        )
        types = {d["detection_type"] for d in dets}
        self.assertIn("semantic_similarity", types)
        self.assertIn("context_efficiency", types)

        # Verify repeated system prompt collected all 3 affected event IDs
        sys_dets = [d for d in dets if d["fingerprint_hash"].startswith("sys_prefix_")]
        self.assertEqual(len(sys_dets), 1)
        self.assertEqual(sys_dets[0]["occurrence_count"], 3)
        self.assertEqual(len(sys_dets[0]["affected_event_ids"]), 3)

        # Send a second large-input event (even with lower I/O ratio) and verify accumulation + severity preservation
        pipe.process_raw_event(
            {
                "event_id": "evt_large_2",
                "provider": "openai",
                "model": "gpt-4o",
                "prompt": "Another huge context prompt",
                "input_tokens": 900,
                "output_tokens": 200,
            },
            project=self.proj_a,
        )
        large_det = self.repo.get_detection(
            tenant_id=self.org_a.org_id,
            project_id=self.proj_a.project_id,
            detection_type="context_efficiency",
            fingerprint_hash="large_ctx_gpt-4o",
        )
        self.assertIsNotNone(large_det)
        assert large_det is not None
        self.assertEqual(large_det["occurrence_count"], 2)
        self.assertEqual(len(large_det["affected_event_ids"]), 2)
        self.assertIn("evt_large_2", large_det["affected_event_ids"])
        self.assertEqual(large_det["evidence"]["max_input_tokens"], 900)
        self.assertEqual(large_det["severity"], "medium")

    def test_verified_savings_vs_estimated_opportunities(self) -> None:
        now = datetime.now(timezone.utc)
        t_base = now - timedelta(hours=4)
        t_opt = now - timedelta(hours=1)

        # Baseline window: 4 requests, 100 tokens each, $0.01 each
        for i in range(4):
            self.pipeline.process_raw_event(
                {
                    "provider": "openai",
                    "model": "gpt-4o-mini",
                    "timestamp": (t_base + timedelta(minutes=i)).isoformat(),
                    "prompt": "Repeat baseline prompt",
                    "input_tokens": 80,
                    "output_tokens": 20,
                    "total_cost": 0.01,
                    "latency_ms": 200.0,
                },
                project=self.proj_a,
            )

        # Optimized window: 2 requests, 50 tokens each, $0.005 each
        for i in range(2):
            self.pipeline.process_raw_event(
                {
                    "provider": "openai",
                    "model": "gpt-4o-mini",
                    "timestamp": (t_opt + timedelta(minutes=i)).isoformat(),
                    "prompt": f"Optimized prompt {i}",
                    "input_tokens": 40,
                    "output_tokens": 10,
                    "total_cost": 0.005,
                    "latency_ms": 100.0,
                },
                project=self.proj_a,
            )

        rec = self.analytics.measure_and_record_optimization(
            tenant_id=self.org_a.org_id,
            project_id=self.proj_a.project_id,
            title="Enabled semantic/exact caching",
            category="duplicate_request_caching",
            baseline_start=t_base - timedelta(minutes=5),
            baseline_end=t_base + timedelta(minutes=10),
            optimized_start=t_opt - timedelta(minutes=5),
            optimized_end=t_opt + timedelta(minutes=10),
        )
        self.assertTrue(rec["verified"])
        self.assertEqual(rec["tokens_saved"], 300)
        self.assertAlmostEqual(rec["cost_saved_usd"], 0.03, places=6)

        savings = self.analytics.get_savings(
            tenant_id=self.org_a.org_id, project_id=self.proj_a.project_id
        )
        self.assertEqual(savings["verified"]["metric_type"], "verified")
        self.assertEqual(savings["verified"]["actual_tokens_saved"], 300)
        self.assertEqual(savings["estimated"]["metric_type"], "estimated")

    def test_case_insensitive_search_and_detection_lookup_filters(self) -> None:
        self.pipeline.process_raw_event(
            {
                "event_id": "evt_MixedCase_99",
                "provider": "OpenAI",
                "model": "GPT-4o-Mini",
                "endpoint": "/V1/Chat/Completions",
                "prompt": "Case insensitive test",
            },
            project=self.proj_a,
        )
        for q in ("mixedcase", "GPT-4O-MINI", "completions", "OPENAI"):
            ev_list, total = self.repo.query_events(
                tenant_id=self.org_a.org_id,
                project_id=self.proj_a.project_id,
                search=q,
            )
            self.assertEqual(total, 1, msg=f"Search failed for {q!r}")
            self.assertEqual(ev_list[0].event_id, "evt_MixedCase_99")

        # Detection lookup and status/date-range filters
        self.repo.upsert_detection(
            tenant_id=self.org_a.org_id,
            project_id=self.proj_a.project_id,
            detection_type="context_efficiency",
            fingerprint_hash="fp_open_1",
            severity="medium",
            title="Open detection",
            description="desc",
            occurrence_count=2,
            repeated_tokens=None,
            estimated_cost_impact=None,
            similarity_score=None,
            affected_event_ids=["evt_MixedCase_99"],
            evidence={"k": "v"},
            status="open",
        )
        self.repo.upsert_detection(
            tenant_id=self.org_a.org_id,
            project_id=self.proj_a.project_id,
            detection_type="context_efficiency",
            fingerprint_hash="fp_resolved_1",
            severity="low",
            title="Resolved detection",
            description="desc",
            occurrence_count=1,
            repeated_tokens=None,
            estimated_cost_impact=None,
            similarity_score=None,
            affected_event_ids=["evt_MixedCase_99"],
            evidence={},
            status="resolved",
        )

        found = self.repo.get_detection(
            tenant_id=self.org_a.org_id,
            project_id=self.proj_a.project_id,
            detection_type="context_efficiency",
            fingerprint_hash="fp_open_1",
        )
        self.assertIsNotNone(found)
        assert found is not None
        self.assertEqual(found["occurrence_count"], 2)

        # Cross-tenant lookup returns None
        self.assertIsNone(
            self.repo.get_detection(
                tenant_id=self.org_b.org_id,
                project_id=self.proj_a.project_id,
                detection_type="context_efficiency",
                fingerprint_hash="fp_open_1",
            )
        )

        open_dets, open_tot = self.repo.list_detections(
            tenant_id=self.org_a.org_id,
            project_id=self.proj_a.project_id,
            status="OPEN",
        )
        self.assertEqual(open_tot, 1)
        self.assertEqual(open_dets[0]["fingerprint_hash"], "fp_open_1")

        now = datetime.now(timezone.utc)
        in_range, in_tot = self.repo.list_detections(
            tenant_id=self.org_a.org_id,
            project_id=self.proj_a.project_id,
            start_time=now - timedelta(minutes=5),
            end_time=now + timedelta(minutes=5),
        )
        self.assertEqual(in_tot, 2)
        self.assertEqual(len(in_range), 2)

        future_only, future_tot = self.repo.list_detections(
            tenant_id=self.org_a.org_id,
            project_id=self.proj_a.project_id,
            start_time=now + timedelta(hours=1),
        )
        self.assertEqual(future_tot, 0)
        self.assertEqual(future_only, [])

    def test_daily_and_weekly_trends_include_input_output_tokens(self) -> None:
        now = datetime.now(timezone.utc)
        self.pipeline.process_raw_event(
            {
                "event_id": "evt_trend_1",
                "provider": "openai",
                "model": "gpt-4o-mini",
                "timestamp": now.isoformat(),
                "input_tokens": 120,
                "output_tokens": 30,
                "total_cost": 0.004,
            },
            project=self.proj_a,
        )
        self.pipeline.process_raw_event(
            {
                "event_id": "evt_trend_2",
                "provider": "openai",
                "model": "gpt-4o-mini",
                "timestamp": now.isoformat(),
                "input_tokens": 80,
                "output_tokens": 20,
                "total_cost": 0.002,
            },
            project=self.proj_a,
        )
        rep = self.analytics.get_analytics(
            tenant_id=self.org_a.org_id, project_id=self.proj_a.project_id
        )
        self.assertEqual(len(rep["daily_trends"]), 1)
        d0 = rep["daily_trends"][0]
        self.assertEqual(d0["input_tokens"], 200)
        self.assertEqual(d0["output_tokens"], 50)
        self.assertEqual(d0["total_tokens"], 250)
        self.assertEqual(len(rep["weekly_trends"]), 1)
        w0 = rep["weekly_trends"][0]
        self.assertEqual(w0["input_tokens"], 200)
        self.assertEqual(w0["output_tokens"], 50)
        self.assertEqual(w0["total_tokens"], 250)

        # Missing tokens stay None (never fabricated as 0)
        self.pipeline.process_raw_event(
            {
                "event_id": "evt_trend_null",
                "provider": "openai",
                "model": "gpt-4o-mini",
                "timestamp": now.isoformat(),
            },
            project=self.proj_b,
        )
        rep_b = self.analytics.get_analytics(
            tenant_id=self.org_b.org_id, project_id=self.proj_b.project_id
        )
        self.assertIsNone(rep_b["daily_trends"][0]["input_tokens"])
        self.assertIsNone(rep_b["daily_trends"][0]["output_tokens"])
        self.assertIsNone(rep_b["weekly_trends"][0]["input_tokens"])

    def test_f5_non_utc_filters_to_trace_and_invalid_windows(self) -> None:
        # F5-01: Non-UTC timezone offset boundaries match UTC-stored events cleanly
        ist = timezone(timedelta(hours=5, minutes=30))
        ts_ist = datetime(2026, 11, 29, 23, 45, 0, tzinfo=ist)  # 18:15:00Z
        self.pipeline.process_raw_event(
            {
                "event_id": "evt_tz_ist_1",
                "provider": "openai",
                "model": "gpt-4o-mini",
                "timestamp": ts_ist.isoformat(),
                "input_tokens": 100,
                "output_tokens": 50,
                "total_tokens": 150,
                "total_cost": 0.002,
            },
            project=self.proj_a,
        )
        evs, tot = self.repo.query_events(
            tenant_id=self.org_a.org_id,
            project_id=self.proj_a.project_id,
            start_time=ts_ist,
            end_time=ts_ist,
        )
        self.assertEqual(tot, 1)
        self.assertEqual(evs[0].event_id, "evt_tz_ist_1")

        an = self.analytics.get_analytics(
            tenant_id=self.org_a.org_id,
            project_id=self.proj_a.project_id,
            start_time=ts_ist,
            end_time=ts_ist,
        )
        self.assertEqual(an["observed"]["total_requests"], 1)

        # F5-04: UnifiedEvent.to_trace builds valid Trace/Span/ProviderAttempt cleanly
        trace = evs[0].to_trace()
        self.assertEqual(trace.project, self.proj_a.project_id)
        self.assertEqual(len(trace.spans), 1)
        self.assertEqual(trace.spans[0].attempts[0].reported_total_tokens, 150)

        # F5-02 / F5-03: Invalid time_range and inverted measurement windows fail closed
        with self.assertRaises(ValidationError):
            self.analytics.get_overview(
                tenant_id=self.org_a.org_id,
                project_id=self.proj_a.project_id,
                time_range="invalid_window",
            )
        with self.assertRaises(ValidationError):
            self.analytics.measure_and_record_optimization(
                tenant_id=self.org_a.org_id,
                project_id=self.proj_a.project_id,
                title="Inverted baseline",
                category="caching",
                baseline_start=ts_ist,
                baseline_end=ts_ist - timedelta(hours=1),
                optimized_start=ts_ist + timedelta(hours=1),
                optimized_end=ts_ist + timedelta(hours=2),
            )


if __name__ == "__main__":
    unittest.main()
