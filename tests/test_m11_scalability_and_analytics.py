"""M11 Tests for Similarity Scalability, Dashboard SQL Pagination, Trace Summary, and Honest Labeling."""

from __future__ import annotations

import os
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone

from ecotrace import EcoTrace, EcoTraceConfig, ProviderAttempt, Span, TelemetryStatus, Trace
from ecotrace.analysis.similarity import EmbeddingSimilarityAnalyzer
from ecotrace.dashboard.service import DashboardService
from ecotrace.detection.duplicates import DuplicateNormalizationConfig, ExactDuplicateDetector
from ecotrace.detection.similarity import SemanticSimilarityDetector
from ecotrace.optimization.advisor import OptimizationAdvisor
from ecotrace.optimization.measurement import OptimizationMeasurer
from ecotrace.storage.models import RequestEvent
from ecotrace.storage.sqlite import SQLiteStorage


class TestM11ScalabilityAndAnalytics(unittest.TestCase):
    """Verifies indexed similarity scalability, bounded SQL dashboard pagination, and honest analytics labels."""

    def setUp(self) -> None:
        tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self.db_path = tmp.name
        tmp.close()

    def tearDown(self) -> None:
        for ext in ("", "-wal", "-shm"):
            p = f"{self.db_path}{ext}"
            if os.path.exists(p):
                os.unlink(p)

    def test_indexed_similarity_scales_to_10000_events_with_accurate_recall_and_honest_labeling(self) -> None:
        t0 = datetime(2026, 2, 1, 12, 0, tzinfo=timezone.utc)
        events = []
        for i in range(10000):
            if i == 10:
                prompt = "Explain Python decorators with simple examples"
            elif i == 9990:
                prompt = "Can you explain Python decorators using simple examples"
            else:
                prompt = f"Synthetic workload query group_{i % 40} shard_{i}"
            events.append(
                RequestEvent(
                    request_id=f"ev-{i}",
                    timestamp=t0 + timedelta(seconds=i),
                    provider="openai",
                    model="gpt-4o-mini",
                    prompt=prompt,
                    total_tokens=25,
                )
            )

        analyzer = EmbeddingSimilarityAnalyzer(threshold=0.60, max_candidates=60)
        t_start = time.perf_counter()
        res = analyzer.analyze_corpus(events)
        elapsed = time.perf_counter() - t_start

        self.assertLess(elapsed, 3.5)
        self.assertIn("lexical_tfidf_ngram", res.method_used)
        self.assertGreaterEqual(res.similar_pair_count, 1)
        self.assertIn("ev-9990", res.similar_request_ids)
        # Much fewer comparisons than naive N*(N-1)/2 (~50,000,000)
        self.assertLess(res.total_compared, 2_500_000)

        # Detector honors time windowing, project boundaries, and non-embedding labeling
        traces = [
            Trace(
                trace_id="d1",
                project="p1",
                name="t",
                started_at=t0,
                spans=[
                    Span(
                        trace_id="d1",
                        name="s",
                        attempts=[
                            ProviderAttempt(
                                provider="openai",
                                model="gpt-4o-mini",
                                prompt="Explain Python decorators in detail",
                                content_captured=True,
                                status=TelemetryStatus.SUCCESS.value,
                            )
                        ],
                    )
                ],
            ),
            Trace(
                trace_id="d2",
                project="p1",
                name="t",
                started_at=t0 + timedelta(hours=2),
                spans=[
                    Span(
                        trace_id="d2",
                        name="s",
                        attempts=[
                            ProviderAttempt(
                                provider="openai",
                                model="gpt-4o-mini",
                                prompt="Can you explain what Python decorators are in detail",
                                content_captured=True,
                                status=TelemetryStatus.SUCCESS.value,
                            )
                        ],
                    )
                ],
            ),
        ]
        det_win = SemanticSimilarityDetector(
            threshold=0.60, use_optional_embeddings=False, window_seconds=300
        )
        self.assertEqual(len(det_win.detect(traces)), 0)

        det_all = SemanticSimilarityDetector(threshold=0.60, use_optional_embeddings=False)
        findings = det_all.detect(traces)
        self.assertEqual(len(findings), 1)
        self.assertFalse(findings[0].evidence["embedding_based"])
        self.assertIn("non-embedding", findings[0].evidence["method"])

    def test_exact_duplicate_metadata_only_honors_normalization_vs_exact_config(self) -> None:
        eco = EcoTrace(
            config=EcoTraceConfig(
                project="hash-proj",
                storage="memory",
                capture_content=False,
            )
        )
        with eco.start_trace("t1") as tr1:
            with tr1.start_span("s1") as sp1:
                sp1.record_attempt(
                    provider="openai",
                    model="gpt-4o-mini",
                    prompt="Hello   World",
                    status="success",
                )

        with eco.start_trace("t2") as tr2:
            with tr2.start_span("s2") as sp2:
                sp2.record_attempt(
                    provider="openai",
                    model="gpt-4o-mini",
                    prompt="hello world",
                    status="success",
                )

        traces = eco.storage.get_traces(project="hash-proj")
        norm_det = ExactDuplicateDetector(
            DuplicateNormalizationConfig(lowercase=True, collapse_whitespace=True)
        )
        strict_det = ExactDuplicateDetector(
            DuplicateNormalizationConfig(lowercase=False, collapse_whitespace=False)
        )
        self.assertEqual(len(norm_det.detect(traces)), 1)
        self.assertEqual(len(strict_det.detect(traces)), 0)

    def test_dashboard_trace_summary_and_sql_fast_path_pagination(self) -> None:
        store = SQLiteStorage(self.db_path)
        try:
            t0 = datetime(2026, 2, 1, 12, 0, tzinfo=timezone.utc)
            # Bulk insert 1,100 RequestEvents and 3 logical Traces
            with store._conn:
                rows = [
                    (
                        f"req-{i}",
                        "sess-1",
                        (t0 + timedelta(seconds=i)).isoformat(),
                        "openai" if i % 2 == 0 else "groq",
                        "gpt-4o-mini" if i % 2 == 0 else "llama-3.3-70b-versatile",
                        '"prompt"',
                        '"ok"',
                        10,
                        5,
                        15,
                        25.0,
                        f"h-{i}",
                        "{}",
                    )
                    for i in range(1100)
                ]
                store._conn.executemany(
                    "INSERT INTO request_events "
                    "(request_id, session_id, timestamp, provider, model, prompt, response, "
                    "input_tokens, output_tokens, total_tokens, latency_ms, request_hash, metadata) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    rows,
                )

            for i in range(3):
                store.save_trace(
                    Trace(
                        trace_id=f"tr-{i}",
                        project="dash-p",
                        name="turn",
                        started_at=t0 + timedelta(seconds=i),
                        ended_at=t0 + timedelta(seconds=i + 1),
                        duration_ms=100.0,
                        status=TelemetryStatus.SUCCESS.value if i < 2 else TelemetryStatus.ERROR.value,
                        spans=[
                            Span(
                                trace_id=f"tr-{i}",
                                name="llm",
                                attempts=[
                                    ProviderAttempt(
                                        provider="openai",
                                        model="gpt-4o-mini",
                                        status=TelemetryStatus.SUCCESS.value if i < 2 else TelemetryStatus.ERROR.value,
                                        reported_total_tokens=50 if i < 2 else None,
                                        usage_available=(i < 2),
                                    )
                                ],
                            )
                        ],
                    )
                )

            svc = DashboardService(storage=store)
            ov = svc.get_overview()
            self.assertEqual(ov["total_stored_events"], 1100)
            self.assertEqual(ov["trace_summary"]["total_traces"], 3)
            self.assertEqual(ov["trace_summary"]["successful_traces"], 2)
            self.assertEqual(ov["trace_summary"]["failed_traces"], 1)
            self.assertEqual(ov["trace_summary"]["reported_total_tokens"], 100)

            # Triggers SQL-side pagination path (>1000 events)
            reqs_page = svc.get_requests(provider="groq", limit=20, offset=10)
            self.assertEqual(reqs_page["total"], 550)
            self.assertEqual(len(reqs_page["requests"]), 20)
            self.assertTrue(all(r["provider"] == "groq" for r in reqs_page["requests"]))

            traces_page = svc.get_traces(project="dash-p", status="error", limit=10)
            self.assertEqual(traces_page["total"], 1)
            self.assertEqual(traces_page["traces"][0]["trace_id"], "tr-2")
        finally:
            store.close()

    def test_optimization_estimates_and_measured_improvements_labeled_distinctly(self) -> None:
        t0 = datetime(2026, 2, 1, 12, 0, tzinfo=timezone.utc)
        baseline = [
            Trace(
                trace_id=f"b-{i}",
                project="lbl-p",
                name="turn",
                started_at=t0 + timedelta(seconds=i),
                duration_ms=200.0,
                status=TelemetryStatus.SUCCESS.value,
                spans=[
                    Span(
                        trace_id=f"b-{i}",
                        name="llm",
                        attempts=[
                            ProviderAttempt(
                                provider="openai",
                                model="gpt-4o-mini",
                                request_hash="dup-hash-1",
                                status=TelemetryStatus.SUCCESS.value,
                                reported_input_tokens=100,
                                reported_output_tokens=50,
                                reported_total_tokens=150,
                                usage_available=True,
                            )
                        ],
                    )
                ],
            )
            for i in range(4)
        ]
        optimized = baseline[:2]

        advisor = OptimizationAdvisor()
        recs = advisor.recommend(baseline, project="lbl-p")
        self.assertGreaterEqual(len(recs), 1)
        rec_dict = recs[0].to_dict()
        self.assertEqual(rec_dict["recommendation_label"], "Recommended optimization")
        self.assertEqual(rec_dict["benefit_type"], "Estimated opportunity")

        measurer = OptimizationMeasurer()
        cmp_res = measurer.compare(baseline, optimized).to_dict()
        self.assertTrue(cmp_res["valid"])
        self.assertEqual(cmp_res["measurement_label"], "Measured improvement")


if __name__ == "__main__":
    unittest.main()
