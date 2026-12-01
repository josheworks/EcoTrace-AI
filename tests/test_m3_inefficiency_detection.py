"""Comprehensive M3 tests for EcoTrace Workload Inefficiency Detection."""

from __future__ import annotations

import unittest
from datetime import datetime, timedelta, timezone

from ecotrace import (
    EcoTrace,
    EcoTraceConfig,
    InefficiencyDetectionEngine,
    ProviderAttempt,
    Span,
    TelemetryStatus,
    Trace,
    UsageSource,
)
from ecotrace.detection import (
    ContextEfficiencyDetector,
    CostInefficiencyDetector,
    DuplicateNormalizationConfig,
    ExactDuplicateDetector,
    LatencyInefficiencyDetector,
    SemanticSimilarityDetector,
)
from ecotrace.impact.cost import CostCalculator


def _make_trace(
    trace_id: str,
    *,
    project: str = "proj-a",
    started_at: datetime | None = None,
    duration_ms: float = 100.0,
    attempts: list[ProviderAttempt],
) -> Trace:
    ts = started_at or datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)
    return Trace(
        trace_id=trace_id,
        name="chat",
        project=project,
        started_at=ts,
        ended_at=ts + timedelta(milliseconds=duration_ms),
        duration_ms=duration_ms,
        status=TelemetryStatus.SUCCESS.value,
        spans=[
            Span(
                name="llm",
                trace_id=trace_id,
                started_at=ts,
                ended_at=ts + timedelta(milliseconds=duration_ms),
                duration_ms=duration_ms,
                status=TelemetryStatus.SUCCESS.value,
                attempts=attempts,
            )
        ],
    )


class TestM3InefficiencyDetection(unittest.TestCase):
    """Tests for exact duplicate, semantic similarity, context, cost, and latency detectors."""

    def test_exact_duplicate_project_isolation_and_windowing(self) -> None:
        t0 = datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)
        t_proj_a_1 = _make_trace(
            "a1",
            project="proj-a",
            started_at=t0,
            attempts=[
                ProviderAttempt(
                    provider="openai",
                    model="gpt-4o-mini",
                    request_hash="hash-xyz",
                    status=TelemetryStatus.SUCCESS.value,
                    reported_total_tokens=100,
                    usage_available=True,
                )
            ],
        )
        t_proj_a_2 = _make_trace(
            "a2",
            project="proj-a",
            started_at=t0 + timedelta(seconds=30),
            attempts=[
                ProviderAttempt(
                    provider="openai",
                    model="gpt-4o-mini",
                    request_hash="hash-xyz",
                    status=TelemetryStatus.SUCCESS.value,
                    reported_total_tokens=100,
                    usage_available=True,
                )
            ],
        )
        # Same hash in a DIFFERENT project must NEVER leak across projects
        t_proj_b_1 = _make_trace(
            "b1",
            project="proj-b",
            started_at=t0 + timedelta(seconds=10),
            attempts=[
                ProviderAttempt(
                    provider="openai",
                    model="gpt-4o-mini",
                    request_hash="hash-xyz",
                    status=TelemetryStatus.SUCCESS.value,
                    reported_total_tokens=100,
                    usage_available=True,
                )
            ],
        )

        det = ExactDuplicateDetector(DuplicateNormalizationConfig(window_seconds=60))
        findings = det.detect([t_proj_a_1, t_proj_a_2, t_proj_b_1])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].project, "proj-a")
        self.assertEqual(findings[0].affected_trace_ids, ["a1", "a2"])

        # Tighter window excludes a2 (30s > 10s)
        tight = ExactDuplicateDetector(DuplicateNormalizationConfig(window_seconds=10))
        self.assertEqual(len(tight.detect([t_proj_a_1, t_proj_a_2])), 0)

    def test_semantic_similarity_no_cross_project_leakage(self) -> None:
        t1 = _make_trace(
            "s1",
            project="proj-a",
            attempts=[
                ProviderAttempt(
                    provider="openai",
                    model="gpt-4o-mini",
                    prompt="Explain Python decorators with simple examples",
                    content_captured=True,
                    status=TelemetryStatus.SUCCESS.value,
                )
            ],
        )
        t2 = _make_trace(
            "s2",
            project="proj-a",
            attempts=[
                ProviderAttempt(
                    provider="openai",
                    model="gpt-4o-mini",
                    prompt="Can you explain Python decorators using simple examples",
                    content_captured=True,
                    status=TelemetryStatus.SUCCESS.value,
                )
            ],
        )
        # Similar prompt in proj-b must NOT match against proj-a
        t3 = _make_trace(
            "s3",
            project="proj-b",
            attempts=[
                ProviderAttempt(
                    provider="openai",
                    model="gpt-4o-mini",
                    prompt="Please explain Python decorators with examples",
                    content_captured=True,
                    status=TelemetryStatus.SUCCESS.value,
                )
            ],
        )

        det = SemanticSimilarityDetector(threshold=0.60, use_optional_embeddings=False)
        findings = det.detect([t1, t2, t3])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].project, "proj-a")
        self.assertNotIn("s3", findings[0].affected_trace_ids)

    def test_context_efficiency_detector(self) -> None:
        long_sys = "You are an enterprise compliance assistant. " * 6
        traces = []
        for i in range(3):
            traces.append(
                _make_trace(
                    f"c{i}",
                    attempts=[
                        ProviderAttempt(
                            provider="openai",
                            model="gpt-4o",
                            prompt=[
                                {"role": "system", "content": long_sys},
                                {"role": "user", "content": f"Question {i}"},
                            ],
                            content_captured=True,
                            status=TelemetryStatus.SUCCESS.value,
                            reported_input_tokens=3000,
                            reported_output_tokens=40,
                            reported_total_tokens=3040,
                            usage_available=True,
                        )
                    ],
                )
            )
        det = ContextEfficiencyDetector(large_input_threshold=2000, min_repeated_prefix_occurrences=3)
        findings = det.detect(traces)
        self.assertEqual(len(findings), 2)
        for f in findings:
            self.assertEqual(f.category, "context")
            self.assertIsNotNone(f.caveat)

    def test_cost_inefficiency_detector_respects_missing_pricing(self) -> None:
        t1 = _make_trace(
            "cost1",
            attempts=[
                ProviderAttempt(
                    provider="openai",
                    model="gpt-4o",
                    request_hash="fp-expensive",
                    status=TelemetryStatus.SUCCESS.value,
                    reported_input_tokens=1000,
                    reported_output_tokens=500,
                    reported_total_tokens=1500,
                    usage_available=True,
                )
            ],
        )
        t2 = _make_trace(
            "cost2",
            attempts=[
                ProviderAttempt(
                    provider="openai",
                    model="gpt-4o",
                    request_hash="fp-expensive",
                    status=TelemetryStatus.SUCCESS.value,
                    reported_input_tokens=1000,
                    reported_output_tokens=500,
                    reported_total_tokens=1500,
                    usage_available=True,
                )
            ],
        )

        # Without pricing configured -> zero cost findings (never invent prices!)
        self.assertEqual(len(CostInefficiencyDetector(cost_calculator=None).detect([t1, t2])), 0)

        calc = CostCalculator(pricing={"gpt-4o": {"input": 0.005, "output": 0.015}})
        findings = CostInefficiencyDetector(cost_calculator=calc).detect([t1, t2])
        self.assertGreaterEqual(len(findings), 1)
        self.assertEqual(findings[0].category, "cost")

    def test_latency_inefficiency_and_retry_overhead(self) -> None:
        slow_with_retry = _make_trace(
            "lat1",
            duration_ms=2600.0,
            attempts=[
                ProviderAttempt(
                    provider="groq",
                    model="llama-3.3-70b",
                    attempt_number=1,
                    latency_ms=1800.0,
                    status=TelemetryStatus.TIMEOUT.value,
                ),
                ProviderAttempt(
                    provider="openai",
                    model="gpt-4o-mini",
                    attempt_number=2,
                    latency_ms=800.0,
                    status=TelemetryStatus.SUCCESS.value,
                ),
            ],
        )
        det = LatencyInefficiencyDetector(slow_trace_ms=2000.0, retry_overhead_pct_threshold=20.0)
        findings = det.detect([slow_with_retry])
        self.assertEqual(len(findings), 2)
        categories = {f.category for f in findings}
        self.assertEqual(categories, {"latency"})

    def test_client_detect_inefficiencies_integration(self) -> None:
        eco = EcoTrace(config=EcoTraceConfig(project="det-proj", capture_content=True))
        for _ in range(2):
            with eco.start_trace(name="chat") as tr:
                with tr.start_span(name="llm") as sp:
                    sp.record_attempt(
                        provider="openai",
                        model="gpt-4o-mini",
                        prompt="Hello duplicate",
                        status="success",
                        latency_ms=2500.0,
                        input_tokens=100,
                        output_tokens=50,
                    )

        report = eco.detect_inefficiencies(project="det-proj")
        self.assertEqual(report.traces_analyzed, 2)
        self.assertGreaterEqual(report.finding_count, 2)
        cats = {f.category for f in report.findings}
        self.assertIn("duplicate", cats)
        self.assertIn("latency", cats)


if __name__ == "__main__":
    unittest.main()
