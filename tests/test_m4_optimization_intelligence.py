"""Comprehensive M4 tests for EcoTrace Optimization Intelligence & Measurement."""

from __future__ import annotations

import unittest
from datetime import datetime, timedelta, timezone

from ecotrace import (
    EcoTrace,
    EcoTraceConfig,
    OptimizationAdvisor,
    OptimizationCategory,
    OptimizationMeasurer,
    ProviderAttempt,
    Span,
    TelemetryStatus,
    Trace,
)
from ecotrace.impact.cost import CostCalculator


def _make_trace(
    trace_id: str,
    *,
    project: str = "opt-proj",
    started_at: datetime,
    duration_ms: float,
    status: str = TelemetryStatus.SUCCESS.value,
    attempts: list[ProviderAttempt],
) -> Trace:
    return Trace(
        trace_id=trace_id,
        name="chat",
        project=project,
        started_at=started_at,
        ended_at=started_at + timedelta(milliseconds=duration_ms),
        duration_ms=duration_ms,
        status=status,
        spans=[
            Span(
                name="llm",
                trace_id=trace_id,
                started_at=started_at,
                ended_at=started_at + timedelta(milliseconds=duration_ms),
                duration_ms=duration_ms,
                status=status,
                attempts=attempts,
            )
        ],
    )


class TestM4OptimizationIntelligence(unittest.TestCase):
    """Tests for developer-controlled recommendations and baseline-vs-optimized measurement."""

    def test_advisor_generates_complete_structured_recommendations(self) -> None:
        t0 = datetime(2026, 12, 1, 10, 0, 0, tzinfo=timezone.utc)
        calc = CostCalculator(
            pricing={
                "gpt-4o": {"input": 0.005, "output": 0.015},
                "llama-3.3-70b": {"input": 0.0005, "output": 0.0008},
            }
        )
        traces = []
        # 5 small fast bursts on groq + duplicates + slow openai calls with retry overhead
        for i in range(5):
            traces.append(
                _make_trace(
                    f"g{i}",
                    started_at=t0 + timedelta(seconds=i * 2),
                    duration_ms=80.0,
                    attempts=[
                        ProviderAttempt(
                            provider="groq",
                            model="llama-3.3-70b",
                            request_hash="dup-hash" if i < 2 else f"uniq-{i}",
                            latency_ms=80.0,
                            status=TelemetryStatus.SUCCESS.value,
                            reported_input_tokens=100,
                            reported_output_tokens=50,
                            reported_total_tokens=150,
                            usage_available=True,
                        )
                    ],
                )
            )
        for i in range(3):
            traces.append(
                _make_trace(
                    f"o{i}",
                    started_at=t0 + timedelta(seconds=20 + i * 2),
                    duration_ms=1200.0,
                    attempts=[
                        ProviderAttempt(
                            provider="openai",
                            model="gpt-4o",
                            attempt_number=1,
                            latency_ms=600.0,
                            status=TelemetryStatus.ERROR.value,
                        ),
                        ProviderAttempt(
                            provider="openai",
                            model="gpt-4o",
                            attempt_number=2,
                            latency_ms=600.0,
                            status=TelemetryStatus.SUCCESS.value,
                            is_retry=True,
                            reported_input_tokens=2500,
                            reported_output_tokens=50,
                            reported_total_tokens=2550,
                            usage_available=True,
                        ),
                    ],
                )
            )

        advisor = OptimizationAdvisor(cost_calculator=calc)
        recs = advisor.recommend(traces)
        self.assertGreaterEqual(len(recs), 4)
        cats = {r.category for r in recs}
        self.assertIn(OptimizationCategory.DUPLICATE_CACHING.value, cats)
        self.assertIn(OptimizationCategory.CONTEXT_REDUCTION.value, cats)
        self.assertIn(OptimizationCategory.PROVIDER_SELECTION.value, cats)
        self.assertIn(OptimizationCategory.RETRY_POLICY.value, cats)
        self.assertIn(OptimizationCategory.REQUEST_BATCHING.value, cats)

        for r in recs:
            d = r.to_dict()
            for field_name in (
                "finding",
                "explanation",
                "evidence",
                "expected_benefit",
                "confidence",
                "implementation_suggestion",
                "risk",
                "verification_method",
            ):
                self.assertIn(field_name, d)
                self.assertTrue(d[field_name] is not None)
            self.assertEqual(d["status"], "proposed")

    def test_measurement_rejects_missing_baseline_or_optimized(self) -> None:
        t0 = datetime(2026, 12, 1, 10, 0, 0, tzinfo=timezone.utc)
        sample = [
            _make_trace(
                "b1",
                started_at=t0,
                duration_ms=100.0,
                attempts=[
                    ProviderAttempt(
                        provider="openai",
                        model="gpt-4o-mini",
                        latency_ms=100.0,
                        status=TelemetryStatus.SUCCESS.value,
                    )
                ],
            )
        ]
        measurer = OptimizationMeasurer()
        invalid1 = measurer.compare([], sample)
        invalid2 = measurer.compare(sample, [])
        self.assertFalse(invalid1.valid)
        self.assertFalse(invalid1.savings_claimed)
        self.assertFalse(invalid2.valid)
        self.assertFalse(invalid2.savings_claimed)

    def test_measurement_computes_exact_before_after_deltas(self) -> None:
        t0 = datetime(2026, 12, 1, 10, 0, 0, tzinfo=timezone.utc)
        calc = CostCalculator(pricing={"gpt-4o-mini": {"input": 0.001, "output": 0.002}})

        baseline = [
            _make_trace(
                f"base-{i}",
                started_at=t0 + timedelta(seconds=i),
                duration_ms=500.0,
                status=TelemetryStatus.ERROR.value if i == 0 else TelemetryStatus.SUCCESS.value,
                attempts=[
                    ProviderAttempt(
                        provider="openai",
                        model="gpt-4o-mini",
                        latency_ms=500.0,
                        status=TelemetryStatus.ERROR.value if i == 0 else TelemetryStatus.SUCCESS.value,
                        reported_input_tokens=1000,
                        reported_output_tokens=500,
                        reported_total_tokens=1500,
                        usage_available=True,
                    )
                ],
            )
            for i in range(4)  # 4 reqs, 6000 tokens, avg 500ms, 25% error rate
        ]

        optimized = [
            _make_trace(
                f"opt-{i}",
                started_at=t0 + timedelta(minutes=5, seconds=i),
                duration_ms=200.0,
                status=TelemetryStatus.SUCCESS.value,
                attempts=[
                    ProviderAttempt(
                        provider="openai",
                        model="gpt-4o-mini",
                        latency_ms=200.0,
                        status=TelemetryStatus.SUCCESS.value,
                        reported_input_tokens=500,
                        reported_output_tokens=250,
                        reported_total_tokens=750,
                        usage_available=True,
                    )
                ],
            )
            for i in range(2)  # 2 reqs, 1500 tokens, avg 200ms, 0% error rate
        ]

        eco = EcoTrace(config=EcoTraceConfig(project="opt"), cost_calculator=calc)
        comp = eco.measure_optimization(baseline, optimized)
        self.assertTrue(comp.valid)
        self.assertTrue(comp.savings_claimed)
        self.assertEqual(comp.request_reduction, 2)
        self.assertAlmostEqual(comp.request_reduction_pct or 0.0, 50.0, places=2)
        self.assertEqual(comp.token_reduction, 4500)
        self.assertAlmostEqual(comp.token_reduction_pct or 0.0, 75.0, places=2)
        self.assertAlmostEqual(comp.latency_reduction_ms or 0.0, 300.0, places=2)
        self.assertAlmostEqual(comp.latency_reduction_pct or 0.0, 60.0, places=2)
        self.assertGreater(comp.cost_reduction_usd or 0.0, 0.0)
        self.assertAlmostEqual(comp.cost_reduction_pct or 0.0, 75.0, places=2)
        self.assertAlmostEqual(comp.error_rate_delta_pct or 0.0, -25.0, places=2)


if __name__ == "__main__":
    unittest.main()
