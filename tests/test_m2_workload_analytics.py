"""Comprehensive M2 tests for Trace-Aware Workload Analytics Engine."""

from __future__ import annotations

import unittest
from datetime import datetime, timedelta, timezone

from ecotrace import (
    AnalyticsFilter,
    EcoTrace,
    EcoTraceConfig,
    ProviderAttempt,
    Span,
    TelemetryStatus,
    Trace,
    UsageSource,
    WorkloadAnalyticsEngine,
)
from ecotrace.impact.cost import CostCalculator


def _make_trace(
    *,
    trace_id: str,
    name: str = "chat",
    project: str = "proj-a",
    started_at: datetime,
    duration_ms: float,
    status: str = TelemetryStatus.SUCCESS.value,
    attempts: list[ProviderAttempt],
    request_type: str | None = None,
) -> Trace:
    span = Span(
        name="llm",
        trace_id=trace_id,
        started_at=started_at,
        ended_at=started_at + timedelta(milliseconds=duration_ms),
        duration_ms=duration_ms,
        status=status,
        attempts=attempts,
    )
    meta = {"request_type": request_type} if request_type else {}
    return Trace(
        trace_id=trace_id,
        name=name,
        project=project,
        started_at=started_at,
        ended_at=started_at + timedelta(milliseconds=duration_ms),
        duration_ms=duration_ms,
        status=status,
        metadata=meta,
        spans=[span],
    )


class TestM2WorkloadAnalytics(unittest.TestCase):
    """Validates synthetic workload analytics accuracy, no double counting, and unavailable vs zero."""

    def test_empty_workload_returns_unavailable_none_metrics(self) -> None:
        engine = WorkloadAnalyticsEngine()
        report = engine.analyze([])
        self.assertEqual(report.total_requests, 0)
        self.assertIsNone(report.success_rate_pct)
        self.assertIsNone(report.latency.avg_ms)
        self.assertIsNone(report.latency.p99_ms)
        self.assertFalse(report.latency.p99_meaningful)
        self.assertIsNone(report.tokens.total_tokens)
        self.assertIsNone(report.tokens.reported_usage_coverage_pct)
        self.assertIsNone(report.total_cost_usd)

    def test_synthetic_workload_no_double_counting_and_exact_metrics(self) -> None:
        t0 = datetime(2026, 12, 1, 10, 0, 0, tzinfo=timezone.utc)
        # Logical request 1: 3 fallback attempts (Groq fail -> OpenRouter timeout -> Gemini success)
        trace1 = _make_trace(
            trace_id="t1",
            project="alpha",
            request_type="qa",
            started_at=t0,
            duration_ms=500.0,
            status=TelemetryStatus.SUCCESS.value,
            attempts=[
                ProviderAttempt(
                    provider="groq",
                    model="llama-3.3-70b",
                    attempt_number=1,
                    started_at=t0,
                    latency_ms=40.0,
                    status=TelemetryStatus.ERROR.value,
                    usage_available=False,
                ),
                ProviderAttempt(
                    provider="openrouter",
                    model="openrouter/auto",
                    attempt_number=2,
                    started_at=t0 + timedelta(milliseconds=40),
                    latency_ms=250.0,
                    status=TelemetryStatus.TIMEOUT.value,
                    is_fallback=True,
                    usage_available=False,
                ),
                ProviderAttempt(
                    provider="gemini",
                    model="gemini-1.5-flash",
                    attempt_number=3,
                    started_at=t0 + timedelta(milliseconds=290),
                    latency_ms=210.0,
                    status=TelemetryStatus.SUCCESS.value,
                    is_fallback=True,
                    reported_input_tokens=100,
                    reported_output_tokens=50,
                    reported_total_tokens=150,
                    usage_available=True,
                    usage_source=UsageSource.PROVIDER_REPORTED.value,
                ),
            ],
        )

        # Logical request 2: 1 successful attempt on openai
        trace2 = _make_trace(
            trace_id="t2",
            project="alpha",
            request_type="qa",
            started_at=t0 + timedelta(minutes=30),
            duration_ms=100.0,
            status=TelemetryStatus.SUCCESS.value,
            attempts=[
                ProviderAttempt(
                    provider="openai",
                    model="gpt-4o-mini",
                    attempt_number=1,
                    started_at=t0 + timedelta(minutes=30),
                    latency_ms=100.0,
                    status=TelemetryStatus.SUCCESS.value,
                    reported_input_tokens=200,
                    reported_output_tokens=100,
                    reported_total_tokens=300,
                    usage_available=True,
                    usage_source=UsageSource.PROVIDER_REPORTED.value,
                )
            ],
        )

        # Logical request 3: 2 attempts, both failed (retry on groq)
        trace3 = _make_trace(
            trace_id="t3",
            project="beta",
            request_type="summarize",
            started_at=t0 + timedelta(minutes=60),
            duration_ms=300.0,
            status=TelemetryStatus.ERROR.value,
            attempts=[
                ProviderAttempt(
                    provider="groq",
                    model="llama-3.3-70b",
                    attempt_number=1,
                    started_at=t0 + timedelta(minutes=60),
                    latency_ms=150.0,
                    status=TelemetryStatus.ERROR.value,
                    usage_available=False,
                ),
                ProviderAttempt(
                    provider="groq",
                    model="llama-3.3-70b",
                    attempt_number=2,
                    started_at=t0 + timedelta(minutes=60, milliseconds=150),
                    latency_ms=150.0,
                    status=TelemetryStatus.ERROR.value,
                    is_retry=True,
                    usage_available=False,
                ),
            ],
        )

        calc = CostCalculator(
            pricing={
                "gpt-4o-mini": {"input": 0.00015, "output": 0.0006},
                "gemini-1.5-flash": {"input": 0.000075, "output": 0.0003},
            }
        )
        engine = WorkloadAnalyticsEngine(cost_calculator=calc)
        report = engine.analyze([trace1, trace2, trace3], AnalyticsFilter(interval="hour"))

        # Must count 3 logical requests (NOT 6 attempts!)
        self.assertEqual(report.total_requests, 3)
        self.assertEqual(report.successful_requests, 2)
        self.assertEqual(report.failed_requests, 1)
        self.assertAlmostEqual(report.success_rate_pct or 0.0, 66.6667, places=2)
        self.assertEqual(report.total_attempts, 6)
        self.assertEqual(report.retry_attempts, 1)
        self.assertEqual(report.fallback_attempts, 2)
        self.assertEqual(report.requests_with_retries, 2)
        self.assertAlmostEqual(report.avg_attempts_per_request or 0.0, 2.0, places=3)

        # Latency: durations [100, 300, 500] -> avg=300, median=300, p99 not meaningful (<20 samples)
        self.assertAlmostEqual(report.latency.avg_ms or 0.0, 300.0, places=2)
        self.assertAlmostEqual(report.latency.median_ms or 0.0, 300.0, places=2)
        self.assertFalse(report.latency.p99_meaningful)
        self.assertIsNone(report.latency.p99_ms)

        # Tokens: 2 attempts have usage (150 + 300 = 450), 4 attempts unavailable -> 33.33% coverage
        self.assertEqual(report.tokens.total_input_tokens, 300)
        self.assertEqual(report.tokens.total_output_tokens, 150)
        self.assertEqual(report.tokens.total_tokens, 450)
        self.assertEqual(report.tokens.usage_available_attempts, 2)
        self.assertEqual(report.tokens.usage_unavailable_attempts, 4)
        self.assertAlmostEqual(report.tokens.reported_usage_coverage_pct or 0.0, 33.33, places=2)

        # Cost: openai and gemini are fully priced/usage-available; groq/openrouter missing usage -> None
        self.assertIsNotNone(report.cost_by_provider["openai"])
        self.assertAlmostEqual(report.cost_by_provider["openai"] or 0.0, 0.00009, places=6)
        self.assertAlmostEqual(report.cost_by_provider["gemini"] or 0.0, 0.0000225, places=6)
        self.assertIsNone(report.cost_by_provider["groq"])
        self.assertIsNone(report.total_cost_usd)

        # Groupings
        self.assertEqual(report.grouped_by_project["alpha"]["requests"], 2)
        self.assertEqual(report.grouped_by_project["beta"]["requests"], 1)
        self.assertEqual(report.grouped_by_request_type["qa"]["requests"], 2)
        self.assertEqual(report.grouped_by_request_type["summarize"]["requests"], 1)
        self.assertEqual(len(report.time_series), 2)

        # Request frequency across 1 hour span -> 3.0 req/hr
        self.assertAlmostEqual(report.request_frequency_per_hour or 0.0, 3.0, places=2)

    def test_p99_becomes_meaningful_above_threshold_and_time_range_filtering(self) -> None:
        now = datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)
        traces = [
            _make_trace(
                trace_id=f"tr-{i}",
                started_at=now - timedelta(minutes=i * 5),
                duration_ms=float((i + 1) * 10),
                attempts=[
                    ProviderAttempt(
                        provider="openai",
                        model="gpt-4o-mini",
                        started_at=now - timedelta(minutes=i * 5),
                        latency_ms=float((i + 1) * 10),
                        status=TelemetryStatus.SUCCESS.value,
                        reported_input_tokens=0,
                        reported_output_tokens=0,
                        reported_total_tokens=0,
                        usage_available=True,
                    )
                ],
            )
            for i in range(25)
        ]

        engine = WorkloadAnalyticsEngine()
        full = engine.analyze(traces, AnalyticsFilter(p99_min_samples=20), now=now)
        self.assertTrue(full.latency.p99_meaningful)
        self.assertIsNotNone(full.latency.p99_ms)
        # Reported 0 tokens must stay 0 (not None) because usage_available=True
        self.assertEqual(full.tokens.total_tokens, 0)

        last_hour = engine.analyze(traces, AnalyticsFilter(time_range="1h"), now=now)
        self.assertEqual(last_hour.total_requests, 13)  # i=0..12 => 0..60 min

    def test_client_analyze_traces_integration(self) -> None:
        eco = EcoTrace(config=EcoTraceConfig(project="m2-client"))
        with eco.start_trace(name="chat", metadata={"request_type": "support"}) as t:
            with t.start_span(name="llm") as span:
                span.record_attempt(
                    provider="groq",
                    model="llama-3.3-70b",
                    status="error",
                    latency_ms=30.0,
                    error="503",
                )
                span.record_attempt(
                    provider="openai",
                    model="gpt-4o-mini",
                    status="success",
                    latency_ms=120.0,
                    input_tokens=40,
                    output_tokens=20,
                )

        report = eco.analyze_traces(project="m2-client")
        self.assertEqual(report.total_requests, 1)
        self.assertEqual(report.total_attempts, 2)
        self.assertEqual(report.tokens.total_tokens, 60)


if __name__ == "__main__":
    unittest.main()
