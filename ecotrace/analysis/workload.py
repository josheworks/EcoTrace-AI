"""Trace-aware Workload Analytics Engine (Milestone M2).

Aggregates logical requests (Traces) and provider attempts without double-counting
retries/fallbacks as independent user requests, and strictly distinguishes
unavailable metrics from zero values.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from ecotrace.analysis.latency import LatencyAnalyzer
from ecotrace.impact.cost import CostCalculator
from ecotrace.storage.models import ProviderAttempt, TelemetryStatus, Trace


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _trace_request_type(trace: Trace) -> str:
    if isinstance(trace.metadata, dict):
        rt = trace.metadata.get("request_type")
        if rt:
            return str(rt)
    return trace.name or "ai_request"


@dataclass
class AnalyticsFilter:
    """Configurable filter and grouping options for workload analytics."""

    project: Optional[str] = None
    provider: Optional[str] = None
    model: Optional[str] = None
    request_type: Optional[str] = None
    time_range: str = "all"  # '1h', '24h', '7d', '30d', 'all', 'custom'
    start_time: Optional[datetime] = None
    end_time: Optional[datetime] = None
    interval: str = "hour"  # 'minute', 'hour', 'day'
    p99_min_samples: int = 20


@dataclass
class LatencySummary:
    """Latency metrics with explicit unavailability and P99 sample-size gating."""

    sample_count: int = 0
    avg_ms: Optional[float] = None
    median_ms: Optional[float] = None
    p95_ms: Optional[float] = None
    p99_ms: Optional[float] = None
    p99_meaningful: bool = False
    p99_min_samples: int = 20
    min_ms: Optional[float] = None
    max_ms: Optional[float] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "sample_count": self.sample_count,
            "avg_ms": round(self.avg_ms, 2) if self.avg_ms is not None else None,
            "median_ms": round(self.median_ms, 2) if self.median_ms is not None else None,
            "p95_ms": round(self.p95_ms, 2) if self.p95_ms is not None else None,
            "p99_ms": round(self.p99_ms, 2) if self.p99_ms is not None else None,
            "p99_meaningful": self.p99_meaningful,
            "p99_min_samples": self.p99_min_samples,
            "min_ms": round(self.min_ms, 2) if self.min_ms is not None else None,
            "max_ms": round(self.max_ms, 2) if self.max_ms is not None else None,
        }


@dataclass
class TokenCoverageSummary:
    """Token metrics separating reported usage from unavailable usage."""

    total_input_tokens: Optional[int] = None
    total_output_tokens: Optional[int] = None
    total_tokens: Optional[int] = None
    usage_available_attempts: int = 0
    usage_unavailable_attempts: int = 0
    total_attempts: int = 0
    reported_usage_coverage_pct: Optional[float] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "total_input_tokens": self.total_input_tokens,
            "total_output_tokens": self.total_output_tokens,
            "total_tokens": self.total_tokens,
            "usage_available_attempts": self.usage_available_attempts,
            "usage_unavailable_attempts": self.usage_unavailable_attempts,
            "total_attempts": self.total_attempts,
            "reported_usage_coverage_pct": (
                round(self.reported_usage_coverage_pct, 2)
                if self.reported_usage_coverage_pct is not None
                else None
            ),
        }


@dataclass
class TraceAnalyticsReport:
    """Comprehensive trace-aware workload analytics report."""

    total_requests: int = 0
    successful_requests: int = 0
    failed_requests: int = 0
    running_requests: int = 0
    success_rate_pct: Optional[float] = None
    total_attempts: int = 0
    retry_attempts: int = 0
    fallback_attempts: int = 0
    requests_with_retries: int = 0
    retry_rate_pct: Optional[float] = None
    avg_attempts_per_request: Optional[float] = None
    request_frequency_per_hour: Optional[float] = None
    request_frequency_per_minute: Optional[float] = None
    latency: LatencySummary = field(default_factory=LatencySummary)
    tokens: TokenCoverageSummary = field(default_factory=TokenCoverageSummary)
    total_cost_usd: Optional[float] = None
    provider_distribution: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    model_distribution: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    cost_by_provider: Dict[str, Optional[float]] = field(default_factory=dict)
    cost_by_model: Dict[str, Optional[float]] = field(default_factory=dict)
    time_series: List[Dict[str, Any]] = field(default_factory=list)
    grouped_by_project: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    grouped_by_request_type: Dict[str, Dict[str, Any]] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "total_requests": self.total_requests,
            "successful_requests": self.successful_requests,
            "failed_requests": self.failed_requests,
            "running_requests": self.running_requests,
            "success_rate_pct": (
                round(self.success_rate_pct, 2)
                if self.success_rate_pct is not None
                else None
            ),
            "total_attempts": self.total_attempts,
            "retry_attempts": self.retry_attempts,
            "fallback_attempts": self.fallback_attempts,
            "requests_with_retries": self.requests_with_retries,
            "retry_rate_pct": (
                round(self.retry_rate_pct, 2)
                if self.retry_rate_pct is not None
                else None
            ),
            "avg_attempts_per_request": (
                round(self.avg_attempts_per_request, 3)
                if self.avg_attempts_per_request is not None
                else None
            ),
            "request_frequency_per_hour": (
                round(self.request_frequency_per_hour, 3)
                if self.request_frequency_per_hour is not None
                else None
            ),
            "request_frequency_per_minute": (
                round(self.request_frequency_per_minute, 3)
                if self.request_frequency_per_minute is not None
                else None
            ),
            "latency": self.latency.to_dict(),
            "tokens": self.tokens.to_dict(),
            "total_cost_usd": (
                round(self.total_cost_usd, 6)
                if self.total_cost_usd is not None
                else None
            ),
            "provider_distribution": self.provider_distribution,
            "model_distribution": self.model_distribution,
            "cost_by_provider": {
                k: (round(v, 6) if v is not None else None)
                for k, v in self.cost_by_provider.items()
            },
            "cost_by_model": {
                k: (round(v, 6) if v is not None else None)
                for k, v in self.cost_by_model.items()
            },
            "time_series": self.time_series,
            "grouped_by_project": self.grouped_by_project,
            "grouped_by_request_type": self.grouped_by_request_type,
        }


class WorkloadAnalyticsEngine:
    """Computes trace-level and attempt-level workload metrics reliably."""

    def __init__(self, cost_calculator: Optional[CostCalculator] = None) -> None:
        self._cost_calculator = cost_calculator

    def _compute_cost_for_attempt(self, attempt: ProviderAttempt) -> Optional[float]:
        if attempt.estimated_cost_usd is not None:
            return attempt.estimated_cost_usd
        if (
            self._cost_calculator is None
            or not attempt.usage_available
            or attempt.reported_input_tokens is None
            or attempt.reported_output_tokens is None
        ):
            return None
        pricing = self._cost_calculator._pricing.get(attempt.model)
        if not pricing:
            return None
        in_c = (attempt.reported_input_tokens / 1000.0) * pricing.get("input", 0.0)
        out_c = (attempt.reported_output_tokens / 1000.0) * pricing.get("output", 0.0)
        return in_c + out_c

    @staticmethod
    def _resolve_time_bounds(
        flt: AnalyticsFilter, now: Optional[datetime] = None
    ) -> tuple[Optional[datetime], Optional[datetime]]:
        ref = _ensure_utc(now or datetime.now(timezone.utc))
        if flt.start_time is not None or flt.end_time is not None:
            return (
                _ensure_utc(flt.start_time) if flt.start_time else None,
                _ensure_utc(flt.end_time) if flt.end_time else None,
            )
        deltas = {
            "1h": timedelta(hours=1),
            "24h": timedelta(hours=24),
            "7d": timedelta(days=7),
            "30d": timedelta(days=30),
        }
        delta = deltas.get(flt.time_range)
        if delta is None:
            return None, None
        return ref - delta, ref

    def filter_traces(
        self,
        traces: List[Trace],
        flt: Optional[AnalyticsFilter] = None,
        now: Optional[datetime] = None,
    ) -> List[Trace]:
        """Filter traces by project, provider, model, request_type, and time range."""
        f = flt or AnalyticsFilter()
        start_dt, end_dt = self._resolve_time_bounds(f, now=now)
        filtered: List[Trace] = []
        for t in traces:
            if f.project is not None and t.project != f.project:
                continue
            if f.request_type is not None and _trace_request_type(t) != f.request_type:
                continue
            ts = _ensure_utc(t.started_at)
            if start_dt is not None and ts < start_dt:
                continue
            if end_dt is not None and ts > end_dt:
                continue

            if f.provider is not None:
                prov_match = (t.final_provider == f.provider) or any(
                    a.provider == f.provider for a in t.all_attempts
                )
                if not prov_match:
                    continue
            if f.model is not None:
                model_match = (t.final_model == f.model) or any(
                    a.model == f.model for a in t.all_attempts
                )
                if not model_match:
                    continue
            filtered.append(t)
        return filtered

    def _compute_latency_summary(
        self, traces: List[Trace], p99_min_samples: int
    ) -> LatencySummary:
        durations = sorted(
            float(t.duration_ms)
            for t in traces
            if t.duration_ms is not None and t.duration_ms >= 0
        )
        n = len(durations)
        if n == 0:
            return LatencySummary(p99_min_samples=p99_min_samples)

        p99_meaningful = n >= p99_min_samples
        p99_val = (
            LatencyAnalyzer._percentile(durations, 99) if p99_meaningful else None
        )
        return LatencySummary(
            sample_count=n,
            avg_ms=sum(durations) / n,
            median_ms=LatencyAnalyzer._percentile(durations, 50),
            p95_ms=LatencyAnalyzer._percentile(durations, 95),
            p99_ms=p99_val,
            p99_meaningful=p99_meaningful,
            p99_min_samples=p99_min_samples,
            min_ms=durations[0],
            max_ms=durations[-1],
        )

    @staticmethod
    def _interval_format(interval: str) -> str:
        if interval == "minute":
            return "%Y-%m-%d %H:%M"
        if interval == "day":
            return "%Y-%m-%d"
        return "%Y-%m-%d %H:00"

    def analyze(
        self,
        traces: List[Trace],
        flt: Optional[AnalyticsFilter] = None,
        now: Optional[datetime] = None,
    ) -> TraceAnalyticsReport:
        """Analyze logical traces and return a complete TraceAnalyticsReport."""
        f = flt or AnalyticsFilter()
        matched = self.filter_traces(traces, f, now=now)
        if not matched:
            return TraceAnalyticsReport(
                latency=LatencySummary(p99_min_samples=f.p99_min_samples)
            )

        total_req = len(matched)
        succ_req = sum(1 for t in matched if t.status == TelemetryStatus.SUCCESS.value)
        fail_req = sum(
            1
            for t in matched
            if t.status
            in (
                TelemetryStatus.ERROR.value,
                TelemetryStatus.TIMEOUT.value,
                TelemetryStatus.CANCELLED.value,
            )
        )
        run_req = sum(1 for t in matched if t.status == TelemetryStatus.RUNNING.value)
        completed_req = succ_req + fail_req
        success_rate_pct = (succ_req / completed_req * 100.0) if completed_req > 0 else None

        all_attempts: List[ProviderAttempt] = []
        requests_with_retries = 0
        for t in matched:
            atts = t.all_attempts
            all_attempts.extend(atts)
            if len(atts) > 1 or any(a.is_retry or a.is_fallback for a in atts):
                requests_with_retries += 1

        total_attempts = len(all_attempts)
        retry_attempts = sum(1 for a in all_attempts if a.is_retry)
        fallback_attempts = sum(1 for a in all_attempts if a.is_fallback)
        retry_rate_pct = (requests_with_retries / total_req * 100.0) if total_req > 0 else None
        avg_attempts = (total_attempts / total_req) if total_req > 0 else None

        # Frequency calculation
        timestamps = [_ensure_utc(t.started_at) for t in matched]
        span_seconds = max((max(timestamps) - min(timestamps)).total_seconds(), 0.0)
        if span_seconds > 0:
            freq_per_min: Optional[float] = total_req / (span_seconds / 60.0)
            freq_per_hr: Optional[float] = total_req / (span_seconds / 3600.0)
        else:
            freq_per_min = None
            freq_per_hr = None

        # Token usage across attempts (never turn missing usage into 0)
        with_usage = [a for a in all_attempts if a.usage_available]
        in_vals = [a.reported_input_tokens for a in with_usage if a.reported_input_tokens is not None]
        out_vals = [a.reported_output_tokens for a in with_usage if a.reported_output_tokens is not None]
        tot_vals = [a.reported_total_tokens for a in with_usage if a.reported_total_tokens is not None]

        tot_in = sum(in_vals) if in_vals else None
        tot_out = sum(out_vals) if out_vals else None
        if tot_vals:
            tot_all: Optional[int] = sum(tot_vals)
        elif tot_in is not None or tot_out is not None:
            tot_all = (tot_in or 0) + (tot_out or 0)
        else:
            tot_all = None

        coverage_pct = (
            (len(with_usage) / total_attempts * 100.0) if total_attempts > 0 else None
        )

        token_summary = TokenCoverageSummary(
            total_input_tokens=tot_in,
            total_output_tokens=tot_out,
            total_tokens=tot_all,
            usage_available_attempts=len(with_usage),
            usage_unavailable_attempts=total_attempts - len(with_usage),
            total_attempts=total_attempts,
            reported_usage_coverage_pct=coverage_pct,
        )

        # Provider & Model distributions (logical requests vs attempts)
        prov_logical: Dict[str, int] = defaultdict(int)
        model_logical: Dict[str, int] = defaultdict(int)
        for t in matched:
            if t.final_provider:
                prov_logical[t.final_provider] += 1
            if t.final_model:
                model_logical[t.final_model] += 1

        prov_stats: Dict[str, Dict[str, Any]] = {}
        model_stats: Dict[str, Dict[str, Any]] = {}
        prov_costs_raw: Dict[str, Optional[float]] = {}
        model_costs_raw: Dict[str, Optional[float]] = {}

        def _accumulate_bucket(
            buckets: Dict[str, Dict[str, Any]],
            cost_map: Dict[str, Optional[float]],
            key: str,
            att: ProviderAttempt,
            logical_count: int,
            *,
            extra_provider: Optional[str] = None,
        ) -> None:
            if key not in buckets:
                buckets[key] = {
                    "logical_requests": logical_count,
                    "attempts": 0,
                    "successful_attempts": 0,
                    "failed_attempts": 0,
                    "latencies": [],
                    "reported_input_tokens": None,
                    "reported_output_tokens": None,
                    "reported_total_tokens": None,
                    "usage_available_attempts": 0,
                }
                if extra_provider is not None:
                    buckets[key]["providers"] = set()
                cost_map[key] = 0.0
            b = buckets[key]
            b["attempts"] += 1
            if extra_provider is not None:
                b["providers"].add(att.provider)
            if att.succeeded:
                b["successful_attempts"] += 1
            elif att.failed:
                b["failed_attempts"] += 1
            if att.latency_ms is not None and att.latency_ms >= 0:
                b["latencies"].append(float(att.latency_ms))
            if att.usage_available:
                b["usage_available_attempts"] += 1
                if att.reported_input_tokens is not None:
                    b["reported_input_tokens"] = (b["reported_input_tokens"] or 0) + att.reported_input_tokens
                if att.reported_output_tokens is not None:
                    b["reported_output_tokens"] = (b["reported_output_tokens"] or 0) + att.reported_output_tokens
                if att.reported_total_tokens is not None:
                    b["reported_total_tokens"] = (b["reported_total_tokens"] or 0) + att.reported_total_tokens

            c = self._compute_cost_for_attempt(att)
            if c is None:
                cost_map[key] = None
            elif cost_map[key] is not None:
                cost_map[key] += c

        for att in all_attempts:
            _accumulate_bucket(
                prov_stats,
                prov_costs_raw,
                att.provider,
                att,
                prov_logical.get(att.provider, 0),
            )
            _accumulate_bucket(
                model_stats,
                model_costs_raw,
                att.model,
                att,
                model_logical.get(att.model, 0),
                extra_provider=att.provider,
            )

        def _finalize_bucket(key: str, b: Dict[str, Any], cost_map: Dict[str, Optional[float]]) -> None:
            lats = sorted(b.pop("latencies"))
            n_lat = len(lats)
            b["latency_sample_count"] = n_lat
            b["avg_latency_ms"] = round(sum(lats) / n_lat, 2) if n_lat else None
            b["p50_latency_ms"] = (
                round(LatencyAnalyzer._percentile(lats, 50), 2) if n_lat >= 1 else None
            )
            b["p95_latency_ms"] = (
                round(LatencyAnalyzer._percentile(lats, 95), 2) if n_lat >= 5 else None
            )
            b["p99_meaningful"] = n_lat >= f.p99_min_samples
            b["p99_latency_ms"] = (
                round(LatencyAnalyzer._percentile(lats, 99), 2)
                if b["p99_meaningful"]
                else None
            )
            b["failure_rate_pct"] = (
                round(b["failed_attempts"] / b["attempts"] * 100.0, 2)
                if b["attempts"] > 0
                else None
            )
            if "providers" in b:
                b["providers"] = sorted(b["providers"])
            c = cost_map.get(key)
            b["cost_usd"] = round(c, 6) if c is not None else None

        for key, b in prov_stats.items():
            _finalize_bucket(key, b, prov_costs_raw)

        for key, b in model_stats.items():
            _finalize_bucket(key, b, model_costs_raw)

        if all_attempts and all(
            self._compute_cost_for_attempt(a) is not None for a in all_attempts
        ):
            total_cost_usd: Optional[float] = sum(
                self._compute_cost_for_attempt(a) or 0.0 for a in all_attempts
            )
        else:
            total_cost_usd = None

        # Time series aggregation by interval
        fmt = self._interval_format(f.interval)
        ts_buckets: Dict[str, List[Trace]] = defaultdict(list)
        for t in matched:
            key = _ensure_utc(t.started_at).strftime(fmt)
            ts_buckets[key].append(t)

        time_series: List[Dict[str, Any]] = []
        for bucket_key in sorted(ts_buckets.keys()):
            b_traces = ts_buckets[bucket_key]
            b_atts = [a for t in b_traces for a in t.all_attempts]
            b_lats = [t.duration_ms for t in b_traces if t.duration_ms is not None]
            b_with_usage = [a for a in b_atts if a.usage_available and a.reported_total_tokens is not None]
            time_series.append(
                {
                    "bucket": bucket_key,
                    "requests": len(b_traces),
                    "successful_requests": sum(
                        1 for t in b_traces if t.status == TelemetryStatus.SUCCESS.value
                    ),
                    "failed_requests": sum(
                        1
                        for t in b_traces
                        if t.status
                        in (
                            TelemetryStatus.ERROR.value,
                            TelemetryStatus.TIMEOUT.value,
                            TelemetryStatus.CANCELLED.value,
                        )
                    ),
                    "attempts": len(b_atts),
                    "avg_latency_ms": (
                        round(sum(b_lats) / len(b_lats), 2) if b_lats else None
                    ),
                    "total_tokens": (
                        sum(a.reported_total_tokens or 0 for a in b_with_usage)
                        if b_with_usage
                        else None
                    ),
                }
            )

        # Group by project and request_type
        proj_groups: Dict[str, List[Trace]] = defaultdict(list)
        type_groups: Dict[str, List[Trace]] = defaultdict(list)
        for t in matched:
            proj_groups[t.project or "default"].append(t)
            type_groups[_trace_request_type(t)].append(t)

        def _mini_group_summary(group_traces: List[Trace]) -> Dict[str, Any]:
            atts = [a for t in group_traces for a in t.all_attempts]
            lats = [t.duration_ms for t in group_traces if t.duration_ms is not None]
            with_u = [a for a in atts if a.usage_available and a.reported_total_tokens is not None]
            return {
                "requests": len(group_traces),
                "successful_requests": sum(
                    1 for t in group_traces if t.status == TelemetryStatus.SUCCESS.value
                ),
                "failed_requests": sum(
                    1
                    for t in group_traces
                    if t.status
                    in (
                        TelemetryStatus.ERROR.value,
                        TelemetryStatus.TIMEOUT.value,
                        TelemetryStatus.CANCELLED.value,
                    )
                ),
                "attempts": len(atts),
                "avg_latency_ms": round(sum(lats) / len(lats), 2) if lats else None,
                "total_tokens": (
                    sum(a.reported_total_tokens or 0 for a in with_u) if with_u else None
                ),
            }

        return TraceAnalyticsReport(
            total_requests=total_req,
            successful_requests=succ_req,
            failed_requests=fail_req,
            running_requests=run_req,
            success_rate_pct=success_rate_pct,
            total_attempts=total_attempts,
            retry_attempts=retry_attempts,
            fallback_attempts=fallback_attempts,
            requests_with_retries=requests_with_retries,
            retry_rate_pct=retry_rate_pct,
            avg_attempts_per_request=avg_attempts,
            request_frequency_per_hour=freq_per_hr,
            request_frequency_per_minute=freq_per_min,
            latency=self._compute_latency_summary(matched, f.p99_min_samples),
            tokens=token_summary,
            total_cost_usd=total_cost_usd,
            provider_distribution=prov_stats,
            model_distribution=model_stats,
            cost_by_provider=prov_costs_raw,
            cost_by_model=model_costs_raw,
            time_series=time_series,
            grouped_by_project={
                k: _mini_group_summary(v) for k, v in proj_groups.items()
            },
            grouped_by_request_type={
                k: _mini_group_summary(v) for k, v in type_groups.items()
            },
        )
