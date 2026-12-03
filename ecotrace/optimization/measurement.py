"""Baseline vs. optimized workload measurement engine (Milestone M4)."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from ecotrace.analysis.workload import TraceAnalyticsReport, WorkloadAnalyticsEngine
from ecotrace.impact.cost import CostCalculator
from ecotrace.storage.models import Trace


@dataclass
class OptimizationComparison:
    """Measured before/after delta between baseline and optimized trace sets.

    Never claims savings unless both baseline and optimized workloads contain
    valid measured traces.
    """

    valid: bool
    savings_claimed: bool
    reason: Optional[str] = None
    baseline_requests: int = 0
    optimized_requests: int = 0
    request_reduction: Optional[int] = None
    request_reduction_pct: Optional[float] = None
    token_reduction: Optional[int] = None
    token_reduction_pct: Optional[float] = None
    latency_reduction_ms: Optional[float] = None
    latency_reduction_pct: Optional[float] = None
    cost_reduction_usd: Optional[float] = None
    cost_reduction_pct: Optional[float] = None
    baseline_error_rate_pct: Optional[float] = None
    optimized_error_rate_pct: Optional[float] = None
    error_rate_delta_pct: Optional[float] = None
    baseline_summary: Dict[str, Any] = field(default_factory=dict)
    optimized_summary: Dict[str, Any] = field(default_factory=dict)
    measurement_label: str = "Experiment result"
    measured_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "valid": self.valid,
            "savings_claimed": self.savings_claimed,
            "measurement_label": (
                "Measured improvement"
                if self.valid and self.savings_claimed
                else "Experiment result (no verified reduction)"
            ),
            "reason": self.reason,
            "baseline_requests": self.baseline_requests,
            "optimized_requests": self.optimized_requests,
            "request_reduction": self.request_reduction,
            "request_reduction_pct": (
                round(self.request_reduction_pct, 2)
                if self.request_reduction_pct is not None
                else None
            ),
            "token_reduction": self.token_reduction,
            "token_reduction_pct": (
                round(self.token_reduction_pct, 2)
                if self.token_reduction_pct is not None
                else None
            ),
            "latency_reduction_ms": (
                round(self.latency_reduction_ms, 2)
                if self.latency_reduction_ms is not None
                else None
            ),
            "latency_reduction_pct": (
                round(self.latency_reduction_pct, 2)
                if self.latency_reduction_pct is not None
                else None
            ),
            "cost_reduction_usd": (
                round(self.cost_reduction_usd, 6)
                if self.cost_reduction_usd is not None
                else None
            ),
            "cost_reduction_pct": (
                round(self.cost_reduction_pct, 2)
                if self.cost_reduction_pct is not None
                else None
            ),
            "baseline_error_rate_pct": (
                round(self.baseline_error_rate_pct, 2)
                if self.baseline_error_rate_pct is not None
                else None
            ),
            "optimized_error_rate_pct": (
                round(self.optimized_error_rate_pct, 2)
                if self.optimized_error_rate_pct is not None
                else None
            ),
            "error_rate_delta_pct": (
                round(self.error_rate_delta_pct, 2)
                if self.error_rate_delta_pct is not None
                else None
            ),
            "baseline_summary": self.baseline_summary,
            "optimized_summary": self.optimized_summary,
            "measured_at": self.measured_at.isoformat(),
        }


class OptimizationMeasurer:
    """Computes verified before/after workload improvements from real traces."""

    def __init__(self, cost_calculator: Optional[CostCalculator] = None) -> None:
        self._engine = WorkloadAnalyticsEngine(cost_calculator=cost_calculator)

    @staticmethod
    def _error_rate(rep: TraceAnalyticsReport) -> Optional[float]:
        completed = rep.successful_requests + rep.failed_requests
        if completed == 0:
            return None
        return (rep.failed_requests / completed) * 100.0

    def compare(
        self,
        baseline_traces: List[Trace],
        optimized_traces: List[Trace],
    ) -> OptimizationComparison:
        if not baseline_traces or not optimized_traces:
            return OptimizationComparison(
                valid=False,
                savings_claimed=False,
                reason="Both baseline_traces and optimized_traces must be non-empty to measure optimization impact.",
                baseline_requests=len(baseline_traces),
                optimized_requests=len(optimized_traces),
            )

        base_rep = self._engine.analyze(baseline_traces)
        opt_rep = self._engine.analyze(optimized_traces)

        req_red = base_rep.total_requests - opt_rep.total_requests
        req_red_pct = (req_red / base_rep.total_requests) * 100.0

        # Token reduction only when reported usage exists in both sets
        base_tok = base_rep.tokens.total_tokens
        opt_tok = opt_rep.tokens.total_tokens
        if base_tok is not None and opt_tok is not None:
            tok_red: Optional[int] = base_tok - opt_tok
            tok_red_pct: Optional[float] = (tok_red / base_tok * 100.0) if base_tok > 0 else 0.0
        else:
            tok_red = None
            tok_red_pct = None

        # Latency reduction only when both sets have measured latency
        base_lat = base_rep.latency.avg_ms
        opt_lat = opt_rep.latency.avg_ms
        if base_lat is not None and opt_lat is not None:
            lat_red: Optional[float] = base_lat - opt_lat
            lat_red_pct: Optional[float] = (lat_red / base_lat * 100.0) if base_lat > 0 else 0.0
        else:
            lat_red = None
            lat_red_pct = None

        # Cost reduction only when pricing & usage are complete in both sets
        base_cost = base_rep.total_cost_usd
        opt_cost = opt_rep.total_cost_usd
        if base_cost is not None and opt_cost is not None:
            cost_red: Optional[float] = base_cost - opt_cost
            cost_red_pct: Optional[float] = (cost_red / base_cost * 100.0) if base_cost > 0 else 0.0
        else:
            cost_red = None
            cost_red_pct = None

        base_err = self._error_rate(base_rep)
        opt_err = self._error_rate(opt_rep)
        err_delta = (opt_err - base_err) if (base_err is not None and opt_err is not None) else None

        savings_claimed = any(
            v is not None and v > 0 for v in (req_red, tok_red, lat_red, cost_red)
        )

        return OptimizationComparison(
            valid=True,
            savings_claimed=savings_claimed,
            baseline_requests=base_rep.total_requests,
            optimized_requests=opt_rep.total_requests,
            request_reduction=req_red,
            request_reduction_pct=req_red_pct,
            token_reduction=tok_red,
            token_reduction_pct=tok_red_pct,
            latency_reduction_ms=lat_red,
            latency_reduction_pct=lat_red_pct,
            cost_reduction_usd=cost_red,
            cost_reduction_pct=cost_red_pct,
            baseline_error_rate_pct=base_err,
            optimized_error_rate_pct=opt_err,
            error_rate_delta_pct=err_delta,
            baseline_summary=base_rep.to_dict(),
            optimized_summary=opt_rep.to_dict(),
        )
