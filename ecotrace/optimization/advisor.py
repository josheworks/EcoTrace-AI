"""Structured, developer-controlled optimization recommendation engine (Milestone M4)."""

from __future__ import annotations

import uuid
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional

from ecotrace.analysis.workload import TraceAnalyticsReport, WorkloadAnalyticsEngine
from ecotrace.detection.engine import InefficiencyDetectionEngine
from ecotrace.detection.models import DetectionReport
from ecotrace.impact.cost import CostCalculator
from ecotrace.storage.models import Trace


class OptimizationCategory(str, Enum):
    DUPLICATE_CACHING = "duplicate_request_caching"
    CONTEXT_REDUCTION = "context_reduction"
    MODEL_SELECTION = "model_selection"
    PROVIDER_SELECTION = "provider_selection"
    PROMPT_EFFICIENCY = "prompt_efficiency"
    REQUEST_BATCHING = "request_batching"
    RETRY_POLICY = "retry_policy"


@dataclass
class StructuredRecommendation:
    """Explainable, optional optimization recommendation for developers."""

    category: str
    title: str
    finding: str
    explanation: str
    evidence: Dict[str, Any]
    expected_benefit: Dict[str, Any]
    confidence: float
    confidence_label: str
    implementation_suggestion: str
    risk: str
    verification_method: str
    priority: str = "medium"
    project: Optional[str] = None
    affected_request_count: int = 0
    status: str = "proposed"  # 'proposed', 'accepted', 'dismissed', 'verified'
    recommendation_label: str = "Recommended optimization"
    benefit_type: str = "Estimated opportunity"
    recommendation_id: str = field(default_factory=lambda: uuid.uuid4().hex[:16])
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "recommendation_id": self.recommendation_id,
            "category": self.category,
            "title": self.title,
            "finding": self.finding,
            "explanation": self.explanation,
            "evidence": self.evidence,
            "expected_benefit": self.expected_benefit,
            "affected_request_count": self.affected_request_count,
            "recommendation_label": self.recommendation_label,
            "benefit_type": self.benefit_type,
            "confidence": round(self.confidence, 3),
            "confidence_label": self.confidence_label,
            "implementation_suggestion": self.implementation_suggestion,
            "risk": self.risk,
            "verification_method": self.verification_method,
            "priority": self.priority,
            "project": self.project,
            "status": self.status,
            "created_at": self.created_at.isoformat(),
        }


class OptimizationAdvisor:
    """Produces explainable optimization recommendations without altering app behavior."""

    def __init__(self, cost_calculator: Optional[CostCalculator] = None) -> None:
        self._cost_calculator = cost_calculator

    def recommend(
        self,
        traces: List[Trace],
        *,
        analytics: Optional[TraceAnalyticsReport] = None,
        detection: Optional[DetectionReport] = None,
        project: Optional[str] = None,
    ) -> List[StructuredRecommendation]:
        scoped = (
            [t for t in traces if t.project == project]
            if project is not None
            else list(traces)
        )
        if not scoped:
            return []

        analytics_rep = analytics or WorkloadAnalyticsEngine(
            cost_calculator=self._cost_calculator
        ).analyze(scoped)
        detection_rep = detection or InefficiencyDetectionEngine(
            cost_calculator=self._cost_calculator
        ).detect(scoped)

        recs: List[StructuredRecommendation] = []

        trace_by_id = {t.trace_id: t for t in scoped}

        # 1. Duplicate request caching
        for f in detection_rep.by_category("duplicate"):
            dup_cost_savings: Optional[float] = None
            if self._cost_calculator is not None and len(f.affected_trace_ids) > 1:
                repeat_traces = [
                    trace_by_id[tid]
                    for tid in f.affected_trace_ids[1:]
                    if tid in trace_by_id
                ]
                if repeat_traces:
                    costs: List[Optional[float]] = []
                    for rt in repeat_traces:
                        att = rt.final_attempt
                        if (
                            att is None
                            or not att.usage_available
                            or att.reported_input_tokens is None
                            or att.reported_output_tokens is None
                        ):
                            costs.append(None)
                        else:
                            pricing = self._cost_calculator._pricing.get(att.model)
                            if not pricing:
                                costs.append(None)
                            else:
                                costs.append(
                                    (att.reported_input_tokens / 1000.0) * pricing.get("input", 0.0)
                                    + (att.reported_output_tokens / 1000.0) * pricing.get("output", 0.0)
                                )
                    if costs and all(c is not None for c in costs):
                        dup_cost_savings = round(sum(c for c in costs if c is not None), 6)

            recs.append(
                StructuredRecommendation(
                    category=OptimizationCategory.DUPLICATE_CACHING.value,
                    title="Enable response caching for exact duplicate requests",
                    finding=f.title,
                    explanation=f.description,
                    evidence=f.evidence,
                    expected_benefit={
                        "duplicate_requests_avoidable": f.evidence.get("duplicate_count"),
                        "repeated_tokens_avoidable": f.evidence.get("repeated_reported_tokens"),
                        "estimated_cost_savings_usd": dup_cost_savings,
                    },
                    confidence=f.confidence,
                    confidence_label=f.confidence_label,
                    implementation_suggestion=(
                        "Add an explicit application-layer cache (e.g. LRU or Redis) keyed by "
                        "normalized request hash with a domain-appropriate TTL."
                    ),
                    risk="Low for deterministic/idempotent queries; avoid caching non-idempotent or time-sensitive prompts.",
                    verification_method=(
                        "Measure baseline vs. optimized workload with OptimizationMeasurer and verify "
                        "duplicate request reduction without accuracy regression."
                    ),
                    priority="high" if f.severity == "high" else "medium",
                    project=f.project,
                    affected_request_count=len(f.affected_trace_ids),
                )
            )

        # 2. Context reduction
        for f in detection_rep.by_category("context"):
            recs.append(
                StructuredRecommendation(
                    category=OptimizationCategory.CONTEXT_REDUCTION.value,
                    title="Review and trim large or repeated prompt context",
                    finding=f.title,
                    explanation=f.description,
                    evidence=f.evidence,
                    expected_benefit={
                        "target": "Lower input token volume and prefill latency",
                    },
                    confidence=f.confidence,
                    confidence_label=f.confidence_label,
                    implementation_suggestion=(
                        "Audit retrieved RAG chunks, truncate stale conversation turns, or leverage "
                        "provider prompt caching for static system instructions."
                    ),
                    risk="Medium: excessive trimming may remove critical grounding context and reduce answer quality.",
                    verification_method=(
                        "Run an offline eval set before/after context trimming and compare input token "
                        "reduction alongside task accuracy."
                    ),
                    priority="medium",
                    project=f.project,
                    affected_request_count=len(f.affected_trace_ids),
                )
            )

        # 3. Prompt efficiency (semantic similarity)
        for f in detection_rep.by_category("semantic_similarity"):
            recs.append(
                StructuredRecommendation(
                    category=OptimizationCategory.PROMPT_EFFICIENCY.value,
                    title="Standardize or cache semantically similar prompts",
                    finding=f.title,
                    explanation=f.description,
                    evidence=f.evidence,
                    expected_benefit={
                        "similar_pairs": f.evidence.get("similar_pair_count"),
                    },
                    confidence=f.confidence,
                    confidence_label=f.confidence_label,
                    implementation_suggestion=(
                        "Normalize prompt phrasing into canonical templates so downstream caching "
                        "achieves higher exact hit rates."
                    ),
                    risk="Low-to-medium: subtle wording differences may carry distinct user intent.",
                    verification_method=(
                        "Compare exact cache hit rate and response equivalence before and after template normalization."
                    ),
                    priority="low",
                    project=f.project,
                    affected_request_count=len(f.affected_trace_ids),
                )
            )

        # 4. Model selection (cost findings)
        for f in detection_rep.by_category("cost"):
            recs.append(
                StructuredRecommendation(
                    category=OptimizationCategory.MODEL_SELECTION.value,
                    title="Evaluate model right-sizing or caching for high-cost traffic",
                    finding=f.title,
                    explanation=f.description,
                    evidence=f.evidence,
                    expected_benefit={
                        "repeated_cost_usd": f.evidence.get("repeated_cost_usd"),
                        "model_cost_usd": f.evidence.get("model_cost_usd"),
                    },
                    confidence=f.confidence,
                    confidence_label=f.confidence_label,
                    implementation_suggestion=(
                        "Benchmark lightweight models for simple/short-output subtasks and keep flagship "
                        "models for complex reasoning steps."
                    ),
                    risk="Medium: smaller models can degrade quality on complex reasoning tasks.",
                    verification_method=(
                        "A/B evaluate candidate models on representative traces and verify cost reduction "
                        "and output quality via OptimizationMeasurer."
                    ),
                    priority="high" if f.severity == "high" else "medium",
                    project=f.project,
                    affected_request_count=len(f.affected_trace_ids),
                )
            )

        # 5. Provider selection (multi-provider performance comparison)
        prov_dist = analytics_rep.provider_distribution
        comparable = [
            (p, stats)
            for p, stats in prov_dist.items()
            if stats.get("attempts", 0) >= 3 and stats.get("avg_latency_ms") is not None
        ]
        if len(comparable) >= 2:
            fastest_p, fastest_s = min(comparable, key=lambda x: x[1]["avg_latency_ms"])
            slowest_p, slowest_s = max(comparable, key=lambda x: x[1]["avg_latency_ms"])
            if (
                fastest_p != slowest_p
                and slowest_s["avg_latency_ms"] >= fastest_s["avg_latency_ms"] * 1.8
            ):
                recs.append(
                    StructuredRecommendation(
                        category=OptimizationCategory.PROVIDER_SELECTION.value,
                        title=f"Consider routing latency-sensitive traffic toward '{fastest_p}'",
                        finding=(
                            f"'{fastest_p}' averaged {fastest_s['avg_latency_ms']:.1f}ms vs "
                            f"'{slowest_p}' at {slowest_s['avg_latency_ms']:.1f}ms"
                        ),
                        explanation=(
                            f"Across >= 3 observed attempts each, '{fastest_p}' demonstrated "
                            f"significantly lower average latency than '{slowest_p}'."
                        ),
                        evidence={
                            "fastest_provider": fastest_p,
                            "fastest_avg_latency_ms": fastest_s["avg_latency_ms"],
                            "fastest_failure_rate_pct": fastest_s.get("failure_rate_pct"),
                            "slowest_provider": slowest_p,
                            "slowest_avg_latency_ms": slowest_s["avg_latency_ms"],
                            "slowest_failure_rate_pct": slowest_s.get("failure_rate_pct"),
                        },
                        expected_benefit={
                            "potential_latency_reduction_ms": round(
                                slowest_s["avg_latency_ms"] - fastest_s["avg_latency_ms"], 2
                            ),
                        },
                        confidence=0.75,
                        confidence_label="medium",
                        implementation_suggestion=(
                            f"Evaluate '{fastest_p}' as primary provider for latency-sensitive endpoints "
                            "while keeping fallback resilience."
                        ),
                        risk="Medium: providers differ in model availability, rate limits, and output characteristics.",
                        verification_method=(
                            "Run controlled shadow or canary traffic and compare P50/P95 latency and error rates."
                        ),
                        priority="medium",
                        project=project,
                        affected_request_count=int(fastest_s.get("attempts", 0)) + int(slowest_s.get("attempts", 0)),
                    )
                )

        # 6. Retry policy improvement
        for f in detection_rep.by_category("latency"):
            if "overhead" in f.title.lower() or "retry" in f.title.lower():
                recs.append(
                    StructuredRecommendation(
                        category=OptimizationCategory.RETRY_POLICY.value,
                        title="Tune retry timeouts and non-retryable error short-circuiting",
                        finding=f.title,
                        explanation=f.description,
                        evidence=f.evidence,
                        expected_benefit={
                            "wasted_latency_ms": f.evidence.get("wasted_latency_ms"),
                            "overhead_pct": f.evidence.get("overhead_pct"),
                        },
                        confidence=f.confidence,
                        confidence_label=f.confidence_label,
                        implementation_suggestion=(
                            "Use ProviderErrorInfo.retryable to skip permanent errors (400/401/403/404) "
                            "immediately and tighten per-attempt timeouts with bounded backoff."
                        ),
                        risk="Low: overly aggressive timeouts may abort valid slow completions.",
                        verification_method=(
                            "Compare baseline vs. updated retry policy using OptimizationMeasurer for "
                            "P95 latency and overall success rate."
                        ),
                        priority="high" if f.severity == "high" else "medium",
                        project=f.project,
                        affected_request_count=len(f.affected_trace_ids),
                    )
                )

        # 7. Request batching (bursts of small low-token requests)
        by_model_burst: Dict[str, List[Trace]] = defaultdict(list)
        for t in scoped:
            u = t.usage_summary
            if (
                t.final_model
                and u["usage_available"]
                and (u["reported_total_tokens"] or 0) <= 300
            ):
                by_model_burst[t.final_model].append(t)

        for model_name, burst in by_model_burst.items():
            if len(burst) >= 5:
                ordered = sorted(burst, key=lambda x: x.started_at)
                span_sec = (ordered[-1].started_at - ordered[0].started_at).total_seconds()
                if span_sec <= 60.0:
                    recs.append(
                        StructuredRecommendation(
                            category=OptimizationCategory.REQUEST_BATCHING.value,
                            title=f"Batch high-frequency small requests on '{model_name}'",
                            finding=(
                                f"{len(burst)} small requests (<=300 tokens) occurred within {span_sec:.1f}s"
                            ),
                            explanation=(
                                f"Observed a tight burst of {len(burst)} small requests targeting '{model_name}', "
                                "which is a candidate for micro-batching or async batch APIs."
                            ),
                            evidence={
                                "model": model_name,
                                "burst_request_count": len(burst),
                                "window_seconds": round(span_sec, 2),
                            },
                            expected_benefit={
                                "target": "Reduced HTTP/connection overhead and potential batch API discount",
                            },
                            confidence=0.70,
                            confidence_label="medium",
                            implementation_suggestion=(
                                "Group independent non-interactive items (e.g. classification/extraction) "
                                "into structured multi-item prompts or provider batch jobs."
                            ),
                            risk="Medium: batching increases single-call payload size and may delay individual item responses.",
                            verification_method=(
                                "Measure throughput, total request count, and token efficiency before and after batching."
                            ),
                            priority="low",
                            project=project,
                            affected_request_count=len(burst),
                        )
                    )

        return recs
