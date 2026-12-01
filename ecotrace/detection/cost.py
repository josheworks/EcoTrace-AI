"""Cost inefficiency detector (Milestone M3)."""

from __future__ import annotations

import statistics
from collections import defaultdict
from typing import Dict, List, Optional

from ecotrace.detection.models import BaseDetector, InefficiencyFinding
from ecotrace.impact.cost import CostCalculator
from ecotrace.storage.models import ProviderAttempt, Trace


class CostInefficiencyDetector(BaseDetector):
    """Detects high-cost model concentration, expensive repeats, and cost spikes.

    Only evaluates costs where pricing is explicitly configured and usage is
    provider-reported (`usage_available=True`). Never invents model pricing.
    """

    def __init__(
        self,
        cost_calculator: Optional[CostCalculator] = None,
        spike_multiplier: float = 3.0,
        high_cost_share_pct: float = 70.0,
    ) -> None:
        self._cost_calculator = cost_calculator
        self._spike_multiplier = spike_multiplier
        self._high_cost_share_pct = high_cost_share_pct

    @property
    def name(self) -> str:
        return "cost_inefficiency_detector"

    def _attempt_cost(self, att: ProviderAttempt) -> Optional[float]:
        if att.estimated_cost_usd is not None:
            return att.estimated_cost_usd
        if (
            self._cost_calculator is None
            or not att.usage_available
            or att.reported_input_tokens is None
            or att.reported_output_tokens is None
        ):
            return None
        pricing = self._cost_calculator._pricing.get(att.model)
        if not pricing:
            return None
        return (att.reported_input_tokens / 1000.0) * pricing.get("input", 0.0) + (
            att.reported_output_tokens / 1000.0
        ) * pricing.get("output", 0.0)

    def _trace_cost(self, trace: Trace) -> Optional[float]:
        atts = trace.all_attempts
        if not atts:
            return None
        costs = [self._attempt_cost(a) for a in atts]
        if any(c is None for c in costs):
            return None
        return sum(c for c in costs if c is not None)

    def detect(self, traces: List[Trace]) -> List[InefficiencyFinding]:
        by_project: Dict[str, List[Trace]] = defaultdict(list)
        for t in traces:
            by_project[t.project or "default"].append(t)

        findings: List[InefficiencyFinding] = []
        for project, proj_traces in by_project.items():
            priced_traces: List[tuple[Trace, float]] = []
            cost_by_model: Dict[str, float] = defaultdict(float)
            traces_by_model: Dict[str, List[str]] = defaultdict(list)
            fp_costs: Dict[str, List[tuple[Trace, float]]] = defaultdict(list)

            for t in proj_traces:
                c = self._trace_cost(t)
                if c is None:
                    continue
                priced_traces.append((t, c))
                if t.final_model:
                    cost_by_model[t.final_model] += c
                    traces_by_model[t.final_model].append(t.trace_id)
                att = t.final_attempt
                if att and att.request_hash:
                    fp_costs[att.request_hash].append((t, c))

            if not priced_traces:
                continue

            total_cost = sum(c for _, c in priced_traces)

            # 1. Cost spikes relative to median
            if len(priced_traces) >= 4:
                costs_only = [c for _, c in priced_traces]
                median_cost = statistics.median(costs_only)
                if median_cost > 0:
                    spikes = [
                        (t, c)
                        for t, c in priced_traces
                        if c >= median_cost * self._spike_multiplier
                    ]
                    if spikes:
                        findings.append(
                            InefficiencyFinding(
                                detector=self.name,
                                category="cost",
                                severity="high" if len(spikes) >= 2 else "medium",
                                title=f"Unusual per-request cost spike ({len(spikes)} trace(s))",
                                description=(
                                    f"Detected {len(spikes)} request(s) in '{project}' costing >= "
                                    f"{self._spike_multiplier:.1f}x the median request cost (${median_cost:.6f})."
                                ),
                                confidence=0.85,
                                confidence_label="high",
                                project=project,
                                affected_trace_ids=[t.trace_id for t, _ in spikes],
                                evidence={
                                    "median_cost_usd": round(median_cost, 6),
                                    "max_spike_cost_usd": round(max(c for _, c in spikes), 6),
                                    "spike_multiplier": self._spike_multiplier,
                                },
                            )
                        )

            # 2. Expensive repeated requests
            for fp, items in fp_costs.items():
                if len(items) >= 2:
                    wasted = sum(c for _, c in items[1:])
                    if wasted > 0:
                        findings.append(
                            InefficiencyFinding(
                                detector=self.name,
                                category="cost",
                                severity="medium",
                                title=f"Repeated request incurring avoidable cost (${wasted:.5f})",
                                description=(
                                    f"Fingerprint {fp[:12]}... executed {len(items)} times in '{project}', "
                                    f"spending ${wasted:.5f} on repeat calls."
                                ),
                                confidence=0.95,
                                confidence_label="high",
                                project=project,
                                affected_trace_ids=[t.trace_id for t, _ in items],
                                evidence={
                                    "fingerprint_prefix": fp[:16],
                                    "occurrences": len(items),
                                    "repeated_cost_usd": round(wasted, 6),
                                },
                            )
                        )

            # 3. High-cost model concentration
            if total_cost > 0 and len(cost_by_model) > 1:
                for model_name, m_cost in cost_by_model.items():
                    share = (m_cost / total_cost) * 100.0
                    if share >= self._high_cost_share_pct:
                        findings.append(
                            InefficiencyFinding(
                                detector=self.name,
                                category="cost",
                                severity="low",
                                title=f"Cost concentrated in model '{model_name}' ({share:.1f}%)",
                                description=(
                                    f"Model '{model_name}' accounts for {share:.1f}% of observed priced spend "
                                    f"(${m_cost:.5f} of ${total_cost:.5f}) in '{project}'."
                                ),
                                confidence=0.75,
                                confidence_label="medium",
                                project=project,
                                affected_trace_ids=traces_by_model[model_name],
                                evidence={
                                    "model": model_name,
                                    "model_cost_usd": round(m_cost, 6),
                                    "total_cost_usd": round(total_cost, 6),
                                    "share_pct": round(share, 2),
                                },
                                caveat="Review whether simple subtasks on this model can be evaluated on lower-cost models.",
                            )
                        )

        return findings
