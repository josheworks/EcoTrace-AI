"""Latency inefficiency detector (Milestone M3)."""

from __future__ import annotations

import statistics
from collections import defaultdict
from typing import Dict, List

from ecotrace.detection.models import BaseDetector, InefficiencyFinding
from ecotrace.storage.models import Trace


class LatencyInefficiencyDetector(BaseDetector):
    """Detects slow traces, retry/fallback latency overhead, and provider latency variance."""

    def __init__(
        self,
        slow_trace_ms: float = 2000.0,
        retry_overhead_pct_threshold: float = 20.0,
        variance_ratio_threshold: float = 2.5,
    ) -> None:
        self._slow_trace_ms = slow_trace_ms
        self._retry_overhead_pct_threshold = retry_overhead_pct_threshold
        self._variance_ratio_threshold = variance_ratio_threshold

    @property
    def name(self) -> str:
        return "latency_inefficiency_detector"

    def detect(self, traces: List[Trace]) -> List[InefficiencyFinding]:
        by_project: Dict[str, List[Trace]] = defaultdict(list)
        for t in traces:
            by_project[t.project or "default"].append(t)

        findings: List[InefficiencyFinding] = []
        for project, proj_traces in by_project.items():
            # 1. Slow logical traces (or slow recorded attempts)
            def _effective_ms(tr: Trace) -> float:
                vals = [tr.duration_ms] if tr.duration_ms is not None else []
                vals.extend(a.latency_ms for a in tr.all_attempts if a.latency_ms is not None)
                return max(vals) if vals else 0.0

            slow = [
                t
                for t in proj_traces
                if _effective_ms(t) >= self._slow_trace_ms
            ]
            if slow:
                max_ms = max(_effective_ms(t) for t in slow)
                findings.append(
                    InefficiencyFinding(
                        detector=self.name,
                        category="latency",
                        severity="high" if max_ms >= self._slow_trace_ms * 2 else "medium",
                        title=f"Slow requests exceeding {self._slow_trace_ms:.0f}ms ({len(slow)} trace(s))",
                        description=(
                            f"{len(slow)} trace(s) in '{project}' exceeded {self._slow_trace_ms:.0f}ms "
                            f"(max {max_ms:.1f}ms)."
                        ),
                        confidence=0.90,
                        confidence_label="high",
                        project=project,
                        affected_trace_ids=[t.trace_id for t in slow],
                        evidence={
                            "slow_count": len(slow),
                            "threshold_ms": self._slow_trace_ms,
                            "max_duration_ms": round(max_ms, 2),
                        },
                    )
                )

            # 2. Retry / fallback latency overhead
            retry_traces: List[Trace] = []
            wasted_latency_ms = 0.0
            total_latency_ms = 0.0
            for t in proj_traces:
                atts = t.all_attempts
                trace_att_total = sum(a.latency_ms or 0.0 for a in atts)
                total_latency_ms += trace_att_total
                failed_ms = sum(a.latency_ms or 0.0 for a in atts if a.failed)
                if failed_ms > 0 and len(atts) > 1:
                    retry_traces.append(t)
                    wasted_latency_ms += failed_ms

            if retry_traces and total_latency_ms > 0:
                overhead_pct = (wasted_latency_ms / total_latency_ms) * 100.0
                if overhead_pct >= self._retry_overhead_pct_threshold:
                    findings.append(
                        InefficiencyFinding(
                            detector=self.name,
                            category="latency",
                            severity="high" if overhead_pct >= 40.0 else "medium",
                            title=f"Retry/fallback overhead accounts for {overhead_pct:.1f}% of attempt latency",
                            description=(
                                f"Failed attempts across {len(retry_traces)} trace(s) in '{project}' "
                                f"added {wasted_latency_ms:.1f}ms of wasted wait time."
                            ),
                            confidence=0.95,
                            confidence_label="high",
                            project=project,
                            affected_trace_ids=[t.trace_id for t in retry_traces],
                            evidence={
                                "retry_trace_count": len(retry_traces),
                                "wasted_latency_ms": round(wasted_latency_ms, 2),
                                "total_attempt_latency_ms": round(total_latency_ms, 2),
                                "overhead_pct": round(overhead_pct, 2),
                            },
                        )
                    )

            # 3. Provider latency variation
            prov_lats: Dict[str, List[float]] = defaultdict(list)
            prov_traces: Dict[str, List[str]] = defaultdict(list)
            for t in proj_traces:
                for a in t.all_attempts:
                    if a.latency_ms is not None and a.latency_ms > 0:
                        prov_lats[a.provider].append(float(a.latency_ms))
                        if t.trace_id not in prov_traces[a.provider]:
                            prov_traces[a.provider].append(t.trace_id)

            for prov, lats in prov_lats.items():
                if len(lats) >= 4:
                    med = statistics.median(lats)
                    mx = max(lats)
                    if med > 0 and (mx / med) >= self._variance_ratio_threshold:
                        findings.append(
                            InefficiencyFinding(
                                detector=self.name,
                                category="latency",
                                severity="low",
                                title=f"High latency variance on provider '{prov}' ({mx / med:.1f}x median)",
                                description=(
                                    f"Provider '{prov}' in '{project}' exhibited max latency {mx:.1f}ms "
                                    f"vs. median {med:.1f}ms."
                                ),
                                confidence=0.80,
                                confidence_label="high",
                                project=project,
                                affected_trace_ids=prov_traces[prov],
                                evidence={
                                    "provider": prov,
                                    "sample_count": len(lats),
                                    "median_ms": round(med, 2),
                                    "max_ms": round(mx, 2),
                                    "stdev_ms": round(statistics.stdev(lats), 2),
                                },
                            )
                        )

        return findings
