"""Orchestrator for running independent workload inefficiency detectors."""

from __future__ import annotations

from typing import List, Optional

from ecotrace.detection.context import ContextEfficiencyDetector
from ecotrace.detection.cost import CostInefficiencyDetector
from ecotrace.detection.duplicates import ExactDuplicateDetector
from ecotrace.detection.latency import LatencyInefficiencyDetector
from ecotrace.detection.models import BaseDetector, DetectionReport, InefficiencyFinding
from ecotrace.detection.similarity import SemanticSimilarityDetector
from ecotrace.impact.cost import CostCalculator
from ecotrace.storage.models import Trace


class InefficiencyDetectionEngine:
    """Runs independent, explainable inefficiency detectors over logical traces."""

    def __init__(
        self,
        detectors: Optional[List[BaseDetector]] = None,
        cost_calculator: Optional[CostCalculator] = None,
    ) -> None:
        if detectors is not None:
            self._detectors = list(detectors)
        else:
            self._detectors = [
                ExactDuplicateDetector(),
                SemanticSimilarityDetector(use_optional_embeddings=False),
                ContextEfficiencyDetector(),
                CostInefficiencyDetector(cost_calculator=cost_calculator),
                LatencyInefficiencyDetector(),
            ]

    @property
    def detectors(self) -> List[BaseDetector]:
        return list(self._detectors)

    def detect(
        self,
        traces: List[Trace],
        *,
        project: Optional[str] = None,
    ) -> DetectionReport:
        """Run all detectors on traces (optionally filtered to a single project)."""
        scoped = (
            [t for t in traces if t.project == project]
            if project is not None
            else list(traces)
        )
        findings: List[InefficiencyFinding] = []
        detectors_run: List[str] = []
        for det in self._detectors:
            detectors_run.append(det.name)
            findings.extend(det.detect(scoped))

        return DetectionReport(
            findings=findings,
            traces_analyzed=len(scoped),
            detectors_run=detectors_run,
        )
