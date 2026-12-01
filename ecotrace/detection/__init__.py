"""EcoTrace Workload Inefficiency Detection (Milestone M3)."""

from ecotrace.detection.context import ContextEfficiencyDetector
from ecotrace.detection.cost import CostInefficiencyDetector
from ecotrace.detection.duplicates import (
    DuplicateNormalizationConfig,
    ExactDuplicateDetector,
)
from ecotrace.detection.engine import InefficiencyDetectionEngine
from ecotrace.detection.latency import LatencyInefficiencyDetector
from ecotrace.detection.models import BaseDetector, DetectionReport, InefficiencyFinding
from ecotrace.detection.similarity import SemanticSimilarityDetector

__all__ = [
    "BaseDetector",
    "InefficiencyFinding",
    "DetectionReport",
    "ExactDuplicateDetector",
    "DuplicateNormalizationConfig",
    "SemanticSimilarityDetector",
    "ContextEfficiencyDetector",
    "CostInefficiencyDetector",
    "LatencyInefficiencyDetector",
    "InefficiencyDetectionEngine",
]
