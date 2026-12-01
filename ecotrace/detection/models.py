"""Core models and base interface for EcoTrace inefficiency detectors (Milestone M3)."""

from __future__ import annotations

import uuid
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from ecotrace.storage.models import Trace


@dataclass
class InefficiencyFinding:
    """Structured finding emitted by an inefficiency detector."""

    detector: str
    category: str  # 'duplicate', 'semantic_similarity', 'context', 'cost', 'latency'
    severity: str  # 'low', 'medium', 'high'
    title: str
    description: str
    confidence: float  # 0.0 to 1.0
    confidence_label: str  # 'high', 'medium', 'low'
    evidence: Dict[str, Any] = field(default_factory=dict)
    project: Optional[str] = None
    affected_trace_ids: List[str] = field(default_factory=list)
    caveat: Optional[str] = None
    finding_id: str = field(default_factory=lambda: uuid.uuid4().hex[:16])
    detected_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "detector": self.detector,
            "category": self.category,
            "severity": self.severity,
            "title": self.title,
            "description": self.description,
            "confidence": round(self.confidence, 3),
            "confidence_label": self.confidence_label,
            "evidence": self.evidence,
            "project": self.project,
            "affected_trace_ids": list(self.affected_trace_ids),
            "caveat": self.caveat,
            "detected_at": self.detected_at.isoformat(),
        }


@dataclass
class DetectionReport:
    """Aggregated findings produced across independent inefficiency detectors."""

    findings: List[InefficiencyFinding] = field(default_factory=list)
    traces_analyzed: int = 0
    detectors_run: List[str] = field(default_factory=list)
    generated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    @property
    def finding_count(self) -> int:
        return len(self.findings)

    def by_category(self, category: str) -> List[InefficiencyFinding]:
        return [f for f in self.findings if f.category == category]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "finding_count": self.finding_count,
            "traces_analyzed": self.traces_analyzed,
            "detectors_run": list(self.detectors_run),
            "generated_at": self.generated_at.isoformat(),
            "findings": [f.to_dict() for f in self.findings],
        }


class BaseDetector(ABC):
    """Abstract base class for independent inefficiency detectors."""

    @property
    @abstractmethod
    def name(self) -> str:
        ...

    @abstractmethod
    def detect(self, traces: List[Trace]) -> List[InefficiencyFinding]:
        ...
