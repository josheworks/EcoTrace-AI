"""Exact duplicate detection across traces (project-scoped and time-windowed)."""

from __future__ import annotations

import json
import re
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from ecotrace.detection.models import BaseDetector, InefficiencyFinding
from ecotrace.storage.models import Trace
from ecotrace.utils.hashing import hash_string


def _ensure_utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


@dataclass
class DuplicateNormalizationConfig:
    """Configurable normalization rules for duplicate request detection."""

    lowercase: bool = True
    collapse_whitespace: bool = True
    include_model: bool = True
    include_provider: bool = False
    window_seconds: Optional[float] = None


class ExactDuplicateDetector(BaseDetector):
    """Identifies identical requests using privacy-preserving hashes inside project boundaries."""

    def __init__(self, config: Optional[DuplicateNormalizationConfig] = None) -> None:
        self._config = config or DuplicateNormalizationConfig()

    @property
    def name(self) -> str:
        return "exact_duplicate_detector"

    def _normalize_text(self, prompt: Any) -> str:
        if isinstance(prompt, list):
            raw = json.dumps(prompt, sort_keys=True, default=str)
        else:
            raw = str(prompt)
        if self._config.collapse_whitespace:
            raw = re.sub(r"\s+", " ", raw).strip()
        if self._config.lowercase:
            raw = raw.lower()
        return raw

    def _fingerprint_trace(self, trace: Trace) -> Optional[str]:
        att = trace.final_attempt or (trace.all_attempts[-1] if trace.all_attempts else None)
        if att is None:
            return None

        if att.content_captured and att.prompt is not None:
            norm = self._normalize_text(att.prompt)
            parts: Dict[str, Any] = {"prompt": norm}
            if self._config.include_model:
                parts["model"] = att.model
            if self._config.include_provider:
                parts["provider"] = att.provider
            return hash_string(json.dumps(parts, sort_keys=True))

        raw_hash: Optional[str] = None
        if not self._config.lowercase or not self._config.collapse_whitespace:
            raw_hash = att.metadata.get("exact_request_hash") or att.request_hash
        else:
            raw_hash = att.request_hash

        if raw_hash:
            # Combine privacy-preserving hash with optional model/provider boundary
            parts = {"request_hash": raw_hash}
            if self._config.include_model:
                parts["model"] = att.model
            if self._config.include_provider:
                parts["provider"] = att.provider
            return hash_string(json.dumps(parts, sort_keys=True))

        return None

    def detect(self, traces: List[Trace]) -> List[InefficiencyFinding]:
        if len(traces) < 2:
            return []

        # Partition strictly by project boundary
        by_project: Dict[str, List[Trace]] = defaultdict(list)
        for t in traces:
            by_project[t.project or "default"].append(t)

        findings: List[InefficiencyFinding] = []
        for project, proj_traces in by_project.items():
            ordered = sorted(proj_traces, key=lambda t: _ensure_utc(t.started_at))
            groups: Dict[str, List[Trace]] = defaultdict(list)
            for t in ordered:
                fp = self._fingerprint_trace(t)
                if fp:
                    groups[fp].append(t)

            for fp, group in groups.items():
                if len(group) < 2:
                    continue

                # Apply sliding/rolling time window if configured
                if self._config.window_seconds is not None:
                    window = timedelta(seconds=self._config.window_seconds)
                    windowed: List[Trace] = []
                    anchor = _ensure_utc(group[0].started_at)
                    for t in group:
                        if _ensure_utc(t.started_at) - anchor <= window:
                            windowed.append(t)
                    if len(windowed) < 2:
                        continue
                    matched = windowed
                else:
                    matched = group

                dup_count = len(matched) - 1
                tokens_repeated = sum(
                    t.usage_summary["reported_total_tokens"] or 0
                    for t in matched[1:]
                    if t.usage_summary["usage_available"]
                )
                has_usage = any(t.usage_summary["usage_available"] for t in matched[1:])

                severity = "high" if dup_count >= 5 else ("medium" if dup_count >= 2 else "low")
                findings.append(
                    InefficiencyFinding(
                        detector=self.name,
                        category="duplicate",
                        severity=severity,
                        title=f"Repeated identical request fingerprint ({len(matched)} occurrences)",
                        description=(
                            f"Project '{project}' executed {len(matched)} identical requests "
                            f"({dup_count} duplicates) matching privacy-preserving fingerprint {fp[:12]}..."
                        ),
                        confidence=1.0,
                        confidence_label="high",
                        project=project,
                        affected_trace_ids=[t.trace_id for t in matched],
                        evidence={
                            "fingerprint_prefix": fp[:16],
                            "occurrences": len(matched),
                            "duplicate_count": dup_count,
                            "duplicate_frequency_pct": round(
                                dup_count / len(proj_traces) * 100.0, 2
                            ),
                            "repeated_reported_tokens": tokens_repeated if has_usage else None,
                            "window_seconds": self._config.window_seconds,
                        },
                    )
                )

        return findings
