"""Context efficiency detector (Milestone M3)."""

from __future__ import annotations

from collections import defaultdict
from typing import Any, Dict, List

from ecotrace.detection.models import BaseDetector, InefficiencyFinding
from ecotrace.storage.models import Trace
from ecotrace.utils.hashing import hash_string


class ContextEfficiencyDetector(BaseDetector):
    """Detects oversized inputs, high input-to-output ratios, and repeated system/context prefixes.

    Conservative by design: explicitly states caveats and never claims context is
    unnecessary without multi-signal evidence.
    """

    def __init__(
        self,
        large_input_threshold: int = 2000,
        high_io_ratio_threshold: float = 15.0,
        min_repeated_prefix_occurrences: int = 3,
    ) -> None:
        self._large_input_threshold = large_input_threshold
        self._high_io_ratio_threshold = high_io_ratio_threshold
        self._min_repeated_prefix_occurrences = min_repeated_prefix_occurrences

    @property
    def name(self) -> str:
        return "context_efficiency_detector"

    def detect(self, traces: List[Trace]) -> List[InefficiencyFinding]:
        by_project: Dict[str, List[Trace]] = defaultdict(list)
        for t in traces:
            by_project[t.project or "default"].append(t)

        findings: List[InefficiencyFinding] = []
        for project, proj_traces in by_project.items():
            large_input_traces: List[Trace] = []
            skewed_ratio_traces: List[Trace] = []
            prefix_groups: Dict[str, List[Trace]] = defaultdict(list)

            for t in proj_traces:
                usage = t.usage_summary
                in_tok = usage["reported_input_tokens"] if usage["usage_available"] else None
                out_tok = usage["reported_output_tokens"] if usage["usage_available"] else None

                if in_tok is not None and in_tok >= self._large_input_threshold:
                    large_input_traces.append(t)
                    if out_tok is not None and out_tok > 0 and (in_tok / out_tok) >= self._high_io_ratio_threshold:
                        skewed_ratio_traces.append(t)

                # Check repeated system/instruction prefixes when content was opted in
                att = t.final_attempt or (t.all_attempts[-1] if t.all_attempts else None)
                if att and att.content_captured and isinstance(att.prompt, list) and len(att.prompt) > 1:
                    first_msg = att.prompt[0]
                    if isinstance(first_msg, dict) and first_msg.get("role") == "system":
                        sys_text = str(first_msg.get("content", "")).strip()
                        if len(sys_text) >= 100:
                            prefix_groups[hash_string(sys_text)].append(t)

            if large_input_traces:
                avg_in = sum(
                    t.usage_summary["reported_input_tokens"] or 0 for t in large_input_traces
                ) / len(large_input_traces)
                findings.append(
                    InefficiencyFinding(
                        detector=self.name,
                        category="context",
                        severity="medium" if len(large_input_traces) >= 3 else "low",
                        title=f"Large input context detected in {len(large_input_traces)} request(s)",
                        description=(
                            f"{len(large_input_traces)} trace(s) in '{project}' had reported input tokens >= "
                            f"{self._large_input_threshold} (avg {avg_in:.0f} tokens)."
                        ),
                        confidence=0.65 if not skewed_ratio_traces else 0.80,
                        confidence_label="medium" if not skewed_ratio_traces else "high",
                        project=project,
                        affected_trace_ids=[t.trace_id for t in large_input_traces],
                        evidence={
                            "large_input_count": len(large_input_traces),
                            "avg_reported_input_tokens": round(avg_in, 1),
                            "high_io_ratio_count": len(skewed_ratio_traces),
                            "threshold_input_tokens": self._large_input_threshold,
                        },
                        caveat="Large inputs may be legitimate (e.g. RAG/summarization); review whether all context chunks are needed.",
                    )
                )

            for prefix_hash, group in prefix_groups.items():
                if len(group) >= self._min_repeated_prefix_occurrences:
                    findings.append(
                        InefficiencyFinding(
                            detector=self.name,
                            category="context",
                            severity="medium",
                            title=f"Repeated system/instruction context ({len(group)} requests)",
                            description=(
                                f"Identical long system instruction prefix (hash {prefix_hash[:12]}...) "
                                f"appeared in {len(group)} requests in '{project}'."
                            ),
                            confidence=0.85,
                            confidence_label="high",
                            project=project,
                            affected_trace_ids=[t.trace_id for t in group],
                            evidence={
                                "prefix_hash": prefix_hash[:16],
                                "occurrences": len(group),
                            },
                            caveat="Consider provider prompt caching or concise instruction templates where supported.",
                        )
                    )

        return findings
