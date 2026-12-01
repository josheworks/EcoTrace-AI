"""Project-scoped semantic similarity detector (Milestone M3)."""

from __future__ import annotations

from collections import defaultdict
from typing import Dict, List, Optional

from ecotrace.analysis.similarity import BuiltInVectorSimilarity
from ecotrace.detection.models import BaseDetector, InefficiencyFinding
from ecotrace.storage.models import Trace


def _extract_trace_prompt_text(trace: Trace) -> Optional[str]:
    att = trace.final_attempt or (trace.all_attempts[-1] if trace.all_attempts else None)
    if att is None or not att.content_captured or att.prompt is None:
        return None
    if isinstance(att.prompt, str):
        return att.prompt.strip()
    if isinstance(att.prompt, list):
        parts = [
            str(m.get("content", ""))
            for m in att.prompt
            if isinstance(m, dict) and m.get("content")
        ]
        return " ".join(parts).strip()
    return str(att.prompt).strip()


class SemanticSimilarityDetector(BaseDetector):
    """Detects semantically similar prompts within strict project boundaries.

    Uses optional `sentence-transformers` if installed, otherwise uses the
    built-in dependency-free TF-IDF/n-gram cosine similarity backend.
    Never leaks or compares prompts across different projects.
    """

    def __init__(
        self,
        threshold: float = 0.65,
        use_optional_embeddings: bool = True,
        model_name: str = "all-MiniLM-L6-v2",
    ) -> None:
        self._threshold = threshold
        self._encoder = None
        self._method = "built-in tfidf/n-gram"
        if use_optional_embeddings:
            try:
                from sentence_transformers import SentenceTransformer  # type: ignore

                self._encoder = SentenceTransformer(model_name)
                self._method = f"sentence-transformers ({model_name})"
            except ImportError:
                self._encoder = None

    @property
    def name(self) -> str:
        return "semantic_similarity_detector"

    def _similarity(self, t1: str, t2: str) -> float:
        if self._encoder is not None:
            try:
                import numpy as np  # type: ignore

                vecs = self._encoder.encode([t1, t2])
                n1 = float(np.linalg.norm(vecs[0]))
                n2 = float(np.linalg.norm(vecs[1]))
                if n1 > 0 and n2 > 0:
                    return float(np.dot(vecs[0], vecs[1]) / (n1 * n2))
            except Exception:
                self._encoder = None
        return BuiltInVectorSimilarity.cosine_similarity(t1, t2)

    def detect(self, traces: List[Trace]) -> List[InefficiencyFinding]:
        by_project: Dict[str, List[Trace]] = defaultdict(list)
        for t in traces:
            by_project[t.project or "default"].append(t)

        findings: List[InefficiencyFinding] = []
        for project, proj_traces in by_project.items():
            items: List[tuple[Trace, str]] = []
            for t in proj_traces:
                txt = _extract_trace_prompt_text(t)
                if txt:
                    items.append((t, txt))

            if len(items) < 2:
                continue

            pairs = []
            affected: List[str] = []
            for i in range(1, len(items)):
                cur_trace, cur_txt = items[i]
                best_score = 0.0
                best_target: Optional[Trace] = None
                for j in range(i):
                    prev_trace, prev_txt = items[j]
                    if cur_txt.lower() == prev_txt.lower():
                        # Exact duplicates are handled by ExactDuplicateDetector
                        continue
                    score = self._similarity(cur_txt, prev_txt)
                    if score > best_score:
                        best_score = score
                        best_target = prev_trace
                if best_target is not None and best_score >= self._threshold:
                    pairs.append(
                        {
                            "source_trace_id": cur_trace.trace_id,
                            "target_trace_id": best_target.trace_id,
                            "similarity_score": round(best_score, 4),
                        }
                    )
                    if cur_trace.trace_id not in affected:
                        affected.append(cur_trace.trace_id)
                    if best_target.trace_id not in affected:
                        affected.append(best_target.trace_id)

            if pairs:
                avg_sim = sum(p["similarity_score"] for p in pairs) / len(pairs)
                findings.append(
                    InefficiencyFinding(
                        detector=self.name,
                        category="semantic_similarity",
                        severity="medium" if len(pairs) >= 3 else "low",
                        title=f"Semantically similar prompts detected ({len(pairs)} pair(s))",
                        description=(
                            f"Found {len(pairs)} semantically similar prompt pair(s) in project '{project}' "
                            f"above threshold {self._threshold} using {self._method}."
                        ),
                        confidence=round(min(0.95, avg_sim), 3),
                        confidence_label="medium" if avg_sim < 0.85 else "high",
                        project=project,
                        affected_trace_ids=affected,
                        evidence={
                            "method": self._method,
                            "threshold": self._threshold,
                            "similar_pair_count": len(pairs),
                            "pairs": pairs[:10],
                        },
                        caveat="Semantic similarity indicates potential prompt normalization/caching candidates, not guaranteed duplicate intent.",
                    )
                )

        return findings
