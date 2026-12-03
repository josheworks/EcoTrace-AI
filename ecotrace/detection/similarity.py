"""Project-scoped semantic similarity detector (Milestone M3)."""

from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

from ecotrace.analysis.similarity import BuiltInVectorSimilarity, PromptFeatures
from ecotrace.detection.models import BaseDetector, InefficiencyFinding
from ecotrace.storage.models import Trace


def _ensure_utc(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is None:
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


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
        *,
        max_candidates: int = 100,
        window_seconds: Optional[float] = None,
        max_posting_per_token: int = 80,
    ) -> None:
        self._threshold = threshold
        self._max_candidates = max_candidates
        self._window_seconds = window_seconds
        self._max_posting = max(10, max_posting_per_token)
        self._encoder = None
        self._method = "lexical_tfidf_ngram (non-embedding fallback)"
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
            items: List[Tuple[Trace, str, PromptFeatures]] = []
            for t in proj_traces:
                txt = _extract_trace_prompt_text(t)
                if txt:
                    items.append((t, txt, BuiltInVectorSimilarity.extract_features(txt)))

            if len(items) < 2:
                continue

            pairs = []
            affected: List[str] = []
            comparisons_executed = 0

            if self._encoder is not None:
                for i in range(1, len(items)):
                    cur_trace, cur_txt, _ = items[i]
                    best_score = 0.0
                    best_target: Optional[Trace] = None
                    for j in range(i):
                        prev_trace, prev_txt, _ = items[j]
                        if cur_txt.lower() == prev_txt.lower():
                            continue
                        if self._window_seconds is not None:
                            t1, t2 = _ensure_utc(cur_trace.started_at), _ensure_utc(prev_trace.started_at)
                            if t1 and t2 and abs((t1 - t2).total_seconds()) > self._window_seconds:
                                continue
                        comparisons_executed += 1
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
            else:
                # Indexed candidate prefiltering with precomputed lexical features
                posting: Dict[str, List[int]] = defaultdict(list)
                registered_lower: set[str] = set()
                for i, (cur_trace, _, cur_feat) in enumerate(items):
                    cur_ts = _ensure_utc(cur_trace.started_at)
                    best_score = 0.0
                    best_target = None

                    if cur_feat.index_keys:
                        cand_indices = BuiltInVectorSimilarity.select_candidate_indices(
                            cur_feat.index_keys,
                            posting,
                            max_candidates=self._max_candidates if self._max_candidates > 0 else 100,
                            per_key_cap=self._max_posting,
                        )
                        for j in cand_indices:
                            prev_trace, _, prev_feat = items[j]
                            if cur_feat.text_lower == prev_feat.text_lower:
                                continue
                            if self._window_seconds is not None and cur_ts is not None:
                                prev_ts = _ensure_utc(prev_trace.started_at)
                                if prev_ts is not None and abs((cur_ts - prev_ts).total_seconds()) > self._window_seconds:
                                    continue
                            comparisons_executed += 1
                            score = BuiltInVectorSimilarity.similarity_from_features(cur_feat, prev_feat)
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

                    if cur_feat.text_lower not in registered_lower:
                        registered_lower.add(cur_feat.text_lower)
                        for key in cur_feat.index_keys:
                            plist = posting[key]
                            plist.append(i)
                            if len(plist) > self._max_posting * 2:
                                posting[key] = plist[-self._max_posting :]

            if pairs:
                avg_sim = sum(p["similarity_score"] for p in pairs) / len(pairs)
                is_dense = self._encoder is not None
                findings.append(
                    InefficiencyFinding(
                        detector=self.name,
                        category="semantic_similarity",
                        severity="medium" if len(pairs) >= 3 else "low",
                        title=(
                            f"Semantically similar prompts detected ({len(pairs)} pair(s))"
                            if is_dense
                            else f"Near-duplicate / lexically similar prompts detected ({len(pairs)} pair(s))"
                        ),
                        description=(
                            f"Found {len(pairs)} {'semantically' if is_dense else 'lexically'} similar prompt pair(s) "
                            f"in project '{project}' above threshold {self._threshold} using {self._method}."
                        ),
                        confidence=round(min(0.95, avg_sim), 3),
                        confidence_label="medium" if avg_sim < 0.85 else "high",
                        project=project,
                        affected_trace_ids=affected,
                        evidence={
                            "method": self._method,
                            "embedding_based": is_dense,
                            "threshold": self._threshold,
                            "similar_pair_count": len(pairs),
                            "comparisons_executed": comparisons_executed,
                            "pairs": pairs[:10],
                        },
                        caveat=(
                            "Semantic similarity indicates potential prompt normalization/caching candidates, not guaranteed duplicate intent."
                            if is_dense
                            else "Computed using lexical TF-IDF/n-gram cosine overlap (non-embedding fallback); shared vocabulary indicates candidate prompt normalization/caching opportunities, not guaranteed semantic equivalence."
                        ),
                    )
                )

        return findings
