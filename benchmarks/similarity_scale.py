"""Scalability benchmark for EcoTrace similarity analysis and detection (M11)."""

from __future__ import annotations

import time
import tracemalloc
from datetime import datetime, timedelta, timezone
from typing import Dict, List

from ecotrace.analysis.similarity import EmbeddingSimilarityAnalyzer
from ecotrace.detection.similarity import SemanticSimilarityDetector
from ecotrace.storage.models import ProviderAttempt, RequestEvent, Span, TelemetryStatus, Trace


def _generate_corpus(size: int) -> List[RequestEvent]:
    """Generate deterministic mixed corpus with planted near-duplicates and diverse topics."""
    t0 = datetime(2026, 2, 1, 0, 0, tzinfo=timezone.utc)
    topics = [
        "Explain Python decorators in simple detail",
        "Summarize quarterly renewable solar grid output metrics",
        "Configure Kubernetes horizontal pod autoscaler thresholds",
        "Optimize PostgreSQL composite index query plans",
        "Compare asynchronous FastAPI background task queues",
        "Debug TLS certificate chain rotation in NGINX",
    ]
    events: List[RequestEvent] = []
    for i in range(size):
        if i % 250 == 125:
            prompt = "Can you explain what Python decorators do in detail"
        else:
            base = topics[i % len(topics)]
            prompt = f"{base} section_{i} shard_{i // 10} topic_{i % 37}"
        events.append(
            RequestEvent(
                request_id=f"ev-{i}",
                timestamp=t0 + timedelta(seconds=i),
                provider="openai",
                model="gpt-4o-mini",
                prompt=prompt,
                total_tokens=40,
            )
        )
    return events


def run_similarity_benchmarks(sizes: tuple[int, ...] = (100, 1000, 10000)) -> List[Dict[str, float | int]]:
    results: List[Dict[str, float | int]] = []
    analyzer = EmbeddingSimilarityAnalyzer(threshold=0.60, max_candidates=60)
    detector = SemanticSimilarityDetector(threshold=0.65, use_optional_embeddings=False, max_candidates=60)

    for n in sizes:
        corpus = _generate_corpus(n)
        traces = [
            Trace(
                trace_id=f"tr-{i}",
                project="bench",
                name="turn",
                started_at=ev.timestamp,
                status=TelemetryStatus.SUCCESS.value,
                spans=[
                    Span(
                        trace_id=f"tr-{i}",
                        name="llm",
                        attempts=[
                            ProviderAttempt(
                                provider=ev.provider,
                                model=ev.model,
                                prompt=ev.prompt,
                                content_captured=True,
                                status=TelemetryStatus.SUCCESS.value,
                            )
                        ],
                    )
                ],
            )
            for i, ev in enumerate(corpus)
        ]

        tracemalloc.start()
        t_an_0 = time.perf_counter()
        an_res = analyzer.analyze_corpus(corpus)
        an_ms = (time.perf_counter() - t_an_0) * 1000.0

        t_det_0 = time.perf_counter()
        det_res = detector.detect(traces)
        det_ms = (time.perf_counter() - t_det_0) * 1000.0
        _, peak_bytes = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        det_pairs = det_res[0].evidence.get("similar_pair_count", 0) if det_res else 0
        det_comps = det_res[0].evidence.get("comparisons_executed", 0) if det_res else 0
        results.append(
            {
                "events": n,
                "analyzer_ms": round(an_ms, 2),
                "analyzer_comparisons": an_res.total_compared,
                "analyzer_pairs": an_res.similar_pair_count,
                "detector_ms": round(det_ms, 2),
                "detector_comparisons": det_comps,
                "detector_pairs": det_pairs,
                "peak_memory_mb": round(peak_bytes / (1024 * 1024), 3),
            }
        )
    return results


if __name__ == "__main__":
    for row in run_similarity_benchmarks():
        print(row)
