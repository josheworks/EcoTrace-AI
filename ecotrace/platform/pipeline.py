"""Modular Event Processing Pipeline & Independent Detection Orchestrator."""

from __future__ import annotations

import logging
import queue
import threading
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from ecotrace.analysis.similarity import BuiltInVectorSimilarity
from ecotrace.events.schema import UnifiedEvent
from ecotrace.events.validation import validate_and_normalize_event
from ecotrace.impact.cost import CostCalculator
from ecotrace.platform.event_store import CloudTelemetryRepository
from ecotrace.platform.models import Project
from ecotrace.platform.usage import (
    PersistentUsageLedger,
    QuotaPolicy,
    QuotaStatus,
)
from ecotrace.storage.database import DatabaseAdapter
from ecotrace.utils.sanitization import RedactionConfig, sanitize_error_message

_logger = logging.getLogger("ecotrace.pipeline")


class SimilarityProvider(ABC):
    """Modular similarity scoring interface allowing future embedding model swap."""

    @property
    @abstractmethod
    def name(self) -> str:
        ...

    @abstractmethod
    def similarity(self, text_a: str, text_b: str) -> float:
        ...


class LexicalSimilarityProvider(SimilarityProvider):
    """Dependency-free TF-IDF / n-gram cosine similarity backend."""

    @property
    def name(self) -> str:
        return "lexical_tfidf_ngram"

    def similarity(self, text_a: str, text_b: str) -> float:
        return BuiltInVectorSimilarity.cosine_similarity(text_a, text_b)


class EmbeddingSimilarityProvider(SimilarityProvider):
    """Optional sentence-transformers embedding similarity provider."""

    def __init__(self, model_name: str = "all-MiniLM-L6-v2") -> None:
        from sentence_transformers import SentenceTransformer  # type: ignore

        self._model_name = model_name
        self._encoder = SentenceTransformer(model_name)

    @property
    def name(self) -> str:
        return f"sentence-transformers:{self._model_name}"

    def similarity(self, text_a: str, text_b: str) -> float:
        import numpy as np  # type: ignore

        vecs = self._encoder.encode([text_a, text_b])
        n1 = float(np.linalg.norm(vecs[0]))
        n2 = float(np.linalg.norm(vecs[1]))
        if n1 == 0.0 or n2 == 0.0:
            return 0.0
        return float(np.dot(vecs[0], vecs[1]) / (n1 * n2))


@dataclass
class DetectionConfig:
    """Configurable thresholds for exact duplicate, semantic similarity, and context detections."""

    similarity_threshold: float = 0.65
    large_input_tokens: int = 2000
    high_io_ratio: float = 15.0
    min_repeated_system_prompt: int = 3
    max_similarity_candidates: int = 60


@dataclass
class IngestionResult:
    """Outcome of processing a single UnifiedEvent."""

    event_id: str
    accepted: bool
    duplicate_replay: bool
    tenant_id: str
    project_id: str
    detections_triggered: int = 0
    quota_exceeded: bool = False
    quota_reason: Optional[str] = None
    quota_status: Optional[QuotaStatus] = None


def _prompt_to_text(prompt: Any) -> str:
    if prompt is None:
        return ""
    if isinstance(prompt, str):
        return prompt.strip()
    if isinstance(prompt, list):
        parts = [
            str(m.get("content", ""))
            for m in prompt
            if isinstance(m, dict) and m.get("content")
        ]
        return " ".join(parts).strip()
    return str(prompt).strip()


class CloudDetectionEngine:
    """Independent per-tenant detection engine operating on persisted UnifiedEvents."""

    def __init__(
        self,
        db: DatabaseAdapter,
        *,
        cost_calculator: Optional[CostCalculator] = None,
        similarity_provider: Optional[SimilarityProvider] = None,
        config: Optional[DetectionConfig] = None,
    ) -> None:
        self._db = db
        self._repo = CloudTelemetryRepository(db)
        self._cost_calculator = cost_calculator or CostCalculator()
        self._similarity = similarity_provider or LexicalSimilarityProvider()
        self._config = config or DetectionConfig()

    def process_event(self, event: UnifiedEvent) -> int:
        """Run exact duplicate, semantic similarity, and context detections for an event."""
        triggered = 0
        triggered += self._detect_exact_duplicate(event)
        triggered += self._detect_semantic_similarity(event)
        triggered += self._detect_context_efficiency(event)
        return triggered

    def _estimate_unit_cost(
        self, model: str, input_tokens: Optional[int], output_tokens: Optional[int]
    ) -> Optional[float]:
        if input_tokens is None or output_tokens is None:
            return None
        pricing = self._cost_calculator._pricing.get(model)
        if not pricing:
            return None
        return (input_tokens / 1000.0) * pricing.get("input", 0.0) + (
            output_tokens / 1000.0
        ) * pricing.get("output", 0.0)

    def _detect_exact_duplicate(self, event: UnifiedEvent) -> int:
        norm_hash = event.normalized_prompt_hash or event.prompt_hash
        if not norm_hash:
            return 0
        stats = self._repo.get_duplicate_hash_stats(
            tenant_id=event.tenant_id,
            project_id=event.project_id,
            normalized_prompt_hash=norm_hash,
        )
        count = stats["count"]
        if count < 2:
            return 0

        dup_count = count - 1
        samples = stats["samples"]
        first = samples[0] if samples else {}
        first_tokens = first.get("total_tokens")
        repeated_tokens: Optional[int] = None
        if stats["sum_tokens"] is not None and stats["tokens_count"] == count and first_tokens is not None:
            repeated_tokens = max(0, stats["sum_tokens"] - int(first_tokens))

        est_cost: Optional[float] = None
        first_cost = first.get("total_cost")
        if stats["sum_cost"] is not None and stats["cost_count"] == count and first_cost is not None:
            est_cost = round(max(0.0, stats["sum_cost"] - float(first_cost)), 6)
        elif repeated_tokens is not None and samples:
            repeat_costs: List[float] = []
            all_priced = True
            for s in samples[1:]:
                c = self._estimate_unit_cost(
                    s["model"], s.get("input_tokens"), s.get("output_tokens")
                )
                if c is None:
                    all_priced = False
                    break
                repeat_costs.append(c)
            if all_priced and repeat_costs:
                # Extrapolate only when all sampled repeats share known pricing
                avg_c = sum(repeat_costs) / len(repeat_costs)
                est_cost = round(avg_c * dup_count, 6)

        severity = "high" if dup_count >= 5 else ("medium" if dup_count >= 2 else "low")
        affected_ids = [s["event_id"] for s in samples]
        self._repo.upsert_detection(
            tenant_id=event.tenant_id,
            project_id=event.project_id,
            detection_type="exact_duplicate",
            fingerprint_hash=norm_hash,
            severity=severity,
            title=f"Exact duplicate prompt detected ({count} occurrences)",
            description=(
                f"Normalized prompt hash {norm_hash[:12]}... appeared {count} times "
                f"({dup_count} repeated call(s)) on {event.provider}/{event.model}."
            ),
            occurrence_count=count,
            repeated_tokens=repeated_tokens,
            estimated_cost_impact=est_cost,
            similarity_score=1.0,
            affected_event_ids=affected_ids,
            evidence={
                "normalized_prompt_hash": norm_hash,
                "duplicate_count": dup_count,
                "provider": event.provider,
                "model": event.model,
                "metric_type": "estimated_opportunity",
            },
        )
        return 1

    def _detect_semantic_similarity(self, event: UnifiedEvent) -> int:
        if not event.content_captured or event.prompt is None:
            return 0
        cur_txt = _prompt_to_text(event.prompt)
        if len(cur_txt) < 10:
            return 0

        candidates = self._repo.get_recent_captured_events(
            tenant_id=event.tenant_id,
            project_id=event.project_id,
            exclude_event_id=event.event_id,
            limit=self._config.max_similarity_candidates,
        )
        best_score = 0.0
        best_match: Optional[UnifiedEvent] = None
        cur_lower = cur_txt.lower()
        for cand in candidates:
            cand_txt = _prompt_to_text(cand.prompt)
            if not cand_txt or cand_txt.lower() == cur_lower:
                continue
            score = self._similarity.similarity(cur_txt, cand_txt)
            if score > best_score:
                best_score = score
                best_match = cand

        if best_match is None or best_score < self._config.similarity_threshold:
            return 0

        pair_ids = sorted([event.event_id, best_match.event_id])
        fp = f"sim_{pair_ids[0][:12]}_{pair_ids[1][:12]}"
        self._repo.upsert_detection(
            tenant_id=event.tenant_id,
            project_id=event.project_id,
            detection_type="semantic_similarity",
            fingerprint_hash=fp,
            severity="medium" if best_score >= 0.85 else "low",
            title=f"Similar prompt pair detected (score {best_score:.2f})",
            description=(
                f"Events {pair_ids[0][:12]} and {pair_ids[1][:12]} scored {best_score:.2f} "
                f"using {self._similarity.name}. Candidate for prompt standardization or semantic caching."
            ),
            occurrence_count=2,
            repeated_tokens=None,
            estimated_cost_impact=None,
            similarity_score=round(best_score, 4),
            affected_event_ids=pair_ids,
            evidence={
                "similarity_provider": self._similarity.name,
                "threshold": self._config.similarity_threshold,
                "caveat": "Similar prompts are optimization candidates, not guaranteed duplicates or claimed savings.",
            },
        )
        return 1

    @staticmethod
    def _merge_affected_ids(
        existing: Optional[Dict[str, Any]], event_id: str, limit: int = 50
    ) -> List[str]:
        prior = list(existing.get("affected_event_ids", [])) if existing else []
        if event_id not in prior:
            prior.append(event_id)
        return prior[-limit:]

    def _detect_context_efficiency(self, event: UnifiedEvent) -> int:
        triggered = 0
        if event.input_tokens is not None and event.input_tokens >= self._config.large_input_tokens:
            fp = f"large_ctx_{event.model}"
            existing = self._repo.get_detection(
                tenant_id=event.tenant_id,
                project_id=event.project_id,
                detection_type="context_efficiency",
                fingerprint_hash=fp,
            )
            prior_ids = list(existing.get("affected_event_ids", [])) if existing else []
            if existing is None:
                occ_count = 1
            elif event.event_id in prior_ids:
                occ_count = int(existing["occurrence_count"])
            else:
                occ_count = int(existing["occurrence_count"]) + 1
            affected_ids = self._merge_affected_ids(existing, event.event_id)

            skewed = (
                event.output_tokens is not None
                and event.output_tokens > 0
                and (event.input_tokens / event.output_tokens) >= self._config.high_io_ratio
            )
            prev_skewed = bool(existing and existing.get("evidence", {}).get("high_io_ratio"))
            severity = "medium" if (skewed or prev_skewed) else "low"
            prev_max_in = existing.get("evidence", {}).get("max_input_tokens", 0) if existing else 0
            max_in = max(int(prev_max_in or 0), int(event.input_tokens))

            self._repo.upsert_detection(
                tenant_id=event.tenant_id,
                project_id=event.project_id,
                detection_type="context_efficiency",
                fingerprint_hash=fp,
                severity=severity,
                title=f"Large input payload on {event.model} ({occ_count} request(s), up to {max_in} input tokens)",
                description=(
                    f"Input token count ({event.input_tokens}) exceeded threshold {self._config.large_input_tokens}. "
                    "Review context chunks, RAG top-k, or prompt verbosity."
                ),
                occurrence_count=occ_count,
                repeated_tokens=None,
                estimated_cost_impact=None,
                similarity_score=None,
                affected_event_ids=affected_ids,
                evidence={
                    "input_tokens": event.input_tokens,
                    "max_input_tokens": max_in,
                    "output_tokens": event.output_tokens,
                    "high_io_ratio": skewed or prev_skewed,
                    "model": event.model,
                },
            )
            triggered += 1

        sys_hash = event.prompt_metadata.get("system_prompt_hash")
        if sys_hash:
            row = self._db.fetchone(
                """
                SELECT COUNT(*) AS cnt
                FROM unified_events
                WHERE tenant_id = ? AND project_id = ? AND system_prompt_hash = ?
                """,
                (event.tenant_id, event.project_id, str(sys_hash)),
            )
            cnt = int(row["cnt"]) if row else 0
            if cnt >= self._config.min_repeated_system_prompt:
                ev_rows = self._db.fetchall(
                    """
                    SELECT event_id
                    FROM unified_events
                    WHERE tenant_id = ? AND project_id = ? AND system_prompt_hash = ?
                    ORDER BY timestamp ASC
                    LIMIT 50
                    """,
                    (event.tenant_id, event.project_id, str(sys_hash)),
                )
                affected_sys_ids = [r["event_id"] for r in ev_rows] or [event.event_id]
                self._repo.upsert_detection(
                    tenant_id=event.tenant_id,
                    project_id=event.project_id,
                    detection_type="context_efficiency",
                    fingerprint_hash=f"sys_prefix_{sys_hash[:24]}",
                    severity="medium",
                    title=f"Repeated system instruction context ({cnt} requests)",
                    description=(
                        f"Identical system prompt prefix ({sys_hash[:12]}...) appeared across {cnt} requests. "
                        "Consider provider prompt caching or shorter instructions."
                    ),
                    occurrence_count=cnt,
                    repeated_tokens=None,
                    estimated_cost_impact=None,
                    similarity_score=None,
                    affected_event_ids=affected_sys_ids,
                    evidence={"system_prompt_hash": sys_hash, "occurrences": cnt},
                )
                triggered += 1

        return triggered


class EventProcessingPipeline:
    """11-stage ingestion & detection pipeline shared by SDK and Proxy events."""

    def __init__(
        self,
        db: DatabaseAdapter,
        *,
        cost_calculator: Optional[CostCalculator] = None,
        redaction_config: Optional[RedactionConfig] = None,
        background_detection: bool = False,
        detection_engine: Optional[CloudDetectionEngine] = None,
        usage_ledger: Optional[PersistentUsageLedger] = None,
    ) -> None:
        self._db = db
        self._repo = CloudTelemetryRepository(db)
        self._redaction_config = redaction_config
        self._usage_ledger = usage_ledger
        self._detection = detection_engine or CloudDetectionEngine(
            db, cost_calculator=cost_calculator
        )
        self._background = background_detection
        self._queue: Optional[queue.Queue[Optional[UnifiedEvent]]] = (
            queue.Queue(maxsize=2000) if background_detection else None
        )
        self._worker: Optional[threading.Thread] = None
        self._closing = threading.Event()
        self._stop = threading.Event()
        self._cond = threading.Condition()
        self._in_flight = 0
        self._drained_count = 0
        self._dropped_on_shutdown = 0
        self._shutdown_deadline: Optional[float] = None
        if background_detection:
            self._start_worker()

    def _start_worker(self) -> None:
        if self._worker is not None and self._worker.is_alive():
            return
        self._closing.clear()
        self._stop.clear()
        self._shutdown_deadline = None
        self._worker = threading.Thread(
            target=self._run_worker,
            name="ecotrace-detection-worker",
            daemon=True,
        )
        self._worker.start()

    def _drain_unprocessed_on_exit(self) -> int:
        if self._queue is None:
            return 0
        discarded = 0
        while True:
            try:
                item = self._queue.get_nowait()
                self._queue.task_done()
                if item is not None:
                    discarded += 1
            except queue.Empty:
                break
        if discarded:
            with self._cond:
                self._dropped_on_shutdown += discarded
                self._cond.notify_all()
        return discarded

    def _run_worker(self) -> None:
        assert self._queue is not None
        while not self._stop.is_set():
            if self._closing.is_set() and (
                self._shutdown_deadline is not None
                and time.monotonic() >= self._shutdown_deadline
            ):
                break
            try:
                ev = self._queue.get(timeout=0.05)
            except queue.Empty:
                if self._closing.is_set():
                    break
                continue
            if ev is None:
                self._queue.task_done()
                with self._cond:
                    self._cond.notify_all()
                if self._closing.is_set() and self._queue.empty():
                    break
                continue
            with self._cond:
                self._in_flight += 1
            try:
                self._detection.process_event(ev)
                with self._cond:
                    self._drained_count += 1
            except Exception as exc:
                _logger.warning("Background detection error: %s", sanitize_error_message(exc))
            finally:
                self._queue.task_done()
                with self._cond:
                    self._in_flight = max(0, self._in_flight - 1)
                    self._cond.notify_all()
        if self._closing.is_set():
            self._drain_unprocessed_on_exit()

    def _dispatch_detections(self, event: UnifiedEvent) -> int:
        if (
            self._background
            and self._queue is not None
            and not self._closing.is_set()
            and not self._stop.is_set()
        ):
            try:
                self._queue.put_nowait(event)
                return 0
            except queue.Full:
                return self._detection.process_event(event)
        return self._detection.process_event(event)

    def process_unified_event(self, event: UnifiedEvent) -> IngestionResult:
        """Idempotently persist an already-validated UnifiedEvent, record usage, and run detections."""
        if self._usage_ledger is not None:
            with self._db.connection() as conn:
                inserted = self._repo.insert_event_idempotent(event, conn=conn)
                if inserted:
                    self._usage_ledger.record_unified_event(event, conn=conn)
        else:
            inserted = self._repo.insert_event_idempotent(event)
        detections_triggered = self._dispatch_detections(event) if inserted else 0

        return IngestionResult(
            event_id=event.event_id,
            accepted=True,
            duplicate_replay=not inserted,
            tenant_id=event.tenant_id,
            project_id=event.project_id,
            detections_triggered=detections_triggered,
        )

    def process_unified_event_with_quota(
        self,
        event: UnifiedEvent,
        *,
        project: Project,
        default_policy: Optional[QuotaPolicy] = None,
        usage_ledger: Optional[PersistentUsageLedger] = None,
        statement_timeout_ms: Optional[int] = None,
    ) -> IngestionResult:
        """Atomically enforce project quota, persist event, and record usage across workers."""
        ledger = usage_ledger or self._usage_ledger
        if ledger is None:
            return self.process_unified_event(event)

        policy = ledger.resolve_effective_quota(project, default_policy)
        inserted = False
        with ledger.atomic_project_transaction(
            project.project_id, statement_timeout_ms=statement_timeout_ms
        ) as conn:
            already_recorded, status = ledger.check_quota_and_replay_on_conn(
                conn, project.project_id, event.event_id, policy
            )
            if not already_recorded and status is not None and not status.allowed:
                return IngestionResult(
                    event_id=event.event_id,
                    accepted=False,
                    duplicate_replay=False,
                    tenant_id=event.tenant_id,
                    project_id=event.project_id,
                    detections_triggered=0,
                    quota_exceeded=True,
                    quota_reason=status.reason,
                    quota_status=status,
                )
            inserted = self._repo.insert_event_idempotent(event, conn=conn)
            if inserted:
                ledger.record_unified_event(event, conn=conn)

        detections_triggered = self._dispatch_detections(event) if inserted else 0
        return IngestionResult(
            event_id=event.event_id,
            accepted=True,
            duplicate_replay=not inserted,
            tenant_id=event.tenant_id,
            project_id=event.project_id,
            detections_triggered=detections_triggered,
        )

    def finalize_proxy_event(self, event: UnifiedEvent) -> IngestionResult:
        """Finalize a proxy UnifiedEvent, updating any pending quota slot atomically."""
        if self._usage_ledger is None:
            return self.process_unified_event(event)

        inserted = False
        with self._usage_ledger.atomic_project_transaction(event.project_id) as conn:
            inserted = self._repo.insert_event_idempotent(event, conn=conn)
            if inserted:
                self._usage_ledger.finalize_proxy_event_on_conn(conn, event)

        detections_triggered = self._dispatch_detections(event) if inserted else 0
        return IngestionResult(
            event_id=event.event_id,
            accepted=True,
            duplicate_replay=not inserted,
            tenant_id=event.tenant_id,
            project_id=event.project_id,
            detections_triggered=detections_triggered,
        )

    def process_raw_event(
        self,
        payload: Dict[str, Any],
        *,
        project: Project,
    ) -> IngestionResult:
        """Validate, normalize, redact, idempotently persist, and trigger detection."""
        event = validate_and_normalize_event(
            payload,
            tenant_id=project.tenant_id,
            project_id=project.project_id,
            allow_content_capture=project.capture_content_allowed,
            redaction_config=self._redaction_config,
        )
        return self.process_unified_event(event)

    def process_raw_event_with_quota(
        self,
        payload: Dict[str, Any],
        *,
        project: Project,
        default_policy: Optional[QuotaPolicy] = None,
        usage_ledger: Optional[PersistentUsageLedger] = None,
        statement_timeout_ms: Optional[int] = None,
    ) -> IngestionResult:
        """Validate, normalize, redact, atomically check quota, persist, and detect."""
        event = validate_and_normalize_event(
            payload,
            tenant_id=project.tenant_id,
            project_id=project.project_id,
            allow_content_capture=project.capture_content_allowed,
            redaction_config=self._redaction_config,
        )
        return self.process_unified_event_with_quota(
            event,
            project=project,
            default_policy=default_policy,
            usage_ledger=usage_ledger,
            statement_timeout_ms=statement_timeout_ms,
        )

    def stats(self) -> Dict[str, Any]:
        with self._cond:
            return {
                "background": bool(self._background),
                "pending_count": self._queue.qsize() if self._queue is not None else 0,
                "in_flight": self._in_flight,
                "drained_count": self._drained_count,
                "dropped_on_shutdown": self._dropped_on_shutdown,
                "closing": self._closing.is_set(),
                "worker_alive": bool(self._worker is not None and self._worker.is_alive()),
            }

    def flush(self, timeout: float = 5.0) -> bool:
        """Wait up to `timeout` seconds for queued and in-flight background detections to finish."""
        if self._queue is None:
            return True
        deadline = time.monotonic() + max(0.05, float(timeout))
        with self._cond:
            while (not self._queue.empty()) or self._in_flight > 0:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    return False
                self._cond.wait(timeout=min(0.05, rem))
            return True

    def stop(self, timeout: float = 5.0) -> Dict[str, Any]:
        """Drain queued detections within bounded `timeout` without deadlocking on full queues."""
        eff_timeout = max(0.05, float(timeout))
        if self._shutdown_deadline is None:
            self._shutdown_deadline = time.monotonic() + eff_timeout
        self._closing.set()
        with self._cond:
            self._cond.notify_all()
        if self._queue is not None and self._worker is not None and self._worker.is_alive():
            self._worker.join(timeout=eff_timeout)
            if self._worker.is_alive():
                self._stop.set()
                self._worker.join(timeout=0.2)
                self._drain_unprocessed_on_exit()
        elif self._queue is not None and not self._queue.empty():
            self._drain_unprocessed_on_exit()
        st = self.stats()
        if st["dropped_on_shutdown"] > 0:
            _logger.warning(
                "Pipeline shutdown reached timeout; drained=%d, unprocessed=%d",
                st["drained_count"],
                st["dropped_on_shutdown"],
            )
        return st
