"""Self-hosted and SaaS deployment primitives (Milestone M7)."""

from __future__ import annotations

import os
import queue
import threading
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional

from ecotrace.exceptions import ConfigurationError
from ecotrace.storage.base import BaseStorage
from ecotrace.storage.models import Trace


@dataclass
class DeploymentConfig:
    """Environment-driven configuration for self-hosted or SaaS platform deployments."""

    mode: str = "self_hosted"  # 'self_hosted' or 'saas'
    host: str = "127.0.0.1"
    port: int = 8000
    storage_backend: str = "sqlite"  # 'sqlite' or 'postgres'
    sqlite_path: str = "ecotrace.db"
    database_url: Optional[str] = None
    admin_token: Optional[str] = None
    retention_days: Optional[int] = None
    batch_size: int = 50
    flush_interval_seconds: float = 1.0

    def __post_init__(self) -> None:
        if self.mode not in ("self_hosted", "saas"):
            raise ConfigurationError(f"Unsupported deployment mode: {self.mode!r}")
        if self.storage_backend not in ("sqlite", "postgres"):
            raise ConfigurationError(
                f"Unsupported deployment storage backend: {self.storage_backend!r}"
            )
        if self.storage_backend == "postgres" and not self.database_url:
            raise ConfigurationError(
                "database_url (ECOTRACE_DATABASE_URL) is required for postgres backend."
            )

    @classmethod
    def from_env(cls) -> "DeploymentConfig":
        ret_raw = os.environ.get("ECOTRACE_RETENTION_DAYS")
        return cls(
            mode=os.environ.get("ECOTRACE_MODE", "self_hosted"),
            host=os.environ.get("ECOTRACE_HOST", "127.0.0.1"),
            port=int(os.environ.get("ECOTRACE_PORT", "8000")),
            storage_backend=os.environ.get("ECOTRACE_STORAGE_BACKEND", "sqlite"),
            sqlite_path=os.environ.get("ECOTRACE_DB_PATH", "ecotrace.db"),
            database_url=os.environ.get("ECOTRACE_DATABASE_URL"),
            admin_token=os.environ.get("ECOTRACE_ADMIN_TOKEN"),
            retention_days=int(ret_raw) if ret_raw else None,
            batch_size=int(os.environ.get("ECOTRACE_BATCH_SIZE", "50")),
            flush_interval_seconds=float(
                os.environ.get("ECOTRACE_FLUSH_INTERVAL", "1.0")
            ),
        )


class UsageMeter:
    """Thread-safe per-project usage metering for SaaS quotas and billing diagnostics."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._counts: Dict[str, Dict[str, int]] = defaultdict(
            lambda: {
                "ingested_traces": 0,
                "ingested_attempts": 0,
                "reported_tokens": 0,
            }
        )

    def record_trace(self, trace: Trace) -> None:
        project_key = trace.project or "default"
        usage = trace.usage_summary
        tokens = (
            int(usage["reported_total_tokens"] or 0)
            if usage.get("usage_available")
            else 0
        )
        with self._lock:
            bucket = self._counts[project_key]
            bucket["ingested_traces"] += 1
            bucket["ingested_attempts"] += trace.total_attempts
            bucket["reported_tokens"] += tokens

    def get_usage(self, project_id: str) -> Dict[str, int]:
        with self._lock:
            return dict(
                self._counts.get(
                    project_id,
                    {"ingested_traces": 0, "ingested_attempts": 0, "reported_tokens": 0},
                )
            )

    def snapshot(self) -> Dict[str, Dict[str, int]]:
        with self._lock:
            return {k: dict(v) for k, v in self._counts.items()}


class TelemetryBatchProcessor:
    """Bounded background ingestion queue with safe flush and graceful shutdown."""

    def __init__(
        self,
        storage: BaseStorage,
        *,
        max_queue_size: int = 1000,
        batch_size: int = 50,
        flush_interval_seconds: float = 0.2,
        usage_meter: Optional[UsageMeter] = None,
        on_error: Optional[Callable[[BaseException], None]] = None,
    ) -> None:
        self._storage = storage
        self._queue: queue.Queue[Optional[Trace]] = queue.Queue(maxsize=max_queue_size)
        self._batch_size = max(1, batch_size)
        self._flush_interval = flush_interval_seconds
        self._usage_meter = usage_meter
        self._on_error = on_error
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._processed_count = 0
        self._dropped_count = 0
        self._lock = threading.Lock()

    @property
    def processed_count(self) -> int:
        with self._lock:
            return self._processed_count

    @property
    def dropped_count(self) -> int:
        with self._lock:
            return self._dropped_count

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._worker, name="ecotrace-batch-ingest", daemon=True
        )
        self._thread.start()

    def enqueue(self, trace: Trace) -> bool:
        """Enqueue a trace non-blockingly; drops safely if bounded queue is full."""
        try:
            self._queue.put_nowait(trace)
            return True
        except queue.Full:
            with self._lock:
                self._dropped_count += 1
            return False

    def _flush_batch(self, batch: List[Trace]) -> None:
        for trace in batch:
            try:
                self._storage.save_trace(trace)
                if self._usage_meter is not None:
                    self._usage_meter.record_trace(trace)
                with self._lock:
                    self._processed_count += 1
            except Exception as exc:
                if self._on_error is not None:
                    self._on_error(exc)

    def _worker(self) -> None:
        batch: List[Trace] = []
        while not self._stop_event.is_set():
            try:
                item = self._queue.get(timeout=self._flush_interval)
                if item is None:
                    break
                batch.append(item)
                while len(batch) < self._batch_size:
                    try:
                        nxt = self._queue.get_nowait()
                        if nxt is None:
                            self._stop_event.set()
                            break
                        batch.append(nxt)
                    except queue.Empty:
                        break
                self._flush_batch(batch)
                batch.clear()
            except queue.Empty:
                if batch:
                    self._flush_batch(batch)
                    batch.clear()

        # Drain remaining items cleanly on stop
        while True:
            try:
                item = self._queue.get_nowait()
                if item is not None:
                    batch.append(item)
            except queue.Empty:
                break
        if batch:
            self._flush_batch(batch)

    def flush_and_stop(self, timeout: float = 5.0) -> None:
        """Flush pending traces and stop the background worker cleanly."""
        self._stop_event.set()
        try:
            self._queue.put_nowait(None)
        except queue.Full:
            pass
        if self._thread is not None:
            self._thread.join(timeout=timeout)


def enforce_retention(
    storage: BaseStorage,
    *,
    project: str,
    retention_days: int,
    now: Optional[datetime] = None,
) -> int:
    """Count or report expired traces older than `retention_days` (safe helper)."""
    if retention_days <= 0:
        return 0
    cutoff = (now or datetime.now(timezone.utc)) - timedelta(days=retention_days)
    traces = storage.get_traces(project=project, limit=10000)
    expired = [t for t in traces if t.started_at < cutoff]
    return len(expired)
