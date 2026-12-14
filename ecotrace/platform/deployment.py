"""Self-hosted and SaaS deployment primitives (Milestone M7)."""

from __future__ import annotations

import ipaddress
import os
import queue
import threading
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional

from ecotrace.exceptions import ConfigurationError
from ecotrace.platform.usage import PersistentUsageLedger
from ecotrace.storage.base import BaseStorage
from ecotrace.storage.models import Trace
from ecotrace.utils.sanitization import sanitize_error_message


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
    allow_open_registration: bool = False
    require_dashboard_auth: Optional[bool] = None
    cors_origins: List[str] = field(default_factory=list)
    cors_allow_credentials: bool = False
    retention_days: Optional[int] = None
    batch_size: int = 50
    flush_interval_seconds: float = 1.0
    max_request_bytes: int = 1_048_576
    max_batch_size: int = 100
    rate_limit_requests: int = 120
    rate_limit_window_seconds: int = 60
    rate_limit_backend: str = "auto"  # 'auto', 'memory', or 'database'
    default_max_logical_requests: Optional[int] = None
    default_max_reported_tokens: Optional[int] = None
    ingestion_timeout_seconds: float = 10.0
    workers: int = 1
    log_level: str = "INFO"
    similarity_threshold: float = 0.65
    proxy_upstream_url: Optional[str] = None
    proxy_timeout_seconds: float = 60.0
    proxy_max_retries: int = 0
    proxy_capture_content: bool = False
    proxy_allowed_upstreams: List[str] = field(default_factory=list)
    proxy_require_https: bool = True
    trusted_proxies: List[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if self.admin_token == "":
            self.admin_token = None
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
        if self.require_dashboard_auth is None:
            self.require_dashboard_auth = self.mode == "saas"
        if not self.cors_origins and self.mode == "self_hosted":
            self.cors_origins = [
                f"http://127.0.0.1:{self.port}",
                f"http://localhost:{self.port}",
            ]
        if "*" in self.cors_origins and self.cors_allow_credentials:
            raise ConfigurationError(
                "Insecure CORS configuration: allow_credentials=True cannot be combined with wildcard '*' origin."
            )
        if self.mode == "saas" and not self.proxy_require_https:
            raise ConfigurationError(
                "Insecure proxy configuration: proxy_require_https must be True in 'saas' mode."
            )
        cleaned_proxies: List[str] = []
        for raw_proxy in self.trusted_proxies:
            item = str(raw_proxy).strip()
            if not item:
                continue
            try:
                ipaddress.ip_network(item, strict=False)
            except ValueError as exc:
                raise ConfigurationError(
                    f"Invalid trusted_proxies entry {raw_proxy!r}: must be a valid IP or CIDR range"
                ) from exc
            cleaned_proxies.append(item)
        self.trusted_proxies = cleaned_proxies
        self.rate_limit_backend = str(self.rate_limit_backend or "auto").strip().lower()
        if self.rate_limit_backend not in ("auto", "memory", "database"):
            raise ConfigurationError(
                f"Unsupported rate_limit_backend: {self.rate_limit_backend!r}; expected 'auto', 'memory', or 'database'"
            )
        for qname, qval in (
            ("default_max_logical_requests", self.default_max_logical_requests),
            ("default_max_reported_tokens", self.default_max_reported_tokens),
        ):
            if qval is not None and (isinstance(qval, bool) or not isinstance(qval, int) or qval <= 0):
                raise ConfigurationError(f"{qname} must be a positive integer or None")

    @classmethod
    def from_env(cls) -> "DeploymentConfig":
        ret_raw = os.environ.get("ECOTRACE_RETENTION_DAYS")
        raw_origins = os.environ.get("ECOTRACE_CORS_ORIGINS", "")
        origins = [o.strip() for o in raw_origins.split(",") if o.strip()]
        req_dash_raw = os.environ.get("ECOTRACE_REQUIRE_DASHBOARD_AUTH")
        req_dash = (
            req_dash_raw.lower() == "true" if req_dash_raw is not None else None
        )
        raw_upstreams = os.environ.get("ECOTRACE_PROXY_ALLOWED_UPSTREAMS", "")
        allowed_upstreams = [u.strip() for u in raw_upstreams.split(",") if u.strip()]
        raw_trusted_proxies = os.environ.get("ECOTRACE_TRUSTED_PROXIES", "")
        trusted_proxies = [p.strip() for p in raw_trusted_proxies.split(",") if p.strip()]
        raw_def_req = os.environ.get("ECOTRACE_DEFAULT_MAX_LOGICAL_REQUESTS")
        raw_def_tok = os.environ.get("ECOTRACE_DEFAULT_MAX_REPORTED_TOKENS")
        return cls(
            mode=os.environ.get("ECOTRACE_MODE", "self_hosted"),
            host=os.environ.get("ECOTRACE_HOST", "127.0.0.1"),
            port=int(os.environ.get("ECOTRACE_PORT", "8000")),
            storage_backend=os.environ.get("ECOTRACE_STORAGE_BACKEND", "sqlite"),
            sqlite_path=os.environ.get("ECOTRACE_DB_PATH", "ecotrace.db"),
            database_url=os.environ.get("ECOTRACE_DATABASE_URL"),
            admin_token=os.environ.get("ECOTRACE_ADMIN_TOKEN") or None,
            allow_open_registration=(
                os.environ.get("ECOTRACE_ALLOW_OPEN_REGISTRATION", "false").lower()
                == "true"
            ),
            require_dashboard_auth=req_dash,
            cors_origins=origins,
            cors_allow_credentials=(
                os.environ.get("ECOTRACE_CORS_ALLOW_CREDENTIALS", "false").lower()
                == "true"
            ),
            retention_days=int(ret_raw) if ret_raw else None,
            batch_size=int(os.environ.get("ECOTRACE_BATCH_SIZE", "50")),
            flush_interval_seconds=float(
                os.environ.get("ECOTRACE_FLUSH_INTERVAL", "1.0")
            ),
            max_request_bytes=int(os.environ.get("ECOTRACE_MAX_REQUEST_BYTES", "1048576")),
            max_batch_size=int(os.environ.get("ECOTRACE_MAX_BATCH_SIZE", "100")),
            rate_limit_requests=int(os.environ.get("ECOTRACE_RATE_LIMIT_REQUESTS", "120")),
            rate_limit_window_seconds=int(
                os.environ.get("ECOTRACE_RATE_LIMIT_WINDOW_SECONDS", "60")
            ),
            rate_limit_backend=os.environ.get("ECOTRACE_RATE_LIMIT_BACKEND", "auto"),
            default_max_logical_requests=int(raw_def_req) if raw_def_req else None,
            default_max_reported_tokens=int(raw_def_tok) if raw_def_tok else None,
            ingestion_timeout_seconds=float(
                os.environ.get("ECOTRACE_INGESTION_TIMEOUT_SECONDS", "10.0")
            ),
            workers=int(os.environ.get("ECOTRACE_WORKERS", "1")),
            log_level=os.environ.get("ECOTRACE_LOG_LEVEL", "INFO"),
            similarity_threshold=float(
                os.environ.get("ECOTRACE_SIMILARITY_THRESHOLD", "0.65")
            ),
            proxy_upstream_url=os.environ.get("ECOTRACE_PROXY_UPSTREAM_URL") or None,
            proxy_timeout_seconds=float(
                os.environ.get("ECOTRACE_PROXY_TIMEOUT_SECONDS", "60.0")
            ),
            proxy_max_retries=max(0, int(os.environ.get("ECOTRACE_PROXY_MAX_RETRIES", "0"))),
            proxy_capture_content=(
                os.environ.get("ECOTRACE_PROXY_CAPTURE_CONTENT", "false").lower() == "true"
            ),
            proxy_allowed_upstreams=allowed_upstreams,
            proxy_require_https=(
                os.environ.get("ECOTRACE_PROXY_REQUIRE_HTTPS", "true").lower() == "true"
            ),
            trusted_proxies=trusted_proxies,
        )


class UsageMeter:
    """Per-project usage accounting helper (delegates to PersistentUsageLedger if supplied)."""

    def __init__(self, ledger: Optional[PersistentUsageLedger] = None) -> None:
        self._lock = threading.RLock()
        self._ledger = ledger
        self._seen_trace_ids: set[tuple[str, str]] = set()
        self._counts: Dict[str, Dict[str, int]] = defaultdict(
            lambda: {
                "ingested_traces": 0,
                "ingested_attempts": 0,
                "reported_tokens": 0,
            }
        )

    def record_trace(self, trace: Trace) -> bool:
        project_key = trace.project or "default"
        if self._ledger is not None:
            return self._ledger.record_trace_ingestion(trace)
        usage = trace.usage_summary
        tokens = (
            int(usage["reported_total_tokens"] or 0)
            if usage.get("usage_available")
            else 0
        )
        with self._lock:
            dedup_key = (project_key, trace.trace_id)
            if dedup_key in self._seen_trace_ids:
                return False
            self._seen_trace_ids.add(dedup_key)
            bucket = self._counts[project_key]
            bucket["ingested_traces"] += 1
            bucket["ingested_attempts"] += trace.total_attempts
            bucket["reported_tokens"] += tokens
            return True

    def get_usage(self, project_id: str) -> Dict[str, Any]:
        if self._ledger is not None:
            return self._ledger.get_project_usage(project_id)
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
    """Bounded background ingestion queue with drop metrics, safe flush, and graceful shutdown."""

    def __init__(
        self,
        storage: BaseStorage,
        *,
        max_queue_size: int = 1000,
        batch_size: int = 50,
        flush_interval_seconds: float = 0.2,
        usage_meter: Optional[UsageMeter] = None,
        on_error: Optional[Callable[[BaseException], None]] = None,
        on_drop: Optional[Callable[[Trace], None]] = None,
    ) -> None:
        self._storage = storage
        self._queue: queue.Queue[Optional[Trace]] = queue.Queue(maxsize=max_queue_size)
        self._batch_size = max(1, batch_size)
        self._flush_interval = flush_interval_seconds
        self._usage_meter = usage_meter
        self._on_error = on_error
        self._on_drop = on_drop
        self._stop_event = threading.Event()
        self._flush_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._processed_count = 0
        self._dropped_count = 0
        self._failed_count = 0
        self._last_error: Optional[str] = None
        self._lock = threading.Lock()

    @property
    def processed_count(self) -> int:
        with self._lock:
            return self._processed_count

    @property
    def dropped_count(self) -> int:
        with self._lock:
            return self._dropped_count

    @property
    def failed_count(self) -> int:
        with self._lock:
            return self._failed_count

    @property
    def last_error(self) -> Optional[str]:
        with self._lock:
            return self._last_error

    @property
    def pending_count(self) -> int:
        return self._queue.qsize()

    def stats(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "processed_count": self._processed_count,
                "dropped_count": self._dropped_count,
                "failed_count": self._failed_count,
                "pending_count": self._queue.qsize(),
                "last_error": self._last_error,
                "worker_alive": bool(self._thread and self._thread.is_alive()),
            }

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._worker, name="ecotrace-batch-ingest", daemon=True
        )
        self._thread.start()

    def enqueue(self, trace: Trace) -> bool:
        """Enqueue a trace non-blockingly; drops safely and tracks metric if full."""
        if self._stop_event.is_set():
            with self._lock:
                self._dropped_count += 1
            if self._on_drop is not None:
                try:
                    self._on_drop(trace)
                except Exception:
                    pass
            return False
        try:
            self._queue.put_nowait(trace)
            return True
        except queue.Full:
            with self._lock:
                self._dropped_count += 1
            if self._on_drop is not None:
                try:
                    self._on_drop(trace)
                except Exception:
                    pass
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
                with self._lock:
                    self._failed_count += 1
                    self._last_error = sanitize_error_message(exc)
                if self._on_error is not None:
                    try:
                        self._on_error(exc)
                    except Exception:
                        pass

    def _worker(self) -> None:
        batch: List[Trace] = []
        while not self._stop_event.is_set():
            try:
                item = self._queue.get(timeout=self._flush_interval)
                if item is None:
                    self._queue.task_done()
                    break
                batch.append(item)
                self._queue.task_done()
                while len(batch) < self._batch_size:
                    try:
                        nxt = self._queue.get_nowait()
                        self._queue.task_done()
                        if nxt is None:
                            self._stop_event.set()
                            break
                        batch.append(nxt)
                    except queue.Empty:
                        break
                self._flush_batch(batch)
                batch.clear()
                self._flush_event.set()
            except queue.Empty:
                if batch:
                    self._flush_batch(batch)
                    batch.clear()
                self._flush_event.set()

        # Drain remaining items cleanly on stop
        while True:
            try:
                item = self._queue.get_nowait()
                self._queue.task_done()
                if item is not None:
                    batch.append(item)
            except queue.Empty:
                break
        if batch:
            self._flush_batch(batch)
        self._flush_event.set()

    def flush(self, timeout: float = 5.0) -> bool:
        """Wait until currently queued traces have been flushed to storage."""
        if self._thread is None or not self._thread.is_alive():
            # Flush synchronously if worker wasn't started
            batch: List[Trace] = []
            while True:
                try:
                    item = self._queue.get_nowait()
                    if item is not None:
                        batch.append(item)
                except queue.Empty:
                    break
            if batch:
                self._flush_batch(batch)
            return True

        deadline = threading.Event()
        import time

        end = time.monotonic() + timeout
        while not self._queue.empty() and time.monotonic() < end:
            self._flush_event.clear()
            self._flush_event.wait(timeout=min(0.05, max(0.001, end - time.monotonic())))
        return self._queue.empty()

    def flush_and_stop(self, timeout: float = 5.0) -> None:
        """Flush pending traces and stop the background worker cleanly without leaking threads."""
        self._stop_event.set()
        if self._thread is not None and self._thread.is_alive():
            try:
                self._queue.put(None, timeout=0.5)
            except queue.Full:
                pass
            self._thread.join(timeout=timeout)
        else:
            self.flush(timeout=timeout)

    def __enter__(self) -> "TelemetryBatchProcessor":
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.flush_and_stop()


def enforce_retention(
    storage: BaseStorage,
    *,
    project: str,
    retention_days: int,
    now: Optional[datetime] = None,
    dry_run: bool = False,
) -> int:
    """Delete (or count if dry_run=True) traces older than `retention_days`."""
    if retention_days <= 0:
        return 0
    cutoff = (now or datetime.now(timezone.utc)) - timedelta(days=retention_days)
    if dry_run:
        traces = storage.get_traces(project=project, limit=10000)
        return sum(1 for t in traces if t.started_at < cutoff)
    delete_fn = getattr(storage, "delete_traces_before", None)
    if callable(delete_fn):
        return int(delete_fn(project=project, cutoff=cutoff))
    return 0
