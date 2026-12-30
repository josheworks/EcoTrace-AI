"""Self-hosted and SaaS deployment primitives (Milestone M7)."""

from __future__ import annotations

import ipaddress
import logging
import os
import queue
import threading
import uuid
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import urlsplit

from ecotrace.exceptions import ConfigurationError
from ecotrace.platform.event_store import CloudTelemetryRepository, to_utc_iso
from ecotrace.storage.database import DatabaseAdapter, _translate_placeholders
from ecotrace.platform.store import PlatformStore
from ecotrace.platform.usage import PersistentUsageLedger
from ecotrace.storage.base import BaseStorage
from ecotrace.storage.models import Trace
from ecotrace.utils.sanitization import sanitize_error_message

_deploy_logger = logging.getLogger("ecotrace.platform.deployment")


def _env_alias(ecotrace_name: str, default: Optional[str] = None) -> Optional[str]:
    """Read `ECOTRACE_*` environment variables with seamless `ADOMO_*` alias fallback."""
    val = os.environ.get(ecotrace_name)
    if val is not None:
        return val
    if ecotrace_name.startswith("ECOTRACE_"):
        adomo_name = "ADOMO_" + ecotrace_name[len("ECOTRACE_") :]
        adomo_val = os.environ.get(adomo_name)
        if adomo_val is not None:
            return adomo_val
    return default


def _parse_int_env(ecotrace_name: str, default: int) -> int:
    """Parse an optional integer environment setting strictly, raising ConfigurationError on bad input."""
    raw = _env_alias(ecotrace_name)
    if raw is None or not str(raw).strip():
        return default
    cleaned = str(raw).strip()
    try:
        return int(cleaned)
    except ValueError as exc:
        raise ConfigurationError(
            f"Invalid integer value for {ecotrace_name}: {raw!r}"
        ) from exc


def _parse_optional_positive_int_env(ecotrace_name: str) -> Optional[int]:
    """Parse an optional positive integer env var (with `ADOMO_*` alias), raising on invalid values."""
    raw = _env_alias(ecotrace_name)
    if raw is None:
        return None
    cleaned = str(raw).strip()
    if not cleaned:
        return None
    try:
        val = int(cleaned)
    except ValueError as exc:
        raise ConfigurationError(
            f"Invalid integer value for {ecotrace_name}: {raw!r}"
        ) from exc
    if val <= 0:
        raise ConfigurationError(
            f"{ecotrace_name} must be a positive integer, got {raw!r}"
        )
    return val


def is_loopback_host(host: Optional[str]) -> bool:
    """Return True if `host` unambiguously resolves to a loopback interface."""
    raw = (host or "").strip().lower()
    if raw.startswith("[") and raw.endswith("]"):
        raw = raw[1:-1]
    if raw == "localhost":
        return True
    try:
        return ipaddress.ip_address(raw).is_loopback
    except ValueError:
        return False


def _validate_public_base_url(raw: Optional[str]) -> Optional[str]:
    """Validate an optional configured public base URL (`http://` or `https://` origin)."""
    if raw is None:
        return None
    cleaned = str(raw).strip()
    if not cleaned:
        return None
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in cleaned):
        raise ConfigurationError("public_base_url must not contain whitespace or control characters")
    if any(bad in cleaned for bad in ("@", "?", "#", "\\")):
        raise ConfigurationError("public_base_url must be a clean origin URL without userinfo, query, or fragment")
    parsed = urlsplit(cleaned)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc or not parsed.hostname:
        raise ConfigurationError("public_base_url must start with 'http://' or 'https://' and include a valid host")
    if parsed.path not in ("", "/"):
        raise ConfigurationError("public_base_url must not include a path prefix")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ConfigurationError("public_base_url contains an invalid port") from exc
    if port is not None and not (1 <= port <= 65535):
        raise ConfigurationError("public_base_url port must be between 1 and 65535")
    return f"{parsed.scheme.lower()}://{parsed.netloc}".rstrip("/")


@dataclass
class DeploymentConfig:
    """Environment-driven configuration for self-hosted or SaaS platform deployments."""

    mode: str = "self_hosted"  # 'self_hosted' or 'saas'
    host: str = "127.0.0.1"
    port: int = 8000
    storage_backend: str = "sqlite"  # 'sqlite' or 'postgres'
    sqlite_path: str = "ecotrace.db"
    database_url: Optional[str] = None
    db_pool_size: int = 5
    db_max_overflow: int = 10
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
    auth_rate_limit_requests: int = 20
    auth_rate_limit_window_seconds: int = 60
    default_max_logical_requests: Optional[int] = None
    default_max_reported_tokens: Optional[int] = None
    max_projects_per_org: Optional[int] = None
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
    retention_interval_seconds: float = 1800.0
    retention_initial_delay_seconds: float = 5.0
    pending_reservation_ttl_seconds: int = 600
    background_detection: bool = False
    public_base_url: Optional[str] = None
    hsts_max_age: int = 31536000
    hsts_include_subdomains: bool = True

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
        if (
            isinstance(self.db_pool_size, bool)
            or not isinstance(self.db_pool_size, int)
            or self.db_pool_size <= 0
        ):
            raise ConfigurationError(
                "db_pool_size (ECOTRACE_DB_POOL_SIZE) must be a positive integer"
            )
        if (
            isinstance(self.db_max_overflow, bool)
            or not isinstance(self.db_max_overflow, int)
            or self.db_max_overflow < 0
        ):
            raise ConfigurationError(
                "db_max_overflow (ECOTRACE_DB_MAX_OVERFLOW) must be a non-negative integer"
            )
        if self.require_dashboard_auth is None:
            self.require_dashboard_auth = (
                self.mode == "saas" or not is_loopback_host(self.host)
            )
        elif self.require_dashboard_auth is False and not is_loopback_host(self.host):
            self.require_dashboard_auth = True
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
            ("max_projects_per_org", self.max_projects_per_org),
        ):
            if qval is not None and (isinstance(qval, bool) or not isinstance(qval, int) or qval <= 0):
                raise ConfigurationError(f"{qname} must be a positive integer or None")
        self.public_base_url = _validate_public_base_url(self.public_base_url)
        if (
            isinstance(self.hsts_max_age, bool)
            or not isinstance(self.hsts_max_age, int)
            or self.hsts_max_age < 0
        ):
            raise ConfigurationError(
                "hsts_max_age (ECOTRACE_HSTS_MAX_AGE) must be a non-negative integer"
            )

    @classmethod
    def from_env(cls) -> "DeploymentConfig":
        ret_raw = _env_alias("ECOTRACE_RETENTION_DAYS")
        raw_origins = _env_alias("ECOTRACE_CORS_ORIGINS", "") or ""
        origins = [o.strip() for o in raw_origins.split(",") if o.strip()]
        req_dash_raw = _env_alias("ECOTRACE_REQUIRE_DASHBOARD_AUTH")
        req_dash = (
            req_dash_raw.lower() == "true" if req_dash_raw is not None else None
        )
        raw_upstreams = _env_alias("ECOTRACE_PROXY_ALLOWED_UPSTREAMS", "") or ""
        allowed_upstreams = [u.strip() for u in raw_upstreams.split(",") if u.strip()]
        raw_trusted_proxies = _env_alias("ECOTRACE_TRUSTED_PROXIES", "") or ""
        trusted_proxies = [p.strip() for p in raw_trusted_proxies.split(",") if p.strip()]
        raw_def_req = _env_alias("ECOTRACE_DEFAULT_MAX_LOGICAL_REQUESTS")
        raw_def_tok = _env_alias("ECOTRACE_DEFAULT_MAX_REPORTED_TOKENS")
        return cls(
            mode=_env_alias("ECOTRACE_MODE", "self_hosted") or "self_hosted",
            host=_env_alias("ECOTRACE_HOST", "127.0.0.1") or "127.0.0.1",
            port=int(_env_alias("ECOTRACE_PORT", "8000") or "8000"),
            storage_backend=_env_alias("ECOTRACE_STORAGE_BACKEND", "sqlite") or "sqlite",
            sqlite_path=_env_alias("ECOTRACE_DB_PATH", "ecotrace.db") or "ecotrace.db",
            database_url=_env_alias("ECOTRACE_DATABASE_URL"),
            db_pool_size=_parse_int_env("ECOTRACE_DB_POOL_SIZE", 5),
            db_max_overflow=_parse_int_env("ECOTRACE_DB_MAX_OVERFLOW", 10),
            admin_token=_env_alias("ECOTRACE_ADMIN_TOKEN") or None,
            allow_open_registration=(
                (_env_alias("ECOTRACE_ALLOW_OPEN_REGISTRATION", "false") or "false").strip().lower()
                == "true"
            ),
            require_dashboard_auth=req_dash,
            cors_origins=origins,
            cors_allow_credentials=(
                (_env_alias("ECOTRACE_CORS_ALLOW_CREDENTIALS", "false") or "false").lower()
                == "true"
            ),
            retention_days=int(ret_raw) if ret_raw else None,
            batch_size=int(_env_alias("ECOTRACE_BATCH_SIZE", "50") or "50"),
            flush_interval_seconds=float(
                _env_alias("ECOTRACE_FLUSH_INTERVAL", "1.0") or "1.0"
            ),
            max_request_bytes=int(_env_alias("ECOTRACE_MAX_REQUEST_BYTES", "1048576") or "1048576"),
            max_batch_size=int(_env_alias("ECOTRACE_MAX_BATCH_SIZE", "100") or "100"),
            rate_limit_requests=int(_env_alias("ECOTRACE_RATE_LIMIT_REQUESTS", "120") or "120"),
            rate_limit_window_seconds=int(
                _env_alias("ECOTRACE_RATE_LIMIT_WINDOW_SECONDS", "60") or "60"
            ),
            rate_limit_backend=_env_alias("ECOTRACE_RATE_LIMIT_BACKEND", "auto") or "auto",
            auth_rate_limit_requests=max(
                1, int(_env_alias("ECOTRACE_AUTH_RATE_LIMIT_REQUESTS", "20") or "20")
            ),
            auth_rate_limit_window_seconds=max(
                1, int(_env_alias("ECOTRACE_AUTH_RATE_LIMIT_WINDOW_SECONDS", "60") or "60")
            ),
            default_max_logical_requests=int(raw_def_req) if raw_def_req else None,
            default_max_reported_tokens=int(raw_def_tok) if raw_def_tok else None,
            max_projects_per_org=_parse_optional_positive_int_env("ECOTRACE_MAX_PROJECTS_PER_ORG"),
            ingestion_timeout_seconds=float(
                _env_alias("ECOTRACE_INGESTION_TIMEOUT_SECONDS", "10.0") or "10.0"
            ),
            workers=int(_env_alias("ECOTRACE_WORKERS", "1") or "1"),
            log_level=_env_alias("ECOTRACE_LOG_LEVEL", "INFO") or "INFO",
            similarity_threshold=float(
                _env_alias("ECOTRACE_SIMILARITY_THRESHOLD", "0.65") or "0.65"
            ),
            proxy_upstream_url=_env_alias("ECOTRACE_PROXY_UPSTREAM_URL") or None,
            proxy_timeout_seconds=float(
                _env_alias("ECOTRACE_PROXY_TIMEOUT_SECONDS", "60.0") or "60.0"
            ),
            proxy_max_retries=max(0, int(_env_alias("ECOTRACE_PROXY_MAX_RETRIES", "0") or "0")),
            proxy_capture_content=(
                (_env_alias("ECOTRACE_PROXY_CAPTURE_CONTENT", "false") or "false").lower() == "true"
            ),
            proxy_allowed_upstreams=allowed_upstreams,
            proxy_require_https=(
                (_env_alias("ECOTRACE_PROXY_REQUIRE_HTTPS", "true") or "true").lower() == "true"
            ),
            trusted_proxies=trusted_proxies,
            retention_interval_seconds=float(
                _env_alias("ECOTRACE_RETENTION_INTERVAL_SECONDS", "1800.0") or "1800.0"
            ),
            retention_initial_delay_seconds=max(
                0.0,
                float(_env_alias("ECOTRACE_RETENTION_INITIAL_DELAY_SECONDS", "5.0") or "5.0"),
            ),
            pending_reservation_ttl_seconds=max(
                60, int(_env_alias("ECOTRACE_PENDING_RESERVATION_TTL_SECONDS", "600") or "600")
            ),
            background_detection=(
                (_env_alias("ECOTRACE_BACKGROUND_DETECTION", "false") or "false").lower() == "true"
            ),
            public_base_url=_env_alias("ECOTRACE_PUBLIC_BASE_URL") or None,
            hsts_max_age=_parse_int_env("ECOTRACE_HSTS_MAX_AGE", 31536000),
            hsts_include_subdomains=(
                (_env_alias("ECOTRACE_HSTS_INCLUDE_SUBDOMAINS", "true") or "true")
                .strip()
                .lower()
                == "true"
            ),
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


class RetentionScheduler:
    """Periodic retention and stale-reservation reaper (preserves billing/audit records)."""

    def __init__(
        self,
        *,
        platform_store: PlatformStore,
        repo: CloudTelemetryRepository,
        storage: BaseStorage,
        usage_ledger: Optional[PersistentUsageLedger] = None,
        default_retention_days: Optional[int] = None,
        interval_seconds: float = 1800.0,
        initial_delay_seconds: float = 5.0,
        pending_ttl_seconds: int = 600,
    ) -> None:
        self._store = platform_store
        self._repo = repo
        self._storage = storage
        self._ledger = usage_ledger
        self._default_retention_days = default_retention_days
        self._interval = max(0.05, float(interval_seconds))
        self._initial_delay = max(0.0, float(initial_delay_seconds))
        self._pending_ttl = max(60, int(pending_ttl_seconds))
        self._stop_event = threading.Event()
        self._run_lock = threading.Lock()
        self._thread: Optional[threading.Thread] = None

    def _try_claim_distributed_sweep(
        self, ref: datetime, *, respect_cooldown: bool
    ) -> bool:
        """Coordinate retention sweeps across workers via PG advisory lock + DB sweep lease."""
        db = getattr(self._repo, "_db", None)
        if db is None:
            return True
        lock_key = DatabaseAdapter.advisory_lock_key("retention", "scheduler_sweep")
        cooldown_s = max(0.04, min(self._interval * 0.8, 3600.0))
        cutoff_iso = to_utc_iso(ref - timedelta(seconds=cooldown_s))
        now_iso = to_utc_iso(ref)
        with db.connection() as conn:
            if hasattr(db, "try_acquire_pg_xact_lock"):
                if not db.try_acquire_pg_xact_lock(conn, lock_key):
                    return False
            else:
                db.acquire_pg_xact_lock(conn, lock_key)
            cur = conn.cursor()
            if respect_cooldown:
                cur.execute(
                    _translate_placeholders(
                        """
                        SELECT 1 FROM audit_logs
                        WHERE tenant_id = '__system__'
                          AND action = 'retention.scheduler_sweep'
                          AND created_at > ?
                        LIMIT 1
                        """,
                        db.dialect,
                    ),
                    (cutoff_iso,),
                )
                if cur.fetchone() is not None:
                    return False
            cur.execute(
                _translate_placeholders(
                    """
                    INSERT INTO audit_logs
                        (audit_id, tenant_id, project_id, actor_key_id, action,
                         resource_type, resource_id, request_id, details_json, created_at)
                    VALUES (?, '__system__', NULL, NULL, 'retention.scheduler_sweep',
                            'scheduler', 'adomo-retention-scheduler', NULL, ?, ?)
                    """,
                    db.dialect,
                ),
                (
                    f"aud_ret_{uuid.uuid4().hex[:16]}",
                    f'{{"pid": {os.getpid()}}}',
                    now_iso,
                ),
            )
            return True

    def run_once(
        self, *, now: Optional[datetime] = None, force: bool = False
    ) -> Dict[str, Any]:
        """Execute one retention + expired-session + stale-pending-quota sweep safely."""
        ref = now or datetime.now(timezone.utc)
        summary: Dict[str, Any] = {
            "skipped": False,
            "skipped_reason": None,
            "projects_enforced": 0,
            "unified_events_deleted": 0,
            "detections_deleted": 0,
            "optimization_records_deleted": 0,
            "legacy_traces_deleted": 0,
            "pending_reservations_reaped": 0,
            "sessions_cleaned": 0,
            "rate_limits_cleaned": 0,
        }
        if not self._run_lock.acquire(blocking=False):
            summary["skipped"] = True
            summary["skipped_reason"] = "in_process_lock"
            return summary

        try:
            try:
                if not self._try_claim_distributed_sweep(ref, respect_cooldown=not force):
                    summary["skipped"] = True
                    summary["skipped_reason"] = "distributed_lock_or_cooldown"
                    return summary
            except Exception as exc:
                _deploy_logger.warning(
                    "Retention coordination check failed: %s",
                    sanitize_error_message(exc),
                )
                summary["skipped"] = True
                summary["skipped_reason"] = "coordination_error"
                return summary

            try:
                projects = self._store.list_projects()
                for proj in projects:
                    eff_days = (
                        proj.retention_days
                        if proj.retention_days is not None
                        else self._default_retention_days
                    )
                    if eff_days is None or eff_days <= 0:
                        continue
                    summary["projects_enforced"] += 1
                    breakdown = self._repo.enforce_retention_detailed(
                        tenant_id=proj.tenant_id,
                        project_id=proj.project_id,
                        retention_days=eff_days,
                        now=ref,
                    )
                    summary["unified_events_deleted"] += breakdown["unified_events"]
                    summary["detections_deleted"] += breakdown["detections"]
                    summary["optimization_records_deleted"] += breakdown["optimization_records"]
                    summary["legacy_traces_deleted"] += enforce_retention(
                        self._storage,
                        project=proj.project_id,
                        retention_days=eff_days,
                        now=ref,
                    )
            except Exception as exc:
                _deploy_logger.warning(
                    "Scheduled project retention pass failed: %s",
                    sanitize_error_message(exc),
                )

            if self._ledger is not None:
                try:
                    summary["pending_reservations_reaped"] = self._ledger.reap_stale_pending_reservations(
                        max_age_seconds=self._pending_ttl,
                        now=ref,
                    )
                except Exception as exc:
                    _deploy_logger.warning(
                        "Stale reservation reaper failed: %s",
                        sanitize_error_message(exc),
                    )

            try:
                sec_clean = self._repo.cleanup_expired_security_state(now=ref)
                summary["sessions_cleaned"] = sec_clean["dashboard_sessions"]
                summary["rate_limits_cleaned"] = sec_clean["rate_limit_buckets"]
            except Exception as exc:
                _deploy_logger.warning(
                    "Expired session/rate-limit cleanup failed: %s",
                    sanitize_error_message(exc),
                )
            return summary
        finally:
            self._run_lock.release()

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._loop, name="adomo-retention-scheduler", daemon=True
        )
        self._thread.start()

    def _loop(self) -> None:
        first_wait = min(self._interval, self._initial_delay)
        if first_wait > 0 and self._stop_event.wait(first_wait):
            return
        self.run_once()
        while not self._stop_event.wait(self._interval):
            self.run_once()

    def stop(self, timeout: float = 2.0) -> None:
        self._stop_event.set()
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=timeout)
        self._thread = None
