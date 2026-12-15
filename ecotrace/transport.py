"""Cloud ingestion HTTP transport with bounded buffering, batching, and exponential backoff."""

from __future__ import annotations

import json
import logging
import queue
import random
import threading
import time
import urllib.error
import urllib.request
import uuid
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Tuple

from ecotrace.utils.sanitization import sanitize_error_message

_logger = logging.getLogger("ecotrace.transport")


@dataclass
class TransportResponse:
    """Normalized HTTP response returned by `send_fn`."""

    status_code: int
    body: str = ""


def _default_http_post(
    url: str,
    headers: Dict[str, str],
    payload_bytes: bytes,
    timeout: float,
) -> TransportResponse:
    req = urllib.request.Request(
        url=url,
        data=payload_bytes,
        headers=headers,
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            return TransportResponse(status_code=int(resp.status), body=body)
    except urllib.error.HTTPError as exc:
        body = ""
        try:
            body = exc.read().decode("utf-8", errors="replace")
        except Exception:
            pass
        return TransportResponse(status_code=int(exc.code), body=body)


class CloudEventExporter:
    """Asynchronous, non-blocking cloud exporter with bounded memory and retry guarantees.

    Delivery Guarantees:
    - At-least-once delivery attempt within configured `max_retries` and `max_buffer_size`
      combined with server-side `event_id` idempotency.
    - Host application threads are never blocked on `enqueue()` (`put_nowait`).
    - When the bounded buffer is full or cloud endpoints remain unreachable after retries,
      events are never silently discarded without accounting: `dropped_count` / `failed_count`
      and optional `on_drop` / `on_error` hooks record every failure safely.
    """

    def __init__(
        self,
        *,
        endpoint: str,
        api_key: str,
        batch_size: int = 20,
        flush_interval_seconds: float = 1.0,
        max_buffer_size: int = 1000,
        timeout_seconds: float = 5.0,
        max_retries: int = 3,
        retry_backoff_base: float = 0.25,
        send_fn: Optional[Callable[[str, Dict[str, str], bytes, float], TransportResponse]] = None,
        on_error: Optional[Callable[[str], None]] = None,
        on_drop: Optional[Callable[[Dict[str, Any]], None]] = None,
    ) -> None:
        self._endpoint = endpoint.rstrip("/")
        self._ingest_url = f"{self._endpoint}/api/v1/ingest/batch"
        self._verify_url = f"{self._endpoint}/api/v1/sdk/verify"
        self._api_key = api_key
        self._batch_size = max(1, batch_size)
        self._flush_interval = max(0.02, flush_interval_seconds)
        self._timeout = max(0.1, timeout_seconds)
        self._max_retries = max(0, max_retries)
        self._backoff_base = max(0.01, retry_backoff_base)
        self._http_client: Any = None
        if send_fn is not None:
            self._send_fn = send_fn
        else:
            try:
                import httpx

                self._http_client = httpx.Client(
                    timeout=self._timeout,
                    limits=httpx.Limits(max_connections=10, max_keepalive_connections=5),
                )
                self._send_fn = self._pooled_http_post
            except ImportError:
                self._send_fn = _default_http_post
        self._on_error = on_error
        self._on_drop = on_drop

        self._queue: queue.Queue[Optional[Dict[str, Any]]] = queue.Queue(
            maxsize=max(1, max_buffer_size)
        )
        self._stop_event = threading.Event()
        self._wake_event = threading.Event()
        self._abort_event = threading.Event()
        self._shutdown_deadline: Optional[float] = None
        self._flush_done = threading.Event()
        self._lock = threading.Lock()
        self._thread: Optional[threading.Thread] = None

        self._sent_count = 0
        self._duplicate_count = 0
        self._failed_count = 0
        self._dropped_count = 0
        self._retried_count = 0
        self._in_flight = 0
        self._last_error: Optional[str] = None

        self.start()

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._wake_event.clear()
        self._abort_event.clear()
        self._shutdown_deadline = None
        self._thread = threading.Thread(
            target=self._worker_loop,
            name="ecotrace-cloud-exporter",
            daemon=True,
        )
        self._thread.start()

    def enqueue(self, event_dict: Dict[str, Any]) -> bool:
        """Queue an event non-blockingly; returns False and increments dropped_count if full/stopped."""
        if self._stop_event.is_set():
            self._record_drop(event_dict)
            return False
        try:
            self._queue.put_nowait(event_dict)
            return True
        except queue.Full:
            self._record_drop(event_dict)
            return False

    def _pooled_http_post(
        self,
        url: str,
        headers: Dict[str, str],
        payload_bytes: bytes,
        timeout: float,
    ) -> TransportResponse:
        client = self._http_client
        if client is None:
            return _default_http_post(url, headers, payload_bytes, timeout)
        resp = client.post(url, headers=headers, content=payload_bytes, timeout=timeout)
        return TransportResponse(status_code=int(resp.status_code), body=resp.text)

    def _record_drop(self, event_dict: Dict[str, Any]) -> None:
        with self._lock:
            self._dropped_count += 1
        if self._on_drop is not None:
            try:
                self._on_drop(event_dict)
            except Exception:
                pass

    def _record_error(self, msg: str) -> None:
        safe = sanitize_error_message(msg)
        with self._lock:
            self._last_error = safe
        _logger.warning("EcoTrace cloud export error: %s", safe)
        if self._on_error is not None:
            try:
                self._on_error(safe)
            except Exception:
                pass

    def _post_batch(self, batch: List[Dict[str, Any]]) -> None:
        if not batch:
            return
        payload_bytes = json.dumps({"events": batch}, default=str).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "X-API-Key": self._api_key,
            "X-Request-ID": f"sdk_{uuid.uuid4().hex[:16]}",
            "User-Agent": "ecotrace-python-sdk/0.1.2",
        }

        attempt = 0
        while True:
            try:
                resp = self._send_fn(
                    self._ingest_url, headers, payload_bytes, self._timeout
                )
                if resp.status_code in (200, 201, 202, 207):
                    accepted = len(batch)
                    dups = 0
                    rejected = 0
                    try:
                        parsed = json.loads(resp.body) if resp.body else {}
                        if isinstance(parsed, dict):
                            accepted = int(parsed.get("accepted_count", accepted))
                            dups = int(parsed.get("duplicate_count", 0))
                            rejected = int(parsed.get("rejected_count", 0))
                    except Exception:
                        pass
                    with self._lock:
                        self._sent_count += accepted
                        self._duplicate_count += dups
                        self._failed_count += rejected
                    if rejected > 0:
                        self._record_error(
                            f"Partial batch rejection: {rejected} event(s) rejected by EcoTrace Cloud"
                        )
                    return

                retryable = resp.status_code == 429 or resp.status_code >= 500
                err_msg = f"HTTP {resp.status_code} from EcoTrace Cloud"
                if not retryable or attempt >= self._max_retries:
                    with self._lock:
                        self._failed_count += len(batch)
                    self._record_error(err_msg)
                    return
            except Exception as exc:
                err_msg = f"{type(exc).__name__}: {sanitize_error_message(exc)}"
                if attempt >= self._max_retries:
                    with self._lock:
                        self._failed_count += len(batch)
                    self._record_error(err_msg)
                    return

            attempt += 1
            with self._lock:
                self._retried_count += 1
            delay = min(10.0, self._backoff_base * (2 ** (attempt - 1)))
            delay += random.uniform(0.0, delay * 0.25)
            backoff_deadline = time.monotonic() + delay
            while True:
                if self._abort_event.is_set():
                    with self._lock:
                        self._failed_count += len(batch)
                    self._record_error("Cloud exporter stopped during retry backoff")
                    return
                now = time.monotonic()
                remaining_delay = backoff_deadline - now
                if remaining_delay <= 0:
                    break
                shutdown_dl = self._shutdown_deadline
                if shutdown_dl is not None:
                    shutdown_rem = shutdown_dl - now
                    if shutdown_rem <= 0 or remaining_delay > shutdown_rem:
                        with self._lock:
                            self._failed_count += len(batch)
                        self._record_error("Cloud exporter stopped during retry backoff")
                        return
                    self._abort_event.wait(timeout=remaining_delay)
                else:
                    self._wake_event.wait(timeout=remaining_delay)

    def _worker_loop(self) -> None:
        batch: List[Dict[str, Any]] = []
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
                with self._lock:
                    self._in_flight += 1
                try:
                    self._post_batch(batch)
                finally:
                    with self._lock:
                        self._in_flight = max(0, self._in_flight - 1)
                batch.clear()
                self._flush_done.set()
            except queue.Empty:
                if batch:
                    with self._lock:
                        self._in_flight += 1
                    try:
                        self._post_batch(batch)
                    finally:
                        with self._lock:
                            self._in_flight = max(0, self._in_flight - 1)
                    batch.clear()
                self._flush_done.set()

        while True:
            try:
                item = self._queue.get_nowait()
                self._queue.task_done()
                if item is not None:
                    batch.append(item)
                    if len(batch) >= self._batch_size:
                        self._post_batch(batch)
                        batch.clear()
            except queue.Empty:
                break
        if batch:
            self._post_batch(batch)
        self._flush_done.set()

    def flush(self, timeout: float = 5.0) -> bool:
        """Wait up to `timeout` seconds for buffered and in-flight events to be exported."""
        end = time.monotonic() + max(0.05, timeout)
        while time.monotonic() < end:
            with self._lock:
                busy = (not self._queue.empty()) or (self._in_flight > 0)
            if not busy:
                return True
            self._flush_done.clear()
            self._flush_done.wait(timeout=min(0.05, max(0.005, end - time.monotonic())))
        with self._lock:
            return self._queue.empty() and self._in_flight == 0

    def verify_connection(
        self,
        *,
        environment: str = "",
        timeout: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Perform an authenticated handshake with ADOMO Cloud without emitting analytics traffic."""
        eff_timeout = max(0.1, float(timeout if timeout is not None else self._timeout))
        payload_bytes = json.dumps(
            {
                "sdk_name": "ecotrace-python",
                "sdk_version": "0.1.2",
                "environment": environment,
            }
        ).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "X-API-Key": self._api_key,
            "X-Request-ID": f"verify_{uuid.uuid4().hex[:16]}",
            "User-Agent": "ecotrace-python-sdk/0.1.2",
        }
        try:
            resp = self._send_fn(self._verify_url, headers, payload_bytes, eff_timeout)
        except Exception as exc:
            safe_err = sanitize_error_message(f"{type(exc).__name__}: {exc}")
            self._record_error(safe_err)
            return {
                "connected": False,
                "status": "connection_error",
                "status_code": None,
                "error": safe_err,
            }
        if 200 <= resp.status_code < 300:
            try:
                parsed = json.loads(resp.body) if resp.body else {}
            except Exception:
                parsed = {}
            if not isinstance(parsed, dict):
                parsed = {}
            parsed.setdefault("connected", True)
            parsed.setdefault("status", "connected")
            parsed["status_code"] = resp.status_code
            return parsed
        safe_body = sanitize_error_message(resp.body[:240]) if resp.body else ""
        safe_err = f"HTTP {resp.status_code}: {safe_body}" if safe_body else f"HTTP {resp.status_code}"
        self._record_error(safe_err)
        return {
            "connected": False,
            "status": "connection_error",
            "status_code": resp.status_code,
            "error": safe_err,
        }

    def close(self, timeout: float = 5.0) -> None:
        """Flush buffered events and stop the background exporter cleanly within `timeout`."""
        eff_timeout = max(0.05, timeout)
        if self._shutdown_deadline is None:
            self._shutdown_deadline = time.monotonic() + eff_timeout
        self._stop_event.set()
        self._wake_event.set()
        if self._thread is not None and self._thread.is_alive():
            try:
                self._queue.put_nowait(None)
            except queue.Full:
                pass
            self._thread.join(timeout=eff_timeout)
            if self._thread.is_alive():
                self._abort_event.set()
        if self._http_client is not None:
            try:
                self._http_client.close()
            except Exception:
                pass
            self._http_client = None

    def stats(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "endpoint": self._endpoint,
                "sent_count": self._sent_count,
                "duplicate_count": self._duplicate_count,
                "failed_count": self._failed_count,
                "dropped_count": self._dropped_count,
                "retried_count": self._retried_count,
                "pending_count": self._queue.qsize(),
                "last_error": self._last_error,
                "worker_alive": bool(self._thread and self._thread.is_alive()),
            }
