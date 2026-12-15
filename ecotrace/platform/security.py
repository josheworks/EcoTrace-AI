"""API security primitives: rate limiting, size guards, correlation IDs, and safe error handling."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import threading
import time
import traceback
import uuid
from collections import defaultdict, deque
from typing import Any, Callable, Deque, Dict, List, Optional, Sequence, Tuple, Union

from datetime import datetime, timezone
from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from ecotrace.storage.database import DatabaseAdapter, _translate_placeholders
from ecotrace.utils.sanitization import sanitize_error_message

_logger = logging.getLogger("ecotrace.api")


class RateLimiter:
    """Thread-safe sliding-window rate limiter keyed by API key hash or client IP."""

    def __init__(
        self,
        limit: int = 120,
        window_seconds: int = 60,
        max_buckets: int = 10_000,
    ) -> None:
        self.limit = max(1, limit)
        self.window_seconds = max(1, window_seconds)
        self._max_buckets = max(100, max_buckets)
        self._lock = threading.Lock()
        self._buckets: Dict[str, Deque[float]] = defaultdict(deque)
        self._ops = 0

    def _prune_stale(self, cutoff: float) -> None:
        stale_keys = []
        for bkey, dq in self._buckets.items():
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if not dq:
                stale_keys.append(bkey)
        for bkey in stale_keys:
            del self._buckets[bkey]

    def check(self, key: str) -> Tuple[bool, int, int]:
        """Return `(allowed, remaining, reset_after_seconds)` for `key`."""
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            self._ops += 1
            if self._ops % 256 == 0 or len(self._buckets) > self._max_buckets:
                self._prune_stale(cutoff)
            dq = self._buckets[key]
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if len(dq) >= self.limit:
                reset_after = max(1, int(self.window_seconds - (now - dq[0])))
                return False, 0, reset_after
            dq.append(now)
            remaining = max(0, self.limit - len(dq))
            reset_after = max(1, int(self.window_seconds - (now - dq[0]))) if dq else self.window_seconds
            return True, remaining, reset_after


class DatabaseRateLimiter:
    """Multi-worker-safe rate limiter backed by DatabaseAdapter (PostgreSQL / SQLite)."""

    def __init__(
        self,
        db: DatabaseAdapter,
        limit: int = 120,
        window_seconds: int = 60,
    ) -> None:
        self._db = db
        self.limit = max(1, limit)
        self.window_seconds = max(1, window_seconds)
        self._lock = threading.Lock()
        self._ops = 0
        self.degraded = False
        self.fallback_count = 0
        self.last_error: Optional[str] = None
        self._fallback = RateLimiter(limit=self.limit, window_seconds=self.window_seconds)

    def check(self, key: str) -> Tuple[bool, int, int]:
        """Atomically increment window counter in DB and return `(allowed, remaining, reset_after)`."""
        now_epoch = int(time.time())
        window_start = (now_epoch // self.window_seconds) * self.window_seconds
        reset_after = max(1, (window_start + self.window_seconds) - now_epoch)
        now_iso = datetime.now(timezone.utc).isoformat()
        with self._lock:
            self._ops += 1
            should_prune = (self._ops % 256) == 0

        try:
            with self._db.connection() as conn:
                cur = conn.cursor()
                cur.execute(
                    _translate_placeholders(
                        """
                        INSERT INTO rate_limit_buckets (bucket_key, window_start, request_count, updated_at)
                        VALUES (?, ?, 1, ?)
                        ON CONFLICT (bucket_key, window_start) DO UPDATE SET
                            request_count = CASE
                                WHEN rate_limit_buckets.request_count < ? THEN rate_limit_buckets.request_count + 1
                                ELSE rate_limit_buckets.request_count
                            END,
                            updated_at = excluded.updated_at
                        RETURNING request_count
                        """,
                        self._db.dialect,
                    ),
                    (key, window_start, now_iso, self.limit + 1),
                )
                row = cur.fetchone()
                count = int(row[0]) if row is not None else 1
                if should_prune:
                    cur.execute(
                        _translate_placeholders(
                            "DELETE FROM rate_limit_buckets WHERE window_start < ?",
                            self._db.dialect,
                        ),
                        (window_start - (self.window_seconds * 2),),
                    )
            with self._lock:
                if self.degraded:
                    self.degraded = False
                    self.last_error = None
                    _logger.info(
                        json.dumps({"event": "rate_limiter_recovered", "backend": "database"})
                    )
            if count > self.limit:
                return False, 0, reset_after
            return True, max(0, self.limit - count), reset_after
        except Exception as exc:
            err_safe = sanitize_error_message(exc)
            with self._lock:
                self.degraded = True
                self.fallback_count += 1
                self.last_error = err_safe
                fb_cnt = self.fallback_count
            _logger.error(
                json.dumps(
                    {
                        "event": "rate_limiter_degraded",
                        "backend": "memory_fallback",
                        "fallback_count": fb_cnt,
                        "error": err_safe,
                    }
                )
            )
            return self._fallback.check(key)


def build_error_payload(
    *,
    code: str,
    message: str,
    request_id: Optional[str] = None,
    trace_id: Optional[str] = None,
    details: Optional[Any] = None,
) -> Dict[str, Any]:
    err: Dict[str, Any] = {
        "code": code,
        "message": message,
        "request_id": request_id,
        "trace_id": trace_id,
    }
    if details is not None:
        err["details"] = details
    return {
        "detail": message,
        "error": err,
    }


_IPNetwork = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]

def build_dashboard_csp(*, script_sha256: Optional[str] = None) -> str:
    """Build strict dashboard CSP with zero `'unsafe-inline'` in `script-src`."""
    hash_src = f" 'sha256-{script_sha256}'" if script_sha256 else ""
    return (
        "default-src 'self'; "
        f"script-src 'self'{hash_src} https://cdn.jsdelivr.net; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com; "
        "img-src 'self' data:; "
        "connect-src 'self'; "
        "frame-ancestors 'none'; "
        "base-uri 'self'; "
        "form-action 'self'"
    )


_DASHBOARD_CSP = build_dashboard_csp()


def _parse_trusted_networks(
    trusted_proxies: Optional[Sequence[str]],
) -> Tuple[_IPNetwork, ...]:
    nets: List[_IPNetwork] = []
    for raw in trusted_proxies or ():
        item = str(raw).strip()
        if not item:
            continue
        nets.append(ipaddress.ip_network(item, strict=False))
    return tuple(nets)


def _safe_client_ip(
    request: Request,
    trusted_networks: Sequence[_IPNetwork] = (),
) -> str:
    """Extract client IP, trusting X-Forwarded-For only from configured trusted proxy peers."""
    peer = (request.client.host if (request.client and request.client.host) else "").strip()
    if not peer:
        return "unknown"
    try:
        peer_ip = ipaddress.ip_address(peer)
    except ValueError:
        return peer

    if not trusted_networks or not any(peer_ip in net for net in trusted_networks):
        return peer

    fwd = request.headers.get("x-forwarded-for")
    if not fwd:
        return peer

    # Walk right-to-left and stop at the first hop not in trusted_networks
    hops = [part.strip() for part in fwd.split(",") if part.strip()]
    for hop in reversed(hops):
        try:
            hop_ip = ipaddress.ip_address(hop)
        except ValueError:
            return peer
        if not any(hop_ip in net for net in trusted_networks):
            return str(hop_ip)
    return peer


_AUTH_REQUIRED_WRITE_PREFIXES = (
    "/api/v1/ingest/",
    "/api/v1/telemetry/",
    "/api/v1/proxy/",
    "/api/v1/retention/",
    "/v1/",
    "/proxy/",
)


def _has_auth_material(request: Request) -> bool:
    """Return True if request carries API key, admin token, bearer auth, or dashboard session cookie."""
    if (
        request.headers.get("x-api-key")
        or request.headers.get("x-ecotrace-key")
        or request.headers.get("x-adomo-key")
        or request.headers.get("x-admin-token")
    ):
        return True
    auth_h = (request.headers.get("authorization") or "").strip()
    if auth_h.lower().startswith("bearer ") and len(auth_h) > 7:
        return True
    if request.cookies.get("adomo_session") or request.cookies.get("adomo_user_session"):
        return True
    return False


def _apply_security_headers(headers: Any, path: str) -> None:
    """Attach standard HTTP security headers without overriding explicit endpoint headers."""
    headers.setdefault("X-Content-Type-Options", "nosniff")
    headers.setdefault("X-Frame-Options", "DENY")
    headers.setdefault("Referrer-Policy", "no-referrer")
    headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    if (
        path.startswith(("/api/", "/v1/", "/proxy/"))
        or path in ("/api", "/api/v1")
    ):
        headers.setdefault("Cache-Control", "no-store")
    if path in ("/ecotrace", "/ecotrace/"):
        headers.setdefault("Content-Security-Policy", _DASHBOARD_CSP)


def install_security_handlers(
    app: FastAPI,
    *,
    max_request_bytes: int = 1_048_576,
    rate_limiter: Optional[Union[RateLimiter, DatabaseRateLimiter]] = None,
    auth_rate_limiter: Optional[Union[RateLimiter, DatabaseRateLimiter]] = None,
    trusted_proxies: Optional[Sequence[str]] = None,
) -> None:
    """Attach correlation IDs, request-size guards, security headers, structured logging, and safe error handlers."""
    trusted_networks = _parse_trusted_networks(trusted_proxies)

    @app.middleware("http")
    async def request_guard_middleware(
        request: Request, call_next: Callable[[Request], Any]
    ) -> Any:
        req_id = (
            request.headers.get("x-request-id") or f"req_{uuid.uuid4().hex[:16]}"
        ).strip()
        trace_id = (
            request.headers.get("x-trace-id") or f"tr_{uuid.uuid4().hex[:16]}"
        ).strip()
        request.state.request_id = req_id
        request.state.trace_id = trace_id

        started = time.perf_counter()

        # Check Content-Length upfront and enforce actual body size on write endpoints
        content_length = request.headers.get("content-length")
        if content_length is not None:
            try:
                if int(content_length) > max_request_bytes:
                    resp_413 = JSONResponse(
                        status_code=413,
                        content=build_error_payload(
                            code="payload_too_large",
                            message=f"Request body exceeds limit of {max_request_bytes} bytes",
                            request_id=req_id,
                            trace_id=trace_id,
                        ),
                        headers={"X-Request-ID": req_id, "X-Trace-ID": trace_id},
                    )
                    _apply_security_headers(resp_413.headers, request.url.path)
                    return resp_413
            except ValueError:
                pass

        protected_path = (
            request.url.path.startswith("/api/v1")
            or request.url.path.startswith("/v1/")
            or request.url.path.startswith("/proxy/")
        )

        # Rate limit /api/v1 and proxy endpoints BEFORE streaming/buffering request body
        rate_headers: Dict[str, str] = {}
        if (
            rate_limiter is not None
            and protected_path
            and request.url.path != "/api/v1/health"
        ):
            raw_key = (
                request.headers.get("x-api-key")
                or request.headers.get("x-ecotrace-key")
                or request.headers.get("x-adomo-key")
                or request.headers.get("x-admin-token")
                or request.cookies.get("adomo_session")
                or request.cookies.get("adomo_user_session")
                or ""
            )
            if not raw_key:
                auth_h = request.headers.get("authorization") or ""
                if auth_h.lower().startswith("bearer "):
                    raw_key = auth_h[7:].strip()
            # Never store raw key in rate-limit bucket key; use short non-secret prefix or IP
            if raw_key:
                import hashlib

                bucket_id = "key:" + hashlib.sha256(raw_key.encode("utf-8")).hexdigest()[:16]
            else:
                bucket_id = "ip:" + _safe_client_ip(request, trusted_networks)
            if isinstance(rate_limiter, DatabaseRateLimiter):
                allowed, remaining, reset_after = await asyncio.to_thread(
                    rate_limiter.check, bucket_id
                )
            else:
                allowed, remaining, reset_after = rate_limiter.check(bucket_id)
            rate_headers = {
                "X-RateLimit-Limit": str(rate_limiter.limit),
                "X-RateLimit-Remaining": str(remaining),
                "X-RateLimit-Reset": str(reset_after),
            }
            if not allowed:
                resp_429 = JSONResponse(
                    status_code=429,
                    content=build_error_payload(
                        code="rate_limit_exceeded",
                        message="Rate limit exceeded; retry after cooldown",
                        request_id=req_id,
                        trace_id=trace_id,
                    ),
                    headers={
                        "X-Request-ID": req_id,
                        "X-Trace-ID": trace_id,
                        "Retry-After": str(reset_after),
                        **rate_headers,
                    },
                )
                _apply_security_headers(resp_429.headers, request.url.path)
                return resp_429

        # Dedicated tighter rate limit on sensitive customer auth mutation endpoints
        if (
            auth_rate_limiter is not None
            and request.method.upper() == "POST"
            and request.url.path in ("/api/v1/auth/signup", "/api/v1/auth/login")
        ):
            auth_bucket = "auth_ip:" + _safe_client_ip(request, trusted_networks)
            if isinstance(auth_rate_limiter, DatabaseRateLimiter):
                a_allowed, a_rem, a_reset = await asyncio.to_thread(
                    auth_rate_limiter.check, auth_bucket
                )
            else:
                a_allowed, a_rem, a_reset = auth_rate_limiter.check(auth_bucket)
            rate_headers.update(
                {
                    "X-RateLimit-Limit": str(auth_rate_limiter.limit),
                    "X-RateLimit-Remaining": str(a_rem),
                    "X-RateLimit-Reset": str(a_reset),
                }
            )
            if not a_allowed:
                resp_auth_429 = JSONResponse(
                    status_code=429,
                    content=build_error_payload(
                        code="rate_limit_exceeded",
                        message="Too many authentication attempts; retry after cooldown",
                        request_id=req_id,
                        trace_id=trace_id,
                    ),
                    headers={
                        "X-Request-ID": req_id,
                        "X-Trace-ID": trace_id,
                        "Retry-After": str(a_reset),
                        **rate_headers,
                    },
                )
                _apply_security_headers(resp_auth_429.headers, request.url.path)
                return resp_auth_429

        # Fail fast on unauthenticated write requests before streaming/buffering payload
        if (
            request.method in ("POST", "PUT", "PATCH")
            and request.url.path.startswith(_AUTH_REQUIRED_WRITE_PREFIXES)
            and not _has_auth_material(request)
        ):
            resp_401 = JSONResponse(
                status_code=401,
                content=build_error_payload(
                    code="unauthorized",
                    message="Authentication required",
                    request_id=req_id,
                    trace_id=trace_id,
                ),
                headers={
                    "X-Request-ID": req_id,
                    "X-Trace-ID": trace_id,
                    **rate_headers,
                },
            )
            _apply_security_headers(resp_401.headers, request.url.path)
            return resp_401

        if request.method in ("POST", "PUT", "PATCH") and protected_path:
            buf = bytearray()
            total_bytes = 0
            async for chunk in request.stream():
                total_bytes += len(chunk)
                if total_bytes > max_request_bytes:
                    resp_413 = JSONResponse(
                        status_code=413,
                        content=build_error_payload(
                            code="payload_too_large",
                            message=f"Request body exceeds limit of {max_request_bytes} bytes",
                            request_id=req_id,
                            trace_id=trace_id,
                        ),
                        headers={
                            "X-Request-ID": req_id,
                            "X-Trace-ID": trace_id,
                            **rate_headers,
                        },
                    )
                    _apply_security_headers(resp_413.headers, request.url.path)
                    return resp_413
                buf.extend(chunk)
            request._body = bytes(buf)

        response = await call_next(request)
        duration_ms = round((time.perf_counter() - started) * 1000.0, 2)
        response.headers["X-Request-ID"] = req_id
        response.headers["X-Trace-ID"] = trace_id
        _apply_security_headers(response.headers, request.url.path)
        for hk, hv in rate_headers.items():
            response.headers[hk] = hv

        _logger.info(
            json.dumps(
                {
                    "event": "http_request",
                    "method": request.method,
                    "path": request.url.path,
                    "status_code": response.status_code,
                    "duration_ms": duration_ms,
                    "request_id": req_id,
                    "trace_id": trace_id,
                }
            )
        )
        return response

    @app.exception_handler(HTTPException)
    async def http_exception_handler(request: Request, exc: HTTPException) -> JSONResponse:
        req_id = getattr(request.state, "request_id", None)
        trace_id = getattr(request.state, "trace_id", None)
        safe_detail = sanitize_error_message(str(exc.detail))
        code_map = {
            400: "bad_request",
            401: "unauthorized",
            403: "forbidden",
            404: "not_found",
            408: "timeout",
            413: "payload_too_large",
            422: "validation_error",
            429: "rate_limit_exceeded",
            503: "service_unavailable",
        }
        resp = JSONResponse(
            status_code=exc.status_code,
            content=build_error_payload(
                code=code_map.get(exc.status_code, "http_error"),
                message=safe_detail,
                request_id=req_id,
                trace_id=trace_id,
            ),
            headers=getattr(exc, "headers", None) or {},
        )
        _apply_security_headers(resp.headers, request.url.path)
        return resp

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        req_id = getattr(request.state, "request_id", None)
        trace_id = getattr(request.state, "trace_id", None)
        safe_details = [
            {
                "loc": err.get("loc"),
                "msg": sanitize_error_message(str(err.get("msg", "Invalid field"))),
                "type": err.get("type"),
            }
            for err in exc.errors()
        ]
        resp = JSONResponse(
            status_code=422,
            content=build_error_payload(
                code="validation_error",
                message="Malformed request payload",
                request_id=req_id,
                trace_id=trace_id,
                details=safe_details,
            ),
        )
        _apply_security_headers(resp.headers, request.url.path)
        return resp

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(
        request: Request, exc: Exception
    ) -> JSONResponse:
        req_id = getattr(request.state, "request_id", None)
        trace_id = getattr(request.state, "trace_id", None)
        raw_tb = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))
        safe_tb = sanitize_error_message(raw_tb)
        _logger.error(
            json.dumps(
                {
                    "event": "unhandled_error",
                    "method": request.method,
                    "path": request.url.path,
                    "error_type": type(exc).__name__,
                    "message": sanitize_error_message(exc),
                    "traceback": safe_tb,
                    "request_id": req_id,
                    "trace_id": trace_id,
                }
            )
        )
        # Never expose internal database or stack errors to customers
        resp = JSONResponse(
            status_code=500,
            content=build_error_payload(
                code="internal_error",
                message="An internal error occurred while processing the request",
                request_id=req_id,
                trace_id=trace_id,
            ),
        )
        _apply_security_headers(resp.headers, request.url.path)
        return resp
