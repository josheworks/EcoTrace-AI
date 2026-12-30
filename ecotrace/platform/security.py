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
from collections import OrderedDict, deque
from typing import Any, Callable, Deque, Dict, List, Mapping, Optional, Sequence, Tuple, Union

from datetime import datetime, timezone
from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from ecotrace.storage.database import DatabaseAdapter, _translate_placeholders
from ecotrace.utils.sanitization import sanitize_error_message

_logger = logging.getLogger("ecotrace.api")


class RateLimiter:
    """Thread-safe sliding-window rate limiter with bounded memory and shared overflow protection."""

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
        self._buckets: OrderedDict[str, Deque[float]] = OrderedDict()
        # Shared fallback deque used once all max_buckets slots hold unexpired identities,
        # preventing active-bucket eviction from resetting an attacker's quota mid-window.
        self._overflow: Deque[float] = deque()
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
        while self._overflow and self._overflow[0] <= cutoff:
            self._overflow.popleft()

    def _check_deque(self, dq: Deque[float], now: float, cutoff: float) -> Tuple[bool, int, int]:
        while dq and dq[0] <= cutoff:
            dq.popleft()
        if len(dq) >= self.limit:
            reset_after = max(1, int(self.window_seconds - (now - dq[0])))
            return False, 0, reset_after
        dq.append(now)
        remaining = max(0, self.limit - len(dq))
        reset_after = max(1, int(self.window_seconds - (now - dq[0]))) if dq else self.window_seconds
        return True, remaining, reset_after

    def check(self, key: str) -> Tuple[bool, int, int]:
        """Return `(allowed, remaining, reset_after_seconds)` for `key`."""
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            self._ops += 1
            if self._ops % 256 == 0:
                self._prune_stale(cutoff)
            dq = self._buckets.get(key)
            if dq is not None:
                self._buckets.move_to_end(key)
                return self._check_deque(dq, now, cutoff)
            if len(self._buckets) >= self._max_buckets:
                self._prune_stale(cutoff)
                if len(self._buckets) >= self._max_buckets:
                    return self._check_deque(self._overflow, now, cutoff)
            while self._overflow and self._overflow[0] <= cutoff:
                self._overflow.popleft()
            dq = deque(self._overflow)
            self._buckets[key] = dq
            return self._check_deque(dq, now, cutoff)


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

def build_dashboard_csp(
    *, script_sha256: Optional[str] = None, allow_chart_cdn: bool = True
) -> str:
    """Build strict dashboard CSP with zero `'unsafe-inline'` in `script-src`."""
    hash_src = f" 'sha256-{script_sha256}'" if script_sha256 else ""
    cdn_src = " https://cdn.jsdelivr.net" if allow_chart_cdn else ""
    return (
        "default-src 'self'; "
        f"script-src 'self'{hash_src}{cdn_src}; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com; "
        "img-src 'self' data:; "
        "connect-src 'self'; "
        "frame-ancestors 'none'; "
        "base-uri 'self'; "
        "form-action 'self'"
    )


def build_hsts_header_value(
    max_age: int = 31536000, *, include_subdomains: bool = True
) -> Optional[str]:
    """Return formatted Strict-Transport-Security value or None when disabled."""
    if max_age <= 0:
        return None
    if include_subdomains:
        return f"max-age={max_age}; includeSubDomains"
    return f"max-age={max_age}"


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

    if hasattr(request.headers, "getlist"):
        fwd_values = [str(v) for v in request.headers.getlist("x-forwarded-for") if v]
        fwd = ",".join(fwd_values)
    else:
        fwd = request.headers.get("x-forwarded-for") or ""
    if not fwd:
        return peer

    # Walk right-to-left across all header lines and stop at the first hop not in trusted_networks
    hops = [part.strip() for part in fwd.split(",") if part.strip()]
    if not hops:
        return peer
    for hop in reversed(hops):
        try:
            hop_ip = ipaddress.ip_address(hop)
        except ValueError:
            return peer
        if not any(hop_ip in net for net in trusted_networks):
            return str(hop_ip)
    return peer


def is_trusted_https_request(
    request: Request,
    trusted_networks: Sequence[_IPNetwork] = (),
) -> bool:
    """Return True for direct HTTPS or when a configured trusted peer asserts X-Forwarded-Proto=https."""
    if request.url.scheme == "https":
        return True
    peer = (request.client.host if (request.client and request.client.host) else "").strip()
    if not peer or not trusted_networks:
        return False
    try:
        peer_ip = ipaddress.ip_address(peer)
    except ValueError:
        return False
    if not any(peer_ip in net for net in trusted_networks):
        return False

    if hasattr(request.headers, "getlist"):
        fwd_values = [str(v) for v in request.headers.getlist("x-forwarded-proto") if v]
        raw_proto = ",".join(fwd_values)
    else:
        raw_proto = request.headers.get("x-forwarded-proto") or ""
    hops = [part.strip().lower() for part in raw_proto.split(",") if part.strip()]
    if not hops:
        return False
    # Conservatively inspect the rightmost value appended by the trusted proxy chain.
    return hops[-1] == "https"


def parse_strict_bool_query(
    request: Request, name: str, *, default: Optional[bool] = False
) -> Optional[bool]:
    """Parse a boolean query parameter strictly, accepting only 'true' or 'false'."""
    values = request.query_params.getlist(name)
    if not values:
        return default
    if len(values) > 1:
        raise HTTPException(
            status_code=400,
            detail=f"Duplicate query parameter {name!r} is not permitted",
        )
    raw = values[0]
    if raw.lower() == "true":
        return True
    if raw.lower() == "false":
        return False
    raise HTTPException(
        status_code=422,
        detail=f"Query parameter {name!r} must be 'true' or 'false'",
    )


def strip_trace_content(trace_dict: Dict[str, Any]) -> Dict[str, Any]:
    """Redact raw prompt/response fields and content_captured flag inside serialized trace spans/attempts."""
    spans = trace_dict.get("spans")
    if isinstance(spans, list):
        for span in spans:
            if not isinstance(span, dict):
                continue
            attempts = span.get("attempts")
            if isinstance(attempts, list):
                for att in attempts:
                    if isinstance(att, dict):
                        att["prompt"] = None
                        att["response"] = None
                        att["content_captured"] = False
    return trace_dict


_AUTH_REQUIRED_WRITE_PREFIXES = (
    "/api/v1/ingest/",
    "/api/v1/telemetry/",
    "/api/v1/proxy/",
    "/api/v1/retention/",
    "/v1/",
    "/proxy/",
)


_API_KEY_HEADER_NAMES = ("x-api-key", "x-ecotrace-key", "x-adomo-key")
_AUTH_SINGLETON_HEADER_NAMES = (
    "x-api-key",
    "x-ecotrace-key",
    "x-adomo-key",
    "authorization",
    "x-admin-token",
)


_AUTH_COOKIE_NAMES = ("adomo_user_session", "adomo_session")


def find_duplicate_auth_header(headers: Mapping[str, Any]) -> Optional[str]:
    """Return the lowercase name of any duplicated authentication header, if present."""
    getlist_fn = getattr(headers, "getlist", None)
    if callable(getlist_fn):
        for hdr in _AUTH_SINGLETON_HEADER_NAMES:
            if len(getlist_fn(hdr)) > 1:
                return hdr
    return None


def find_duplicate_auth_cookie(headers: Mapping[str, Any]) -> Optional[str]:
    """Return the name of any duplicated authentication cookie across raw Cookie headers."""
    getlist_fn = getattr(headers, "getlist", None)
    if callable(getlist_fn):
        raw_cookie_headers = [str(v) for v in getlist_fn("cookie") if v]
    else:
        raw = get_header_case_insensitive(headers, "cookie")
        raw_cookie_headers = [raw] if raw else []
    if not raw_cookie_headers:
        return None
    counts: Dict[str, int] = {}
    for header_val in raw_cookie_headers:
        for chunk in header_val.split(";"):
            item = chunk.strip()
            if not item or "=" not in item:
                continue
            name, _val = item.split("=", 1)
            clean_name = name.strip()
            if clean_name in _AUTH_COOKIE_NAMES:
                counts[clean_name] = counts.get(clean_name, 0) + 1
                if counts[clean_name] > 1:
                    return clean_name
    return None


def get_header_case_insensitive(
    headers: Mapping[str, Any], name_lower: str
) -> Optional[str]:
    """Fetch a header value case-insensitively from ASGI Headers or a plain dict."""
    val = headers.get(name_lower)
    if val is not None:
        return str(val)
    for k, v in headers.items():
        if str(k).lower() == name_lower and v is not None:
            return str(v)
    return None


def extract_api_key_header(headers: Mapping[str, Any]) -> Optional[str]:
    """Return the first non-whitespace API key across supported key headers."""
    for hdr in _API_KEY_HEADER_NAMES:
        raw = get_header_case_insensitive(headers, hdr)
        if raw is not None:
            stripped = raw.strip()
            if stripped:
                return stripped
    return None


def extract_bearer_token(authorization: Optional[str]) -> Optional[str]:
    """Extract a non-empty Bearer token from an Authorization header value."""
    if isinstance(authorization, str) and authorization.lower().startswith("bearer "):
        tok = authorization[7:].strip()
        if tok:
            return tok
    return None


def _has_auth_material(request: Request) -> bool:
    """Return True if request carries non-empty API key, admin token, bearer auth, or session cookie."""
    if extract_api_key_header(request.headers):
        return True
    adm = get_header_case_insensitive(request.headers, "x-admin-token")
    if adm and adm.strip():
        return True
    if extract_bearer_token(get_header_case_insensitive(request.headers, "authorization")):
        return True
    if request.cookies.get("adomo_session") or request.cookies.get("adomo_user_session"):
        return True
    return False


def _apply_security_headers(
    headers: Any,
    path: str,
    *,
    is_https: bool = False,
    hsts_header_value: Optional[str] = None,
) -> None:
    """Attach standard HTTP security headers without overriding explicit endpoint headers."""
    headers.setdefault("X-Content-Type-Options", "nosniff")
    headers.setdefault("X-Frame-Options", "DENY")
    headers.setdefault("Referrer-Policy", "no-referrer")
    headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    if is_https and hsts_header_value:
        headers.setdefault("Strict-Transport-Security", hsts_header_value)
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
    credential_verifier: Optional[Callable[[Request], Optional[str]]] = None,
    hsts_max_age: int = 31536000,
    hsts_include_subdomains: bool = True,
) -> None:
    """Attach correlation IDs, request-size guards, security headers, structured logging, and safe error handlers."""
    trusted_networks = _parse_trusted_networks(trusted_proxies)
    hsts_header_value = build_hsts_header_value(
        hsts_max_age, include_subdomains=hsts_include_subdomains
    )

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
        is_https = is_trusted_https_request(request, trusted_networks)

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
                    _apply_security_headers(
                        resp_413.headers,
                        request.url.path,
                        is_https=is_https,
                        hsts_header_value=hsts_header_value,
                    )
                    return resp_413
            except ValueError:
                pass

        protected_path = (
            request.url.path.startswith("/api/v1")
            or request.url.path.startswith("/v1/")
            or request.url.path.startswith("/proxy/")
        )

        # Rate limit /api/v1 and proxy endpoints BEFORE streaming/buffering request body.
        # Never trust unverified or duplicate credentials/cookies as bucket keys; fall back to client IP.
        dup_auth_hdr = find_duplicate_auth_header(request.headers)
        dup_auth_cookie = find_duplicate_auth_cookie(request.headers)
        rate_headers: Dict[str, str] = {}
        if (
            rate_limiter is not None
            and protected_path
            and request.url.path not in ("/api/v1/health", "/api/v1/ready")
        ):
            verified_identity: Optional[str] = None
            if (
                dup_auth_hdr is None
                and dup_auth_cookie is None
                and credential_verifier is not None
                and _has_auth_material(request)
            ):
                try:
                    verified_identity = await asyncio.to_thread(credential_verifier, request)
                except Exception:
                    verified_identity = None
            if verified_identity:
                bucket_id = verified_identity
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
                _apply_security_headers(
                    resp_429.headers,
                    request.url.path,
                    is_https=is_https,
                    hsts_header_value=hsts_header_value,
                )
                return resp_429

        if dup_auth_hdr is not None and (
            protected_path
            or request.url.path == "/api"
            or request.url.path.startswith("/api/")
        ):
            resp_dup = JSONResponse(
                status_code=400,
                content=build_error_payload(
                    code="duplicate_auth_header",
                    message=f"Duplicate authentication header {dup_auth_hdr!r} is not permitted",
                    request_id=req_id,
                    trace_id=trace_id,
                ),
                headers={
                    "X-Request-ID": req_id,
                    "X-Trace-ID": trace_id,
                    **rate_headers,
                },
            )
            _apply_security_headers(
                resp_dup.headers,
                request.url.path,
                is_https=is_https,
                hsts_header_value=hsts_header_value,
            )
            return resp_dup

        if dup_auth_cookie is not None and (
            protected_path
            or request.url.path == "/api"
            or request.url.path.startswith("/api/")
        ):
            resp_dup_ck = JSONResponse(
                status_code=400,
                content=build_error_payload(
                    code="duplicate_auth_cookie",
                    message=f"Duplicate authentication cookie {dup_auth_cookie!r} is not permitted",
                    request_id=req_id,
                    trace_id=trace_id,
                ),
                headers={
                    "X-Request-ID": req_id,
                    "X-Trace-ID": trace_id,
                    **rate_headers,
                },
            )
            _apply_security_headers(
                resp_dup_ck.headers,
                request.url.path,
                is_https=is_https,
                hsts_header_value=hsts_header_value,
            )
            return resp_dup_ck

        # Dedicated tighter rate limit on sensitive customer auth mutation & session exchange endpoints
        if (
            auth_rate_limiter is not None
            and request.method.upper() == "POST"
            and request.url.path
            in ("/api/v1/auth/signup", "/api/v1/auth/login", "/api/v1/auth/session")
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
                _apply_security_headers(
                    resp_auth_429.headers,
                    request.url.path,
                    is_https=is_https,
                    hsts_header_value=hsts_header_value,
                )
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
            _apply_security_headers(
                resp_401.headers,
                request.url.path,
                is_https=is_https,
                hsts_header_value=hsts_header_value,
            )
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
                    _apply_security_headers(
                        resp_413.headers,
                        request.url.path,
                        is_https=is_https,
                        hsts_header_value=hsts_header_value,
                    )
                    return resp_413
                buf.extend(chunk)
            request._body = bytes(buf)

        response = await call_next(request)
        duration_ms = round((time.perf_counter() - started) * 1000.0, 2)
        response.headers["X-Request-ID"] = req_id
        response.headers["X-Trace-ID"] = trace_id
        _apply_security_headers(
            response.headers,
            request.url.path,
            is_https=is_https,
            hsts_header_value=hsts_header_value,
        )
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
        _apply_security_headers(
            resp.headers,
            request.url.path,
            is_https=is_trusted_https_request(request, trusted_networks),
            hsts_header_value=hsts_header_value,
        )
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
        _apply_security_headers(
            resp.headers,
            request.url.path,
            is_https=is_trusted_https_request(request, trusted_networks),
            hsts_header_value=hsts_header_value,
        )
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
        _apply_security_headers(
            resp.headers,
            request.url.path,
            is_https=is_trusted_https_request(request, trusted_networks),
            hsts_header_value=hsts_header_value,
        )
        return resp
