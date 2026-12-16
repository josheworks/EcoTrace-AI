"""OpenAI-compatible HTTP LLM Proxy router with streaming, retries, and UnifiedEvent capture."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import socket
import time
import uuid
from dataclasses import dataclass
from typing import Any, AsyncIterator, Dict, List, Optional, Tuple
from urllib.parse import unquote, urlsplit

import httpx
from fastapi import APIRouter, HTTPException, Request, Response
from fastapi.responses import JSONResponse, StreamingResponse

from ecotrace.events.proxy import build_proxy_unified_event
from ecotrace.exceptions import ConfigurationError, StorageError
from ecotrace.platform.models import APIKeyRecord, Project
from ecotrace.platform.pipeline import EventProcessingPipeline
from ecotrace.platform.security import (
    build_error_payload,
    extract_api_key_header,
    extract_bearer_token,
    find_duplicate_auth_header,
    get_header_case_insensitive,
)
from ecotrace.platform.store import ACCEPTED_KEY_PREFIXES, PlatformStore
from ecotrace.platform.usage import PersistentUsageLedger, QuotaPolicy
from ecotrace.utils.sanitization import sanitize_error_message

_logger = logging.getLogger("ecotrace.proxy")

DEFAULT_PROVIDER_UPSTREAMS: Dict[str, str] = {
    "openai": "https://api.openai.com/v1",
    "openrouter": "https://openrouter.ai/api/v1",
    "groq": "https://api.groq.com/openai/v1",
    "anthropic": "https://api.anthropic.com/v1",
    "gemini": "https://generativelanguage.googleapis.com/v1beta/openai",
}

_HOP_BY_HOP_REQUEST_HEADERS = frozenset(
    {
        "host",
        "content-length",
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
        "accept-encoding",
    }
)

_INTERNAL_PROXY_HEADERS = frozenset(
    {
        "x-api-key",
        "x-ecotrace-key",
        "x-adomo-key",
        "x-provider-api-key",
        "x-upstream-authorization",
        "x-upstream-base-url",
    }
)

_HOP_BY_HOP_RESPONSE_HEADERS = frozenset(
    {
        "content-length",
        "content-encoding",
        "transfer-encoding",
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "upgrade",
    }
)

_RETRYABLE_UPSTREAM_STATUSES = frozenset({502, 503, 504})
_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_DEFAULT_PORTS: Dict[str, int] = {"http": 80, "https": 443}


@dataclass(frozen=True)
class _AllowedUpstreamRule:
    scheme: Optional[str]
    host: str
    port: Optional[int]
    path_prefix: str


@dataclass(frozen=True)
class _ParsedTargetURL:
    canonical_url: str
    scheme: str
    host: str
    port: int
    path: str
    query: str
    host_header: str


@dataclass(frozen=True)
class _ValidatedUpstreamTarget:
    canonical_url: str
    pinned_url: str
    host: str
    host_header: str


def _is_blocked_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True if IP is loopback, private, link-local, multicast, reserved, unspecified, or non-global."""
    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
        or not ip_obj.is_global
    ):
        return True
    if isinstance(ip_obj, ipaddress.IPv6Address):
        if ip_obj.ipv4_mapped is not None and _is_blocked_ip(ip_obj.ipv4_mapped):
            return True
        if ip_obj.sixtofour is not None and _is_blocked_ip(ip_obj.sixtofour):
            return True
        if ip_obj.teredo is not None:
            for inner in ip_obj.teredo:
                if _is_blocked_ip(inner):
                    return True
    return False


def _validate_raw_url_chars(raw_url: str) -> str:
    cleaned = raw_url.strip()
    if not cleaned:
        raise HTTPException(status_code=422, detail="Upstream URL must not be empty")
    if any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in cleaned):
        raise HTTPException(
            status_code=422, detail="Upstream URL must not contain whitespace or control characters"
        )
    if "\\" in cleaned:
        raise HTTPException(status_code=422, detail="Upstream URL must not contain backslashes")
    return cleaned


def _validate_safe_url_path(raw_path: str, *, for_allowlist: bool = False) -> None:
    """Reject literal or encoded dot-segments, encoded path separators, and backslashes."""
    def _reject(msg: str) -> None:
        if for_allowlist:
            raise ConfigurationError(msg)
        raise HTTPException(status_code=403, detail=msg)

    if "\\" in raw_path or "\x00" in raw_path:
        _reject("Upstream URL path must not contain backslashes or null bytes")

    current = raw_path
    for _ in range(4):
        lower = current.lower()
        if "%2f" in lower or "%5c" in lower or "%00" in lower:
            _reject("Upstream URL path must not contain encoded path separators or null bytes")
        if "\\" in current or "\x00" in current:
            _reject("Upstream URL path must not contain backslashes or null bytes")
        for seg in current.split("/"):
            if seg in (".", ".."):
                _reject("Upstream URL path must not contain dot traversal segments")
        decoded = unquote(current)
        if decoded == current:
            break
        current = decoded

    # Final pass after iterative decoding in case double/triple encoding revealed dot-segments
    for seg in current.replace("\\", "/").split("/"):
        if seg in (".", ".."):
            _reject("Upstream URL path must not contain dot traversal segments")


def _parse_allowlist_entry(
    raw_entry: str, *, require_https: bool
) -> _AllowedUpstreamRule:
    entry = raw_entry.strip()
    if not entry:
        raise ConfigurationError("Empty entry in proxy_allowed_upstreams")
    if any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in entry) or "\\" in entry:
        raise ConfigurationError(f"Invalid characters in proxy_allowed_upstreams entry: {raw_entry!r}")
    if "*" in entry:
        raise ConfigurationError(f"Wildcard hosts are not permitted in proxy_allowed_upstreams: {raw_entry!r}")

    has_scheme = "://" in entry
    to_parse = entry if has_scheme else f"https://{entry}"
    try:
        parsed = urlsplit(to_parse)
    except ValueError as exc:
        raise ConfigurationError(f"Malformed proxy_allowed_upstreams entry {raw_entry!r}: {exc}") from exc

    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ConfigurationError(f"Embedded credentials are not permitted in proxy_allowed_upstreams: {raw_entry!r}")

    scheme = parsed.scheme.lower() if has_scheme else None
    if scheme is not None and scheme not in _DEFAULT_PORTS:
        raise ConfigurationError(f"Unsupported scheme in proxy_allowed_upstreams entry: {raw_entry!r}")
    if require_https and scheme == "http":
        raise ConfigurationError(
            f"HTTP allowlist entry {raw_entry!r} is incompatible with proxy_require_https=True"
        )

    raw_host = parsed.hostname
    if not raw_host:
        raise ConfigurationError(f"Missing host in proxy_allowed_upstreams entry: {raw_entry!r}")
    host = raw_host.rstrip(".").lower()
    if not host:
        raise ConfigurationError(f"Invalid host in proxy_allowed_upstreams entry: {raw_entry!r}")

    try:
        explicit_port = parsed.port
    except ValueError as exc:
        raise ConfigurationError(f"Invalid port in proxy_allowed_upstreams entry: {raw_entry!r}") from exc

    if parsed.query or parsed.fragment:
        raise ConfigurationError(f"Query/fragment not permitted in proxy_allowed_upstreams entry: {raw_entry!r}")

    path_prefix = parsed.path.rstrip("/") if has_scheme else ""
    if not has_scheme and parsed.path not in ("", "/"):
        raise ConfigurationError(f"Unexpected path in host-only allowlist entry: {raw_entry!r}")
    if path_prefix:
        _validate_safe_url_path(path_prefix, for_allowlist=True)

    eff_port = explicit_port
    if has_scheme and eff_port is None and scheme is not None:
        eff_port = _DEFAULT_PORTS[scheme]

    return _AllowedUpstreamRule(
        scheme=scheme,
        host=host,
        port=eff_port,
        path_prefix=path_prefix,
    )


def _parse_and_validate_target_url(
    raw_url: str, *, require_https: bool
) -> _ParsedTargetURL:
    cleaned = _validate_raw_url_chars(raw_url)
    try:
        parsed = urlsplit(cleaned)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=f"Malformed upstream URL: {exc}") from exc

    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise HTTPException(
            status_code=422, detail="Upstream URL must not contain embedded credentials"
        )
    if parsed.fragment:
        raise HTTPException(status_code=422, detail="Upstream URL must not contain fragments")

    scheme = (parsed.scheme or "").lower()
    if scheme not in _DEFAULT_PORTS:
        raise HTTPException(
            status_code=422, detail="Upstream URL must use http:// or https://"
        )
    if require_https and scheme != "https":
        raise HTTPException(
            status_code=403, detail="HTTPS is required for upstream proxy destinations"
        )

    raw_host = parsed.hostname
    if not raw_host:
        raise HTTPException(status_code=422, detail="Upstream URL must include a valid hostname")
    host = raw_host.rstrip(".").lower()
    if not host:
        raise HTTPException(status_code=422, detail="Upstream URL must include a valid hostname")

    try:
        explicit_port = parsed.port
    except ValueError as exc:
        raise HTTPException(status_code=422, detail="Upstream URL contains an invalid port") from exc

    default_port = _DEFAULT_PORTS[scheme]
    port = explicit_port if explicit_port is not None else default_port

    raw_path = parsed.path or ""
    _validate_safe_url_path(raw_path, for_allowlist=False)
    clean_path = raw_path.rstrip("/")
    if not clean_path.endswith("/chat/completions"):
        clean_path = f"{clean_path}/chat/completions" if clean_path else "/chat/completions"
    if not clean_path.startswith("/"):
        clean_path = f"/{clean_path}"

    host_fmt = f"[{host}]" if ":" in host else host
    host_header = host_fmt if port == default_port else f"{host_fmt}:{port}"
    query = parsed.query or ""
    canonical_url = f"{scheme}://{host_header}{clean_path}"
    if query:
        canonical_url = f"{canonical_url}?{query}"

    return _ParsedTargetURL(
        canonical_url=canonical_url,
        scheme=scheme,
        host=host,
        port=port,
        path=clean_path,
        query=query,
        host_header=host_header,
    )


def _matches_allowlist_rule(
    target: _ParsedTargetURL, rule: _AllowedUpstreamRule
) -> bool:
    if rule.scheme is not None and target.scheme != rule.scheme:
        return False
    if target.host != rule.host:
        return False
    expected_port = (
        rule.port if rule.port is not None else _DEFAULT_PORTS[target.scheme]
    )
    if target.port != expected_port:
        return False
    if rule.path_prefix:
        if any(seg in (".", "..") for seg in target.path.split("/")):
            return False
        if not (
            target.path == rule.path_prefix
            or target.path.startswith(f"{rule.path_prefix}/")
        ):
            return False
    return True


def _resolve_hostname_ips(host: str, port: int) -> List[str]:
    """Resolve host to IP strings (or return literal IP directly)."""
    try:
        ip_lit = ipaddress.ip_address(host)
        return [str(ip_lit)]
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise HTTPException(
            status_code=502, detail=f"Failed to resolve upstream host {host!r}"
        ) from exc
    ips: List[str] = []
    for info in infos:
        sockaddr = info[4]
        if not sockaddr:
            continue
        ip_str = str(sockaddr[0]).split("%", 1)[0]
        if ip_str not in ips:
            ips.append(ip_str)
    if not ips:
        raise HTTPException(
            status_code=502, detail=f"No IP addresses resolved for upstream host {host!r}"
        )
    return ips


def _resolve_and_validate_ips(host: str, port: int) -> str:
    """Validate every resolved IP against SSRF ranges and return pinned IP for dialing."""
    ips = _resolve_hostname_ips(host, port)
    validated: List[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    for ip_str in ips:
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError as exc:
            raise HTTPException(
                status_code=403, detail="Upstream resolved to an invalid IP address"
            ) from exc
        if _is_blocked_ip(ip_obj):
            raise HTTPException(
                status_code=403,
                detail="Upstream destination resolves to a blocked internal/reserved IP address",
            )
        validated.append(ip_obj)
    for ip_obj in validated:
        if isinstance(ip_obj, ipaddress.IPv4Address):
            return str(ip_obj)
    return str(validated[0])


def _create_async_client(timeout_s: float) -> httpx.AsyncClient:
    """Create a hardened AsyncClient with redirects disabled and env proxy bypass disabled."""
    return httpx.AsyncClient(
        timeout=timeout_s,
        follow_redirects=False,
        trust_env=False,
    )


def _extract_proxy_auth_and_upstream_auth(
    headers: Dict[str, str],
) -> Tuple[Optional[str], Optional[str]]:
    """Separate Adomo API key from upstream provider Authorization."""
    adomo_key = extract_api_key_header(headers)
    auth_header = get_header_case_insensitive(headers, "authorization")
    auth_val = auth_header.strip() if isinstance(auth_header, str) and auth_header.strip() else None

    if not adomo_key:
        cand = extract_bearer_token(auth_header)
        if cand and cand.startswith(ACCEPTED_KEY_PREFIXES):
            adomo_key = cand
            auth_val = None

    raw_upstream = get_header_case_insensitive(headers, "x-upstream-authorization")
    upstream_auth = raw_upstream.strip() if isinstance(raw_upstream, str) and raw_upstream.strip() else None
    if not upstream_auth:
        provider_key = get_header_case_insensitive(headers, "x-provider-api-key")
        if isinstance(provider_key, str) and provider_key.strip():
            upstream_auth = f"Bearer {provider_key.strip()}"
        elif auth_val:
            upstream_auth = auth_val

    return (adomo_key, upstream_auth)


def _resolve_upstream_target(
    *,
    provider: str,
    headers: Dict[str, str],
    default_upstream_url: Optional[str],
    allowlist_rules: Tuple[_AllowedUpstreamRule, ...],
    require_https: bool,
) -> _ParsedTargetURL:
    override = (
        headers.get("x-ecotrace-upstream-url")
        or headers.get("x-upstream-base-url")
    )
    is_override = override is not None and override.strip() != ""
    if is_override and not allowlist_rules:
        raise HTTPException(
            status_code=403,
            detail="Upstream URL overrides are disabled unless ECOTRACE_PROXY_ALLOWED_UPSTREAMS is configured",
        )

    base_url = (
        override.strip()
        if is_override
        else (default_upstream_url or DEFAULT_PROVIDER_UPSTREAMS.get(provider) or "").strip()
    )
    if not base_url:
        raise HTTPException(
            status_code=422,
            detail=f"Unsupported proxy provider {provider!r} and no upstream base URL configured",
        )

    target = _parse_and_validate_target_url(base_url, require_https=require_https)

    if allowlist_rules:
        if not any(_matches_allowlist_rule(target, rule) for rule in allowlist_rules):
            raise HTTPException(
                status_code=403,
                detail="Requested upstream URL is not permitted by ECOTRACE_PROXY_ALLOWED_UPSTREAMS",
            )
    elif target.port != _DEFAULT_PORTS[target.scheme]:
        raise HTTPException(
            status_code=403,
            detail="Non-standard upstream ports are not permitted",
        )

    return target


async def _validate_and_pin_upstream(target: _ParsedTargetURL) -> _ValidatedUpstreamTarget:
    pinned_ip = await asyncio.to_thread(_resolve_and_validate_ips, target.host, target.port)
    ip_netloc = f"[{pinned_ip}]" if ":" in pinned_ip else pinned_ip
    default_port = _DEFAULT_PORTS[target.scheme]
    pinned_authority = ip_netloc if target.port == default_port else f"{ip_netloc}:{target.port}"
    pinned_url = f"{target.scheme}://{pinned_authority}{target.path}"
    if target.query:
        pinned_url = f"{pinned_url}?{target.query}"
    return _ValidatedUpstreamTarget(
        canonical_url=target.canonical_url,
        pinned_url=pinned_url,
        host=target.host,
        host_header=target.host_header,
    )


def _build_upstream_headers(
    raw_headers: Any,
    upstream_auth: Optional[str],
    *,
    target_host_header: Optional[str] = None,
) -> Dict[str, str]:
    fwd: Dict[str, str] = {}
    for k, v in raw_headers.items():
        kl = k.lower()
        if (
            kl in _HOP_BY_HOP_REQUEST_HEADERS
            or kl in _INTERNAL_PROXY_HEADERS
            or kl.startswith("x-ecotrace-")
            or kl.startswith("x-adomo-")
            or kl.startswith("x-forwarded-")
            or kl in ("authorization", "cookie", "forwarded")
        ):
            continue
        fwd[k] = v
    if target_host_header:
        fwd["Host"] = target_host_header
    if upstream_auth:
        fwd["Authorization"] = upstream_auth
    return fwd


def _preserve_response_headers(upstream_headers: httpx.Headers) -> Dict[str, str]:
    preserved: Dict[str, str] = {}
    for k, v in upstream_headers.items():
        kl = k.lower()
        if kl in _HOP_BY_HOP_RESPONSE_HEADERS:
            continue
        preserved[k] = v
    return preserved


def _extract_non_stream_telemetry(
    body_bytes: bytes,
    status_code: int,
    fallback_model: str,
) -> Tuple[str, Optional[Dict[str, Any]], Optional[str], Optional[str], Optional[str]]:
    """Return (model, usage, finish_reason, response_text, error_type)."""
    model = fallback_model
    usage: Optional[Dict[str, Any]] = None
    finish_reason: Optional[str] = None
    resp_text: Optional[str] = None
    error_type: Optional[str] = f"http_{status_code}" if status_code >= 400 else None

    try:
        parsed = json.loads(body_bytes.decode("utf-8", errors="replace"))
    except Exception:
        return model, usage, finish_reason, resp_text, error_type

    if not isinstance(parsed, dict):
        return model, usage, finish_reason, resp_text, error_type

    if isinstance(parsed.get("model"), str) and parsed["model"].strip():
        model = parsed["model"].strip()

    if status_code >= 400:
        err_obj = parsed.get("error")
        if isinstance(err_obj, dict) and isinstance(err_obj.get("type"), str):
            error_type = err_obj["type"]
        return model, None, None, None, error_type

    raw_usage = parsed.get("usage")
    if isinstance(raw_usage, dict):
        usage = raw_usage

    choices = parsed.get("choices")
    if isinstance(choices, list) and choices and isinstance(choices[0], dict):
        c0 = choices[0]
        if isinstance(c0.get("finish_reason"), str):
            finish_reason = c0["finish_reason"]
        msg = c0.get("message")
        if isinstance(msg, dict):
            content = msg.get("content")
            if isinstance(content, str):
                resp_text = content
            elif msg.get("tool_calls") is not None:
                resp_text = json.dumps({"tool_calls": msg.get("tool_calls")}, default=str)
        elif isinstance(c0.get("text"), str):
            resp_text = c0["text"]

    return model, usage, finish_reason, resp_text, error_type


class _SSEInspector:
    """Passively inspects SSE chunks without altering upstream bytes."""

    def __init__(self, fallback_model: str) -> None:
        self.model = fallback_model
        self.usage: Optional[Dict[str, Any]] = None
        self.finish_reason: Optional[str] = None
        self.text_parts: List[str] = []
        self._buf = ""

    def feed(self, chunk: bytes) -> None:
        try:
            self._buf += chunk.decode("utf-8", errors="replace")
            while "\n" in self._buf:
                line, self._buf = self._buf.split("\n", 1)
                self._process_line(line.strip())
        except Exception:
            pass

    def flush(self) -> None:
        if self._buf.strip():
            self._process_line(self._buf.strip())
            self._buf = ""

    def _process_line(self, line: str) -> None:
        if not line.startswith("data:"):
            return
        data_str = line[5:].strip()
        if not data_str or data_str == "[DONE]":
            return
        try:
            obj = json.loads(data_str)
        except Exception:
            return
        if not isinstance(obj, dict):
            return
        if isinstance(obj.get("model"), str) and obj["model"].strip():
            self.model = obj["model"].strip()
        if isinstance(obj.get("usage"), dict):
            self.usage = obj["usage"]
        choices = obj.get("choices")
        if isinstance(choices, list) and choices and isinstance(choices[0], dict):
            c0 = choices[0]
            if isinstance(c0.get("finish_reason"), str):
                self.finish_reason = c0["finish_reason"]
            delta = c0.get("delta")
            if isinstance(delta, dict) and isinstance(delta.get("content"), str):
                self.text_parts.append(delta["content"])


def create_proxy_router(
    *,
    platform_store: PlatformStore,
    pipeline: EventProcessingPipeline,
    usage_ledger: Optional[PersistentUsageLedger] = None,
    default_quota_policy: Optional[QuotaPolicy] = None,
    default_upstream_url: Optional[str] = None,
    default_timeout_seconds: float = 60.0,
    default_max_retries: int = 0,
    default_capture_content: bool = False,
    allowed_upstreams: Optional[List[str]] = None,
    require_https: bool = True,
) -> APIRouter:
    """Create the OpenAI-compatible HTTP proxy router."""
    router = APIRouter()
    allowlist_rules = tuple(
        _parse_allowlist_entry(str(entry), require_https=require_https)
        for entry in (allowed_upstreams or [])
        if str(entry).strip()
    )

    def _authenticate_proxy(headers: Dict[str, str]) -> Tuple[APIKeyRecord, Project, Optional[str]]:
        adomo_key, upstream_auth = _extract_proxy_auth_and_upstream_auth(headers)
        if not adomo_key:
            raise HTTPException(
                status_code=401,
                detail="Missing Adomo API key (provide X-API-Key, X-EcoTrace-Key, or Bearer et_live_...)",
            )
        record = platform_store.verify_api_key(adomo_key)
        if record is None:
            raise HTTPException(
                status_code=401, detail="Invalid, expired, or revoked API key"
            )
        if not record.has_scope("ingest"):
            raise HTTPException(
                status_code=403, detail="API key lacks required scope: ingest"
            )
        project = platform_store.get_project(
            record.project_id, tenant_id=record.tenant_id
        )
        if project is None:
            raise HTTPException(status_code=404, detail="Authenticated project not found")
        return record, project, upstream_auth

    async def _record_proxy_event_safe(
        *,
        project: Project,
        provider: str,
        model: str,
        endpoint: str,
        http_method: str,
        response_status: int,
        latency_ms: float,
        prompt: Any,
        response_text: Optional[str],
        usage: Optional[Dict[str, Any]],
        finish_reason: Optional[str],
        error_type: Optional[str],
        event_id: Optional[str] = None,
        trace_id: Optional[str],
        request_id: Optional[str],
        environment: Optional[str],
        tags: List[str],
        metadata: Dict[str, Any],
        capture_content: bool,
    ) -> None:
        try:
            event = build_proxy_unified_event(
                provider=provider,
                model=model,
                tenant_id=project.tenant_id,
                project_id=project.project_id,
                endpoint=endpoint,
                http_method=http_method,
                response_status=response_status,
                latency_ms=round(latency_ms, 3),
                prompt=prompt,
                response=response_text,
                usage=usage,
                finish_reason=finish_reason,
                error_type=error_type,
                event_id=event_id,
                trace_id=trace_id,
                request_id=request_id,
                environment=environment or project.environment,
                tags=tags,
                metadata=metadata,
                allow_content_capture=project.capture_content_allowed,
                capture_content=capture_content,
            )
            await asyncio.to_thread(pipeline.finalize_proxy_event, event)
        except Exception as exc:
            _logger.warning(
                "Fail-open proxy telemetry capture failed: %s",
                sanitize_error_message(exc),
            )

    async def _handle_chat_completions(
        request: Request,
        path_provider: Optional[str] = None,
    ) -> Response:
        dup_auth_hdr = find_duplicate_auth_header(request.headers)
        if dup_auth_hdr is not None:
            raise HTTPException(
                status_code=400,
                detail=f"Duplicate authentication header {dup_auth_hdr!r} is not permitted",
            )
        headers_lower: Dict[str, str] = {}
        for k, v in request.headers.items():
            headers_lower.setdefault(k.lower(), v)
        _auth, project, upstream_auth = _authenticate_proxy(headers_lower)
        req_id = getattr(request.state, "request_id", None)
        trace_id = getattr(request.state, "trace_id", None)

        raw_body = await request.body()
        try:
            payload = json.loads(raw_body.decode("utf-8"))
        except Exception as exc:
            raise HTTPException(
                status_code=422, detail="Proxy request body must be valid JSON"
            ) from exc
        if not isinstance(payload, dict):
            raise HTTPException(
                status_code=422, detail="Proxy request body must be a JSON object"
            )

        provider = (
            path_provider
            or headers_lower.get("x-ecotrace-provider")
            or headers_lower.get("x-adomo-provider")
            or "openai"
        ).strip().lower() or "openai"

        parsed_target = _resolve_upstream_target(
            provider=provider,
            headers=headers_lower,
            default_upstream_url=default_upstream_url,
            allowlist_rules=allowlist_rules,
            require_https=require_https,
        )
        validated = await _validate_and_pin_upstream(parsed_target)
        target_url = validated.canonical_url

        timeout_s = default_timeout_seconds
        if "x-ecotrace-timeout" in headers_lower:
            try:
                timeout_s = max(0.1, min(300.0, float(headers_lower["x-ecotrace-timeout"])))
            except ValueError as exc:
                raise HTTPException(status_code=422, detail="Invalid X-EcoTrace-Timeout header") from exc

        max_retries = default_max_retries
        if "x-ecotrace-retries" in headers_lower:
            try:
                max_retries = max(0, min(3, int(headers_lower["x-ecotrace-retries"])))
            except ValueError as exc:
                raise HTTPException(status_code=422, detail="Invalid X-EcoTrace-Retries header") from exc

        model = str(payload.get("model") or "unknown").strip() or "unknown"
        prompt = payload.get("messages") if "messages" in payload else payload.get("prompt")
        is_stream = bool(payload.get("stream", False))
        capture_req = (
            headers_lower.get("x-ecotrace-capture-content", "").lower() == "true"
            or default_capture_content
        )
        env = headers_lower.get("x-ecotrace-environment") or None
        raw_tags = headers_lower.get("x-ecotrace-tags", "")
        tags = [t.strip() for t in raw_tags.split(",") if t.strip()]
        fwd_headers = _build_upstream_headers(
            request.headers,
            upstream_auth,
            target_host_header=validated.host_header,
        )
        req_extensions = {"sni_hostname": validated.host}
        reservation_id: Optional[str] = (
            f"evt_{uuid.uuid4().hex[:16]}" if usage_ledger is not None else None
        )
        if usage_ledger is not None and reservation_id is not None:
            try:
                q_status = await asyncio.to_thread(
                    usage_ledger.reserve_quota_slot,
                    project,
                    reservation_id=reservation_id,
                    default_policy=default_quota_policy,
                    provider=provider,
                    model=model,
                )
            except StorageError as exc:
                raise HTTPException(
                    status_code=503,
                    detail="Database error during quota verification",
                ) from exc
            if not q_status.allowed:
                return JSONResponse(
                    status_code=429,
                    content=build_error_payload(
                        code="quota_exceeded",
                        message=q_status.reason or "Project usage quota exceeded",
                        request_id=req_id,
                        trace_id=trace_id,
                    ),
                )

        started = time.perf_counter()

        async def _execute_non_streaming() -> Response:
            upstream_resp: Optional[httpx.Response] = None
            last_exc: Optional[Exception] = None
            attempts = 0
            async with _create_async_client(timeout_s) as client:
                for attempt in range(max_retries + 1):
                    attempts += 1
                    try:
                        req = client.build_request(
                            "POST",
                            validated.pinned_url,
                            headers=fwd_headers,
                            content=raw_body,
                            extensions=req_extensions,
                        )
                        upstream_resp = await client.send(req)
                        if (
                            upstream_resp.status_code in _RETRYABLE_UPSTREAM_STATUSES
                            and attempt < max_retries
                        ):
                            await asyncio.sleep(0.05 * (2**attempt))
                            continue
                        break
                    except (httpx.TimeoutException, httpx.ConnectError, httpx.RemoteProtocolError) as exc:
                        last_exc = exc
                        if attempt < max_retries:
                            await asyncio.sleep(0.05 * (2**attempt))
                            continue
                        break

            latency_ms = (time.perf_counter() - started) * 1000.0
            if upstream_resp is None:
                is_timeout = isinstance(last_exc, httpx.TimeoutException)
                err_status = 504 if is_timeout else 502
                err_type = "TimeoutError" if is_timeout else type(last_exc).__name__ if last_exc else "UpstreamError"
                await _record_proxy_event_safe(
                    project=project,
                    provider=provider,
                    model=model,
                    endpoint=request.url.path,
                    http_method=request.method,
                    response_status=err_status,
                    latency_ms=latency_ms,
                    prompt=prompt,
                    response_text=None,
                    usage=None,
                    finish_reason=None,
                    error_type=err_type,
                    event_id=reservation_id,
                    trace_id=trace_id,
                    request_id=req_id,
                    environment=env,
                    tags=tags,
                    metadata={"streaming": False, "upstream_url": target_url, "attempts": attempts},
                    capture_content=capture_req,
                )
                return JSONResponse(
                    status_code=err_status,
                    content=build_error_payload(
                        code="upstream_timeout" if is_timeout else "upstream_unavailable",
                        message=f"Upstream provider request failed: {sanitize_error_message(last_exc) if last_exc else 'unavailable'}",
                        request_id=req_id,
                        trace_id=trace_id,
                    ),
                )

            if upstream_resp.status_code in _REDIRECT_STATUSES:
                await _record_proxy_event_safe(
                    project=project,
                    provider=provider,
                    model=model,
                    endpoint=request.url.path,
                    http_method=request.method,
                    response_status=502,
                    latency_ms=latency_ms,
                    prompt=prompt,
                    response_text=None,
                    usage=None,
                    finish_reason=None,
                    error_type="UpstreamRedirectBlocked",
                    event_id=reservation_id,
                    trace_id=trace_id,
                    request_id=req_id,
                    environment=env,
                    tags=tags,
                    metadata={"streaming": False, "upstream_url": target_url, "attempts": attempts},
                    capture_content=capture_req,
                )
                return JSONResponse(
                    status_code=502,
                    content=build_error_payload(
                        code="upstream_redirect_blocked",
                        message="Upstream redirects are not permitted by proxy SSRF policy",
                        request_id=req_id,
                        trace_id=trace_id,
                    ),
                )

            resp_model, usage, finish_reason, resp_text, err_type = _extract_non_stream_telemetry(
                upstream_resp.content, upstream_resp.status_code, model
            )
            await _record_proxy_event_safe(
                project=project,
                provider=provider,
                model=resp_model,
                endpoint=request.url.path,
                http_method=request.method,
                response_status=upstream_resp.status_code,
                latency_ms=latency_ms,
                prompt=prompt,
                response_text=resp_text,
                usage=usage,
                finish_reason=finish_reason,
                error_type=err_type,
                event_id=reservation_id,
                trace_id=trace_id,
                request_id=req_id,
                environment=env,
                tags=tags,
                metadata={"streaming": False, "upstream_url": target_url, "attempts": attempts},
                capture_content=capture_req,
            )
            return Response(
                content=upstream_resp.content,
                status_code=upstream_resp.status_code,
                media_type=upstream_resp.headers.get("content-type"),
                headers=_preserve_response_headers(upstream_resp.headers),
            )

        async def _execute_streaming() -> Response:
            client = _create_async_client(timeout_s)
            upstream_stream: Optional[httpx.Response] = None
            last_exc = None
            stream_attempts = 0
            handed_off_stream = False
            try:
                for attempt in range(max_retries + 1):
                    stream_attempts += 1
                    try:
                        req = client.build_request(
                            "POST",
                            validated.pinned_url,
                            headers=fwd_headers,
                            content=raw_body,
                            extensions=req_extensions,
                        )
                        upstream_stream = await client.send(req, stream=True)
                        if (
                            upstream_stream.status_code in _RETRYABLE_UPSTREAM_STATUSES
                            and attempt < max_retries
                        ):
                            await upstream_stream.aclose()
                            upstream_stream = None
                            await asyncio.sleep(0.05 * (2**attempt))
                            continue
                        break
                    except (httpx.TimeoutException, httpx.ConnectError, httpx.RemoteProtocolError) as exc:
                        last_exc = exc
                        if attempt < max_retries:
                            await asyncio.sleep(0.05 * (2**attempt))
                            continue
                        break

                if upstream_stream is None:
                    latency_ms = (time.perf_counter() - started) * 1000.0
                    is_timeout = isinstance(last_exc, httpx.TimeoutException)
                    err_status = 504 if is_timeout else 502
                    err_type = "TimeoutError" if is_timeout else type(last_exc).__name__ if last_exc else "UpstreamError"
                    await _record_proxy_event_safe(
                        project=project,
                        provider=provider,
                        model=model,
                        endpoint=request.url.path,
                        http_method=request.method,
                        response_status=err_status,
                        latency_ms=latency_ms,
                        prompt=prompt,
                        response_text=None,
                        usage=None,
                        finish_reason=None,
                        error_type=err_type,
                        event_id=reservation_id,
                        trace_id=trace_id,
                        request_id=req_id,
                        environment=env,
                        tags=tags,
                        metadata={"streaming": True, "upstream_url": target_url, "attempts": stream_attempts},
                        capture_content=capture_req,
                    )
                    return JSONResponse(
                        status_code=err_status,
                        content=build_error_payload(
                            code="upstream_timeout" if is_timeout else "upstream_unavailable",
                            message=f"Upstream streaming request failed: {sanitize_error_message(last_exc) if last_exc else 'unavailable'}",
                            request_id=req_id,
                            trace_id=trace_id,
                        ),
                    )

                if upstream_stream.status_code in _REDIRECT_STATUSES:
                    latency_ms = (time.perf_counter() - started) * 1000.0
                    await _record_proxy_event_safe(
                        project=project,
                        provider=provider,
                        model=model,
                        endpoint=request.url.path,
                        http_method=request.method,
                        response_status=502,
                        latency_ms=latency_ms,
                        prompt=prompt,
                        response_text=None,
                        usage=None,
                        finish_reason=None,
                        error_type="UpstreamRedirectBlocked",
                        event_id=reservation_id,
                        trace_id=trace_id,
                        request_id=req_id,
                        environment=env,
                        tags=tags,
                        metadata={"streaming": True, "upstream_url": target_url, "attempts": stream_attempts},
                        capture_content=capture_req,
                    )
                    return JSONResponse(
                        status_code=502,
                        content=build_error_payload(
                            code="upstream_redirect_blocked",
                            message="Upstream redirects are not permitted by proxy SSRF policy",
                            request_id=req_id,
                            trace_id=trace_id,
                        ),
                    )

                if upstream_stream.status_code >= 400:
                    err_body = await upstream_stream.aread()
                    resp_headers = _preserve_response_headers(upstream_stream.headers)
                    media_type = upstream_stream.headers.get("content-type")
                    status_code = upstream_stream.status_code
                    latency_ms = (time.perf_counter() - started) * 1000.0
                    resp_model, _, _, _, err_type = _extract_non_stream_telemetry(
                        err_body, status_code, model
                    )
                    await _record_proxy_event_safe(
                        project=project,
                        provider=provider,
                        model=resp_model,
                        endpoint=request.url.path,
                        http_method=request.method,
                        response_status=status_code,
                        latency_ms=latency_ms,
                        prompt=prompt,
                        response_text=None,
                        usage=None,
                        finish_reason=None,
                        error_type=err_type,
                        event_id=reservation_id,
                        trace_id=trace_id,
                        request_id=req_id,
                        environment=env,
                        tags=tags,
                        metadata={"streaming": True, "upstream_url": target_url, "attempts": stream_attempts},
                        capture_content=capture_req,
                    )
                    return Response(
                        content=err_body,
                        status_code=status_code,
                        media_type=media_type,
                        headers=resp_headers,
                    )

                inspector = _SSEInspector(model)
                resp_headers = _preserve_response_headers(upstream_stream.headers)
                media_type = upstream_stream.headers.get("content-type", "text/event-stream")
                status_code = upstream_stream.status_code

                async def _stream_body() -> AsyncIterator[bytes]:
                    stream_err: Optional[str] = None
                    is_cancelled = False
                    try:
                        async for chunk in upstream_stream.aiter_raw():
                            inspector.feed(chunk)
                            yield chunk
                        inspector.flush()
                    except asyncio.CancelledError:
                        is_cancelled = True
                        stream_err = "ClientDisconnected"
                        raise
                    except Exception as exc:
                        stream_err = type(exc).__name__
                        raise
                    finally:
                        latency_ms = (time.perf_counter() - started) * 1000.0
                        try:
                            await asyncio.shield(upstream_stream.aclose())
                        except BaseException:
                            pass
                        try:
                            await asyncio.shield(client.aclose())
                        except BaseException:
                            pass
                        final_status = 499 if is_cancelled else (502 if stream_err else status_code)
                        await asyncio.shield(
                            _record_proxy_event_safe(
                                project=project,
                                provider=provider,
                                model=inspector.model,
                                endpoint=request.url.path,
                                http_method=request.method,
                                response_status=final_status,
                                latency_ms=latency_ms,
                                prompt=prompt,
                                response_text="".join(inspector.text_parts) if inspector.text_parts else None,
                                usage=inspector.usage,
                                finish_reason=inspector.finish_reason,
                                error_type=stream_err,
                                event_id=reservation_id,
                                trace_id=trace_id,
                                request_id=req_id,
                                environment=env,
                                tags=tags,
                                metadata={
                                    "streaming": True,
                                    "upstream_url": target_url,
                                    "attempts": stream_attempts,
                                    "cancelled": is_cancelled,
                                },
                                capture_content=capture_req,
                            )
                        )

                handed_off_stream = True
                return StreamingResponse(
                    _stream_body(),
                    status_code=status_code,
                    media_type=media_type,
                    headers=resp_headers,
                )
            finally:
                if not handed_off_stream:
                    if upstream_stream is not None:
                        try:
                            await asyncio.shield(upstream_stream.aclose())
                        except BaseException:
                            pass
                    try:
                        await asyncio.shield(client.aclose())
                    except BaseException:
                        pass

        try:
            if not is_stream:
                return await _execute_non_streaming()
            return await _execute_streaming()
        except asyncio.CancelledError:
            if usage_ledger is not None and reservation_id is not None:
                await asyncio.shield(
                    asyncio.to_thread(
                        usage_ledger.release_quota_slot, project.project_id, reservation_id
                    )
                )
            raise
        except Exception:
            if usage_ledger is not None and reservation_id is not None:
                await asyncio.to_thread(
                    usage_ledger.release_quota_slot, project.project_id, reservation_id
                )
            raise

    @router.post("/v1/chat/completions")
    async def proxy_default_chat_completions(request: Request) -> Response:
        """OpenAI-compatible Base URL proxy endpoint."""
        return await _handle_chat_completions(request)

    @router.post("/proxy/{provider}/v1/chat/completions")
    async def proxy_provider_chat_completions(
        provider: str, request: Request
    ) -> Response:
        """Provider-scoped OpenAI-compatible Base URL proxy endpoint."""
        return await _handle_chat_completions(request, path_provider=provider)

    @router.post("/api/v1/proxy/chat/completions")
    async def proxy_api_v1_chat_completions(request: Request) -> Response:
        """API-prefixed OpenAI-compatible proxy endpoint."""
        return await _handle_chat_completions(request)

    @router.post("/api/v1/proxy/{provider}/v1/chat/completions")
    async def proxy_api_v1_provider_chat_completions(
        provider: str, request: Request
    ) -> Response:
        """API-prefixed provider-scoped OpenAI-compatible proxy endpoint."""
        return await _handle_chat_completions(request, path_provider=provider)

    return router
