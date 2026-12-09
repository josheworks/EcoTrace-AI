"""Phase 6 F-02 Regression Tests: Proxy SSRF Protection, URL/Allowlist Validation, DNS & Redirect Hardening."""

from __future__ import annotations

import json
import os
import socket
import tempfile
import unittest
from typing import Any, Dict, List, Optional
from unittest import mock

import httpx
from fastapi.testclient import TestClient

from ecotrace.dashboard.app import create_app
from ecotrace.exceptions import ConfigurationError
from ecotrace.platform import proxy as proxy_mod
from ecotrace.platform.deployment import DeploymentConfig


class _AsyncBytesStream(httpx.AsyncByteStream):
    def __init__(self, data: bytes) -> None:
        self._data = data

    async def __aiter__(self):
        yield self._data


class _RecordingTransport(httpx.AsyncBaseTransport):
    """In-memory AsyncBaseTransport recording outgoing httpx Requests and returning scripted responses."""

    def __init__(self, handler: Any) -> None:
        self._handler = handler
        self.calls: List[httpx.Request] = []

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        self.calls.append(request)
        return self._handler(request)


class TestProxySSRFSecurity(unittest.TestCase):
    """Comprehensive F-02 SSRF security regression suite."""

    def _make_app(
        self,
        *,
        mode: str = "saas",
        allowed_upstreams: Optional[List[str]] = None,
        default_upstream_url: Optional[str] = None,
        require_https: bool = True,
    ) -> tuple[Any, TestClient, str, str, str]:
        tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        db_path = tmp.name
        tmp.close()
        cfg = DeploymentConfig(
            mode=mode,
            sqlite_path=db_path,
            admin_token="ssrf-admin-secret",
            rate_limit_requests=500,
            proxy_upstream_url=default_upstream_url,
            proxy_allowed_upstreams=list(allowed_upstreams or []),
            proxy_require_https=require_https,
        )
        app = create_app(db_path=db_path, deployment_config=cfg)
        client = TestClient(app)
        org = client.post(
            "/api/v1/organizations",
            headers={"X-Admin-Token": "ssrf-admin-secret"},
            json={"name": "SSRF Test Org", "capture_content_allowed": False},
        ).json()
        admin_key = org["api_key"]
        ingest_key = client.post(
            "/api/v1/projects/keys",
            headers={"X-API-Key": admin_key},
            json={"name": "ingest-only", "scopes": ["ingest"]},
        ).json()["api_key"]
        dash_key = client.post(
            "/api/v1/projects/keys",
            headers={"X-API-Key": admin_key},
            json={"name": "dash-only", "scopes": ["dashboard"]},
        ).json()["api_key"]
        return (app, db_path), client, ingest_key, dash_key, admin_key

    def _cleanup_app(self, handle: tuple[Any, str]) -> None:
        app, db_path = handle
        app.state.pipeline.stop()
        app.state.service.close()
        app.state.usage_ledger.close()
        app.state.platform_store.close()
        app.state.db.close()
        for suffix in ("", "-wal", "-shm"):
            p = db_path + suffix
            if os.path.exists(p):
                os.remove(p)

    def _post_proxy(
        self,
        client: TestClient,
        api_key: str,
        *,
        path: str = "/v1/chat/completions",
        upstream_header: Optional[str] = None,
        upstream_header_name: str = "X-EcoTrace-Upstream-URL",
        stream: bool = False,
    ) -> Any:
        headers = {
            "X-API-Key": api_key,
            "Authorization": "Bearer sk-upstream-sensitive-cred-999",
        }
        if upstream_header is not None:
            headers[upstream_header_name] = upstream_header
        return client.post(
            path,
            headers=headers,
            json={
                "model": "gpt-4o-mini",
                "messages": [{"role": "user", "content": "hello"}],
                "stream": stream,
            },
        )

    def test_01_unset_allowlist_rejects_arbitrary_upstream_overrides_and_hides_creds(self) -> None:
        handle, client, ingest_key, _, _ = self._make_app(allowed_upstreams=None)
        transport = _RecordingTransport(
            lambda _req: httpx.Response(200, json={"choices": [], "usage": {"total_tokens": 1}})
        )
        try:
            with mock.patch.object(
                proxy_mod,
                "_create_async_client",
                side_effect=lambda t: httpx.AsyncClient(
                    timeout=t, follow_redirects=False, trust_env=False, transport=transport
                ),
            ):
                for hdr_name in ("X-EcoTrace-Upstream-URL", "X-Upstream-Base-URL"):
                    for target in (
                        "https://evil.example/v1",
                        "http://127.0.0.1:8080/v1",
                        "http://169.254.169.254/latest/meta-data/",
                    ):
                        res = self._post_proxy(
                            client,
                            ingest_key,
                            upstream_header=target,
                            upstream_header_name=hdr_name,
                        )
                        self.assertEqual(res.status_code, 403)
            self.assertEqual(len(transport.calls), 0)
        finally:
            self._cleanup_app(handle)

    def test_02_and_03_explicit_allowlist_and_exact_hostname_matching(self) -> None:
        handle, client, ingest_key, _, _ = self._make_app(
            allowed_upstreams=["https://api.openai.com/v1", "openrouter.ai"]
        )
        transport = _RecordingTransport(
            lambda _req: httpx.Response(
                200,
                json={
                    "id": "cmpl-1",
                    "model": "gpt-4o-mini",
                    "choices": [{"message": {"role": "assistant", "content": "OK"}, "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 5, "completion_tokens": 2, "total_tokens": 7},
                },
            )
        )
        try:
            with mock.patch.object(
                proxy_mod,
                "_resolve_hostname_ips",
                return_value=["93.184.216.34"],
            ), mock.patch.object(
                proxy_mod,
                "_create_async_client",
                side_effect=lambda t: httpx.AsyncClient(
                    timeout=t, follow_redirects=False, trust_env=False, transport=transport
                ),
            ):
                r_openai = self._post_proxy(
                    client, ingest_key, upstream_header="https://api.openai.com/v1"
                )
                self.assertEqual(r_openai.status_code, 200)
                self.assertEqual(r_openai.json()["choices"][0]["message"]["content"], "OK")
                # Verified IP pinning + Host header + sni_hostname
                sent_req = transport.calls[-1]
                self.assertEqual(str(sent_req.url), "https://93.184.216.34/v1/chat/completions")
                self.assertEqual(sent_req.headers["host"], "api.openai.com")
                self.assertEqual(sent_req.extensions.get("sni_hostname"), "api.openai.com")
                self.assertEqual(sent_req.headers["authorization"], "Bearer sk-upstream-sensitive-cred-999")

                r_openrouter = self._post_proxy(
                    client, ingest_key, upstream_header="https://openrouter.ai/api/v1"
                )
                self.assertEqual(r_openrouter.status_code, 200)

                # Subdomain / sibling / wrong path must be rejected
                for bad in (
                    "https://evil.api.openai.com/v1",
                    "https://sub.openrouter.ai/api/v1",
                    "https://api.openai.com/v2",
                    "https://api.openai.com/v1evil",
                ):
                    r_bad = self._post_proxy(client, ingest_key, upstream_header=bad)
                    self.assertEqual(r_bad.status_code, 403, f"Expected 403 for {bad}")
        finally:
            self._cleanup_app(handle)

    def test_04_prefix_bypass_subdomain_suffix_rejected(self) -> None:
        handle, client, ingest_key, _, _ = self._make_app(
            allowed_upstreams=["https://api.openai.com"]
        )
        transport = _RecordingTransport(lambda _req: httpx.Response(200, json={}))
        try:
            with mock.patch.object(
                proxy_mod, "_resolve_hostname_ips", return_value=["93.184.216.34"]
            ), mock.patch.object(
                proxy_mod,
                "_create_async_client",
                side_effect=lambda t: httpx.AsyncClient(
                    timeout=t, follow_redirects=False, trust_env=False, transport=transport
                ),
            ):
                for lookalike in (
                    "https://api.openai.com.attacker.test/v1",
                    "https://api.openai.com.evil.com",
                    "https://api.openai.com-evil.test/v1",
                ):
                    res = self._post_proxy(client, ingest_key, upstream_header=lookalike)
                    self.assertEqual(res.status_code, 403)
            self.assertEqual(len(transport.calls), 0)
        finally:
            self._cleanup_app(handle)

    def test_05_http_rejected_when_https_required(self) -> None:
        with self.assertRaises(ConfigurationError):
            DeploymentConfig(mode="saas", proxy_require_https=False)

        handle, client, ingest_key, _, _ = self._make_app(
            mode="saas", allowed_upstreams=["api.openai.com"], require_https=True
        )
        transport = _RecordingTransport(lambda _req: httpx.Response(200, json={}))
        try:
            with mock.patch.object(
                proxy_mod, "_resolve_hostname_ips", return_value=["93.184.216.34"]
            ), mock.patch.object(
                proxy_mod,
                "_create_async_client",
                side_effect=lambda t: httpx.AsyncClient(
                    timeout=t, follow_redirects=False, trust_env=False, transport=transport
                ),
            ):
                res = self._post_proxy(
                    client, ingest_key, upstream_header="http://api.openai.com/v1"
                )
                self.assertEqual(res.status_code, 403)
            self.assertEqual(len(transport.calls), 0)
        finally:
            self._cleanup_app(handle)

    def test_06_unexpected_ports_and_unsupported_schemes_rejected(self) -> None:
        handle, client, ingest_key, _, _ = self._make_app(
            allowed_upstreams=["api.openai.com"]
        )
        transport = _RecordingTransport(lambda _req: httpx.Response(200, json={}))
        try:
            with mock.patch.object(
                proxy_mod, "_resolve_hostname_ips", return_value=["93.184.216.34"]
            ), mock.patch.object(
                proxy_mod,
                "_create_async_client",
                side_effect=lambda t: httpx.AsyncClient(
                    timeout=t, follow_redirects=False, trust_env=False, transport=transport
                ),
            ):
                for bad_port in (
                    "https://api.openai.com:8443/v1",
                    "https://api.openai.com:22/v1",
                    "https://api.openai.com:6379/v1",
                ):
                    res = self._post_proxy(client, ingest_key, upstream_header=bad_port)
                    self.assertEqual(res.status_code, 403, f"Expected 403 for {bad_port}")

                for bad_syntax in (
                    "https://api.openai.com:99999/v1",
                    "https://api.openai.com:abc/v1",
                    "file:///etc/passwd",
                    "ftp://api.openai.com/v1",
                    "gopher://api.openai.com:70/1",
                    "https://api.openai.com/v1#frag",
                    "https://api.openai.com/v1\r\nHost: evil",
                    "https://api.openai.com\\@evil.test/v1",
                ):
                    res = self._post_proxy(client, ingest_key, upstream_header=bad_syntax)
                    self.assertEqual(res.status_code, 422, f"Expected 422 for {bad_syntax}")
            self.assertEqual(len(transport.calls), 0)
        finally:
            self._cleanup_app(handle)

    def test_07_embedded_credentials_rejected(self) -> None:
        handle, client, ingest_key, _, _ = self._make_app(
            allowed_upstreams=["api.openai.com"]
        )
        transport = _RecordingTransport(lambda _req: httpx.Response(200, json={}))
        try:
            with mock.patch.object(
                proxy_mod,
                "_create_async_client",
                side_effect=lambda t: httpx.AsyncClient(
                    timeout=t, follow_redirects=False, trust_env=False, transport=transport
                ),
            ):
                for cred_url in (
                    "https://user:secret@api.openai.com/v1",
                    "https://admin@api.openai.com/v1",
                    "https://api.openai.com@evil.test/v1",
                ):
                    res = self._post_proxy(client, ingest_key, upstream_header=cred_url)
                    self.assertEqual(res.status_code, 422)
            self.assertEqual(len(transport.calls), 0)
        finally:
            self._cleanup_app(handle)

    def test_08_09_10_ipv4_ipv6_link_local_metadata_and_reserved_ips_rejected(self) -> None:
        blocked_targets = [
            "https://127.0.0.1/v1",
            "https://10.0.0.1/v1",
            "https://172.16.5.4/v1",
            "https://192.168.1.10/v1",
            "https://0.0.0.0/v1",
            "https://224.0.0.1/v1",
            "https://240.0.0.1/v1",
            "https://169.254.169.254/latest/meta-data/",
            "https://[::1]/v1",
            "https://[fc00::1]/v1",
            "https://[fd12:3456:789a::1]/v1",
            "https://[::]/v1",
            "https://[fe80::1]/v1",
            "https://[ff02::1]/v1",
            "https://[::ffff:127.0.0.1]/v1",
            "https://[::ffff:169.254.169.254]/v1",
        ]
        # Even if an operator mistakenly puts an IP literal in allowlist, SSRF IP guard still blocks it
        hosts = [t.split("://", 1)[1].split("/", 1)[0] for t in blocked_targets]
        handle, client, ingest_key, _, _ = self._make_app(allowed_upstreams=hosts)
        transport = _RecordingTransport(lambda _req: httpx.Response(200, json={}))
        try:
            with mock.patch.object(
                proxy_mod,
                "_create_async_client",
                side_effect=lambda t: httpx.AsyncClient(
                    timeout=t, follow_redirects=False, trust_env=False, transport=transport
                ),
            ):
                for url in blocked_targets:
                    res = self._post_proxy(client, ingest_key, upstream_header=url)
                    self.assertEqual(res.status_code, 403, f"Expected 403 for blocked IP URL {url}")
            self.assertEqual(len(transport.calls), 0)
        finally:
            self._cleanup_app(handle)

    def test_11_dns_resolution_to_blocked_ip_rejected_and_rebinding_pinned(self) -> None:
        handle, client, ingest_key, _, _ = self._make_app(
            allowed_upstreams=["api.openai.com"]
        )
        transport = _RecordingTransport(
            lambda _req: httpx.Response(200, json={"choices": [], "usage": {"total_tokens": 2}})
        )
        try:
            for bad_ips in (
                ["127.0.0.1"],
                ["10.20.30.40"],
                ["169.254.169.254"],
                ["::1"],
                ["fe80::1"],
                ["::ffff:127.0.0.1"],
                ["93.184.216.34", "127.0.0.1"],  # Mixed good + blocked IP must fail closed
            ):
                fake_addrinfo = [
                    (socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 443))
                    for ip in bad_ips
                ]
                with mock.patch("ecotrace.platform.proxy.socket.getaddrinfo", return_value=fake_addrinfo), mock.patch.object(
                    proxy_mod,
                    "_create_async_client",
                    side_effect=lambda t: httpx.AsyncClient(
                        timeout=t, follow_redirects=False, trust_env=False, transport=transport
                    ),
                ):
                    res = self._post_proxy(
                        client, ingest_key, upstream_header="https://api.openai.com/v1"
                    )
                    self.assertEqual(res.status_code, 403, f"Expected 403 for DNS {bad_ips}")
            self.assertEqual(len(transport.calls), 0)

            # DNS rebinding defense: getaddrinfo called once -> pinned IP used for request & retries
            dns_calls = {"count": 0}

            def _rebinding_getaddrinfo(_host: str, _port: int, **_kw: Any) -> Any:
                dns_calls["count"] += 1
                if dns_calls["count"] == 1:
                    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))]

            with mock.patch("ecotrace.platform.proxy.socket.getaddrinfo", side_effect=_rebinding_getaddrinfo), mock.patch.object(
                proxy_mod,
                "_create_async_client",
                side_effect=lambda t: httpx.AsyncClient(
                    timeout=t, follow_redirects=False, trust_env=False, transport=transport
                ),
            ):
                res_ok = self._post_proxy(
                    client, ingest_key, upstream_header="https://api.openai.com/v1"
                )
                self.assertEqual(res_ok.status_code, 200)
                self.assertEqual(dns_calls["count"], 1)
                self.assertEqual(str(transport.calls[-1].url), "https://93.184.216.34/v1/chat/completions")
                self.assertEqual(transport.calls[-1].extensions.get("sni_hostname"), "api.openai.com")
        finally:
            self._cleanup_app(handle)

    def test_12_redirects_cannot_bypass_upstream_validation(self) -> None:
        handle, client, ingest_key, _, _ = self._make_app(
            allowed_upstreams=["api.openai.com"]
        )
        transport = _RecordingTransport(
            lambda _req: httpx.Response(
                302,
                headers={"Location": "http://169.254.169.254/latest/meta-data/"},
            )
        )
        try:
            with mock.patch.object(
                proxy_mod, "_resolve_hostname_ips", return_value=["93.184.216.34"]
            ), mock.patch.object(
                proxy_mod,
                "_create_async_client",
                side_effect=lambda t: httpx.AsyncClient(
                    timeout=t, follow_redirects=False, trust_env=False, transport=transport
                ),
            ):
                res_nonstream = self._post_proxy(
                    client, ingest_key, upstream_header="https://api.openai.com/v1", stream=False
                )
                self.assertEqual(res_nonstream.status_code, 502)
                self.assertEqual(res_nonstream.json()["error"]["code"], "upstream_redirect_blocked")
                self.assertNotIn("location", {k.lower() for k in res_nonstream.headers.keys()})

                res_stream = self._post_proxy(
                    client, ingest_key, upstream_header="https://api.openai.com/v1", stream=True
                )
                self.assertEqual(res_stream.status_code, 502)
                self.assertEqual(res_stream.json()["error"]["code"], "upstream_redirect_blocked")

                # Only the initial request per call happened; redirect target was NEVER dialed
                self.assertEqual(len(transport.calls), 2)
                for call in transport.calls:
                    self.assertEqual(call.url.host, "93.184.216.34")
        finally:
            self._cleanup_app(handle)

    def test_13_ingest_and_dashboard_keys_cannot_bypass_upstream_policy(self) -> None:
        handle, client, ingest_key, dash_key, _ = self._make_app(
            allowed_upstreams=["https://api.openai.com"]
        )
        transport = _RecordingTransport(lambda _req: httpx.Response(200, json={}))
        try:
            with mock.patch.object(
                proxy_mod, "_resolve_hostname_ips", return_value=["93.184.216.34"]
            ), mock.patch.object(
                proxy_mod,
                "_create_async_client",
                side_effect=lambda t: httpx.AsyncClient(
                    timeout=t, follow_redirects=False, trust_env=False, transport=transport
                ),
            ):
                # Ingest key blocked across all proxy routes when targeting non-allowlisted upstream
                for route in (
                    "/v1/chat/completions",
                    "/proxy/openai/v1/chat/completions",
                    "/api/v1/proxy/chat/completions",
                    "/api/v1/proxy/openai/v1/chat/completions",
                ):
                    r_ing = self._post_proxy(
                        client,
                        ingest_key,
                        path=route,
                        upstream_header="https://attacker.example/v1",
                    )
                    self.assertEqual(r_ing.status_code, 403)

                # Dashboard-only key rejected with 403 even on approved target
                r_dash = self._post_proxy(
                    client,
                    dash_key,
                    upstream_header="https://api.openai.com/v1",
                )
                self.assertEqual(r_dash.status_code, 403)
            self.assertEqual(len(transport.calls), 0)
        finally:
            self._cleanup_app(handle)

    def test_14_existing_approved_default_providers_remain_functional(self) -> None:
        handle, client, ingest_key, _, admin_key = self._make_app(allowed_upstreams=None)

        def _provider_reply(req: httpx.Request) -> httpx.Response:
            body = json.loads(req.content.decode("utf-8"))
            if body.get("stream"):
                sse = (
                    'data: {"model":"gpt-4o-mini","choices":[{"delta":{"content":"Hi"}}]}\n\n'
                    'data: {"model":"gpt-4o-mini","choices":[],"usage":{"prompt_tokens":4,"completion_tokens":1,"total_tokens":5}}\n\n'
                    "data: [DONE]\n\n"
                ).encode("utf-8")
                return httpx.Response(
                    200,
                    headers={"Content-Type": "text/event-stream"},
                    stream=_AsyncBytesStream(sse),
                )
            return httpx.Response(
                200,
                json={
                    "model": "gpt-4o-mini",
                    "choices": [{"message": {"role": "assistant", "content": "Approved OK"}, "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 8, "completion_tokens": 4, "total_tokens": 12},
                },
            )

        transport = _RecordingTransport(_provider_reply)
        try:
            with mock.patch.object(
                proxy_mod, "_resolve_hostname_ips", return_value=["93.184.216.34"]
            ), mock.patch.object(
                proxy_mod,
                "_create_async_client",
                side_effect=lambda t: httpx.AsyncClient(
                    timeout=t, follow_redirects=False, trust_env=False, transport=transport
                ),
            ):
                # Built-in providers work without override headers even when allowlist is unset
                for route, expected_host, stream in (
                    ("/v1/chat/completions", "api.openai.com", False),
                    ("/proxy/openrouter/v1/chat/completions", "openrouter.ai", False),
                    ("/proxy/groq/v1/chat/completions", "api.groq.com", True),
                ):
                    res = self._post_proxy(client, ingest_key, path=route, stream=stream)
                    self.assertEqual(res.status_code, 200)
                    self.assertEqual(transport.calls[-1].headers["host"], expected_host)
                    self.assertEqual(transport.calls[-1].extensions.get("sni_hostname"), expected_host)

                evs = client.get("/api/v1/events", headers={"X-API-Key": admin_key}).json()
                self.assertEqual(evs["total"], 3)
        finally:
            self._cleanup_app(handle)

    def test_15_path_traversal_and_encoded_separators_rejected(self) -> None:
        with self.assertRaises(ConfigurationError):
            proxy_mod._parse_allowlist_entry("https://api.openai.com/v1/../admin", require_https=True)

        handle, client, ingest_key, _, _ = self._make_app(
            allowed_upstreams=["https://api.openai.com/v1"]
        )
        transport = _RecordingTransport(
            lambda _req: httpx.Response(
                200,
                json={"model": "gpt-4o-mini", "choices": [{"message": {"role": "assistant", "content": "OK"}}]},
            )
        )
        try:
            with mock.patch.object(
                proxy_mod, "_resolve_hostname_ips", return_value=["93.184.216.34"]
            ), mock.patch.object(
                proxy_mod,
                "_create_async_client",
                side_effect=lambda t: httpx.AsyncClient(
                    timeout=t, follow_redirects=False, trust_env=False, transport=transport
                ),
            ):
                traversal_targets = (
                    "https://api.openai.com/v1/../admin",
                    "https://api.openai.com/v1/./admin",
                    "https://api.openai.com/v1/%2e%2e/admin",
                    "https://api.openai.com/v1/%2E%2E/admin",
                    "https://api.openai.com/v1/%2e/admin",
                    "https://api.openai.com/v1/.%2e/admin",
                    "https://api.openai.com/v1/%252e%252e/admin",
                    "https://api.openai.com/v1/..",
                    "https://api.openai.com/v1%2f..%2fadmin",
                    "https://api.openai.com/v1%2F..%2Fadmin",
                    "https://api.openai.com/v1/%5c../admin",
                    "https://api.openai.com/v1/%5C%2e%2e/admin",
                    "https://api.openai.com/v1/..%5cadmin",
                )
                for bad_url in traversal_targets:
                    res = self._post_proxy(client, ingest_key, upstream_header=bad_url)
                    self.assertEqual(res.status_code, 403, f"Expected 403 for traversal URL {bad_url}")
                self.assertEqual(len(transport.calls), 0)

                # Confirm legitimate /v1/chat/completions route remains functional
                ok_res = self._post_proxy(
                    client, ingest_key, upstream_header="https://api.openai.com/v1/chat/completions"
                )
                self.assertEqual(ok_res.status_code, 200)
                self.assertEqual(str(transport.calls[-1].url), "https://93.184.216.34/v1/chat/completions")
        finally:
            self._cleanup_app(handle)

    def test_16_alternate_ipv4_representations_rejected(self) -> None:
        alt_hosts = ["2130706433", "0177.0.0.1", "127.1"]
        handle, client, ingest_key, _, _ = self._make_app(allowed_upstreams=alt_hosts)
        transport = _RecordingTransport(lambda _req: httpx.Response(200, json={}))
        try:
            # Simulate standard libc getaddrinfo resolution of decimal/octal/short IPv4 to 127.0.0.1
            fake_loopback = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))]
            with mock.patch("ecotrace.platform.proxy.socket.getaddrinfo", return_value=fake_loopback), mock.patch.object(
                proxy_mod,
                "_create_async_client",
                side_effect=lambda t: httpx.AsyncClient(
                    timeout=t, follow_redirects=False, trust_env=False, transport=transport
                ),
            ):
                for alt_host in alt_hosts:
                    res = self._post_proxy(
                        client, ingest_key, upstream_header=f"https://{alt_host}/v1"
                    )
                    self.assertEqual(res.status_code, 403, f"Expected 403 for alternate IP {alt_host}")
            self.assertEqual(len(transport.calls), 0)
        finally:
            self._cleanup_app(handle)

    def test_17_env_proxy_require_https_and_saas_http_rejected(self) -> None:
        old_env = dict(os.environ)
        try:
            os.environ.pop("ECOTRACE_PROXY_REQUIRE_HTTPS", None)
            os.environ["ECOTRACE_MODE"] = "saas"
            self.assertTrue(DeploymentConfig.from_env().proxy_require_https)

            os.environ["ECOTRACE_PROXY_REQUIRE_HTTPS"] = "true"
            self.assertTrue(DeploymentConfig.from_env().proxy_require_https)

            os.environ["ECOTRACE_MODE"] = "self_hosted"
            os.environ["ECOTRACE_PROXY_REQUIRE_HTTPS"] = "false"
            self.assertFalse(DeploymentConfig.from_env().proxy_require_https)

            os.environ["ECOTRACE_MODE"] = "saas"
            os.environ["ECOTRACE_PROXY_REQUIRE_HTTPS"] = "false"
            with self.assertRaises(ConfigurationError):
                DeploymentConfig.from_env()
        finally:
            os.environ.clear()
            os.environ.update(old_env)

        # Confirm HTTP upstream override is rejected in SaaS mode
        handle, client, ingest_key, _, _ = self._make_app(
            mode="saas", allowed_upstreams=["api.openai.com"], require_https=True
        )
        transport = _RecordingTransport(lambda _req: httpx.Response(200, json={}))
        try:
            with mock.patch.object(
                proxy_mod, "_resolve_hostname_ips", return_value=["93.184.216.34"]
            ), mock.patch.object(
                proxy_mod,
                "_create_async_client",
                side_effect=lambda t: httpx.AsyncClient(
                    timeout=t, follow_redirects=False, trust_env=False, transport=transport
                ),
            ):
                res = self._post_proxy(
                    client, ingest_key, upstream_header="http://api.openai.com/v1/chat/completions"
                )
                self.assertEqual(res.status_code, 403)
            self.assertEqual(len(transport.calls), 0)
        finally:
            self._cleanup_app(handle)


if __name__ == "__main__":
    unittest.main()
