"""Phase 7 (P7-03) Live HTTP Proxy / Base URL Integration Tests."""

from __future__ import annotations

import json
import os
import socket
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional
from unittest import mock

import httpx
import uvicorn

from ecotrace.dashboard.app import create_app
from ecotrace.platform import proxy as proxy_mod
from ecotrace.platform.deployment import DeploymentConfig


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class _MockUpstreamState:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.requests: List[Dict[str, Any]] = []
        self.flaky_remaining: int = 0
        self.delay_seconds: float = 0.0
        self.force_status: Optional[int] = None
        self.omit_usage: bool = False


def _start_mock_upstream(state: _MockUpstreamState) -> tuple[ThreadingHTTPServer, int]:
    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0") or 0)
            raw = self.rfile.read(length)
            body = json.loads(raw.decode("utf-8"))
            hdrs = {k.lower(): v for k, v in self.headers.items()}
            with state.lock:
                state.requests.append({"path": self.path, "headers": hdrs, "body": body})
                delay = state.delay_seconds
                flaky = state.flaky_remaining
                if flaky > 0:
                    state.flaky_remaining -= 1
                forced = state.force_status
                omit_usage = state.omit_usage

            if delay > 0:
                time.sleep(delay)

            if flaky > 0:
                err = json.dumps({"error": {"message": "Upstream overloaded", "type": "server_error"}}).encode("utf-8")
                self.send_response(503)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(err)))
                self.end_headers()
                self.wfile.write(err)
                return

            if forced is not None:
                err = json.dumps({"error": {"message": f"Forced {forced}", "type": "provider_error"}}).encode("utf-8")
                self.send_response(forced)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(err)))
                self.end_headers()
                self.wfile.write(err)
                return

            if body.get("stream"):
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("X-Upstream-Stream", "yes")
                self.end_headers()
                chunks = [
                    {
                        "id": "chatcmpl-stream-1",
                        "object": "chat.completion.chunk",
                        "model": body.get("model", "gpt-4o-mini"),
                        "choices": [{"index": 0, "delta": {"role": "assistant", "content": "Hello "}, "finish_reason": None}],
                    },
                    {
                        "id": "chatcmpl-stream-1",
                        "object": "chat.completion.chunk",
                        "model": body.get("model", "gpt-4o-mini"),
                        "choices": [{"index": 0, "delta": {"content": "world!"}, "finish_reason": "stop"}],
                    },
                ]
                if not omit_usage:
                    chunks.append(
                        {
                            "id": "chatcmpl-stream-1",
                            "object": "chat.completion.chunk",
                            "model": body.get("model", "gpt-4o-mini"),
                            "choices": [],
                            "usage": {"prompt_tokens": 9, "completion_tokens": 2, "total_tokens": 11},
                        }
                    )
                for ch in chunks:
                    line = f"data: {json.dumps(ch)}\n\n".encode("utf-8")
                    self.wfile.write(line)
                    self.wfile.flush()
                self.wfile.write(b"data: [DONE]\n\n")
                self.wfile.flush()
                return

            # Non-streaming response (supports tool calling passthrough)
            if body.get("tools"):
                resp_obj: Dict[str, Any] = {
                    "id": "chatcmpl-tool-1",
                    "object": "chat.completion",
                    "model": body.get("model", "gpt-4o-mini"),
                    "choices": [
                        {
                            "index": 0,
                            "message": {
                                "role": "assistant",
                                "content": None,
                                "tool_calls": [
                                    {
                                        "id": "call_1",
                                        "type": "function",
                                        "function": {"name": "get_weather", "arguments": '{"city":"NYC"}'},
                                    }
                                ],
                            },
                            "finish_reason": "tool_calls",
                        }
                    ],
                }
            else:
                resp_obj = {
                    "id": "chatcmpl-nonstream-1",
                    "object": "chat.completion",
                    "model": body.get("model", "gpt-4o-mini"),
                    "choices": [
                        {
                            "index": 0,
                            "message": {"role": "assistant", "content": "Proxy reply OK"},
                            "finish_reason": "stop",
                        }
                    ],
                    "custom_upstream_field": "preserve-me",
                }
            if not omit_usage:
                resp_obj["usage"] = {"prompt_tokens": 15, "completion_tokens": 5, "total_tokens": 20}

            out = json.dumps(resp_obj).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("X-Upstream-Custom", "preserved-resp")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

    port = _free_port()
    srv = ThreadingHTTPServer(("127.0.0.1", port), _Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, port


class _LoopbackMockTransport(httpx.AsyncBaseTransport):
    """Test-only transport routing pinned mock IP 93.184.216.34 to local ThreadingHTTPServer."""

    def __init__(self, upstream_port: int) -> None:
        self._upstream_port = upstream_port
        self._inner = httpx.AsyncHTTPTransport(trust_env=False)

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        if request.url.host == "93.184.216.34":
            request.url = request.url.copy_with(
                scheme="http", host="127.0.0.1", port=self._upstream_port
            )
        return await self._inner.handle_async_request(request)

    async def aclose(self) -> None:
        await self._inner.aclose()


def _patch_mock_upstream_network(upstream_port: int) -> ExitStack:
    """Bind mock-upstream.ecotrace.test -> 93.184.216.34 -> local mock port without bypassing SSRF checks."""
    orig_resolve = proxy_mod._resolve_hostname_ips

    def _resolve(host: str, port: int) -> List[str]:
        if host == "mock-upstream.ecotrace.test":
            return ["93.184.216.34"]
        return orig_resolve(host, port)

    def _client_factory(timeout_s: float) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            timeout=timeout_s,
            follow_redirects=False,
            trust_env=False,
            transport=_LoopbackMockTransport(upstream_port),
        )

    stack = ExitStack()
    stack.enter_context(mock.patch.object(proxy_mod, "_resolve_hostname_ips", side_effect=_resolve))
    stack.enter_context(mock.patch.object(proxy_mod, "_create_async_client", side_effect=_client_factory))
    return stack


class TestPhase7LiveProxyIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.upstream_state = _MockUpstreamState()
        cls.upstream_srv, cls.upstream_port = _start_mock_upstream(cls.upstream_state)
        cls.upstream_base = "https://mock-upstream.ecotrace.test/v1"
        cls._net_patch = _patch_mock_upstream_network(cls.upstream_port)

        tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        cls.db_path = tmp.name
        tmp.close()

        cls.app_port = _free_port()
        cfg = DeploymentConfig(
            mode="saas",
            host="127.0.0.1",
            port=cls.app_port,
            sqlite_path=cls.db_path,
            admin_token="p7-proxy-admin",
            rate_limit_requests=500,
            max_request_bytes=262_144,
            proxy_allowed_upstreams=["https://mock-upstream.ecotrace.test"],
        )
        cls.app = create_app(db_path=cls.db_path, deployment_config=cfg)
        cls.uv_config = uvicorn.Config(cls.app, host="127.0.0.1", port=cls.app_port, log_level="error")
        cls.uv_server = uvicorn.Server(cls.uv_config)
        cls.uv_thread = threading.Thread(target=cls.uv_server.run, daemon=True)
        cls.uv_thread.start()

        cls.base_url = f"http://127.0.0.1:{cls.app_port}"
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            try:
                r = httpx.get(f"{cls.base_url}/api/v1/health", timeout=0.5)
                if r.status_code == 200:
                    break
            except Exception:
                time.sleep(0.05)

        # Provision two isolated organizations (Alpha & Beta)
        org_a = httpx.post(
            f"{cls.base_url}/api/v1/organizations",
            headers={"X-Admin-Token": "p7-proxy-admin"},
            json={"name": "Proxy Alpha", "capture_content_allowed": True},
        ).json()
        org_b = httpx.post(
            f"{cls.base_url}/api/v1/organizations",
            headers={"X-Admin-Token": "p7-proxy-admin"},
            json={"name": "Proxy Beta", "capture_content_allowed": False},
        ).json()
        cls.key_a = org_a["api_key"]
        cls.key_b = org_b["api_key"]
        # Dashboard-only key (no ingest scope)
        dash_key = httpx.post(
            f"{cls.base_url}/api/v1/projects/keys",
            headers={"X-API-Key": cls.key_a},
            json={"name": "dash-only", "scopes": ["dashboard"]},
        ).json()
        cls.dash_only_key = dash_key["api_key"]

    @classmethod
    def tearDownClass(cls) -> None:
        cls.uv_server.should_exit = True
        cls.uv_thread.join(timeout=5.0)
        cls.upstream_srv.shutdown()
        cls.upstream_srv.server_close()
        cls._net_patch.close()
        for suffix in ("", "-wal", "-shm"):
            p = cls.db_path + suffix
            if os.path.exists(p):
                os.remove(p)

    def setUp(self) -> None:
        with self.upstream_state.lock:
            self.upstream_state.requests.clear()
            self.upstream_state.flaky_remaining = 0
            self.upstream_state.delay_seconds = 0.0
            self.upstream_state.force_status = None
            self.upstream_state.omit_usage = False

    def test_non_streaming_forwarding_headers_body_and_duplicate_detection(self) -> None:
        headers = {
            "X-API-Key": self.key_a,
            "Authorization": "Bearer sk-upstream-secret-key-999",
            "X-EcoTrace-Upstream-URL": self.upstream_base,
            "X-EcoTrace-Capture-Content": "true",
            "HTTP-Referer": "https://myapp.example",
            "X-Title": "MyApp",
        }
        payload = {
            "model": "gpt-4o-mini",
            "messages": [{"role": "user", "content": "Summarize Adomo proxy test"}],
            "temperature": 0.2,
        }
        r1 = httpx.post(f"{self.base_url}/v1/chat/completions", headers=headers, json=payload, timeout=5.0)
        self.assertEqual(r1.status_code, 200)
        self.assertEqual(r1.headers.get("x-upstream-custom"), "preserved-resp")
        data = r1.json()
        self.assertEqual(data["choices"][0]["message"]["content"], "Proxy reply OK")
        self.assertEqual(data["custom_upstream_field"], "preserve-me")
        self.assertEqual(data["usage"]["total_tokens"], 20)

        # Verify upstream received provider auth + custom headers, NOT Adomo X-API-Key
        req_seen = self.upstream_state.requests[-1]
        self.assertEqual(req_seen["headers"].get("authorization"), "Bearer sk-upstream-secret-key-999")
        self.assertEqual(req_seen["headers"].get("http-referer"), "https://myapp.example")
        self.assertEqual(req_seen["headers"].get("x-title"), "MyApp")
        self.assertNotIn("x-api-key", req_seen["headers"])
        self.assertNotIn("x-ecotrace-upstream-url", req_seen["headers"])

        # Send repeated prompt via provider-scoped path (/proxy/openrouter/v1/chat/completions) twice
        r2 = httpx.post(
            f"{self.base_url}/proxy/openrouter/v1/chat/completions",
            headers=headers,
            json=payload,
            timeout=5.0,
        )
        self.assertEqual(r2.status_code, 200)
        r3 = httpx.post(
            f"{self.base_url}/proxy/openrouter/v1/chat/completions",
            headers=headers,
            json=payload,
            timeout=5.0,
        )
        self.assertEqual(r3.status_code, 200)

        # Verify events & exact duplicate detection in Org Alpha
        evs = httpx.get(
            f"{self.base_url}/api/v1/events?integration_source=proxy",
            headers={"X-API-Key": self.key_a},
        ).json()
        self.assertGreaterEqual(evs["total"], 2)
        sources = {e["provider"] for e in evs["events"]}
        self.assertIn("openai", sources)
        self.assertIn("openrouter", sources)
        # Ensure upstream Bearer key was NEVER stored in metadata
        for e in evs["events"]:
            self.assertNotIn("sk-upstream-secret-key-999", json.dumps(e))

        dets = httpx.get(
            f"{self.base_url}/api/v1/detections?detection_type=exact_duplicate",
            headers={"X-API-Key": self.key_a},
        ).json()
        self.assertGreaterEqual(dets["total"], 1)

        # Verify Org Beta has zero events leaked from Org Alpha
        beta_evs = httpx.get(
            f"{self.base_url}/api/v1/events",
            headers={"X-API-Key": self.key_b},
        ).json()
        self.assertEqual(beta_evs["total"], 0)

    def test_streaming_and_missing_usage_handling(self) -> None:
        # 1. Streaming WITH usage in final SSE chunk
        headers = {
            "Authorization": f"Bearer {self.key_b}",
            "X-Provider-API-Key": "sk-beta-upstream",
            "X-EcoTrace-Upstream-URL": self.upstream_base,
        }
        with httpx.stream(
            "POST",
            f"{self.base_url}/proxy/groq/v1/chat/completions",
            headers=headers,
            json={
                "model": "llama-3.3-70b-versatile",
                "messages": [{"role": "user", "content": "Stream test 1"}],
                "stream": True,
            },
            timeout=5.0,
        ) as resp:
            self.assertEqual(resp.status_code, 200)
            body_text = resp.read().decode("utf-8")
        self.assertIn("Hello ", body_text)
        self.assertIn("world!", body_text)
        self.assertIn("data: [DONE]", body_text)

        # 2. Streaming WITHOUT usage emitted -> must store None (not 0)
        with self.upstream_state.lock:
            self.upstream_state.omit_usage = True
        with httpx.stream(
            "POST",
            f"{self.base_url}/proxy/groq/v1/chat/completions",
            headers=headers,
            json={
                "model": "llama-3.3-70b-versatile",
                "messages": [{"role": "user", "content": "Stream test no usage"}],
                "stream": True,
            },
            timeout=5.0,
        ) as resp:
            self.assertEqual(resp.status_code, 200)
            _ = resp.read()

        beta_evs = httpx.get(
            f"{self.base_url}/api/v1/events?provider=groq",
            headers={"X-API-Key": self.key_b},
        ).json()
        self.assertEqual(beta_evs["total"], 2)
        # Most recent first -> "Stream test no usage" has None tokens
        self.assertIsNone(beta_evs["events"][0]["total_tokens"])
        self.assertEqual(beta_evs["events"][1]["total_tokens"], 11)
        # Beta has capture_content_allowed=False -> content must be omitted/None
        self.assertFalse(beta_evs["events"][1]["content_captured"])
        self.assertIsNone(beta_evs["events"][1].get("prompt"))
        self.assertIsNone(beta_evs["events"][1].get("response"))

    def test_tool_calling_errors_auth_timeouts_retries_and_concurrency(self) -> None:
        base_headers = {
            "X-API-Key": self.key_a,
            "Authorization": "Bearer sk-upstream",
            "X-EcoTrace-Upstream-URL": self.upstream_base,
        }

        # Tool calling passthrough
        tr = httpx.post(
            f"{self.base_url}/v1/chat/completions",
            headers=base_headers,
            json={
                "model": "gpt-4o-mini",
                "messages": [{"role": "user", "content": "Weather in NYC?"}],
                "tools": [{"type": "function", "function": {"name": "get_weather"}}],
            },
            timeout=5.0,
        )
        self.assertEqual(tr.status_code, 200)
        self.assertEqual(
            tr.json()["choices"][0]["message"]["tool_calls"][0]["function"]["name"],
            "get_weather",
        )

        # Auth errors (missing, invalid, insufficient scope) never hit upstream
        before_count = len(self.upstream_state.requests)
        self.assertEqual(
            httpx.post(f"{self.base_url}/v1/chat/completions", json={"model": "m"}).status_code,
            401,
        )
        self.assertEqual(
            httpx.post(
                f"{self.base_url}/v1/chat/completions",
                headers={"X-API-Key": "et_live_bogus"},
                json={"model": "m"},
            ).status_code,
            401,
        )
        self.assertEqual(
            httpx.post(
                f"{self.base_url}/v1/chat/completions",
                headers={"X-API-Key": self.dash_only_key},
                json={"model": "m"},
            ).status_code,
            403,
        )
        self.assertEqual(len(self.upstream_state.requests), before_count)

        # Invalid JSON / oversized body
        self.assertEqual(
            httpx.post(
                f"{self.base_url}/v1/chat/completions",
                headers={**base_headers, "Content-Type": "application/json"},
                content=b"{not-json",
            ).status_code,
            422,
        )
        self.assertEqual(
            httpx.post(
                f"{self.base_url}/v1/chat/completions",
                headers=base_headers,
                content=b"x" * 300_000,
            ).status_code,
            413,
        )

        # Provider 429 error propagation
        with self.upstream_state.lock:
            self.upstream_state.force_status = 429
        er = httpx.post(
            f"{self.base_url}/v1/chat/completions",
            headers=base_headers,
            json={"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "Rate limit"}]},
        )
        self.assertEqual(er.status_code, 429)
        self.assertEqual(er.json()["error"]["type"], "provider_error")

        # Timeout -> 504
        with self.upstream_state.lock:
            self.upstream_state.force_status = None
            self.upstream_state.delay_seconds = 0.4
        to_resp = httpx.post(
            f"{self.base_url}/v1/chat/completions",
            headers={**base_headers, "X-EcoTrace-Timeout": "0.15"},
            json={"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "Timeout test"}]},
            timeout=5.0,
        )
        self.assertEqual(to_resp.status_code, 504)

        # Retry recovery from transient 503
        with self.upstream_state.lock:
            self.upstream_state.delay_seconds = 0.0
            self.upstream_state.flaky_remaining = 2
        retry_resp = httpx.post(
            f"{self.base_url}/v1/chat/completions",
            headers={**base_headers, "X-EcoTrace-Retries": "2"},
            json={"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "Retry test"}]},
            timeout=5.0,
        )
        self.assertEqual(retry_resp.status_code, 200)

        # Large valid payload (100 KB) + 10 concurrent requests
        large_msg = "hello " * 16000
        lr = httpx.post(
            f"{self.base_url}/v1/chat/completions",
            headers=base_headers,
            json={"model": "gpt-4o-mini", "messages": [{"role": "user", "content": large_msg}]},
            timeout=5.0,
        )
        self.assertEqual(lr.status_code, 200)

        def _call(idx: int) -> int:
            r = httpx.post(
                f"{self.base_url}/v1/chat/completions",
                headers=base_headers,
                json={"model": "gpt-4o-mini", "messages": [{"role": "user", "content": f"Concurrent {idx}"}]},
                timeout=5.0,
            )
            return r.status_code

        with ThreadPoolExecutor(max_workers=5) as ex:
            codes = list(ex.map(_call, range(10)))
        self.assertEqual(codes, [200] * 10)


if __name__ == "__main__":
    unittest.main()
