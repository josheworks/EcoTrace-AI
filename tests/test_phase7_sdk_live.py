"""Phase 7 (P7-02) Live Python SDK Integration Tests."""

from __future__ import annotations

import json
import os
import socket
import tempfile
import threading
import time
import unittest
from typing import Any, Dict

import httpx
import uvicorn

from ecotrace import EcoTrace, EcoTraceConfig
from ecotrace.dashboard.app import create_app
from ecotrace.integrations.openai import instrument, uninstrument
from ecotrace.platform.deployment import DeploymentConfig
from tests.test_phase7_proxy_live import _MockUpstreamState, _start_mock_upstream


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class _HTTPCompatibleClient:
    """Minimal duck-typed OpenAI-compatible HTTP client for SDK integration tests."""

    def __init__(self, base_url: str, api_key: str) -> None:
        self.base_url = base_url
        self.api_key = api_key
        outer = self

        class _Completions:
            def create(self, **kwargs: Any) -> Any:
                stream = bool(kwargs.get("stream"))
                url = f"{outer.base_url.rstrip('/')}/chat/completions"
                headers = {"Authorization": f"Bearer {outer.api_key}"}
                if stream:
                    resp = httpx.post(url, headers=headers, json=kwargs, timeout=5.0)
                    resp.raise_for_status()
                    lines = []
                    for raw_line in resp.text.splitlines():
                        if raw_line.startswith("data: "):
                            data = raw_line[6:].strip()
                            if data != "[DONE]":
                                lines.append(json.loads(data))
                    return iter(lines)
                resp = httpx.post(url, headers=headers, json=kwargs, timeout=5.0)
                resp.raise_for_status()
                return resp.json()

        class _Chat:
            completions = _Completions()

        self.chat = _Chat()


class TestPhase7LiveSDKIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.upstream_state = _MockUpstreamState()
        cls.upstream_srv, cls.upstream_port = _start_mock_upstream(cls.upstream_state)
        cls.upstream_base = f"http://127.0.0.1:{cls.upstream_port}/v1"

        tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        cls.db_path = tmp.name
        tmp.close()

        cls.app_port = _free_port()
        cfg = DeploymentConfig(
            mode="saas",
            host="127.0.0.1",
            port=cls.app_port,
            sqlite_path=cls.db_path,
            admin_token="p7-sdk-admin",
            rate_limit_requests=500,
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
                if httpx.get(f"{cls.base_url}/api/v1/health", timeout=0.5).status_code == 200:
                    break
            except Exception:
                time.sleep(0.05)

        org1 = httpx.post(
            f"{cls.base_url}/api/v1/organizations",
            headers={"X-Admin-Token": "p7-sdk-admin"},
            json={"name": "SDK Customer 1", "project_name": "Proj One", "capture_content_allowed": True},
        ).json()
        cls.key1 = org1["api_key"]

        org2 = httpx.post(
            f"{cls.base_url}/api/v1/organizations",
            headers={"X-Admin-Token": "p7-sdk-admin"},
            json={"name": "SDK Customer 2", "project_name": "Proj Two", "capture_content_allowed": False},
        ).json()
        cls.key2 = org2["api_key"]

    @classmethod
    def tearDownClass(cls) -> None:
        cls.uv_server.should_exit = True
        cls.uv_thread.join(timeout=5.0)
        cls.upstream_srv.shutdown()
        cls.upstream_srv.server_close()
        for suffix in ("", "-wal", "-shm"):
            p = cls.db_path + suffix
            if os.path.exists(p):
                os.remove(p)

    def test_sdk_basic_openai_instrument_streaming_batches_and_multi_project(self) -> None:
        # 1. Customer initializes SDK with friendly project name + capture_content=True
        with EcoTrace(
            api_key=self.key1,
            endpoint=self.base_url,
            project="customer-billing-bot",
            environment="production",
            capture_content=True,
            batch_size=3,
            flush_interval_seconds=0.1,
        ) as eco1:
            # Basic track + repeated prompts + different models
            sys_msg = {"role": "system", "content": "You are a helpful billing assistant."}
            for i in range(3):
                eco1.track(
                    provider="openai",
                    model="gpt-4o-mini" if i < 2 else "gpt-4o",
                    prompt=[sys_msg, {"role": "user", "content": "Where is my invoice?"}],
                    response={
                        "choices": [{"message": {"content": "Check billing portal."}}],
                        "usage": {"prompt_tokens": 20, "completion_tokens": 5, "total_tokens": 25},
                    },
                    latency_ms=110.0 + i * 10.0,
                )

            # OpenAI-compatible client instrumentation (non-streaming + streaming)
            client = _HTTPCompatibleClient(self.upstream_base, "sk-mock-provider")
            instrument(eco1, client, provider="openai", metadata={"feature": "chat"})
            r_ns = client.chat.completions.create(
                model="gpt-4o-mini",
                messages=[{"role": "user", "content": "Hello SDK instrument"}],
            )
            self.assertEqual(r_ns["choices"][0]["message"]["content"], "Proxy reply OK")

            chunks = list(
                client.chat.completions.create(
                    model="gpt-4o-mini",
                    messages=[{"role": "user", "content": "Stream SDK instrument"}],
                    stream=True,
                )
            )
            self.assertGreaterEqual(len(chunks), 2)
            uninstrument(client)

            # Empty and malformed prompt handling (must not crash host app)
            eco1.track(provider="openai", model="gpt-4o-mini", prompt="", response=None)
            eco1.flush(timeout=5.0)
            stats = eco1.cloud_stats
            self.assertIsNotNone(stats)
            assert stats is not None
            self.assertEqual(stats["sent_count"], 6)
            self.assertEqual(stats["failed_count"], 0)

        # 2. Second isolated project with capture_content=False (system_prompt_hash still preserved!)
        with EcoTrace(
            api_key=self.key2,
            endpoint=self.base_url,
            project="customer-support-bot",
            capture_content=False,
            batch_size=2,
            flush_interval_seconds=0.1,
        ) as eco2:
            for _ in range(3):
                eco2.track(
                    provider="groq",
                    model="llama-3.3-70b-versatile",
                    prompt=[
                        {"role": "system", "content": "Strict concise support policy."},
                        {"role": "user", "content": "Reset password"},
                    ],
                    response={"usage": {"prompt_tokens": 18, "completion_tokens": 6, "total_tokens": 24}},
                    latency_ms=75.0,
                )
            eco2.flush(timeout=5.0)

        # Verify Project 1 & Project 2 data & detections in Cloud API
        ev1 = httpx.get(
            f"{self.base_url}/api/v1/events", headers={"X-API-Key": self.key1}
        ).json()
        self.assertEqual(ev1["total"], 6)
        self.assertEqual(ev1["events"][0]["metadata"].get("sdk_project"), "customer-billing-bot")

        det1 = httpx.get(
            f"{self.base_url}/api/v1/detections", headers={"X-API-Key": self.key1}
        ).json()
        det_types_1 = {d["detection_type"] for d in det1["detections"]}
        self.assertIn("exact_duplicate", det_types_1)
        self.assertIn("context_efficiency", det_types_1)

        # Project 2 had capture_content=False, yet exact_duplicate and context_efficiency BOTH trigger!
        ev2 = httpx.get(
            f"{self.base_url}/api/v1/events", headers={"X-API-Key": self.key2}
        ).json()
        self.assertEqual(ev2["total"], 3)
        self.assertFalse(ev2["events"][0]["content_captured"])
        self.assertIn("system_prompt_hash", ev2["events"][0]["prompt_metadata"])

        det2 = httpx.get(
            f"{self.base_url}/api/v1/detections", headers={"X-API-Key": self.key2}
        ).json()
        det_types_2 = {d["detection_type"] for d in det2["detections"]}
        self.assertIn("exact_duplicate", det_types_2)
        self.assertIn("context_efficiency", det_types_2)

    def test_sdk_invalid_credentials_timeout_and_api_unavailable_fail_open(self) -> None:
        # Invalid credentials -> fail-open host continues, failed_count increments
        with EcoTrace(
            api_key="et_live_invalid_customer_key",
            endpoint=self.base_url,
            batch_size=1,
            max_retries=0,
            flush_interval_seconds=0.05,
        ) as eco_bad:
            eco_bad.track(provider="openai", model="gpt-4o-mini", prompt="Auth fail test")
            eco_bad.flush(timeout=3.0)
            st = eco_bad.cloud_stats
            self.assertIsNotNone(st)
            assert st is not None
            self.assertEqual(st["sent_count"], 0)
            self.assertEqual(st["failed_count"], 1)
            self.assertGreaterEqual(eco_bad.telemetry_error_count, 1)

        # API unavailable (closed ephemeral port) -> fail-open, never crashes app
        closed_port = _free_port()
        with EcoTrace(
            api_key=self.key1,
            endpoint=f"http://127.0.0.1:{closed_port}",
            batch_size=1,
            max_retries=1,
            timeout_seconds=0.2,
            flush_interval_seconds=0.05,
        ) as eco_down:
            eco_down.config.retry_backoff_base = 0.01
            eco_down.track(provider="openai", model="gpt-4o-mini", prompt="Down endpoint test")
            eco_down.flush(timeout=3.0)
            st_down = eco_down.cloud_stats
            self.assertIsNotNone(st_down)
            assert st_down is not None
            self.assertEqual(st_down["failed_count"], 1)
            self.assertGreaterEqual(eco_down.telemetry_error_count, 1)


if __name__ == "__main__":
    unittest.main()
