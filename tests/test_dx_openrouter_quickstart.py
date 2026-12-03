"""Tests for Phase 2-6 Developer Experience (DX), OpenRouter integration, and Quickstart."""

from __future__ import annotations

import asyncio
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List, Optional

from fastapi.testclient import TestClient

from ecotrace import (
    ConfigurationError,
    EcoTrace,
    EcoTraceConfig,
    OpenRouterProvider,
    RequestEvent,
    TelemetryStatus,
    UsageSource,
    create_app,
)
from ecotrace.integrations.openai import instrument, uninstrument
from ecotrace.storage.base import BaseStorage
from ecotrace.storage.sqlite import SQLiteStorage

ROOT = Path(__file__).resolve().parent.parent


class _FailingStorage(BaseStorage):
    def save_event(self, event: RequestEvent) -> None:
        raise RuntimeError("disk full: Authorization: Bearer sk-or-v1-secret1234567890abcdef")

    def get_event(self, request_id: str) -> Optional[RequestEvent]:
        return None

    def get_events(self, session_id=None, provider=None, model=None, limit=100, offset=0):
        return []

    def count_events(self, session_id=None, provider=None, model=None) -> int:
        return 0

    def clear(self) -> None:
        pass


class _FakeSyncOpenRouterClient:
    def __init__(self, base_url: str = "https://openrouter.ai/api/v1") -> None:
        self.base_url = base_url
        self.api_key = "sk-or-v1-should-never-be-recorded-1234567890"
        self.calls: List[Dict[str, Any]] = []

        outer = self

        class _Completions:
            def create(self, **kwargs: Any) -> Any:
                outer.calls.append(kwargs)
                if kwargs.get("raise_err"):
                    raise RuntimeError("Upstream 503 with Bearer secret_token_xyz")
                return {
                    "id": "gen-or-sync-1",
                    "provider": "OpenAI",
                    "model": kwargs.get("model", "openai/gpt-4o-mini"),
                    "choices": [
                        {
                            "index": 0,
                            "message": {
                                "role": "assistant",
                                "content": "Your order is on its way.",
                            },
                            "finish_reason": "stop",
                        }
                    ],
                    "usage": {
                        "prompt_tokens": 14,
                        "completion_tokens": 7,
                        "total_tokens": 21,
                    },
                }

        self.chat = SimpleNamespace(completions=_Completions())


class _FakeAsyncOpenRouterClient:
    def __init__(self, base_url: str = "https://openrouter.ai/api/v1") -> None:
        self.base_url = base_url

        class _Completions:
            async def create(self, **kwargs: Any) -> Any:
                await asyncio.sleep(0.002)
                return SimpleNamespace(
                    id="gen-or-async-1",
                    model=kwargs.get("model", "openai/gpt-4o-mini"),
                    choices=[
                        SimpleNamespace(
                            finish_reason="stop",
                            message=SimpleNamespace(content="Async order update."),
                        )
                    ],
                    usage=SimpleNamespace(
                        prompt_tokens=11,
                        completion_tokens=4,
                        total_tokens=15,
                    ),
                )

        self.chat = SimpleNamespace(completions=_Completions())


class TestDXOpenRouterQuickstart(unittest.TestCase):
    """Covers initialization, SQLite persistence, OpenRouter DX, instrumentation, privacy, and dashboard."""

    def test_simple_initialization_and_invalid_config_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "nested", "ecotrace.db")
            eco = EcoTrace(
                project="shopeasy",
                storage="sqlite",
                storage_path=db_path,
            )
            self.assertEqual(eco.config.project, "shopeasy")
            self.assertEqual(eco.config.storage, "sqlite")
            self.assertIsInstance(eco.storage, SQLiteStorage)
            self.assertTrue(os.path.exists(db_path))
            eco.close()

        # Invalid storage backend / type / empty storage_path / empty project
        with self.assertRaises(ConfigurationError):
            EcoTrace(storage="redis")
        with self.assertRaises(ConfigurationError):
            EcoTrace(storage=123)  # type: ignore[arg-type]
        with self.assertRaises(ConfigurationError):
            EcoTrace(storage="sqlite", storage_path="   ")
        with self.assertRaises(ConfigurationError):
            EcoTrace(project="   ")
        with self.assertRaises(ConfigurationError):
            EcoTrace(config="not-a-config")  # type: ignore[arg-type]

    def test_target_quickstart_sqlite_persistence_across_restarts(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "shopeasy.db")

            # First process / client instance
            with EcoTrace(
                project="shopeasy",
                storage="sqlite",
                storage_path=db_path,
                capture_content=True,
            ) as eco:
                res1 = eco.track(
                    provider="openrouter",
                    model="your-model",
                    prompt="Where is my order?",
                    response="Your order is on its way.",
                    latency_ms=420,
                )
                self.assertEqual(res1.event.project, "shopeasy")
                self.assertEqual(res1.event.provider, "openrouter")
                self.assertEqual(res1.event.model, "your-model")
                self.assertEqual(res1.event.response, "Your order is on its way.")
                self.assertEqual(res1.event.latency_ms, 420)
                self.assertFalse(res1.event.usage_available)
                self.assertIsNone(res1.event.reported_total_tokens)

            # Second client instance must read persisted data without overwriting DB
            with EcoTrace(
                project="shopeasy",
                storage="sqlite",
                storage_path=db_path,
            ) as eco2:
                # Session-scoped default vs cross-session project query
                self.assertEqual(len(eco2.get_events()), 0)
                persisted = eco2.get_events(project="shopeasy")
                self.assertEqual(len(persisted), 1)
                self.assertEqual(persisted[0].request_id, res1.event.request_id)
                self.assertEqual(persisted[0].response, "Your order is on its way.")

                # Adding a second event does not overwrite the first
                eco2.track(
                    provider="openrouter",
                    model="your-model",
                    prompt="Second question",
                    response="Second answer",
                    latency_ms=150,
                )
                self.assertEqual(len(eco2.get_events(project="shopeasy")), 2)

    def test_openrouter_normalization_tokens_missing_usage_and_missing_response(self) -> None:
        eco = EcoTrace(project="shopeasy", capture_content=True)

        # Aliases resolve to OpenRouterProvider
        self.assertIsInstance(eco.get_provider("openrouter"), OpenRouterProvider)
        self.assertIsInstance(eco.get_provider("open-router"), OpenRouterProvider)
        self.assertIsInstance(eco.get_provider("open_router"), OpenRouterProvider)

        # Full OpenRouter response dict
        raw_or = {
            "id": "gen-or-1",
            "provider": "Anthropic",
            "model": "anthropic/claude-3.5-sonnet",
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": "Order #42 shipped."},
                    "finish_reason": "stop",
                }
            ],
            "usage": {
                "prompt_tokens": 18,
                "completion_tokens": 6,
                "total_tokens": 24,
                "native_tokens_prompt": 20,
                "native_tokens_completion": 7,
                "cost": 0.00025,
            },
        }
        r_full = eco.track(
            provider="openrouter",
            model="unknown",
            prompt="Status of order #42?",
            response=raw_or,
            latency_ms=315.5,
            metadata={"order_id": "42", "channel": "web"},
        )
        self.assertEqual(r_full.event.model, "anthropic/claude-3.5-sonnet")
        self.assertEqual(r_full.event.prompt, [{"role": "user", "content": "Status of order #42?"}])
        self.assertEqual(r_full.event.response, "Order #42 shipped.")
        self.assertEqual(r_full.event.input_tokens, 18)
        self.assertEqual(r_full.event.output_tokens, 6)
        self.assertEqual(r_full.event.total_tokens, 24)
        self.assertEqual(r_full.event.reported_input_tokens, 18)
        self.assertEqual(r_full.event.reported_output_tokens, 6)
        self.assertEqual(r_full.event.reported_total_tokens, 24)
        self.assertTrue(r_full.event.usage_available)
        self.assertEqual(r_full.event.usage_source, UsageSource.PROVIDER_REPORTED.value)
        self.assertEqual(r_full.event.latency_ms, 315.5)
        self.assertEqual(r_full.event.metadata["order_id"], "42")

        # Structured content blocks in OpenAI-compatible response
        r_blocks = eco.track(
            provider="openrouter",
            model="openai/gpt-4o-mini",
            prompt="Structured blocks",
            response={
                "choices": [
                    {
                        "message": {
                            "role": "assistant",
                            "content": [
                                {"type": "text", "text": "Part one."},
                                {"type": "text", "text": "Part two."},
                            ],
                        }
                    }
                ]
            },
        )
        self.assertEqual(r_blocks.event.response, "Part one.\nPart two.")
        self.assertFalse(r_blocks.event.usage_available)
        self.assertIsNone(r_blocks.event.reported_input_tokens)
        self.assertIsNone(r_blocks.event.reported_output_tokens)
        self.assertIsNone(r_blocks.event.reported_total_tokens)
        self.assertEqual(r_blocks.event.total_tokens, 0)

        # Missing response
        r_none = eco.track(
            provider="openrouter",
            model="openai/gpt-4o-mini",
            prompt="No response yet",
            response=None,
            latency_ms=99.0,
        )
        self.assertIsNone(r_none.event.response)
        self.assertFalse(r_none.event.usage_available)
        self.assertEqual(r_none.event.latency_ms, 99.0)

    def test_duplicate_tracking_and_privacy_redaction(self) -> None:
        cfg = EcoTraceConfig(
            api_key="sk-or-v1-configsecret1234567890abcdef",
            project="shopeasy",
            capture_content=True,
        )
        self.assertNotIn("configsecret", repr(cfg))

        eco = EcoTrace(config=cfg)
        r1 = eco.track(
            provider="openrouter",
            model="openai/gpt-4o-mini",
            prompt="Where is my order? Token sk-or-v1-usersecret1234567890abcdef",
            response="Authorization: Bearer resp_secret_999",
            metadata={
                "api_key": "sk-or-v1-metasecret1234567890abcdef",
                "authorization": "Bearer hdr_secret_111",
                "headers": {"x-api-key": "secret-hdr", "x-title": "ShopEasy"},
                "order_id": "ord-77",
            },
        )
        r2 = eco.track(
            provider="openrouter",
            model="openai/gpt-4o-mini",
            prompt="Where is my order? Token sk-or-v1-usersecret1234567890abcdef",
            response="Your order is on its way.",
        )

        self.assertFalse(r1.is_duplicate)
        self.assertTrue(r2.is_duplicate)
        self.assertEqual(r2.duplicate_count, 1)

        prompt_text = r1.event.prompt[0]["content"]
        self.assertNotIn("usersecret", prompt_text)
        self.assertIn("[REDACTED]", prompt_text)
        self.assertNotIn("resp_secret_999", r1.event.response or "")
        self.assertEqual(r1.event.metadata["api_key"], "[REDACTED]")
        self.assertEqual(r1.event.metadata["authorization"], "[REDACTED]")
        self.assertEqual(r1.event.metadata["headers"]["x-api-key"], "[REDACTED]")
        self.assertEqual(r1.event.metadata["headers"]["x-title"], "ShopEasy")
        self.assertEqual(r1.event.metadata["order_id"], "ord-77")

    def test_telemetry_failure_does_not_break_app_request(self) -> None:
        eco = EcoTrace(
            project="shopeasy",
            storage=_FailingStorage(),
            capture_content=True,
            fail_open=True,
        )
        # Must not raise even though storage.save_event raises
        res = eco.track(
            provider="openrouter",
            model="openai/gpt-4o-mini",
            prompt="Where is my order?",
            response="Your order is on its way.",
            latency_ms=420,
        )
        self.assertEqual(res.event.provider, "openrouter")
        self.assertEqual(eco.telemetry_error_count, 1)
        self.assertNotIn("sk-or-v1-secret", eco.telemetry_errors[0]["message"])

    def test_optional_openai_instrumentation_sync_async_and_fail_open(self) -> None:
        eco = EcoTrace(project="shopeasy", capture_content=True)
        client = _FakeSyncOpenRouterClient(base_url="https://openrouter.ai/api/v1")

        instrument(eco, client, metadata={"service": "checkout"})
        # Idempotent second call does not double-wrap
        instrument(eco, client, metadata={"service": "checkout"})

        raw = client.chat.completions.create(
            model="openai/gpt-4o-mini",
            messages=[{"role": "user", "content": "Where is my order?"}],
            extra_headers={"Authorization": "Bearer sk-or-v1-shouldnotleak1234567890"},
        )
        self.assertEqual(raw["choices"][0]["message"]["content"], "Your order is on its way.")

        events = eco.get_events(project="shopeasy")
        self.assertEqual(len(events), 1)
        ev = events[0]
        self.assertEqual(ev.provider, "openrouter")
        self.assertEqual(ev.model, "openai/gpt-4o-mini")
        self.assertEqual(ev.response, "Your order is on its way.")
        self.assertEqual(ev.input_tokens, 14)
        self.assertEqual(ev.output_tokens, 7)
        self.assertEqual(ev.total_tokens, 21)
        self.assertEqual(ev.metadata["service"], "checkout")
        self.assertNotIn("Authorization", str(ev.metadata))
        self.assertNotIn("should-never-be-recorded", str(ev.to_dict()))

        # App exceptions propagate unchanged while recording error telemetry
        with self.assertRaises(RuntimeError):
            client.chat.completions.create(model="openai/gpt-4o-mini", messages=[], raise_err=True)
        events = eco.get_events(project="shopeasy")
        self.assertEqual(len(events), 2)
        self.assertEqual(events[0].status, TelemetryStatus.ERROR.value)
        self.assertNotIn("secret_token_xyz", events[0].error_message or "")

        # Failing telemetry never breaks client calls
        broken_eco = EcoTrace(project="shopeasy", storage=_FailingStorage())
        uninstrument(client)
        instrument(broken_eco, client)
        raw2 = client.chat.completions.create(
            model="openai/gpt-4o-mini",
            messages=[{"role": "user", "content": "Still works?"}],
        )
        self.assertEqual(raw2["choices"][0]["message"]["content"], "Your order is on its way.")
        uninstrument(client)

        # Async client instrumentation
        async_client = _FakeAsyncOpenRouterClient()
        instrument(eco, async_client)
        async_resp = asyncio.run(
            async_client.chat.completions.create(
                model="openai/gpt-4o-mini",
                messages=[{"role": "user", "content": "Async check"}],
            )
        )
        self.assertEqual(async_resp.choices[0].message.content, "Async order update.")
        self.assertEqual(len(eco.get_events(project="shopeasy")), 3)

    def test_existing_dashboard_displays_recorded_events_and_filters_by_project(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "dash.db")

            with EcoTrace(
                project="shopeasy",
                storage="sqlite",
                storage_path=db_path,
                capture_content=True,
            ) as eco_shop:
                eco_shop.track(
                    provider="openrouter",
                    model="openai/gpt-4o-mini",
                    prompt="Where is my order?",
                    response={
                        "choices": [{"message": {"content": "Your order is on its way."}}],
                        "usage": {"prompt_tokens": 12, "completion_tokens": 7, "total_tokens": 19},
                    },
                    latency_ms=420,
                )

            with EcoTrace(
                project="other-app",
                storage="sqlite",
                storage_path=db_path,
                capture_content=True,
            ) as eco_other:
                eco_other.track(
                    provider="openai",
                    model="gpt-4o",
                    prompt="Hello from other app",
                    response="Hi!",
                    latency_ms=100,
                )

            app = create_app(db_path=db_path)
            try:
                client = TestClient(app)

                # Dashboard HTML served, no fake events seeded
                html_res = client.get("/ecotrace/")
                self.assertEqual(html_res.status_code, 200)

                all_ov = client.get("/api/overview").json()
                self.assertEqual(all_ov["kpis"]["total_requests"], 2)

                shop_ov = client.get("/api/overview?project=shopeasy").json()
                self.assertEqual(shop_ov["kpis"]["total_requests"], 1)
                self.assertEqual(shop_ov["kpis"]["total_tokens"], 19)

                shop_reqs = client.get("/api/requests?project=shopeasy").json()
                self.assertEqual(shop_reqs["total"], 1)
                self.assertEqual(shop_reqs["requests"][0]["project"], "shopeasy")
                self.assertEqual(shop_reqs["requests"][0]["provider"], "openrouter")
                self.assertEqual(shop_reqs["requests"][0]["latency_ms"], 420.0)

                req_id = shop_reqs["requests"][0]["request_id"]
                detail = client.get(f"/api/requests/{req_id}").json()
                self.assertEqual(detail["basic"]["project"], "shopeasy")
                self.assertEqual(detail["content"]["response"], "Your order is on its way.")
            finally:
                app.state.service.close()

    def test_openrouter_quickstart_example_executes_cleanly(self) -> None:
        env = dict(os.environ)
        env["PYTHONPATH"] = str(ROOT)
        env.pop("OPENROUTER_API_KEY", None)
        proc = subprocess.run(
            [sys.executable, str(ROOT / "examples/openrouter_quickstart.py")],
            cwd=str(ROOT),
            env=env,
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("Provider: openrouter", proc.stdout)
        self.assertIn("Persisted events for shopeasy: 1", proc.stdout)


if __name__ == "__main__":
    unittest.main()
