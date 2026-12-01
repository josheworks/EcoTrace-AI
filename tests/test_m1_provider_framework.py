"""Comprehensive M1 tests for EcoTrace Provider Integration Framework."""

from __future__ import annotations

import asyncio
import unittest
from types import SimpleNamespace
from typing import Any, Dict

from ecotrace import (
    BaseProvider,
    EcoTrace,
    OpenAICompatibleProvider,
    ProviderErrorCategory,
    ProviderRegistry,
    RequestCapture,
    ResponseCapture,
    TelemetryStatus,
)
from ecotrace.providers.errors import classify_provider_error


class _CustomPluginProvider(BaseProvider):
    @property
    def name(self) -> str:
        return "acme-llm"

    def normalize_request(self, prompt, model, metadata=None):
        return RequestCapture(prompt=prompt, provider=self.name, model=model, metadata=metadata or {})

    def normalize_response(self, raw_response):
        return ResponseCapture(
            response=raw_response.get("text"),
            reported_input_tokens=raw_response.get("in"),
            reported_output_tokens=raw_response.get("out"),
        )


class _HttpError(Exception):
    def __init__(self, message: str, status_code: int | None = None, code: str | None = None):
        super().__init__(message)
        self.status_code = status_code
        self.code = code


class TestM1ProviderFramework(unittest.TestCase):
    """Tests for extensible provider registry, adapters, error classification, and call wrappers."""

    def test_registry_aliases_factories_and_plugins(self) -> None:
        reg = ProviderRegistry()
        reg.register_factory("acme-llm", _CustomPluginProvider, aliases=["acme"])
        self.assertIn("acme-llm", reg.list_providers())
        self.assertTrue(reg.has("acme"))
        resolved = reg.get("acme")
        self.assertIsInstance(resolved, _CustomPluginProvider)
        self.assertEqual(resolved.name, "acme-llm")

        # Unknown provider falls back cleanly to GenericProvider without mutating registry
        gen = reg.get("unknown-vendor")
        self.assertEqual(gen.name, "unknown-vendor")

    def test_openai_compatible_custom_provider_and_usage_details(self) -> None:
        eco = EcoTrace()
        eco.register_provider(OpenAICompatibleProvider(provider_name="together"))
        self.assertIn("together", eco.list_providers())

        with eco.start_trace(name="together_call") as trace:
            with trace.start_span(name="llm") as span:
                raw = span.call(
                    "together",
                    "meta-llama/Llama-3-70b",
                    lambda: {
                        "model": "meta-llama/Llama-3.3-70B-Instruct-Turbo",
                        "choices": [{"message": {"content": "ok"}, "finish_reason": "stop"}],
                        "usage": {
                            "prompt_tokens": 50,
                            "completion_tokens": 20,
                            "total_tokens": 70,
                            "prompt_tokens_details": {"cached_tokens": 16},
                            "completion_tokens_details": {"reasoning_tokens": 4},
                        },
                    },
                )
        self.assertEqual(raw["choices"][0]["message"]["content"], "ok")
        att = eco.get_trace(trace.trace.trace_id).all_attempts[0]  # type: ignore[union-attr]
        self.assertEqual(att.provider, "together")
        self.assertEqual(att.metadata["usage_details"]["cached_tokens"], 16)
        self.assertEqual(att.metadata["usage_details"]["reasoning_tokens"], 4)

    def test_openrouter_and_groq_provider_specific_metadata(self) -> None:
        eco = EcoTrace()
        with eco.start_trace(name="provider_specifics") as trace:
            with trace.start_span(name="calls") as span:
                span.record_attempt(
                    provider="openrouter",
                    model="openrouter/auto",
                    raw_response={
                        "id": "gen-1",
                        "provider": "Anthropic",
                        "model": "anthropic/claude-3.5-sonnet",
                        "choices": [{"message": {"content": "hello"}}],
                        "usage": {
                            "prompt_tokens": 10,
                            "completion_tokens": 5,
                            "total_tokens": 15,
                            "native_tokens_prompt": 12,
                            "native_tokens_completion": 6,
                            "cost": 0.00012,
                        },
                    },
                )
                span.record_attempt(
                    provider="groq",
                    model="llama-3.3-70b",
                    raw_response={
                        "choices": [{"message": {"content": "fast"}}],
                        "usage": {"prompt_tokens": 8, "completion_tokens": 4, "total_tokens": 12},
                        "x_groq": {
                            "id": "req_groq_1",
                            "usage": {
                                "queue_time": 0.002,
                                "prompt_time": 0.01,
                                "completion_time": 0.03,
                                "total_time": 0.042,
                            },
                        },
                    },
                )

        stored = eco.get_trace(trace.trace.trace_id)
        assert stored is not None
        or_att, groq_att = stored.all_attempts
        self.assertEqual(or_att.metadata["usage_details"]["upstream_provider"], "Anthropic")
        self.assertEqual(or_att.metadata["usage_details"]["native_tokens_prompt"], 12)
        self.assertEqual(or_att.metadata["usage_details"]["provider_reported_cost_usd"], 0.00012)
        self.assertEqual(groq_att.metadata["usage_details"]["groq_request_id"], "req_groq_1")
        self.assertAlmostEqual(groq_att.metadata["usage_details"]["groq_timing_seconds"]["total_time"], 0.042)

    def test_gemini_sdk_object_and_aliases(self) -> None:
        eco = EcoTrace()
        gemini_obj = SimpleNamespace(
            text="Gemini SDK answer",
            model_version="gemini-2.0-flash-001",
            candidates=[SimpleNamespace(finish_reason="STOP")],
            usage_metadata=SimpleNamespace(
                prompt_token_count=20,
                candidates_token_count=10,
                total_token_count=30,
                cached_content_token_count=5,
                thoughts_token_count=3,
            ),
        )
        with eco.start_trace(name="gemini_alias") as trace:
            with trace.start_span(name="gen") as span:
                res = span.call("google-genai", "unknown", lambda: gemini_obj)

        self.assertIs(res, gemini_obj)
        att = eco.get_trace(trace.trace.trace_id).all_attempts[0]  # type: ignore[union-attr]
        self.assertEqual(att.model, "gemini-2.0-flash-001")
        self.assertEqual(att.reported_total_tokens, 30)
        self.assertEqual(att.metadata["usage_details"]["cached_tokens"], 5)
        self.assertEqual(att.metadata["usage_details"]["reasoning_tokens"], 3)

    def test_error_classification_across_categories(self) -> None:
        cases = [
            (_HttpError("Rate limit exceeded", status_code=429), ProviderErrorCategory.RATE_LIMIT.value, True),
            (_HttpError("Invalid API key sk-1234567890abcdef1234567890", status_code=401), ProviderErrorCategory.AUTH.value, False),
            (_HttpError("Bad request", status_code=400), ProviderErrorCategory.BAD_REQUEST.value, False),
            (_HttpError("Model not found", status_code=404), ProviderErrorCategory.NOT_FOUND.value, False),
            (_HttpError("Bad gateway", status_code=502), ProviderErrorCategory.SERVER_ERROR.value, True),
            (TimeoutError("Read timed out"), ProviderErrorCategory.TIMEOUT.value, True),
            (ConnectionError("Connection reset"), ProviderErrorCategory.CONNECTION_ERROR.value, True),
            (asyncio.CancelledError(), ProviderErrorCategory.CANCELLED.value, False),
        ]
        for err, expected_cat, expected_retryable in cases:
            info = classify_provider_error(err)
            self.assertEqual(info.category, expected_cat, f"Failed for {err!r}")
            self.assertEqual(info.retryable, expected_retryable, f"Retryable mismatch for {err!r}")
            self.assertNotIn("sk-1234567890", info.sanitized_message)

    def test_span_call_and_acall_with_errors_and_streaming(self) -> None:
        eco = EcoTrace()

        async def async_provider_fn() -> Dict[str, Any]:
            await asyncio.sleep(0.005)
            return {
                "choices": [{"message": {"content": "async ok"}}],
                "usage": {"prompt_tokens": 3, "completion_tokens": 2, "total_tokens": 5},
            }

        async def run() -> str:
            async with eco.start_trace(name="acall_test") as trace:
                async with trace.start_span(name="llm") as span:
                    with self.assertRaises(_HttpError):
                        await span.acall(
                            "groq",
                            "llama-3.3-70b",
                            lambda: (_ for _ in ()).throw(_HttpError("Too many requests", status_code=429)),
                        )
                    await span.acall("openrouter", "openai/gpt-4o-mini", async_provider_fn)
            return trace.trace.trace_id

        trace_id = asyncio.run(run())
        stored = eco.get_trace(trace_id)
        assert stored is not None
        self.assertEqual(stored.total_attempts, 2)
        self.assertEqual(stored.all_attempts[0].status, TelemetryStatus.ERROR.value)
        self.assertEqual(
            stored.all_attempts[0].metadata["error_classification"]["category"],
            ProviderErrorCategory.RATE_LIMIT.value,
        )
        self.assertTrue(stored.all_attempts[0].metadata["error_classification"]["retryable"])
        self.assertEqual(stored.all_attempts[1].status, TelemetryStatus.SUCCESS.value)
        self.assertEqual(stored.all_attempts[1].reported_total_tokens, 5)


if __name__ == "__main__":
    unittest.main()
