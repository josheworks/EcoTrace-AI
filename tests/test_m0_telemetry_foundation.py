"""Comprehensive M0 tests for EcoTrace Reliable Telemetry Foundation."""

from __future__ import annotations

import asyncio
import os
import sqlite3
import tempfile
import time
import unittest
from typing import Any, Dict, List, Optional

from ecotrace import (
    EcoTrace,
    EcoTraceConfig,
    ProviderAttempt,
    RedactionConfig,
    Redactor,
    RequestEvent,
    Span,
    TelemetryStatus,
    Trace,
    UsageSource,
    get_current_span,
    get_current_trace,
    redact_secrets,
    track,
)
from ecotrace.impact.cost import CostCalculator
from ecotrace.storage.base import BaseStorage
from ecotrace.storage.sqlite import SQLiteStorage


class _FailingStorage(BaseStorage):
    """Storage double that fails on every write to verify fail-open guarantees."""

    def save_event(self, event: RequestEvent) -> None:
        raise RuntimeError("disk full: sk-or-v1-secret-should-be-redacted-1234567890")

    def get_event(self, request_id: str) -> Optional[RequestEvent]:
        return None

    def get_events(self, session_id=None, provider=None, model=None, limit=100, offset=0):
        return []

    def count_events(self, session_id=None, provider=None, model=None) -> int:
        return 0

    def clear(self) -> None:
        pass

    def save_trace(self, trace: Trace) -> None:
        raise RuntimeError("sqlite failure with gsk_secretkey12345678901234567890")

    def save_span(self, span: Span) -> None:
        raise RuntimeError("sqlite span failure")

    def save_attempt(self, attempt: ProviderAttempt) -> None:
        raise RuntimeError("sqlite attempt failure")


class TestM0TelemetryFoundation(unittest.TestCase):
    """Covers all 17 M0 telemetry test categories."""

    def test_1_trace_creation_and_completion(self) -> None:
        eco = EcoTrace()
        with eco.start_trace(
            name="customer_chatbot",
            metadata={"environment": "development"},
        ) as active_trace:
            self.assertIs(get_current_trace(), active_trace)
            self.assertEqual(active_trace.trace.status, TelemetryStatus.RUNNING.value)
            time.sleep(0.01)

        self.assertIsNone(get_current_trace())
        trace = eco.get_trace(active_trace.trace.trace_id)
        self.assertIsNotNone(trace)
        assert trace is not None
        self.assertEqual(trace.name, "customer_chatbot")
        self.assertEqual(trace.metadata["environment"], "development")
        self.assertEqual(trace.status, TelemetryStatus.SUCCESS.value)
        self.assertIsNotNone(trace.started_at)
        self.assertIsNotNone(trace.ended_at)
        self.assertIsNotNone(trace.duration_ms)
        self.assertGreater(trace.duration_ms or 0.0, 0.0)

    def test_2_multiple_and_nested_spans(self) -> None:
        eco = EcoTrace()
        with eco.start_trace(name="rag_pipeline") as trace:
            with trace.start_span(name="retrieve_docs", kind="tool") as s1:
                self.assertIs(get_current_span(), s1)
                with s1.start_span(name="rerank", kind="tool") as s1_child:
                    self.assertIs(get_current_span(), s1_child)
                    self.assertEqual(s1_child.span.parent_span_id, s1.span.span_id)
                self.assertIs(get_current_span(), s1)

            with trace.start_span(name="llm_generation", kind="llm") as s2:
                s2.record_attempt(
                    provider="groq",
                    model="llama-3.3-70b",
                    status="success",
                    input_tokens=20,
                    output_tokens=10,
                )

        stored = eco.get_trace(trace.trace.trace_id)
        assert stored is not None
        self.assertEqual(len(stored.spans), 3)
        self.assertEqual(stored.spans[1].parent_span_id, stored.spans[0].span_id)
        self.assertEqual(stored.spans[2].name, "llm_generation")
        self.assertEqual(stored.spans[2].attempt_count, 1)

    def test_3_and_4_provider_success_and_multiple_attempts(self) -> None:
        cost_calc = CostCalculator(
            pricing={"gpt-4o-mini": {"input": 0.00015, "output": 0.0006}}
        )
        eco = EcoTrace(cost_calculator=cost_calc)
        with eco.start_trace(name="multi_attempt") as trace:
            with trace.start_span(name="llm_generation", kind="llm") as span:
                with span.attempt(provider="openai", model="gpt-4o-mini") as att:
                    att.set_response(
                        {
                            "choices": [{"message": {"content": "Hello!"}}],
                            "usage": {
                                "prompt_tokens": 100,
                                "completion_tokens": 50,
                                "total_tokens": 150,
                            },
                        }
                    )

        stored = eco.get_trace(trace.trace.trace_id)
        assert stored is not None
        self.assertEqual(stored.total_attempts, 1)
        self.assertEqual(stored.successful_attempts, 1)
        att_rec = stored.all_attempts[0]
        self.assertEqual(att_rec.reported_input_tokens, 100)
        self.assertEqual(att_rec.reported_output_tokens, 50)
        self.assertEqual(att_rec.reported_total_tokens, 150)
        self.assertTrue(att_rec.usage_available)
        self.assertEqual(att_rec.usage_source, UsageSource.PROVIDER_REPORTED.value)
        self.assertAlmostEqual(att_rec.estimated_cost_usd or 0.0, 0.000045, places=6)

    def test_5_provider_failure_propagates_exception(self) -> None:
        eco = EcoTrace()
        with self.assertRaises(ValueError):
            with eco.start_trace(name="failing_request") as trace:
                with trace.start_span(name="llm_generation") as span:
                    with span.attempt(provider="groq", model="llama-model"):
                        raise ValueError("Bad request with key sk-1234567890abcdef1234567890")

        stored = eco.get_trace(trace.trace.trace_id)
        assert stored is not None
        self.assertEqual(stored.status, TelemetryStatus.ERROR.value)
        self.assertEqual(stored.failed_attempts, 1)
        att_rec = stored.all_attempts[0]
        self.assertEqual(att_rec.status, TelemetryStatus.ERROR.value)
        self.assertEqual(att_rec.error_type, "ValueError")
        self.assertNotIn("sk-1234567890", att_rec.error_message or "")
        self.assertIn("[REDACTED]", att_rec.error_message or "")

    def test_6_provider_timeout(self) -> None:
        eco = EcoTrace()
        with eco.start_trace(name="timeout_test") as trace:
            with trace.start_span(name="llm_call") as span:
                try:
                    with span.attempt(provider="openrouter", model="openrouter/auto"):
                        raise TimeoutError("Upstream read timed out")
                except TimeoutError:
                    pass
                span.record_attempt(
                    provider="gemini",
                    model="gemini-2.0-flash",
                    status="success",
                    input_tokens=12,
                    output_tokens=8,
                )

        stored = eco.get_trace(trace.trace.trace_id)
        assert stored is not None
        self.assertEqual(stored.all_attempts[0].status, TelemetryStatus.TIMEOUT.value)
        self.assertEqual(stored.all_attempts[1].status, TelemetryStatus.SUCCESS.value)
        self.assertEqual(stored.status, TelemetryStatus.SUCCESS.value)

    def test_7_retry_and_fallback_single_logical_trace(self) -> None:
        eco = EcoTrace()
        with eco.start_trace(name="fallback_chat", metadata={"route": "chat"}) as trace:
            with trace.start_span(name="provider_fallback", kind="fallback") as span:
                # Attempt 1: Groq fails
                span.record_attempt(
                    provider="groq",
                    model="llama-3.3-70b",
                    status=TelemetryStatus.ERROR.value,
                    latency_ms=42.0,
                    error="503 Service Unavailable",
                )
                # Attempt 2: OpenRouter times out
                span.record_attempt(
                    provider="openrouter",
                    model="openrouter/auto",
                    status=TelemetryStatus.TIMEOUT.value,
                    latency_ms=3000.0,
                    error="Request timed out",
                )
                # Attempt 3: Gemini succeeds
                span.record_attempt(
                    provider="gemini",
                    model="gemini-2.0-flash",
                    status=TelemetryStatus.SUCCESS.value,
                    latency_ms=210.0,
                    raw_response={
                        "candidates": [{"content": {"parts": [{"text": "Fallback ok"}]}}],
                        "usage_metadata": {
                            "prompt_token_count": 25,
                            "candidates_token_count": 15,
                            "total_token_count": 40,
                        },
                    },
                )

        stored = eco.get_trace(trace.trace.trace_id)
        assert stored is not None
        # Only 1 logical trace; 0 inflated independent RequestEvents
        self.assertEqual(len(eco.get_traces()), 1)
        self.assertEqual(len(eco.get_events()), 0)
        self.assertEqual(stored.total_attempts, 3)
        self.assertEqual(stored.failed_attempts, 2)
        self.assertEqual(stored.successful_attempts, 1)
        self.assertEqual(stored.final_provider, "gemini")
        self.assertEqual(stored.final_model, "gemini-2.0-flash")
        self.assertEqual(stored.outcome, TelemetryStatus.SUCCESS.value)
        self.assertTrue(stored.all_attempts[1].is_fallback)
        self.assertTrue(stored.all_attempts[2].is_fallback)
        self.assertEqual([p["latency_ms"] for p in stored.provider_latencies], [42.0, 3000.0, 210.0])
        self.assertTrue(stored.usage_summary["usage_available"])
        self.assertEqual(stored.usage_summary["reported_total_tokens"], 40)

    def test_8_and_9_accurate_vs_missing_usage(self) -> None:
        eco = EcoTrace()
        with eco.start_trace(name="usage_accuracy") as trace:
            with trace.start_span(name="calls") as span:
                # OpenRouter reported usage
                span.record_attempt(
                    provider="openrouter",
                    model="anthropic/claude-3.5-sonnet",
                    raw_response={
                        "choices": [{"message": {"content": "hi"}}],
                        "usage": {"prompt_tokens": 11, "completion_tokens": 7, "total_tokens": 18},
                    },
                )
                # Missing usage must NOT invent tokens or claim usage_available=True
                span.record_attempt(
                    provider="groq",
                    model="llama-3.1-8b",
                    raw_response={"choices": [{"message": {"content": "no usage field"}}]},
                )
                # Explicit zero usage from provider IS reported
                span.record_attempt(
                    provider="openai",
                    model="gpt-4o-mini",
                    raw_response={
                        "choices": [{"message": {"content": ""}}],
                        "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
                    },
                )

        stored = eco.get_trace(trace.trace.trace_id)
        assert stored is not None
        a1, a2, a3 = stored.all_attempts
        self.assertTrue(a1.usage_available)
        self.assertEqual(a1.reported_total_tokens, 18)

        self.assertFalse(a2.usage_available)
        self.assertEqual(a2.usage_source, UsageSource.UNAVAILABLE.value)
        self.assertIsNone(a2.reported_input_tokens)
        self.assertIsNone(a2.reported_output_tokens)
        self.assertIsNone(a2.reported_total_tokens)

        self.assertTrue(a3.usage_available)
        self.assertEqual(a3.reported_total_tokens, 0)

    def test_10_sqlite_persistence_and_safe_migration(self) -> None:
        with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tmp:
            db_path = tmp.name

        try:
            # Create a legacy pre-M0 database with only old request_events columns
            conn = sqlite3.connect(db_path)
            conn.execute(
                """
                CREATE TABLE request_events (
                    request_id TEXT PRIMARY KEY,
                    session_id TEXT,
                    timestamp TEXT NOT NULL,
                    provider TEXT NOT NULL,
                    model TEXT NOT NULL,
                    prompt TEXT NOT NULL,
                    response TEXT,
                    input_tokens INTEGER DEFAULT 0,
                    output_tokens INTEGER DEFAULT 0,
                    total_tokens INTEGER DEFAULT 0,
                    latency_ms REAL DEFAULT 0.0,
                    request_hash TEXT,
                    metadata TEXT DEFAULT '{}'
                );
                """
            )
            conn.execute(
                """
                INSERT INTO request_events
                (request_id, session_id, timestamp, provider, model, prompt, response, input_tokens, output_tokens, total_tokens, latency_ms)
                VALUES ('legacy-1', 'old-sess', '2026-01-01T00:00:00+00:00', 'openai', 'gpt-4o', '"hello"', 'world', 5, 6, 11, 100.0)
                """
            )
            conn.commit()
            conn.close()

            # Initialize EcoTrace against the legacy DB (triggers migrations 1 & 2)
            eco1 = EcoTrace(
                config=EcoTraceConfig(storage="sqlite", storage_path=db_path, project="persist-proj")
            )
            self.assertEqual(eco1.storage.get_schema_version(), 2)  # type: ignore[attr-defined]
            legacy = eco1.storage.get_event("legacy-1")
            self.assertIsNotNone(legacy)
            assert legacy is not None
            self.assertEqual(legacy.prompt, "hello")

            with eco1.start_trace(name="persisted_trace", metadata={"env": "prod"}) as t:
                with t.start_span(name="llm_step") as span:
                    span.record_attempt(
                        provider="groq",
                        model="llama-3.3-70b",
                        status="error",
                        latency_ms=55.0,
                        error="rate limit",
                    )
                    span.record_attempt(
                        provider="openrouter",
                        model="openai/gpt-4o-mini",
                        status="success",
                        latency_ms=120.0,
                        input_tokens=30,
                        output_tokens=20,
                    )
            trace_id = t.trace.trace_id
            eco1.storage.close()  # type: ignore[attr-defined]

            # Re-open SQLiteStorage simulating process restart
            eco2 = EcoTrace(
                config=EcoTraceConfig(storage="sqlite", storage_path=db_path, project="persist-proj")
            )
            reloaded = eco2.get_trace(trace_id)
            self.assertIsNotNone(reloaded)
            assert reloaded is not None
            self.assertEqual(reloaded.name, "persisted_trace")
            self.assertEqual(reloaded.project, "persist-proj")
            self.assertEqual(reloaded.total_attempts, 2)
            self.assertEqual(reloaded.failed_attempts, 1)
            self.assertEqual(reloaded.successful_attempts, 1)
            self.assertEqual(reloaded.final_provider, "openrouter")
            self.assertEqual(reloaded.usage_summary["reported_total_tokens"], 50)
            eco2.storage.close()  # type: ignore[attr-defined]
        finally:
            for suffix in ("", "-wal", "-shm"):
                p = db_path + suffix
                if os.path.exists(p):
                    try:
                        os.remove(p)
                    except OSError:
                        pass

    def test_11_async_execution_and_context_propagation(self) -> None:
        eco = EcoTrace()

        async def run_async() -> tuple[str, str]:
            @track(client=eco, provider="openai", model="gpt-4o-mini")
            async def call_model(prompt: str) -> Dict[str, Any]:
                await asyncio.sleep(0.005)
                return {
                    "choices": [{"message": {"content": f"echo:{prompt}"}}],
                    "usage": {"prompt_tokens": 4, "completion_tokens": 6, "total_tokens": 10},
                }

            async with eco.start_trace(name="async_workflow") as trace:
                async with trace.start_span(name="async_llm") as span:
                    self.assertIs(get_current_trace(), trace)
                    self.assertIs(get_current_span(), span)
                    async with span.attempt(provider="openrouter", model="openrouter/auto") as att:
                        res = await call_model("hello async")
                        att.set_response(res)
            return trace.trace.trace_id, res["choices"][0]["message"]["content"]

        trace_id, text = asyncio.run(run_async())
        self.assertEqual(text, "echo:hello async")
        stored = eco.get_trace(trace_id)
        assert stored is not None
        self.assertEqual(stored.status, TelemetryStatus.SUCCESS.value)
        self.assertEqual(stored.total_attempts, 1)
        self.assertEqual(stored.all_attempts[0].reported_total_tokens, 10)
        # Correlated RequestEvent from @track
        self.assertEqual(len(stored.request_event_ids), 1)
        ev = eco.storage.get_event(stored.request_event_ids[0])
        assert ev is not None
        self.assertEqual(ev.trace_id, trace_id)

    def test_12_streaming_sync_and_async(self) -> None:
        eco = EcoTrace()

        def fake_sync_stream():
            yield {"choices": [{"delta": {"content": "Hello "}}]}
            yield {"choices": [{"delta": {"content": "world!"}}]}
            yield {
                "choices": [{"delta": {}}],
                "usage": {"prompt_tokens": 9, "completion_tokens": 3, "total_tokens": 12},
            }

        def invoke_sync():
            with eco.start_trace(name="sync_stream") as trace:
                with trace.start_span(name="stream_span") as span:
                    with span.attempt(provider="openai", model="gpt-4o-mini") as att:
                        return trace.trace.trace_id, att.wrap_stream(fake_sync_stream())

        trace_id, wrapped = invoke_sync()
        chunks = list(wrapped)
        self.assertEqual(len(chunks), 3)
        stored = eco.get_trace(trace_id)
        assert stored is not None
        att = stored.all_attempts[0]
        self.assertTrue(att.is_streaming)
        self.assertEqual(att.status, TelemetryStatus.SUCCESS.value)
        self.assertIsNotNone(att.ttft_ms)
        self.assertTrue(att.usage_available)
        self.assertEqual(att.reported_total_tokens, 12)
        # Metadata-only default: response text was not stored
        self.assertIsNone(att.response)

        async def fake_async_stream():
            yield {"choices": [{"delta": {"content": "Async "}}]}
            yield {
                "choices": [{"delta": {"content": "chunk"}}],
                "usage": {"prompt_tokens": 5, "completion_tokens": 4, "total_tokens": 9},
            }

        async def invoke_async():
            with eco.start_trace(name="async_stream", capture_content=True) as t2:
                with t2.start_span(name="stream_span") as s2:
                    with s2.attempt(provider="groq", model="llama-3.3-70b") as a2:
                        stream = a2.wrap_async_stream(fake_async_stream())
                        collected = []
                        async for ch in stream:
                            collected.append(ch)
                        return t2.trace.trace_id, collected

        t2_id, async_chunks = asyncio.run(invoke_async())
        self.assertEqual(len(async_chunks), 2)
        stored2 = eco.get_trace(t2_id)
        assert stored2 is not None
        self.assertEqual(stored2.all_attempts[0].response, "Async chunk")
        self.assertEqual(stored2.all_attempts[0].reported_total_tokens, 9)

    def test_13_cancellation_sync_stream_and_asyncio(self) -> None:
        eco = EcoTrace()

        def long_stream():
            yield {"choices": [{"delta": {"content": "part1"}}]}
            yield {"choices": [{"delta": {"content": "part2"}}]}
            yield {"choices": [{"delta": {"content": "part3"}}]}

        with eco.start_trace(name="stream_cancel") as t1:
            with t1.start_span(name="span") as s1:
                with s1.attempt(provider="openai", model="gpt-4o") as a1:
                    wrapped = a1.wrap_stream(long_stream())
                    first = next(wrapped)
                    self.assertEqual(first["choices"][0]["delta"]["content"], "part1")
                    wrapped.close()

        stored1 = eco.get_trace(t1.trace.trace_id)
        assert stored1 is not None
        self.assertEqual(stored1.all_attempts[0].status, TelemetryStatus.CANCELLED.value)

        async def cancelled_task() -> str:
            async with eco.start_trace(name="async_cancel") as t2:
                async with t2.start_span(name="span") as s2:
                    async with s2.attempt(provider="gemini", model="gemini-2.0-flash"):
                        raise asyncio.CancelledError()

        with self.assertRaises(asyncio.CancelledError):
            asyncio.run(cancelled_task())

        traces = eco.get_traces(status=TelemetryStatus.CANCELLED.value)
        self.assertEqual(len(traces), 2)

    def test_14_privacy_metadata_only_default_and_opt_in(self) -> None:
        eco = EcoTrace()  # capture_content defaults to False
        with eco.start_trace(name="private_chat") as trace:
            with trace.start_span(name="llm") as span:
                span.record_attempt(
                    provider="openai",
                    model="gpt-4o-mini",
                    prompt="My SSN is 123-45-6789",
                    raw_response={
                        "choices": [{"message": {"content": "Secret answer"}}],
                        "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
                    },
                )

        stored = eco.get_trace(trace.trace.trace_id)
        assert stored is not None
        att = stored.all_attempts[0]
        self.assertFalse(att.content_captured)
        self.assertIsNone(att.prompt)
        self.assertIsNone(att.response)
        self.assertIsNotNone(att.request_hash)
        self.assertNotIn("choices", att.metadata.get("provider_metadata", {}))
        self.assertEqual(att.reported_total_tokens, 15)

        # Explicit opt-in captures content
        eco_opt_in = EcoTrace(config=EcoTraceConfig(capture_content=True))
        with eco_opt_in.start_trace(name="captured_chat") as t2:
            with t2.start_span(name="llm") as s2:
                s2.record_attempt(
                    provider="openai",
                    model="gpt-4o-mini",
                    prompt="Public prompt",
                    raw_response={"choices": [{"message": {"content": "Public answer"}}]},
                )
        stored2 = eco_opt_in.get_trace(t2.trace.trace_id)
        assert stored2 is not None
        self.assertTrue(stored2.all_attempts[0].content_captured)
        self.assertEqual(stored2.all_attempts[0].prompt, [{"role": "user", "content": "Public prompt"}] if False else "Public prompt")
        self.assertEqual(stored2.all_attempts[0].response, "Public answer")

    def test_15_sensitive_data_redaction_preserves_token_counts(self) -> None:
        cfg = RedactionConfig()
        cfg.add_sensitive_key("custom_secret")
        cfg.add_pattern(r"SECRET-[0-9]+")

        payload = {
            "api_key": "sk-or-v1-abcdefghijklmnopqrstuvwxyz123456",
            "authorization": "Bearer abc.def.ghi",
            "custom_secret": "do-not-leak",
            "url": "https://user:pass123@example.com/v1",
            "note": "Contains SECRET-9999 inside text",
            "usage": {
                "prompt_tokens": 120,
                "completion_tokens": 45,
                "total_tokens": 165,
            },
        }
        redacted = redact_secrets(payload, config=cfg)
        self.assertEqual(redacted["api_key"], "[REDACTED]")
        self.assertEqual(redacted["authorization"], "[REDACTED]")
        self.assertEqual(redacted["custom_secret"], "[REDACTED]")
        self.assertEqual(redacted["url"], "https://[REDACTED]@example.com/v1")
        self.assertEqual(redacted["note"], "Contains [REDACTED] inside text")
        # Numeric token counts must NOT be clobbered!
        self.assertEqual(redacted["usage"]["prompt_tokens"], 120)
        self.assertEqual(redacted["usage"]["completion_tokens"], 45)
        self.assertEqual(redacted["usage"]["total_tokens"], 165)

    def test_16_fail_open_behavior(self) -> None:
        eco = EcoTrace(storage=_FailingStorage())

        def bad_hook(_name: str, _data: Dict[str, Any]) -> None:
            raise RuntimeError("hook exploded")

        eco.tracker.events.on("before_track", bad_hook)
        eco.tracker.events.on("trace_started", bad_hook)

        # Must not crash host app on trace/span/attempt storage or hook failure
        with eco.start_trace(name="resilient") as trace:
            with trace.start_span(name="llm") as span:
                span.record_attempt(provider="groq", model="llama-3.3-70b", status="success")

        self.assertGreater(eco.telemetry_error_count, 0)
        # Ensure secrets in storage exception were redacted in diagnostics
        for err in eco.telemetry_errors:
            self.assertNotIn("gsk_secretkey", err["message"])

        # Host exception from @track must propagate unchanged while telemetry fails open
        @track(client=eco, provider="openai", model="gpt-4o-mini")
        def host_fn(prompt: str) -> str:
            if prompt == "boom":
                raise KeyError("host-key-error")
            return "host-ok"

        self.assertEqual(host_fn("ok"), "host-ok")
        with self.assertRaises(KeyError):
            host_fn("boom")

    def test_17_legacy_eco_track_backward_compatibility(self) -> None:
        eco = EcoTrace(capture_content=True)
        res = eco.track(
            provider="openrouter",
            model="openai/gpt-4o-mini",
            prompt="Legacy prompt",
            response={
                "choices": [{"message": {"content": "Legacy answer"}}],
                "usage": {"prompt_tokens": 7, "completion_tokens": 3, "total_tokens": 10},
            },
            latency_ms=85.0,
        )
        self.assertEqual(res.event.provider, "openrouter")
        self.assertEqual(res.event.prompt, [{"role": "user", "content": "Legacy prompt"}])
        self.assertEqual(res.event.response, "Legacy answer")
        self.assertEqual(res.event.input_tokens, 7)
        self.assertEqual(res.event.output_tokens, 3)
        self.assertEqual(res.event.total_tokens, 10)
        self.assertTrue(res.event.usage_available)


if __name__ == "__main__":
    unittest.main()
