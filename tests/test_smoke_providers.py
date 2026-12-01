"""Optional real-provider smoke tests for OpenRouter, Groq, and Gemini.

These tests make real HTTP calls using minimal prompts and are SKIPPED by default.
To enable, set ECOTRACE_RUN_REAL_TESTS=1 and provide the corresponding API keys:
    - OPENROUTER_API_KEY
    - GROQ_API_KEY
    - GEMINI_API_KEY

API keys are read strictly from environment variables and are never printed.
"""

from __future__ import annotations

import json
import os
import unittest
import urllib.error
import urllib.request

from ecotrace import EcoTrace, TelemetryStatus

_RUN_REAL = os.environ.get("ECOTRACE_RUN_REAL_TESTS", "0") == "1"


def _post_json(url: str, payload: dict, headers: dict, timeout: float = 20.0) -> dict:
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


@unittest.skipUnless(_RUN_REAL, "Real provider smoke tests disabled (set ECOTRACE_RUN_REAL_TESTS=1)")
class TestRealProviderSmoke(unittest.TestCase):
    """Explicitly enabled minimal smoke tests against live provider endpoints."""

    @unittest.skipUnless(os.environ.get("OPENROUTER_API_KEY"), "OPENROUTER_API_KEY not set")
    def test_openrouter_smoke(self) -> None:
        api_key = os.environ["OPENROUTER_API_KEY"]
        model = os.environ.get("OPENROUTER_SMOKE_MODEL", "openai/gpt-4o-mini")
        eco = EcoTrace()
        with eco.start_trace(name="smoke_openrouter") as trace:
            with trace.start_span(name="completion", kind="llm") as span:
                with span.attempt(provider="openrouter", model=model) as att:
                    raw = _post_json(
                        "https://openrouter.ai/api/v1/chat/completions",
                        {
                            "model": model,
                            "messages": [{"role": "user", "content": "Reply with one word: ok"}],
                            "max_tokens": 8,
                        },
                        headers={
                            "Authorization": f"Bearer {api_key}",
                            "Content-Type": "application/json",
                        },
                    )
                    att.set_response(raw)

        stored = eco.get_trace(trace.trace.trace_id)
        assert stored is not None
        self.assertEqual(stored.status, TelemetryStatus.SUCCESS.value)
        self.assertEqual(stored.final_provider, "openrouter")

    @unittest.skipUnless(os.environ.get("GROQ_API_KEY"), "GROQ_API_KEY not set")
    def test_groq_smoke(self) -> None:
        api_key = os.environ["GROQ_API_KEY"]
        model = os.environ.get("GROQ_SMOKE_MODEL", "llama-3.1-8b-instant")
        eco = EcoTrace()
        with eco.start_trace(name="smoke_groq") as trace:
            with trace.start_span(name="completion", kind="llm") as span:
                with span.attempt(provider="groq", model=model) as att:
                    raw = _post_json(
                        "https://api.groq.com/openai/v1/chat/completions",
                        {
                            "model": model,
                            "messages": [{"role": "user", "content": "Reply with one word: ok"}],
                            "max_tokens": 8,
                        },
                        headers={
                            "Authorization": f"Bearer {api_key}",
                            "Content-Type": "application/json",
                        },
                    )
                    att.set_response(raw)

        stored = eco.get_trace(trace.trace.trace_id)
        assert stored is not None
        self.assertEqual(stored.status, TelemetryStatus.SUCCESS.value)
        self.assertEqual(stored.final_provider, "groq")

    @unittest.skipUnless(os.environ.get("GEMINI_API_KEY"), "GEMINI_API_KEY not set")
    def test_gemini_smoke(self) -> None:
        api_key = os.environ["GEMINI_API_KEY"]
        model = os.environ.get("GEMINI_SMOKE_MODEL", "gemini-2.0-flash")
        eco = EcoTrace()
        with eco.start_trace(name="smoke_gemini") as trace:
            with trace.start_span(name="completion", kind="llm") as span:
                with span.attempt(provider="gemini", model=model) as att:
                    raw = _post_json(
                        f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={api_key}",
                        {
                            "contents": [{"parts": [{"text": "Reply with one word: ok"}]}],
                            "generationConfig": {"maxOutputTokens": 8},
                        },
                        headers={"Content-Type": "application/json"},
                    )
                    att.set_response(raw)

        stored = eco.get_trace(trace.trace.trace_id)
        assert stored is not None
        self.assertEqual(stored.status, TelemetryStatus.SUCCESS.value)
        self.assertEqual(stored.final_provider, "gemini")


if __name__ == "__main__":
    unittest.main()
