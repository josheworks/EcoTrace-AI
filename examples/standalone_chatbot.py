"""Independent standalone chatbot demonstrating EcoTrace M0 trace telemetry.

Demonstrates:
- SQLite persistence
- Metadata-only privacy default
- Trace, Span, and ProviderAttempt lifecycle
- Multi-provider fallback and error handling
- Independent of any external project
"""

from __future__ import annotations

import os
import tempfile
from typing import Any, Dict, List

from ecotrace import EcoTrace, EcoTraceConfig


def call_provider_stub(provider: str, model: str, prompt: str) -> Dict[str, Any]:
    """Deterministic simulated provider call (fails on 'groq' to show fallback)."""
    if provider == "groq":
        raise TimeoutError("Groq request timed out after 3000ms")
    if provider == "openrouter":
        return {
            "id": "or-resp-1",
            "model": model,
            "choices": [{"message": {"content": f"[{provider}] Answer to: {prompt}"}}],
            "usage": {"prompt_tokens": 18, "completion_tokens": 24, "total_tokens": 42},
        }
    return {
        "candidates": [{"content": {"parts": [{"text": f"[{provider}] Answer to: {prompt}"}]}}],
        "usage_metadata": {
            "prompt_token_count": 18,
            "candidates_token_count": 20,
            "total_token_count": 38,
        },
    }


def ask_chatbot(eco: EcoTrace, user_prompt: str, providers: List[tuple[str, str]]) -> str:
    """Execute a chatbot turn with EcoTrace Trace -> Span -> ProviderAttempt tracking."""
    with eco.start_trace(
        name="standalone_chatbot_turn",
        metadata={"environment": "demo"},
    ) as trace:
        with trace.start_span(name="llm_generation", kind="llm") as span:
            last_error: Exception | None = None
            for provider, model in providers:
                try:
                    with span.attempt(provider=provider, model=model, prompt=user_prompt) as att:
                        raw = call_provider_stub(provider, model, user_prompt)
                        att.set_response(raw)
                        if isinstance(raw, dict) and "choices" in raw:
                            return str(raw["choices"][0]["message"]["content"])
                        return str(raw["candidates"][0]["content"]["parts"][0]["text"])
                except Exception as exc:
                    last_error = exc
                    continue
            raise RuntimeError(f"All providers failed: {last_error}")


def main() -> None:
    with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tmp:
        db_path = tmp.name

    try:
        eco = EcoTrace(
            config=EcoTraceConfig(
                project="standalone-chatbot",
                storage="sqlite",
                storage_path=db_path,
                capture_content=False,  # Metadata-only privacy default
            )
        )
        answer = ask_chatbot(
            eco,
            "How can I reduce LLM token waste?",
            [("groq", "llama-3.3-70b"), ("openrouter", "openai/gpt-4o-mini")],
        )
        print("Chatbot answer:", answer)
        traces = eco.get_traces(project="standalone-chatbot")
        print(f"Persisted traces: {len(traces)}")
        if traces:
            t = traces[0]
            print(
                f"Trace {t.trace_id}: status={t.status}, attempts={t.total_attempts}, "
                f"failed={t.failed_attempts}, final_provider={t.final_provider}, "
                f"usage={t.usage_summary}"
            )
        eco.storage.close()  # type: ignore[attr-defined]
    finally:
        for suffix in ("", "-wal", "-shm"):
            p = db_path + suffix
            if os.path.exists(p):
                os.remove(p)


if __name__ == "__main__":
    main()
