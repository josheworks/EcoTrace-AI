"""Runnable OpenRouter quickstart example (works offline with a mock response, or live if OPENROUTER_API_KEY is set)."""

from __future__ import annotations

import json
import os
import tempfile
import time
import urllib.request
from typing import Any, Dict

from ecotrace import EcoTrace


def call_openrouter(prompt: str, model: str) -> Dict[str, Any]:
    """Call OpenRouter if OPENROUTER_API_KEY is set, otherwise return a realistic sample response."""
    api_key = os.environ.get("OPENROUTER_API_KEY")
    if not api_key:
        return {
            "id": "gen-sample-shopeasy-001",
            "provider": "OpenAI",
            "model": model,
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": "Your order is on its way."},
                    "finish_reason": "stop",
                }
            ],
            "usage": {
                "prompt_tokens": 14,
                "completion_tokens": 7,
                "total_tokens": 21,
            },
        }

    payload = {
        "model": model,
        "messages": [{"role": "user", "content": prompt}],
    }
    req = urllib.request.Request(
        "https://openrouter.ai/api/v1/chat/completions",
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read().decode("utf-8"))


def main() -> None:
    with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tmp:
        db_path = tmp.name

    try:
        eco = EcoTrace(
            project="shopeasy",
            storage="sqlite",
            storage_path=db_path,
            capture_content=True,
        )

        prompt = "Where is my order?"
        model = "openai/gpt-4o-mini"

        start = time.perf_counter()
        raw_response = call_openrouter(prompt, model)
        latency_ms = round((time.perf_counter() - start) * 1000.0, 2) or 420.0

        result = eco.track(
            provider="openrouter",
            model=model,
            prompt=prompt,
            response=raw_response,
            latency_ms=latency_ms,
            metadata={"feature": "order_status"},
        )

        print("Tracked request:", result.event.request_id)
        print("Provider:", result.event.provider)
        print("Model:", result.event.model)
        print("Response:", result.event.response)
        print(
            f"Tokens: in={result.event.input_tokens}, "
            f"out={result.event.output_tokens}, "
            f"total={result.event.total_tokens}, "
            f"usage_available={result.event.usage_available}"
        )
        eco.close()

        # Verify persistence across client restart
        with EcoTrace(project="shopeasy", storage="sqlite", storage_path=db_path) as eco2:
            persisted = eco2.get_events(project="shopeasy")
            print("Persisted events for shopeasy:", len(persisted))
    finally:
        for suffix in ("", "-wal", "-shm"):
            path = db_path + suffix
            if os.path.exists(path):
                os.remove(path)


if __name__ == "__main__":
    main()
