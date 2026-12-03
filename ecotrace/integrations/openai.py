"""Optional lightweight instrumentation for OpenAI-compatible clients (including OpenRouter).

This module has zero external dependencies and works with any client exposing
``client.chat.completions.create(...)`` (such as ``openai.OpenAI``,
``openai.AsyncOpenAI``, or duck-typed/mocked OpenAI-compatible clients).
"""

from __future__ import annotations

import functools
import inspect
import time
from typing import Any, Dict, Optional

from ecotrace.capture.streaming import classify_exception
from ecotrace.client import EcoTrace
from ecotrace.exceptions import ConfigurationError
from ecotrace.storage.models import TelemetryStatus


def _infer_provider(client: Any, explicit_provider: Optional[str]) -> str:
    if explicit_provider and explicit_provider.strip():
        return explicit_provider.strip().lower()
    base_url = str(getattr(client, "base_url", "") or "").lower()
    if "openrouter" in base_url:
        return "openrouter"
    if "groq" in base_url:
        return "groq"
    return "openai"


def _record_safe(
    eco: EcoTrace,
    provider: str,
    kwargs: Dict[str, Any],
    response: Any,
    latency_ms: float,
    base_metadata: Optional[Dict[str, Any]],
    capture_content: Optional[bool],
    *,
    status: str = TelemetryStatus.SUCCESS.value,
    error: Optional[BaseException] = None,
    extra_metadata: Optional[Dict[str, Any]] = None,
) -> None:
    try:
        model = str(kwargs.get("model") or getattr(response, "model", None) or "unknown")
        prompt = kwargs.get("messages")
        if prompt is None:
            prompt = kwargs.get("prompt", "")
        merged_meta: Optional[Dict[str, Any]] = None
        if base_metadata or extra_metadata:
            merged_meta = {}
            if base_metadata:
                merged_meta.update(base_metadata)
            if extra_metadata:
                merged_meta.update(extra_metadata)

        eco.track(
            provider=provider,
            model=model,
            prompt=prompt,
            response=response,
            latency_ms=round(latency_ms, 3),
            metadata=merged_meta,
            capture_content=capture_content,
            status=status,
            error=error,
        )
    except Exception:
        # Fail-open: instrumentation must never break the application request.
        pass


def instrument(
    eco: EcoTrace,
    client: Any,
    *,
    provider: Optional[str] = None,
    capture_content: Optional[bool] = None,
    metadata: Optional[Dict[str, Any]] = None,
) -> Any:
    """Instrument an OpenAI-compatible client's ``chat.completions.create`` method.

    Automatically detects ``openrouter`` when ``client.base_url`` points to
    ``openrouter.ai``, and supports both sync and async clients without making
    ``openai`` a required dependency. Returns ``client`` for convenience.
    """
    chat = getattr(client, "chat", None)
    completions = getattr(chat, "completions", None)
    orig_create = getattr(completions, "create", None)
    if completions is None or not callable(orig_create):
        raise ConfigurationError(
            "Client does not expose a callable 'chat.completions.create' method."
        )

    if getattr(orig_create, "_ecotrace_instrumented", False):
        return client

    resolved_provider = _infer_provider(client, provider)
    base_meta = dict(metadata) if metadata else None

    if inspect.iscoroutinefunction(orig_create):

        @functools.wraps(orig_create)
        async def async_wrapped(*args: Any, **kwargs: Any) -> Any:
            start = time.perf_counter()
            try:
                resp = await orig_create(*args, **kwargs)
            except BaseException as exc:
                latency_ms = (time.perf_counter() - start) * 1000.0
                _record_safe(
                    eco,
                    resolved_provider,
                    kwargs,
                    None,
                    latency_ms,
                    base_meta,
                    capture_content,
                    status=classify_exception(exc),
                    error=exc,
                )
                raise

            latency_ms = (time.perf_counter() - start) * 1000.0
            is_stream = bool(kwargs.get("stream"))
            _record_safe(
                eco,
                resolved_provider,
                kwargs,
                None if is_stream else resp,
                latency_ms,
                base_meta,
                capture_content,
                extra_metadata={"streaming": True} if is_stream else None,
            )
            return resp

        wrapper = async_wrapped
    else:

        @functools.wraps(orig_create)
        def sync_wrapped(*args: Any, **kwargs: Any) -> Any:
            start = time.perf_counter()
            try:
                resp = orig_create(*args, **kwargs)
            except BaseException as exc:
                latency_ms = (time.perf_counter() - start) * 1000.0
                _record_safe(
                    eco,
                    resolved_provider,
                    kwargs,
                    None,
                    latency_ms,
                    base_meta,
                    capture_content,
                    status=classify_exception(exc),
                    error=exc,
                )
                raise

            latency_ms = (time.perf_counter() - start) * 1000.0
            is_stream = bool(kwargs.get("stream"))
            _record_safe(
                eco,
                resolved_provider,
                kwargs,
                None if is_stream else resp,
                latency_ms,
                base_meta,
                capture_content,
                extra_metadata={"streaming": True} if is_stream else None,
            )
            return resp

        wrapper = sync_wrapped

    setattr(wrapper, "_ecotrace_instrumented", True)
    setattr(wrapper, "_ecotrace_original", orig_create)
    completions.create = wrapper
    return client


def uninstrument(client: Any) -> Any:
    """Restore original ``chat.completions.create`` if instrumented by EcoTrace."""
    chat = getattr(client, "chat", None)
    completions = getattr(chat, "completions", None)
    current_create = getattr(completions, "create", None)
    orig = getattr(current_create, "_ecotrace_original", None)
    if completions is not None and orig is not None:
        completions.create = orig
    return client


__all__ = ["instrument", "uninstrument"]
