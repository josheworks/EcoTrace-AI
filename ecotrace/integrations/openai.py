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

from ecotrace.capture.response import ResponseCapture
from ecotrace.capture.streaming import classify_exception
from ecotrace.client import EcoTrace
from ecotrace.exceptions import ConfigurationError
from ecotrace.storage.models import TelemetryStatus, UsageSource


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


class _StreamState:
    """Collects usage/text from OpenAI-compatible stream chunks without altering delivery."""

    def __init__(
        self,
        eco: EcoTrace,
        provider: str,
        kwargs: Dict[str, Any],
        start_perf: float,
        base_meta: Optional[Dict[str, Any]],
        capture_content: Optional[bool],
    ) -> None:
        self._eco = eco
        self._provider = provider
        self._kwargs = kwargs
        self._start_perf = start_perf
        self._base_meta = base_meta
        self._capture_content = capture_content
        self._provider_impl = eco.get_provider(provider)
        self._text_parts: list[str] = []
        self._usage_cap: Optional[ResponseCapture] = None
        self._model: Optional[str] = None
        self._finish_reason: Optional[str] = None
        self._ttft_ms: Optional[float] = None
        self._finalized = False
        self._exhausted = False

    def on_chunk(self, chunk: Any) -> None:
        try:
            now = time.perf_counter()
            if self._ttft_ms is None:
                self._ttft_ms = round((now - self._start_perf) * 1000.0, 3)
            chunk_model = getattr(chunk, "model", None) or (
                chunk.get("model") if isinstance(chunk, dict) else None
            )
            if chunk_model:
                self._model = str(chunk_model)
            choices = getattr(chunk, "choices", None) or (
                chunk.get("choices") if isinstance(chunk, dict) else None
            )
            if isinstance(choices, list) and choices:
                c0 = choices[0]
                fr = getattr(c0, "finish_reason", None) or (
                    c0.get("finish_reason") if isinstance(c0, dict) else None
                )
                if fr:
                    self._finish_reason = str(fr)
            text_delta, usage_cap = self._provider_impl.extract_stream_chunk(chunk)
            if text_delta:
                self._text_parts.append(text_delta)
            if usage_cap is not None and usage_cap.usage_available:
                self._usage_cap = usage_cap
        except Exception:
            pass

    def finalize(
        self,
        *,
        status: str = TelemetryStatus.SUCCESS.value,
        error: Optional[BaseException] = None,
    ) -> None:
        if self._finalized:
            return
        self._finalized = True
        latency_ms = (time.perf_counter() - self._start_perf) * 1000.0
        extra: Dict[str, Any] = {"streaming": True}
        if self._ttft_ms is not None:
            extra["ttft_ms"] = self._ttft_ms
        if self._finish_reason:
            extra["finish_reason"] = self._finish_reason
        eff_kwargs = dict(self._kwargs)
        if self._model and not eff_kwargs.get("model"):
            eff_kwargs["model"] = self._model

        resp_cap: Optional[ResponseCapture] = None
        if error is None:
            text_joined = "".join(self._text_parts) if self._text_parts else None
            if self._usage_cap is not None:
                resp_cap = ResponseCapture(
                    response=text_joined,
                    model=self._model or self._usage_cap.model,
                    input_tokens=self._usage_cap.input_tokens,
                    output_tokens=self._usage_cap.output_tokens,
                    total_tokens=self._usage_cap.total_tokens,
                    reported_input_tokens=self._usage_cap.reported_input_tokens,
                    reported_output_tokens=self._usage_cap.reported_output_tokens,
                    reported_total_tokens=self._usage_cap.reported_total_tokens,
                    usage_available=True,
                    usage_source=self._usage_cap.usage_source or UsageSource.PROVIDER_REPORTED.value,
                    finish_reason=self._finish_reason,
                    latency_ms=round(latency_ms, 3),
                )
            elif text_joined is not None or self._finish_reason is not None:
                resp_cap = ResponseCapture(
                    response=text_joined,
                    model=self._model,
                    usage_available=False,
                    usage_source=UsageSource.UNAVAILABLE.value,
                    finish_reason=self._finish_reason,
                    latency_ms=round(latency_ms, 3),
                )

        _record_safe(
            self._eco,
            self._provider,
            eff_kwargs,
            resp_cap,
            latency_ms,
            self._base_meta,
            self._capture_content,
            status=status,
            error=error,
            extra_metadata=extra,
        )


class _SyncStreamRecorder:
    """Transparent proxy for synchronous OpenAI-compatible streams."""

    def __init__(self, stream: Any, state: _StreamState) -> None:
        self._stream = stream
        self._iter = iter(stream)
        self._state = state

    def __iter__(self) -> "_SyncStreamRecorder":
        return self

    def __next__(self) -> Any:
        try:
            chunk = next(self._iter)
            self._state.on_chunk(chunk)
            return chunk
        except StopIteration:
            self._state._exhausted = True
            self._state.finalize(status=TelemetryStatus.SUCCESS.value)
            raise
        except BaseException as exc:
            self._state.finalize(status=classify_exception(exc), error=exc)
            raise

    def close(self) -> None:
        try:
            close_fn = getattr(self._stream, "close", None)
            if callable(close_fn):
                close_fn()
        finally:
            self._state.finalize(
                status=TelemetryStatus.SUCCESS.value
                if self._state._exhausted
                else TelemetryStatus.CANCELLED.value
            )

    def __enter__(self) -> "_SyncStreamRecorder":
        enter_fn = getattr(self._stream, "__enter__", None)
        if callable(enter_fn):
            enter_fn()
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> Any:
        try:
            exit_fn = getattr(self._stream, "__exit__", None)
            if callable(exit_fn):
                return exit_fn(exc_type, exc_val, exc_tb)
            return False
        finally:
            if exc_val is not None:
                self._state.finalize(status=classify_exception(exc_val), error=exc_val)
            else:
                self._state.finalize(
                    status=TelemetryStatus.SUCCESS.value
                    if self._state._exhausted
                    else TelemetryStatus.CANCELLED.value
                )

    def __getattr__(self, name: str) -> Any:
        return getattr(self._stream, name)


class _AsyncStreamRecorder:
    """Transparent proxy for async OpenAI-compatible streams."""

    def __init__(self, stream: Any, state: _StreamState) -> None:
        self._stream = stream
        self._aiter = stream.__aiter__()
        self._state = state

    def __aiter__(self) -> "_AsyncStreamRecorder":
        return self

    async def __anext__(self) -> Any:
        try:
            chunk = await self._aiter.__anext__()
            self._state.on_chunk(chunk)
            return chunk
        except StopAsyncIteration:
            self._state._exhausted = True
            self._state.finalize(status=TelemetryStatus.SUCCESS.value)
            raise
        except BaseException as exc:
            self._state.finalize(status=classify_exception(exc), error=exc)
            raise

    async def aclose(self) -> None:
        try:
            aclose_fn = getattr(self._stream, "aclose", None)
            if callable(aclose_fn):
                await aclose_fn()
        finally:
            self._state.finalize(
                status=TelemetryStatus.SUCCESS.value
                if self._state._exhausted
                else TelemetryStatus.CANCELLED.value
            )

    async def __aenter__(self) -> "_AsyncStreamRecorder":
        aenter_fn = getattr(self._stream, "__aenter__", None)
        if callable(aenter_fn):
            await aenter_fn()
        return self

    async def __aexit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> Any:
        try:
            aexit_fn = getattr(self._stream, "__aexit__", None)
            if callable(aexit_fn):
                return await aexit_fn(exc_type, exc_val, exc_tb)
            return False
        finally:
            if exc_val is not None:
                self._state.finalize(status=classify_exception(exc_val), error=exc_val)
            else:
                self._state.finalize(
                    status=TelemetryStatus.SUCCESS.value
                    if self._state._exhausted
                    else TelemetryStatus.CANCELLED.value
                )

    def __getattr__(self, name: str) -> Any:
        return getattr(self._stream, name)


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

            is_stream = bool(kwargs.get("stream"))
            if is_stream and hasattr(resp, "__aiter__"):
                return _AsyncStreamRecorder(
                    resp,
                    _StreamState(
                        eco,
                        resolved_provider,
                        kwargs,
                        start,
                        base_meta,
                        capture_content,
                    ),
                )
            if is_stream and hasattr(resp, "__iter__"):
                return _SyncStreamRecorder(
                    resp,
                    _StreamState(
                        eco,
                        resolved_provider,
                        kwargs,
                        start,
                        base_meta,
                        capture_content,
                    ),
                )
            latency_ms = (time.perf_counter() - start) * 1000.0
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

            is_stream = bool(kwargs.get("stream"))
            if is_stream and hasattr(resp, "__iter__"):
                return _SyncStreamRecorder(
                    resp,
                    _StreamState(
                        eco,
                        resolved_provider,
                        kwargs,
                        start,
                        base_meta,
                        capture_content,
                    ),
                )
            latency_ms = (time.perf_counter() - start) * 1000.0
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
