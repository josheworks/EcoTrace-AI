"""Transparent sync and async streaming wrappers for telemetry capture."""

from __future__ import annotations

import asyncio
import time
from typing import Any, AsyncIterator, Callable, Iterator, List, Optional

from ecotrace.capture.response import ResponseCapture
from ecotrace.providers.base import BaseProvider
from ecotrace.storage.models import ProviderAttempt, TelemetryStatus, UsageSource
from ecotrace.utils.sanitization import RedactionConfig, sanitize_content, sanitize_error_message


def classify_exception(exc: BaseException) -> str:
    """Classify an exception into a canonical TelemetryStatus value."""
    if isinstance(exc, (asyncio.CancelledError, KeyboardInterrupt)):
        return TelemetryStatus.CANCELLED.value
    exc_name = type(exc).__name__.lower()
    if "cancel" in exc_name:
        return TelemetryStatus.CANCELLED.value
    if isinstance(exc, TimeoutError) or "timeout" in exc_name or "timed out" in str(exc).lower():
        return TelemetryStatus.TIMEOUT.value
    return TelemetryStatus.ERROR.value


class _StreamTelemetryState:
    """Shared state for accumulating streaming metrics without corrupting chunks."""

    def __init__(
        self,
        attempt: ProviderAttempt,
        provider: BaseProvider,
        start_perf: float,
        capture_content: bool,
        sanitize_content_enabled: bool,
        redaction_config: Optional[RedactionConfig],
        on_finalize: Callable[[ProviderAttempt], None],
    ) -> None:
        self.attempt = attempt
        self.provider = provider
        self.start_perf = start_perf
        self.capture_content = capture_content
        self.sanitize_content_enabled = sanitize_content_enabled
        self.redaction_config = redaction_config
        self.on_finalize = on_finalize
        self.chunks_text: List[str] = []
        self.first_chunk_seen = False
        self.finalized = False
        self.exhausted = False
        self.attempt.is_streaming = True

    def on_chunk(self, chunk: Any) -> None:
        try:
            now_perf = time.perf_counter()
            if not self.first_chunk_seen:
                self.first_chunk_seen = True
                self.attempt.ttft_ms = round((now_perf - self.start_perf) * 1000.0, 3)

            text_delta, usage_cap = self.provider.extract_stream_chunk(chunk)
            if self.capture_content and text_delta:
                self.chunks_text.append(text_delta)

            if usage_cap is not None and usage_cap.usage_available:
                self._apply_usage(usage_cap)
        except Exception:
            # Fail-open: never corrupt or block chunk delivery
            pass

    def _apply_usage(self, usage_cap: ResponseCapture) -> None:
        self.attempt.usage_available = True
        self.attempt.usage_source = usage_cap.usage_source or UsageSource.PROVIDER_REPORTED.value
        self.attempt.reported_input_tokens = usage_cap.reported_input_tokens
        self.attempt.reported_output_tokens = usage_cap.reported_output_tokens
        self.attempt.reported_total_tokens = usage_cap.reported_total_tokens

    def finalize(self, status: str, exc: Optional[BaseException] = None) -> None:
        if self.finalized:
            return
        self.finalized = True
        try:
            from ecotrace.utils.timestamps import utc_now

            self.attempt.ended_at = utc_now()
            self.attempt.latency_ms = round(
                (time.perf_counter() - self.start_perf) * 1000.0, 3
            )
            self.attempt.status = status
            if exc is not None:
                self.attempt.error_type = type(exc).__name__
                self.attempt.error_message = sanitize_error_message(
                    exc, config=self.redaction_config
                )
            if self.capture_content and self.chunks_text:
                joined = "".join(self.chunks_text)
                self.attempt.response = (
                    sanitize_content(joined, config=self.redaction_config)
                    if self.sanitize_content_enabled
                    else joined
                )
                self.attempt.content_captured = True
            self.on_finalize(self.attempt)
        except Exception:
            pass


class StreamWrapper:
    """Transparent wrapper around a synchronous stream/generator."""

    def __init__(
        self,
        stream: Iterator[Any],
        attempt: ProviderAttempt,
        provider: BaseProvider,
        start_perf: float,
        capture_content: bool = False,
        sanitize_content_enabled: bool = True,
        redaction_config: Optional[RedactionConfig] = None,
        on_finalize: Optional[Callable[[ProviderAttempt], None]] = None,
    ) -> None:
        self._stream = stream
        self._iter = iter(stream)
        self._state = _StreamTelemetryState(
            attempt=attempt,
            provider=provider,
            start_perf=start_perf,
            capture_content=capture_content,
            sanitize_content_enabled=sanitize_content_enabled,
            redaction_config=redaction_config,
            on_finalize=on_finalize or (lambda _a: None),
        )

    def __iter__(self) -> "StreamWrapper":
        return self

    def __next__(self) -> Any:
        try:
            chunk = next(self._iter)
            self._state.on_chunk(chunk)
            return chunk
        except StopIteration:
            self._state.exhausted = True
            self._state.finalize(TelemetryStatus.SUCCESS.value)
            raise
        except BaseException as exc:
            self._state.finalize(classify_exception(exc), exc=exc)
            raise

    def close(self) -> None:
        """Close the underlying stream and mark cancelled if closed before completion."""
        try:
            close_fn = getattr(self._stream, "close", None)
            if callable(close_fn):
                close_fn()
        finally:
            if not self._state.finalized:
                status = (
                    TelemetryStatus.SUCCESS.value
                    if self._state.exhausted
                    else TelemetryStatus.CANCELLED.value
                )
                self._state.finalize(status)

    def __enter__(self) -> "StreamWrapper":
        enter_fn = getattr(self._stream, "__enter__", None)
        if callable(enter_fn):
            enter_fn()
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        try:
            exit_fn = getattr(self._stream, "__exit__", None)
            if callable(exit_fn):
                exit_fn(exc_type, exc_val, exc_tb)
        finally:
            if not self._state.finalized:
                if exc_val is not None:
                    self._state.finalize(classify_exception(exc_val), exc=exc_val)
                elif self._state.exhausted:
                    self._state.finalize(TelemetryStatus.SUCCESS.value)
                else:
                    self._state.finalize(TelemetryStatus.CANCELLED.value)


class AsyncStreamWrapper:
    """Transparent wrapper around an asynchronous stream/async generator."""

    def __init__(
        self,
        stream: AsyncIterator[Any],
        attempt: ProviderAttempt,
        provider: BaseProvider,
        start_perf: float,
        capture_content: bool = False,
        sanitize_content_enabled: bool = True,
        redaction_config: Optional[RedactionConfig] = None,
        on_finalize: Optional[Callable[[ProviderAttempt], None]] = None,
    ) -> None:
        self._stream = stream
        self._aiter = stream.__aiter__()
        self._state = _StreamTelemetryState(
            attempt=attempt,
            provider=provider,
            start_perf=start_perf,
            capture_content=capture_content,
            sanitize_content_enabled=sanitize_content_enabled,
            redaction_config=redaction_config,
            on_finalize=on_finalize or (lambda _a: None),
        )

    def __aiter__(self) -> "AsyncStreamWrapper":
        return self

    async def __anext__(self) -> Any:
        try:
            chunk = await self._aiter.__anext__()
            self._state.on_chunk(chunk)
            return chunk
        except StopAsyncIteration:
            self._state.exhausted = True
            self._state.finalize(TelemetryStatus.SUCCESS.value)
            raise
        except BaseException as exc:
            self._state.finalize(classify_exception(exc), exc=exc)
            raise

    async def aclose(self) -> None:
        """Close the underlying async stream and mark cancelled if incomplete."""
        try:
            aclose_fn = getattr(self._stream, "aclose", None)
            if callable(aclose_fn):
                await aclose_fn()
        finally:
            if not self._state.finalized:
                status = (
                    TelemetryStatus.SUCCESS.value
                    if self._state.exhausted
                    else TelemetryStatus.CANCELLED.value
                )
                self._state.finalize(status)

    async def __aenter__(self) -> "AsyncStreamWrapper":
        aenter_fn = getattr(self._stream, "__aenter__", None)
        if callable(aenter_fn):
            await aenter_fn()
        return self

    async def __aexit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        try:
            aexit_fn = getattr(self._stream, "__aexit__", None)
            if callable(aexit_fn):
                await aexit_fn(exc_type, exc_val, exc_tb)
        finally:
            if not self._state.finalized:
                if exc_val is not None:
                    self._state.finalize(classify_exception(exc_val), exc=exc_val)
                elif self._state.exhausted:
                    self._state.finalize(TelemetryStatus.SUCCESS.value)
                else:
                    self._state.finalize(TelemetryStatus.CANCELLED.value)
