"""Trace, Span, and ProviderAttempt lifecycle managers."""

from __future__ import annotations

import inspect
import time
from contextvars import Token
from typing import TYPE_CHECKING, Any, AsyncIterator, Callable, Dict, Iterator, List, Optional, Union

from ecotrace.capture.response import ResponseCapture
from ecotrace.capture.streaming import AsyncStreamWrapper, StreamWrapper, classify_exception
from ecotrace.events.schema import extract_prompt_metadata
from ecotrace.impact.cost import CostCalculator
from ecotrace.storage.models import (
    ProviderAttempt,
    Span,
    TelemetryStatus,
    Trace,
    UsageSource,
)
from ecotrace.tracking.context import (
    reset_current_span,
    reset_current_trace,
    set_current_span,
    set_current_trace,
)
from ecotrace.utils.hashing import hash_request
from ecotrace.utils.sanitization import (
    RedactionConfig,
    redact_secrets,
    sanitize_content,
    sanitize_error_message,
)
from ecotrace.utils.timestamps import utc_now

if TYPE_CHECKING:
    from ecotrace.client import EcoTrace


class ActiveAttempt:
    """Managed lifecycle wrapper for a single ProviderAttempt."""

    def __init__(
        self,
        client: "EcoTrace",
        span: "ActiveSpan",
        attempt: ProviderAttempt,
        capture_content: bool,
        sanitize_content_enabled: bool = True,
        cost_calculator: Optional[CostCalculator] = None,
    ) -> None:
        self._client = client
        self._span = span
        self.attempt = attempt
        self._capture_content = capture_content
        self._sanitize_content_enabled = sanitize_content_enabled
        self._cost_calculator = cost_calculator
        self._start_perf = time.perf_counter()
        self._streaming_deferred = False
        self._finalized = False

    @property
    def redaction_config(self) -> Optional[RedactionConfig]:
        return self._client.config.redaction

    def set_prompt(self, prompt: Union[str, List[Dict[str, Any]]]) -> None:
        """Record privacy-preserving request hashes and optionally sanitized prompt."""
        try:
            self.attempt.request_hash = hash_request(
                prompt=prompt,
                model=self.attempt.model,
                provider=self.attempt.provider,
                normalize=True,
            )
            self.attempt.metadata["exact_request_hash"] = hash_request(
                prompt=prompt,
                model=self.attempt.model,
                provider=self.attempt.provider,
                normalize=False,
            )
            self.attempt.metadata.setdefault(
                "prompt_metadata", extract_prompt_metadata(prompt)
            )
            if self._capture_content:
                self.attempt.prompt = (
                    sanitize_content(prompt, config=self.redaction_config)
                    if self._sanitize_content_enabled
                    else prompt
                )
                self.attempt.content_captured = True
        except Exception as exc:
            self._client._record_telemetry_error("attempt.set_prompt", exc)

    def set_usage(
        self,
        input_tokens: Optional[int] = None,
        output_tokens: Optional[int] = None,
        total_tokens: Optional[int] = None,
        *,
        source: str = UsageSource.PROVIDER_REPORTED.value,
        estimated: bool = False,
    ) -> None:
        """Explicitly attach token usage while keeping reported vs. estimated separate."""
        try:
            if estimated:
                self.attempt.estimated_input_tokens = input_tokens
                self.attempt.estimated_output_tokens = output_tokens
                if total_tokens is not None:
                    self.attempt.estimated_total_tokens = total_tokens
                elif input_tokens is not None or output_tokens is not None:
                    self.attempt.estimated_total_tokens = (input_tokens or 0) + (
                        output_tokens or 0
                    )
                return

            has_any = any(v is not None for v in (input_tokens, output_tokens, total_tokens))
            if not has_any:
                self.attempt.usage_available = False
                self.attempt.usage_source = UsageSource.UNAVAILABLE.value
                self.attempt.reported_input_tokens = None
                self.attempt.reported_output_tokens = None
                self.attempt.reported_total_tokens = None
                return

            self.attempt.reported_input_tokens = input_tokens
            self.attempt.reported_output_tokens = output_tokens
            if total_tokens is not None:
                self.attempt.reported_total_tokens = total_tokens
            else:
                self.attempt.reported_total_tokens = (input_tokens or 0) + (output_tokens or 0)
            self.attempt.usage_available = True
            self.attempt.usage_source = source
            self._compute_cost()
        except Exception as exc:
            self._client._record_telemetry_error("attempt.set_usage", exc)

    def _compute_cost(self) -> None:
        if (
            self._cost_calculator is None
            or not self.attempt.usage_available
            or self.attempt.reported_input_tokens is None
            or self.attempt.reported_output_tokens is None
        ):
            return
        pricing = self._cost_calculator._pricing.get(self.attempt.model)
        if not pricing:
            return
        in_cost = (self.attempt.reported_input_tokens / 1000.0) * pricing.get("input", 0.0)
        out_cost = (self.attempt.reported_output_tokens / 1000.0) * pricing.get("output", 0.0)
        self.attempt.estimated_cost_usd = round(in_cost + out_cost, 6)

    def set_response(self, raw_response: Any, model: Optional[str] = None) -> None:
        """Normalize a raw provider response and attach usage/cost without altering it."""
        try:
            provider_impl = self._client.get_provider(self.attempt.provider)
            if isinstance(raw_response, ResponseCapture):
                cap = raw_response
            else:
                cap = provider_impl.normalize_response(raw_response)

            if model:
                self.attempt.model = model
            else:
                identified = provider_impl.identify_model(
                    raw_response=raw_response,
                    request_model=self.attempt.model,
                )
                if identified and (
                    not self.attempt.model or self.attempt.model == "unknown"
                ):
                    self.attempt.model = identified
                elif cap.model and (not self.attempt.model or self.attempt.model == "unknown"):
                    self.attempt.model = cap.model

            if self._capture_content and cap.response is not None:
                self.attempt.response = (
                    sanitize_content(cap.response, config=self.redaction_config)
                    if self._sanitize_content_enabled
                    else cap.response
                )
                self.attempt.content_captured = True

            if cap.usage_available:
                self.set_usage(
                    input_tokens=cap.reported_input_tokens,
                    output_tokens=cap.reported_output_tokens,
                    total_tokens=cap.reported_total_tokens,
                    source=cap.usage_source or UsageSource.PROVIDER_REPORTED.value,
                )
            else:
                self.set_usage(None, None, None)

            if cap.finish_reason:
                self.attempt.metadata["finish_reason"] = cap.finish_reason
            usage_details = provider_impl.extract_usage_metadata(raw_response)
            if usage_details:
                self.attempt.metadata["usage_details"] = redact_secrets(
                    usage_details, config=self.redaction_config
                )
            if cap.provider_metadata:
                clean_meta = redact_secrets(cap.provider_metadata, config=self.redaction_config)
                if not self._capture_content and isinstance(clean_meta, dict):
                    for secret_content_key in ("choices", "candidates", "response", "text"):
                        clean_meta.pop(secret_content_key, None)
                self.attempt.metadata["provider_metadata"] = clean_meta
        except Exception as exc:
            self._client._record_telemetry_error("attempt.set_response", exc)

    def set_error(self, error: BaseException | str, status: Optional[str] = None) -> None:
        """Record an error, timeout, or cancellation cleanly with redacted message."""
        try:
            if isinstance(error, BaseException):
                provider_impl = self._client.get_provider(self.attempt.provider)
                err_info = provider_impl.classify_error(
                    error, redaction_config=self.redaction_config
                )
                self.attempt.status = status or classify_exception(error)
                self.attempt.error_type = type(error).__name__
                self.attempt.error_message = err_info.sanitized_message
                self.attempt.metadata["error_classification"] = err_info.to_dict()
            else:
                self.attempt.status = status or TelemetryStatus.ERROR.value
                self.attempt.error_type = "Error"
                self.attempt.error_message = sanitize_error_message(
                    error, config=self.redaction_config
                )
        except Exception as exc:
            self._client._record_telemetry_error("attempt.set_error", exc)

    def mark_timeout(self, reason: str = "Request timed out") -> None:
        self.set_error(reason, status=TelemetryStatus.TIMEOUT.value)
        self.attempt.error_type = "TimeoutError"

    def mark_cancelled(self, reason: str = "Request cancelled") -> None:
        self.set_error(reason, status=TelemetryStatus.CANCELLED.value)
        self.attempt.error_type = "CancelledError"

    def wrap_stream(self, stream: Iterator[Any]) -> StreamWrapper:
        """Wrap a synchronous stream so telemetry finalizes when stream completes/closes."""
        self._streaming_deferred = True
        provider_impl = self._client.get_provider(self.attempt.provider)
        return StreamWrapper(
            stream=stream,
            attempt=self.attempt,
            provider=provider_impl,
            start_perf=self._start_perf,
            capture_content=self._capture_content,
            sanitize_content_enabled=self._sanitize_content_enabled,
            redaction_config=self.redaction_config,
            on_finalize=self._on_stream_finalized,
        )

    def wrap_async_stream(self, stream: AsyncIterator[Any]) -> AsyncStreamWrapper:
        """Wrap an async stream so telemetry finalizes when stream completes/closes."""
        self._streaming_deferred = True
        provider_impl = self._client.get_provider(self.attempt.provider)
        return AsyncStreamWrapper(
            stream=stream,
            attempt=self.attempt,
            provider=provider_impl,
            start_perf=self._start_perf,
            capture_content=self._capture_content,
            sanitize_content_enabled=self._sanitize_content_enabled,
            redaction_config=self.redaction_config,
            on_finalize=self._on_stream_finalized,
        )

    def _on_stream_finalized(self, attempt: ProviderAttempt) -> None:
        self._finalized = True
        self._compute_cost()
        self._client._persist_attempt_fail_open(attempt, self._span.trace.trace)

    def _finalize(self, exc: Optional[BaseException] = None) -> None:
        if self._finalized:
            return
        if self._streaming_deferred and exc is None:
            return
        self._finalized = True
        try:
            self.attempt.ended_at = utc_now()
            if self.attempt.latency_ms is None:
                self.attempt.latency_ms = round(
                    (time.perf_counter() - self._start_perf) * 1000.0, 3
                )
            if exc is not None:
                self.set_error(exc)
            elif self.attempt.status == TelemetryStatus.RUNNING.value:
                self.attempt.status = TelemetryStatus.SUCCESS.value
            self._compute_cost()
            self._client._persist_attempt_fail_open(self.attempt, self._span.trace.trace)
        except Exception as telemetry_exc:
            self._client._record_telemetry_error("attempt.finalize", telemetry_exc)

    def __enter__(self) -> "ActiveAttempt":
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> bool:
        self._finalize(exc_val)
        return False  # Never swallow host exceptions

    async def __aenter__(self) -> "ActiveAttempt":
        return self

    async def __aexit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> bool:
        self._finalize(exc_val)
        return False


class ActiveSpan:
    """Managed lifecycle wrapper for a Span within a Trace."""

    def __init__(
        self,
        client: "EcoTrace",
        trace: "ActiveTrace",
        span: Span,
        capture_content: bool,
        cost_calculator: Optional[CostCalculator] = None,
    ) -> None:
        self._client = client
        self.trace = trace
        self.span = span
        self._capture_content = capture_content
        self._cost_calculator = cost_calculator
        self._start_perf = time.perf_counter()
        self._token: Optional[Token[Optional[ActiveSpan]]] = None
        self._finalized = False

    def start_span(
        self,
        name: str,
        kind: str = "custom",
        metadata: Optional[Dict[str, Any]] = None,
    ) -> "ActiveSpan":
        """Create a child span under this span."""
        return self.trace.start_span(
            name=name,
            kind=kind,
            metadata=metadata,
            parent_span_id=self.span.span_id,
        )

    def _next_attempt_flags(
        self, provider: str, attempt_number: Optional[int]
    ) -> tuple[int, bool, bool]:
        prior = self.span.attempts
        num = attempt_number if attempt_number is not None else len(prior) + 1
        is_retry = any(a.provider == provider for a in prior)
        is_fallback = bool(prior) and prior[-1].provider != provider and prior[-1].failed
        return num, is_retry, is_fallback

    def attempt(
        self,
        provider: str,
        model: str = "unknown",
        *,
        attempt_number: Optional[int] = None,
        prompt: Optional[Union[str, List[Dict[str, Any]]]] = None,
        is_retry: Optional[bool] = None,
        is_fallback: Optional[bool] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> ActiveAttempt:
        """Open a context-managed ProviderAttempt inside this span."""
        num, auto_retry, auto_fallback = self._next_attempt_flags(provider, attempt_number)
        clean_meta = redact_secrets(metadata or {}, config=self._client.config.redaction)
        attempt = ProviderAttempt(
            provider=provider,
            model=model,
            attempt_number=num,
            trace_id=self.trace.trace.trace_id,
            span_id=self.span.span_id,
            is_retry=auto_retry if is_retry is None else is_retry,
            is_fallback=auto_fallback if is_fallback is None else is_fallback,
            metadata=clean_meta,
        )
        self.span.attempts.append(attempt)
        self._client._persist_span_fail_open(self.span, self.trace.trace)
        active = ActiveAttempt(
            client=self._client,
            span=self,
            attempt=attempt,
            capture_content=self._capture_content,
            sanitize_content_enabled=self._client.config.sanitize_content,
            cost_calculator=self._cost_calculator,
        )
        if prompt is not None:
            active.set_prompt(prompt)
        return active

    def call(
        self,
        provider: str,
        model: str,
        fn: Callable[..., Any],
        *args: Any,
        prompt: Optional[Union[str, List[Dict[str, Any]]]] = None,
        stream: bool = False,
        metadata: Optional[Dict[str, Any]] = None,
        **kwargs: Any,
    ) -> Any:
        """Execute and instrument a synchronous provider callable cleanly."""
        with self.attempt(
            provider=provider, model=model, prompt=prompt, metadata=metadata
        ) as att:
            result = fn(*args, **kwargs)
            if stream or inspect.isgenerator(result):
                return att.wrap_stream(result)
            att.set_response(result)
            return result

    async def acall(
        self,
        provider: str,
        model: str,
        fn: Callable[..., Any],
        *args: Any,
        prompt: Optional[Union[str, List[Dict[str, Any]]]] = None,
        stream: bool = False,
        metadata: Optional[Dict[str, Any]] = None,
        **kwargs: Any,
    ) -> Any:
        """Execute and instrument an asynchronous provider callable cleanly."""
        async with self.attempt(
            provider=provider, model=model, prompt=prompt, metadata=metadata
        ) as att:
            res = fn(*args, **kwargs)
            if inspect.isawaitable(res):
                res = await res
            if stream or inspect.isasyncgen(res):
                return att.wrap_async_stream(res)
            att.set_response(res)
            return res

    def record_attempt(
        self,
        provider: str,
        model: str = "unknown",
        status: str = TelemetryStatus.SUCCESS.value,
        *,
        attempt_number: Optional[int] = None,
        latency_ms: Optional[float] = None,
        ttft_ms: Optional[float] = None,
        prompt: Optional[Union[str, List[Dict[str, Any]]]] = None,
        response: Optional[Any] = None,
        raw_response: Optional[Any] = None,
        input_tokens: Optional[int] = None,
        output_tokens: Optional[int] = None,
        total_tokens: Optional[int] = None,
        usage_available: Optional[bool] = None,
        error: Optional[Union[BaseException, str]] = None,
        error_type: Optional[str] = None,
        error_message: Optional[str] = None,
        is_retry: Optional[bool] = None,
        is_fallback: Optional[bool] = None,
        is_streaming: bool = False,
        capture_content: Optional[bool] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> ProviderAttempt:
        """Record a provider attempt synchronously inside this span."""
        num, auto_retry, auto_fallback = self._next_attempt_flags(provider, attempt_number)
        effective_capture = self._client._resolve_capture_content(
            capture_content if capture_content is not None else self._capture_content
        )
        clean_meta = redact_secrets(metadata or {}, config=self._client.config.redaction)
        now = utc_now()
        attempt = ProviderAttempt(
            provider=provider,
            model=model,
            attempt_number=num,
            trace_id=self.trace.trace.trace_id,
            span_id=self.span.span_id,
            started_at=now,
            ended_at=now,
            latency_ms=latency_ms,
            ttft_ms=ttft_ms,
            status=status,
            is_retry=auto_retry if is_retry is None else is_retry,
            is_fallback=auto_fallback if is_fallback is None else is_fallback,
            is_streaming=is_streaming,
            metadata=clean_meta,
        )
        self.span.attempts.append(attempt)

        active = ActiveAttempt(
            client=self._client,
            span=self,
            attempt=attempt,
            capture_content=effective_capture,
            sanitize_content_enabled=self._client.config.sanitize_content,
            cost_calculator=self._cost_calculator,
        )
        if prompt is not None:
            active.set_prompt(prompt)

        payload = raw_response if raw_response is not None else response
        if payload is not None:
            active.set_response(payload)

        if any(v is not None for v in (input_tokens, output_tokens, total_tokens)):
            active.set_usage(
                input_tokens=input_tokens,
                output_tokens=output_tokens,
                total_tokens=total_tokens,
            )
        elif usage_available is False:
            active.set_usage(None, None, None)

        if error is not None:
            active.set_error(error, status=status if status != TelemetryStatus.RUNNING.value else None)
        elif error_type or error_message:
            attempt.error_type = error_type
            attempt.error_message = (
                sanitize_error_message(error_message, config=self._client.config.redaction)
                if error_message
                else None
            )

        active._compute_cost()
        self._client._persist_attempt_fail_open(attempt, self.trace.trace)
        return attempt

    def set_attribute(self, key: str, value: Any) -> None:
        """Attach redacted metadata attribute to the span."""
        try:
            sanitized = redact_secrets({key: value}, config=self._client.config.redaction)
            self.span.metadata.update(sanitized)
        except Exception as exc:
            self._client._record_telemetry_error("span.set_attribute", exc)

    def set_error(self, error: BaseException | str) -> None:
        try:
            if isinstance(error, BaseException):
                self.span.status = classify_exception(error)
                self.span.error_type = type(error).__name__
                self.span.error_message = sanitize_error_message(
                    error, config=self._client.config.redaction
                )
            else:
                self.span.status = TelemetryStatus.ERROR.value
                self.span.error_type = "Error"
                self.span.error_message = sanitize_error_message(
                    error, config=self._client.config.redaction
                )
        except Exception as exc:
            self._client._record_telemetry_error("span.set_error", exc)

    def _enter(self) -> "ActiveSpan":
        self._token = set_current_span(self)
        self._client._persist_span_fail_open(self.span, self.trace.trace)
        return self

    def _exit(self, exc_val: Optional[BaseException]) -> None:
        try:
            if self._token is not None:
                reset_current_span(self._token)
                self._token = None
            if not self._finalized:
                self._finalized = True
                self.span.ended_at = utc_now()
                self.span.duration_ms = round(
                    (time.perf_counter() - self._start_perf) * 1000.0, 3
                )
                if exc_val is not None:
                    self.set_error(exc_val)
                elif self.span.status == TelemetryStatus.RUNNING.value:
                    if self.span.attempts:
                        if any(a.succeeded for a in self.span.attempts):
                            self.span.status = TelemetryStatus.SUCCESS.value
                        else:
                            last = self.span.attempts[-1]
                            self.span.status = (
                                last.status
                                if last.status != TelemetryStatus.RUNNING.value
                                else TelemetryStatus.SUCCESS.value
                            )
                            self.span.error_type = last.error_type
                            self.span.error_message = last.error_message
                    else:
                        self.span.status = TelemetryStatus.SUCCESS.value
                self._client._persist_span_fail_open(self.span, self.trace.trace)
        except Exception as exc:
            self._client._record_telemetry_error("span.exit", exc)

    def __enter__(self) -> "ActiveSpan":
        return self._enter()

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> bool:
        self._exit(exc_val)
        return False

    async def __aenter__(self) -> "ActiveSpan":
        return self._enter()

    async def __aexit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> bool:
        self._exit(exc_val)
        return False


class ActiveTrace:
    """Managed lifecycle wrapper for a top-level Trace."""

    def __init__(
        self,
        client: "EcoTrace",
        trace: Trace,
        capture_content: bool,
        cost_calculator: Optional[CostCalculator] = None,
    ) -> None:
        self._client = client
        self.trace = trace
        self._capture_content = capture_content
        self._cost_calculator = cost_calculator
        self._start_perf = time.perf_counter()
        self._token: Optional[Token[Optional[ActiveTrace]]] = None
        self._finalized = False

    def start_span(
        self,
        name: str,
        kind: str = "custom",
        metadata: Optional[Dict[str, Any]] = None,
        parent_span_id: Optional[str] = None,
    ) -> ActiveSpan:
        """Create and register a new Span inside this Trace."""
        clean_meta = redact_secrets(metadata or {}, config=self._client.config.redaction)
        span = Span(
            name=name,
            trace_id=self.trace.trace_id,
            parent_span_id=parent_span_id,
            kind=kind,
            metadata=clean_meta,
        )
        self.trace.spans.append(span)
        return ActiveSpan(
            client=self._client,
            trace=self,
            span=span,
            capture_content=self._capture_content,
            cost_calculator=self._cost_calculator,
        )

    def record_attempt(
        self,
        provider: str,
        model: str = "unknown",
        status: str = TelemetryStatus.SUCCESS.value,
        **kwargs: Any,
    ) -> ProviderAttempt:
        """Convenience helper to record an attempt when no explicit span is active."""
        if not self.trace.spans:
            default_span = Span(
                name="default",
                trace_id=self.trace.trace_id,
                kind="llm",
                status=TelemetryStatus.SUCCESS.value,
            )
            self.trace.spans.append(default_span)
        target_span = self.trace.spans[-1]
        active_span = ActiveSpan(
            client=self._client,
            trace=self,
            span=target_span,
            capture_content=self._capture_content,
            cost_calculator=self._cost_calculator,
        )
        return active_span.record_attempt(provider=provider, model=model, status=status, **kwargs)

    def set_attribute(self, key: str, value: Any) -> None:
        """Attach redacted metadata attribute to the trace."""
        try:
            sanitized = redact_secrets({key: value}, config=self._client.config.redaction)
            self.trace.metadata.update(sanitized)
        except Exception as exc:
            self._client._record_telemetry_error("trace.set_attribute", exc)

    def set_error(self, error: BaseException | str) -> None:
        try:
            if isinstance(error, BaseException):
                self.trace.status = classify_exception(error)
                self.trace.error_type = type(error).__name__
                self.trace.error_message = sanitize_error_message(
                    error, config=self._client.config.redaction
                )
            else:
                self.trace.status = TelemetryStatus.ERROR.value
                self.trace.error_type = "Error"
                self.trace.error_message = sanitize_error_message(
                    error, config=self._client.config.redaction
                )
        except Exception as exc:
            self._client._record_telemetry_error("trace.set_error", exc)

    def _enter(self) -> "ActiveTrace":
        self._token = set_current_trace(self)
        self._client._persist_trace_fail_open(self.trace)
        self._client._emit_fail_open("trace_started", {"trace_id": self.trace.trace_id})
        return self

    def _exit(self, exc_val: Optional[BaseException]) -> None:
        try:
            if self._token is not None:
                reset_current_trace(self._token)
                self._token = None
            if not self._finalized:
                self._finalized = True
                self.trace.ended_at = utc_now()
                self.trace.duration_ms = round(
                    (time.perf_counter() - self._start_perf) * 1000.0, 3
                )
                if exc_val is not None:
                    self.set_error(exc_val)
                elif self.trace.status == TelemetryStatus.RUNNING.value:
                    attempts = self.trace.all_attempts
                    if attempts:
                        if any(a.succeeded for a in attempts):
                            self.trace.status = TelemetryStatus.SUCCESS.value
                        else:
                            last = attempts[-1]
                            self.trace.status = (
                                last.status
                                if last.status != TelemetryStatus.RUNNING.value
                                else TelemetryStatus.SUCCESS.value
                            )
                            self.trace.error_type = last.error_type
                            self.trace.error_message = last.error_message
                    elif self.trace.spans:
                        failed_spans = [
                            s for s in self.trace.spans
                            if s.status in (
                                TelemetryStatus.ERROR.value,
                                TelemetryStatus.TIMEOUT.value,
                                TelemetryStatus.CANCELLED.value,
                            )
                        ]
                        if failed_spans and len(failed_spans) == len(self.trace.spans):
                            self.trace.status = failed_spans[-1].status
                            self.trace.error_type = failed_spans[-1].error_type
                            self.trace.error_message = failed_spans[-1].error_message
                        else:
                            self.trace.status = TelemetryStatus.SUCCESS.value
                    else:
                        self.trace.status = TelemetryStatus.SUCCESS.value

                self._client._persist_trace_fail_open(self.trace)
                self._client._emit_fail_open("trace_finished", {"trace_id": self.trace.trace_id})
        except Exception as exc:
            self._client._record_telemetry_error("trace.exit", exc)

    def __enter__(self) -> "ActiveTrace":
        return self._enter()

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> bool:
        self._exit(exc_val)
        return False

    async def __aenter__(self) -> "ActiveTrace":
        return self._enter()

    async def __aexit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> bool:
        self._exit(exc_val)
        return False
