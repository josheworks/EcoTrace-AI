"""Core tracker module."""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

from ecotrace.analysis.duplicates import DuplicateDetector
from ecotrace.capture.request import RequestCapture
from ecotrace.capture.response import ResponseCapture
from ecotrace.events.schema import extract_prompt_metadata
from ecotrace.storage.base import BaseStorage
from ecotrace.storage.models import RequestEvent, TelemetryStatus, TrackingResult, UsageSource
from ecotrace.tracking.context import get_current_ids, get_current_trace
from ecotrace.tracking.events import EventEmitter
from ecotrace.tracking.session import Session
from ecotrace.utils.hashing import hash_request
from ecotrace.utils.sanitization import (
    RedactionConfig,
    redact_secrets,
    sanitize_content,
    sanitize_error_message,
)
from ecotrace.utils.timestamps import utc_now

_logger = logging.getLogger("ecotrace.telemetry")


class Tracker:
    """Core tracking engine.

    Receives normalized request/response data, creates RequestEvent
    objects, correlates active trace/span context, and persists them
    through the storage backend with fail-open support.
    """

    def __init__(
        self,
        storage: BaseStorage,
        session: Optional[Session] = None,
        fail_open: bool = True,
        debug: bool = False,
        redaction_config: Optional[RedactionConfig] = None,
        capture_content: bool = True,
        sanitize_content_enabled: bool = True,
    ) -> None:
        self._storage = storage
        self._session = session or Session()
        self._emitter = EventEmitter()
        self._duplicate_detector = DuplicateDetector()
        self._fail_open = fail_open
        self._debug = debug
        self._redaction_config = redaction_config
        self._capture_content = capture_content
        self._sanitize_content_enabled = sanitize_content_enabled
        self._telemetry_errors: List[Dict[str, str]] = []

    @property
    def session(self) -> Session:
        """Return the current session."""
        return self._session

    @property
    def events(self) -> EventEmitter:
        """Return the event emitter."""
        return self._emitter

    @property
    def telemetry_errors(self) -> List[Dict[str, str]]:
        """Return recorded internal telemetry errors (with redacted messages)."""
        return list(self._telemetry_errors)

    @property
    def telemetry_error_count(self) -> int:
        return len(self._telemetry_errors)

    def record_telemetry_error(self, stage: str, exc: BaseException) -> None:
        """Record an internal telemetry failure safely without exposing secrets."""
        safe_msg = sanitize_error_message(exc, config=self._redaction_config)
        entry = {
            "stage": stage,
            "error_type": type(exc).__name__,
            "message": safe_msg,
        }
        if len(self._telemetry_errors) < 200:
            self._telemetry_errors.append(entry)
        if self._debug:
            _logger.warning("EcoTrace telemetry error at %s: %s: %s", stage, entry["error_type"], safe_msg)

    def _emit_safe(self, event_name: str, data: Dict[str, Any]) -> None:
        try:
            self._emitter.emit(event_name, data)
        except Exception as exc:
            if not self._fail_open:
                raise
            self.record_telemetry_error(f"emit.{event_name}", exc)

    def track(
        self,
        request: RequestCapture,
        response: Optional[ResponseCapture] = None,
        latency_ms: Optional[float] = None,
        *,
        capture_content: Optional[bool] = None,
        sanitize_content_enabled: Optional[bool] = None,
        status: str = TelemetryStatus.SUCCESS.value,
        error: Optional[BaseException | str] = None,
    ) -> TrackingResult:
        """Track an AI request/response pair.

        Correlates with active Trace/Span context when present.
        """
        effective_capture = (
            self._capture_content if capture_content is None else capture_content
        )
        effective_sanitize = (
            self._sanitize_content_enabled
            if sanitize_content_enabled is None
            else sanitize_content_enabled
        )

        req_hash = hash_request(
            prompt=request.prompt,
            model=request.model,
            provider=request.provider,
        )
        norm_req_hash = hash_request(
            prompt=request.prompt,
            model=request.model,
            provider=request.provider,
            normalize=True,
        )

        self._emit_safe(
            "before_track",
            {"request": request.to_dict(include_content=effective_capture)},
        )

        trace_id, span_id = get_current_ids()
        clean_metadata = redact_secrets(request.metadata, config=self._redaction_config)
        if isinstance(clean_metadata, dict):
            clean_metadata.setdefault("normalized_prompt_hash", norm_req_hash)
            clean_metadata.setdefault(
                "prompt_metadata", extract_prompt_metadata(request.prompt)
            )

        err_type: Optional[str] = None
        err_msg: Optional[str] = None
        if error is not None:
            if isinstance(error, BaseException):
                err_type = type(error).__name__
            else:
                err_type = "Error"
            err_msg = sanitize_error_message(error, config=self._redaction_config)

        stored_prompt: Any = ""
        if effective_capture:
            stored_prompt = (
                sanitize_content(request.prompt, config=self._redaction_config)
                if effective_sanitize
                else request.prompt
            )

        event = RequestEvent(
            provider=request.provider,
            model=request.model,
            prompt=stored_prompt,
            session_id=self._session.session_id,
            project=self._session.project,
            timestamp=utc_now(),
            request_hash=req_hash,
            metadata=clean_metadata,
            trace_id=trace_id,
            span_id=span_id,
            status=status,
            error_type=err_type,
            error_message=err_msg,
            content_captured=effective_capture,
        )

        if response is not None:
            if effective_capture and response.response is not None:
                event.response = (
                    sanitize_content(response.response, config=self._redaction_config)
                    if effective_sanitize
                    else response.response
                )
            else:
                event.response = None
            event.input_tokens = response.input_tokens
            event.output_tokens = response.output_tokens
            event.total_tokens = response.total_tokens
            event.usage_available = bool(response.usage_available)
            event.usage_source = response.usage_source or UsageSource.UNAVAILABLE.value
            event.reported_input_tokens = response.reported_input_tokens
            event.reported_output_tokens = response.reported_output_tokens
            event.reported_total_tokens = response.reported_total_tokens
            event.latency_ms = latency_ms if latency_ms is not None else response.latency_ms
        elif latency_ms is not None:
            event.latency_ms = latency_ms

        is_dup = False
        dup_count = 0
        try:
            dup_check = self._duplicate_detector.check(event)
            self._duplicate_detector.index_event(event)
            is_dup = dup_check.is_duplicate
            dup_count = dup_check.occurrence_count - 1 if dup_check.is_duplicate else 0
        except Exception as exc:
            if not self._fail_open:
                raise
            self.record_telemetry_error("duplicate_check", exc)

        try:
            self._storage.save_event(event)
            self._session.increment()
            active_trace = get_current_trace()
            if active_trace is not None:
                active_trace.trace.request_event_ids.append(event.request_id)
        except Exception as exc:
            if not self._fail_open:
                raise
            self.record_telemetry_error("storage.save_event", exc)

        result = TrackingResult(
            event=event,
            is_duplicate=is_dup,
            duplicate_count=dup_count,
        )

        self._emit_safe("after_track", {"result": result.to_dict()})
        return result

    def get_event(self, request_id: str) -> Optional[RequestEvent]:
        """Retrieve an event by ID."""
        return self._storage.get_event(request_id)

    def get_events(
        self,
        provider: Optional[str] = None,
        model: Optional[str] = None,
        limit: int = 100,
    ) -> List[RequestEvent]:
        """Retrieve tracked events."""
        return self._storage.get_events(
            session_id=self._session.session_id,
            provider=provider,
            model=model,
            limit=limit,
        )

    def count(self) -> int:
        """Count events in the current session."""
        return self._storage.count_events(session_id=self._session.session_id)
