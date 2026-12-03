"""In-memory storage backend."""

from __future__ import annotations

import copy
import threading
from datetime import datetime, timezone
from typing import Dict, List, Optional

from ecotrace.storage.base import BaseStorage
from ecotrace.storage.models import ProviderAttempt, RequestEvent, Span, Trace


class MemoryStorage(BaseStorage):
    """Thread-safe in-memory storage backend for testing and lightweight usage."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._events: Dict[str, RequestEvent] = {}
        self._traces: Dict[str, Trace] = {}
        self._spans: Dict[str, Span] = {}
        self._attempts: Dict[str, ProviderAttempt] = {}

    def save_event(self, event: RequestEvent) -> None:
        """Store an event in memory."""
        with self._lock:
            self._events[event.request_id] = copy.deepcopy(event)

    def get_event(self, request_id: str) -> Optional[RequestEvent]:
        """Retrieve an event by request ID."""
        with self._lock:
            ev = self._events.get(request_id)
            return copy.deepcopy(ev) if ev is not None else None

    def get_events(
        self,
        session_id: Optional[str] = None,
        provider: Optional[str] = None,
        model: Optional[str] = None,
        limit: int = 100,
        offset: int = 0,
        project: Optional[str] = None,
    ) -> List[RequestEvent]:
        """Filter and paginate in-memory events."""
        with self._lock:
            results = list(self._events.values())

            if session_id is not None:
                results = [e for e in results if e.session_id == session_id]
            if project is not None:
                results = [e for e in results if e.project == project]
            if provider is not None:
                results = [e for e in results if e.provider == provider]
            if model is not None:
                results = [e for e in results if e.model == model]

            results.sort(key=lambda e: e.timestamp, reverse=True)
            return [copy.deepcopy(e) for e in results[offset : offset + limit]]

    def count_events(
        self,
        session_id: Optional[str] = None,
        provider: Optional[str] = None,
        model: Optional[str] = None,
        project: Optional[str] = None,
    ) -> int:
        """Count events matching optional filters."""
        with self._lock:
            count = 0
            for event in self._events.values():
                if session_id is not None and event.session_id != session_id:
                    continue
                if project is not None and event.project != project:
                    continue
                if provider is not None and event.provider != provider:
                    continue
                if model is not None and event.model != model:
                    continue
                count += 1
            return count

    def save_trace(self, trace: Trace) -> None:
        """Store a trace and all nested spans and attempts."""
        with self._lock:
            trace_copy = copy.deepcopy(trace)
            self._traces[trace_copy.trace_id] = trace_copy
            for span in trace_copy.spans:
                span.trace_id = trace_copy.trace_id
                self._spans[span.span_id] = span
                for attempt in span.attempts:
                    attempt.trace_id = trace_copy.trace_id
                    attempt.span_id = span.span_id
                    self._attempts[attempt.attempt_id] = attempt

    def _reconstruct_trace(self, trace: Trace) -> Trace:
        """Attach latest persisted spans and attempts to a copy of trace."""
        t = copy.deepcopy(trace)
        spans = [
            copy.deepcopy(s)
            for s in self._spans.values()
            if s.trace_id == t.trace_id
        ]
        spans.sort(key=lambda s: s.started_at)
        for s in spans:
            attempts = [
                copy.deepcopy(a)
                for a in self._attempts.values()
                if a.span_id == s.span_id
            ]
            attempts.sort(key=lambda a: (a.attempt_number, a.started_at))
            s.attempts = attempts
        if spans:
            t.spans = spans
        return t

    def get_trace(self, trace_id: str) -> Optional[Trace]:
        """Retrieve a trace with spans and attempts."""
        with self._lock:
            trace = self._traces.get(trace_id)
            if trace is None:
                return None
            return self._reconstruct_trace(trace)

    def get_traces(
        self,
        session_id: Optional[str] = None,
        project: Optional[str] = None,
        status: Optional[str] = None,
        limit: int = 100,
        offset: int = 0,
    ) -> List[Trace]:
        """Filter and paginate traces."""
        with self._lock:
            results = list(self._traces.values())
            if session_id is not None:
                results = [t for t in results if t.session_id == session_id]
            if project is not None:
                results = [t for t in results if t.project == project]
            if status is not None:
                results = [t for t in results if t.status == status]
            results.sort(key=lambda t: t.started_at, reverse=True)
            return [self._reconstruct_trace(t) for t in results[offset : offset + limit]]

    def count_traces(
        self,
        session_id: Optional[str] = None,
        project: Optional[str] = None,
        status: Optional[str] = None,
    ) -> int:
        """Count traces matching filters."""
        with self._lock:
            count = 0
            for t in self._traces.values():
                if session_id is not None and t.session_id != session_id:
                    continue
                if project is not None and t.project != project:
                    continue
                if status is not None and t.status != status:
                    continue
                count += 1
            return count

    def save_span(self, span: Span) -> None:
        """Store a span and its attempts."""
        with self._lock:
            span_copy = copy.deepcopy(span)
            self._spans[span_copy.span_id] = span_copy
            for attempt in span_copy.attempts:
                attempt.trace_id = span_copy.trace_id
                attempt.span_id = span_copy.span_id
                self._attempts[attempt.attempt_id] = attempt

    def get_spans(self, trace_id: str) -> List[Span]:
        """Retrieve spans for a trace ordered by start time."""
        with self._lock:
            spans = [
                copy.deepcopy(s)
                for s in self._spans.values()
                if s.trace_id == trace_id
            ]
            spans.sort(key=lambda s: s.started_at)
            for s in spans:
                attempts = [
                    copy.deepcopy(a)
                    for a in self._attempts.values()
                    if a.span_id == s.span_id
                ]
                attempts.sort(key=lambda a: (a.attempt_number, a.started_at))
                s.attempts = attempts
            return spans

    def save_attempt(self, attempt: ProviderAttempt) -> None:
        """Store a provider attempt."""
        with self._lock:
            self._attempts[attempt.attempt_id] = copy.deepcopy(attempt)

    def get_attempts(
        self,
        trace_id: Optional[str] = None,
        span_id: Optional[str] = None,
        provider: Optional[str] = None,
        limit: int = 100,
        offset: int = 0,
    ) -> List[ProviderAttempt]:
        """Retrieve provider attempts with optional filters."""
        with self._lock:
            results = list(self._attempts.values())
            if trace_id is not None:
                results = [a for a in results if a.trace_id == trace_id]
            if span_id is not None:
                results = [a for a in results if a.span_id == span_id]
            if provider is not None:
                results = [a for a in results if a.provider == provider]
            results.sort(key=lambda a: (a.started_at, a.attempt_number))
            return [copy.deepcopy(a) for a in results[offset : offset + limit]]

    def clear(self) -> None:
        """Clear all stored events, traces, spans, and attempts."""
        with self._lock:
            self._events.clear()
            self._traces.clear()
            self._spans.clear()
            self._attempts.clear()

    def delete_project_data(self, project: str) -> int:
        """Delete only telemetry records belonging to `project`."""
        with self._lock:
            trace_ids = {tid for tid, t in self._traces.items() if t.project == project}
            for tid in trace_ids:
                self._traces.pop(tid, None)
            span_ids = {sid for sid, s in self._spans.items() if s.trace_id in trace_ids}
            for sid in span_ids:
                self._spans.pop(sid, None)
            att_ids = {aid for aid, a in self._attempts.items() if a.trace_id in trace_ids}
            for aid in att_ids:
                self._attempts.pop(aid, None)
            ev_ids = [eid for eid, e in self._events.items() if e.project == project]
            for eid in ev_ids:
                self._events.pop(eid, None)
            return len(trace_ids) + len(ev_ids)

    def delete_traces_before(self, project: str, cutoff: datetime) -> int:
        """Delete traces (and their spans/attempts) older than `cutoff` for `project`."""
        with self._lock:
            c_utc = cutoff if cutoff.tzinfo else cutoff.replace(tzinfo=timezone.utc)
            to_del = []
            for tid, t in self._traces.items():
                ts = t.started_at if t.started_at.tzinfo else t.started_at.replace(tzinfo=timezone.utc)
                if t.project == project and ts < c_utc:
                    to_del.append(tid)
            for tid in to_del:
                self._traces.pop(tid, None)
            for sid in [sid for sid, s in self._spans.items() if s.trace_id in to_del]:
                self._spans.pop(sid, None)
            for aid in [aid for aid, a in self._attempts.items() if a.trace_id in to_del]:
                self._attempts.pop(aid, None)
            return len(to_del)

    def __len__(self) -> int:
        with self._lock:
            return len(self._events)
