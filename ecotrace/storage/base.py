"""Abstract storage interface."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import List, Optional

from ecotrace.storage.models import ProviderAttempt, RequestEvent, Span, Trace


class BaseStorage(ABC):
    """Abstract base class for EcoTrace event and trace storage backends."""

    @abstractmethod
    def save_event(self, event: RequestEvent) -> None:
        """Persist a request event."""
        ...

    @abstractmethod
    def get_event(self, request_id: str) -> Optional[RequestEvent]:
        """Retrieve a single event by its request ID."""
        ...

    @abstractmethod
    def get_events(
        self,
        session_id: Optional[str] = None,
        provider: Optional[str] = None,
        model: Optional[str] = None,
        limit: int = 100,
        offset: int = 0,
    ) -> List[RequestEvent]:
        """Retrieve events with optional filters."""
        ...

    @abstractmethod
    def count_events(
        self,
        session_id: Optional[str] = None,
        provider: Optional[str] = None,
        model: Optional[str] = None,
    ) -> int:
        """Count events matching optional filters."""
        ...

    @abstractmethod
    def clear(self) -> None:
        """Remove all stored events and traces."""
        ...

    # Trace / Span / Attempt persistence (optional for legacy custom backends)

    def save_trace(self, trace: Trace) -> None:
        """Persist a trace along with its spans and attempts."""
        raise NotImplementedError("Trace persistence is not supported by this storage backend.")

    def get_trace(self, trace_id: str) -> Optional[Trace]:
        """Retrieve a trace with its spans and attempts by trace_id."""
        raise NotImplementedError("Trace retrieval is not supported by this storage backend.")

    def get_traces(
        self,
        session_id: Optional[str] = None,
        project: Optional[str] = None,
        status: Optional[str] = None,
        limit: int = 100,
        offset: int = 0,
    ) -> List[Trace]:
        """Query traces with optional filters."""
        raise NotImplementedError("Trace querying is not supported by this storage backend.")

    def count_traces(
        self,
        session_id: Optional[str] = None,
        project: Optional[str] = None,
        status: Optional[str] = None,
    ) -> int:
        """Count traces matching optional filters."""
        raise NotImplementedError("Trace counting is not supported by this storage backend.")

    def save_span(self, span: Span) -> None:
        """Persist a span and its attempts."""
        raise NotImplementedError("Span persistence is not supported by this storage backend.")

    def get_spans(self, trace_id: str) -> List[Span]:
        """Retrieve spans belonging to a trace."""
        raise NotImplementedError("Span retrieval is not supported by this storage backend.")

    def save_attempt(self, attempt: ProviderAttempt) -> None:
        """Persist a single provider attempt."""
        raise NotImplementedError("Attempt persistence is not supported by this storage backend.")

    def get_attempts(
        self,
        trace_id: Optional[str] = None,
        span_id: Optional[str] = None,
        provider: Optional[str] = None,
        limit: int = 100,
        offset: int = 0,
    ) -> List[ProviderAttempt]:
        """Retrieve provider attempts with optional filters."""
        raise NotImplementedError("Attempt retrieval is not supported by this storage backend.")

    def delete_project_data(self, project: str) -> int:
        """Delete all stored telemetry belonging strictly to a single project."""
        raise NotImplementedError("Project-scoped deletion is not supported by this storage backend.")
