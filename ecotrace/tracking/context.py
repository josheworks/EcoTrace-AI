"""Context propagation for active traces and spans across sync and async boundaries."""

from __future__ import annotations

from contextvars import ContextVar, Token
from typing import TYPE_CHECKING, Optional, Tuple

if TYPE_CHECKING:
    from ecotrace.tracking.lifecycle import ActiveSpan, ActiveTrace

_current_trace_var: ContextVar[Optional["ActiveTrace"]] = ContextVar(
    "ecotrace_current_trace", default=None
)
_current_span_var: ContextVar[Optional["ActiveSpan"]] = ContextVar(
    "ecotrace_current_span", default=None
)


def get_current_trace() -> Optional["ActiveTrace"]:
    """Return the active trace in the current sync/async execution context, if any."""
    return _current_trace_var.get()


def get_current_span() -> Optional["ActiveSpan"]:
    """Return the active span in the current sync/async execution context, if any."""
    return _current_span_var.get()


def set_current_trace(trace: Optional["ActiveTrace"]) -> Token[Optional["ActiveTrace"]]:
    """Bind an active trace to the current execution context."""
    return _current_trace_var.set(trace)


def reset_current_trace(token: Token[Optional["ActiveTrace"]]) -> None:
    """Restore previous trace context."""
    _current_trace_var.reset(token)


def set_current_span(span: Optional["ActiveSpan"]) -> Token[Optional["ActiveSpan"]]:
    """Bind an active span to the current execution context."""
    return _current_span_var.set(span)


def reset_current_span(token: Token[Optional["ActiveSpan"]]) -> None:
    """Restore previous span context."""
    _current_span_var.reset(token)


def get_current_ids() -> Tuple[Optional[str], Optional[str]]:
    """Return (trace_id, span_id) from current context if active."""
    trace = get_current_trace()
    span = get_current_span()
    return (
        trace.trace.trace_id if trace is not None else None,
        span.span.span_id if span is not None else None,
    )
