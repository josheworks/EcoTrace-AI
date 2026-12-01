"""Decorator integrations for EcoTrace supporting sync and async functions."""

from __future__ import annotations

import functools
import inspect
import time
from typing import Any, Callable, Optional, TypeVar, cast

from ecotrace.capture.streaming import classify_exception
from ecotrace.client import EcoTrace
from ecotrace.storage.models import TelemetryStatus

F = TypeVar("F", bound=Callable[..., Any])

_default_client: Optional[EcoTrace] = None


def get_default_client() -> EcoTrace:
    """Get or initialize default EcoTrace client singleton."""
    global _default_client
    if _default_client is None:
        _default_client = EcoTrace()
    return _default_client


def _extract_prompt_arg(
    extract_prompt: Optional[Callable[..., Any]],
    args: tuple[Any, ...],
    kwargs: dict[str, Any],
) -> Any:
    if extract_prompt:
        return extract_prompt(*args, **kwargs)
    if args:
        return args[0]
    if "prompt" in kwargs:
        return kwargs["prompt"]
    return str(kwargs)


def track(
    client: Optional[EcoTrace] = None,
    provider: str = "generic",
    model: str = "unknown",
    extract_prompt: Optional[Callable[..., Any]] = None,
    capture_content: Optional[bool] = None,
) -> Callable[[F], F]:
    """Decorator to automatically track sync or async function calls as AI requests.

    Telemetry errors never crash the decorated function, and host exceptions are
    always propagated unchanged after recording failure telemetry.
    """

    def decorator(func: F) -> F:
        if inspect.iscoroutinefunction(func):

            @functools.wraps(func)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                eco_client = client or get_default_client()
                try:
                    prompt_data = _extract_prompt_arg(extract_prompt, args, kwargs)
                except Exception:
                    prompt_data = ""

                start_time = time.perf_counter()
                try:
                    result = await func(*args, **kwargs)
                except BaseException as exc:
                    latency_ms = (time.perf_counter() - start_time) * 1000.0
                    try:
                        eco_client.track(
                            provider=provider,
                            model=model,
                            prompt=prompt_data,
                            response=None,
                            latency_ms=latency_ms,
                            capture_content=capture_content,
                            status=classify_exception(exc),
                            error=exc,
                        )
                    except Exception:
                        pass
                    raise

                latency_ms = (time.perf_counter() - start_time) * 1000.0
                try:
                    eco_client.track(
                        provider=provider,
                        model=model,
                        prompt=prompt_data,
                        response=result,
                        latency_ms=latency_ms,
                        capture_content=capture_content,
                        status=TelemetryStatus.SUCCESS.value,
                    )
                except Exception:
                    pass
                return result

            return cast(F, async_wrapper)

        @functools.wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            eco_client = client or get_default_client()
            try:
                prompt_data = _extract_prompt_arg(extract_prompt, args, kwargs)
            except Exception:
                prompt_data = ""

            start_time = time.perf_counter()
            try:
                result = func(*args, **kwargs)
            except BaseException as exc:
                latency_ms = (time.perf_counter() - start_time) * 1000.0
                try:
                    eco_client.track(
                        provider=provider,
                        model=model,
                        prompt=prompt_data,
                        response=None,
                        latency_ms=latency_ms,
                        capture_content=capture_content,
                        status=classify_exception(exc),
                        error=exc,
                    )
                except Exception:
                    pass
                raise

            latency_ms = (time.perf_counter() - start_time) * 1000.0
            try:
                eco_client.track(
                    provider=provider,
                    model=model,
                    prompt=prompt_data,
                    response=result,
                    latency_ms=latency_ms,
                    capture_content=capture_content,
                    status=TelemetryStatus.SUCCESS.value,
                )
            except Exception:
                pass
            return result

        return cast(F, wrapper)

    if callable(client):
        actual_func = client
        client = None
        return decorator(actual_func)

    return decorator
