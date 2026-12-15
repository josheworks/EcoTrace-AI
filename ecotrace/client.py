"""EcoTrace client - Public API.

Provides the primary developer interface for tracking AI requests/responses,
managing hierarchical Traces/Spans/ProviderAttempts, and running workload analysis.
"""

from __future__ import annotations

import atexit
import dataclasses
import weakref
from typing import Any, Callable, Dict, List, Optional, Union

from ecotrace.analysis.report import WorkloadAnalyzer, WorkloadReport
from ecotrace.analysis.workload import (
    AnalyticsFilter,
    TraceAnalyticsReport,
    WorkloadAnalyticsEngine,
)
from ecotrace.detection import DetectionReport, InefficiencyDetectionEngine
from ecotrace.events.schema import UnifiedEvent
from ecotrace.optimization import (
    OptimizationAdvisor,
    OptimizationComparison,
    OptimizationMeasurer,
    StructuredRecommendation,
)
from ecotrace.capture.response import ResponseCapture
from ecotrace.config import EcoTraceConfig
from ecotrace.exceptions import ConfigurationError
from ecotrace.impact.cost import CostCalculator
from ecotrace.providers.base import BaseProvider
from ecotrace.providers.gemini import GeminiProvider
from ecotrace.providers.generic import GenericProvider
from ecotrace.providers.groq import GroqProvider
from ecotrace.providers.openai import OpenAIProvider
from ecotrace.providers.openai_compatible import OpenAICompatibleProvider
from ecotrace.providers.openrouter import OpenRouterProvider
from ecotrace.providers.registry import ProviderRegistry
from ecotrace.storage.base import BaseStorage
from ecotrace.storage.memory import MemoryStorage
from ecotrace.storage.models import (
    ProviderAttempt,
    RequestEvent,
    Span,
    TelemetryStatus,
    Trace,
    TrackingResult,
)
from ecotrace.storage.sqlite import SQLiteStorage
from ecotrace.tracking.lifecycle import ActiveTrace
from ecotrace.tracking.session import Session
from ecotrace.tracking.tracker import Tracker
from ecotrace.transport import CloudEventExporter
from ecotrace.utils.sanitization import redact_secrets, sanitize_content


def _atexit_close_client(client_ref: "weakref.ref[EcoTrace]") -> None:
    inst = client_ref()
    if inst is not None:
        try:
            inst.close(timeout=2.0)
        except Exception:
            pass


class EcoTrace:
    """Main EcoTrace SDK entry point."""

    def __init__(
        self,
        api_key: Optional[str] = None,
        project: Optional[str] = None,
        storage: Optional[Union[str, BaseStorage]] = None,
        enabled: bool = True,
        config: Optional[EcoTraceConfig] = None,
        cost_calculator: Optional[CostCalculator] = None,
        storage_path: str = "ecotrace.db",
        capture_content: bool = False,
        sanitize_content: bool = True,
        debug: bool = False,
        fail_open: bool = True,
        metadata: Optional[Dict[str, Any]] = None,
        *,
        endpoint: Optional[str] = None,
        batch_size: int = 20,
        flush_interval_seconds: float = 1.0,
        max_buffer_size: int = 1000,
        timeout_seconds: float = 5.0,
        max_retries: int = 3,
        environment: Optional[str] = None,
        cloud_send_fn: Optional[Callable[..., Any]] = None,
    ) -> None:
        if storage is not None and not isinstance(storage, (str, BaseStorage)):
            raise ConfigurationError(
                f"storage must be 'memory', 'sqlite', 'cloud', or a BaseStorage instance; "
                f"got {type(storage).__name__}."
            )

        if config is not None:
            if not isinstance(config, EcoTraceConfig):
                raise ConfigurationError(
                    f"config must be an EcoTraceConfig instance; got {type(config).__name__}."
                )
            self._config = config
        else:
            self._config = EcoTraceConfig(
                api_key=api_key,
                project=project,
                storage=storage if isinstance(storage, str) else ("cloud" if endpoint else "memory"),
                storage_path=storage_path,
                enabled=enabled,
                debug=debug,
                capture_content=capture_content,
                sanitize_content=sanitize_content,
                fail_open=fail_open,
                metadata={} if metadata is None else metadata,
                endpoint=endpoint,
                batch_size=batch_size,
                flush_interval_seconds=flush_interval_seconds,
                max_buffer_size=max_buffer_size,
                timeout_seconds=timeout_seconds,
                max_retries=max_retries,
                environment=environment,
            )

        if isinstance(storage, BaseStorage):
            self._storage: BaseStorage = storage
        elif self._config.storage == "sqlite":
            self._storage = SQLiteStorage(db_path=self._config.storage_path)
        else:
            self._storage = MemoryStorage()

        self._session = Session(project=self._config.project)
        self._tracker = Tracker(
            storage=self._storage,
            session=self._session,
            fail_open=self._config.fail_open,
            debug=self._config.debug,
            redaction_config=self._config.redaction,
            capture_content=self._config.capture_content,
            sanitize_content_enabled=self._config.sanitize_content,
        )
        self._cost_calculator = cost_calculator

        self._closed = False
        self._exporter: Optional[CloudEventExporter] = None
        if self._config.endpoint and self._config.enabled:
            if not self._config.api_key:
                raise ConfigurationError(
                    "api_key is required when endpoint is configured for EcoTrace Cloud mode."
                )
            self._exporter = CloudEventExporter(
                endpoint=self._config.endpoint,
                api_key=self._config.api_key,
                batch_size=self._config.batch_size,
                flush_interval_seconds=self._config.flush_interval_seconds,
                max_buffer_size=self._config.max_buffer_size,
                timeout_seconds=self._config.timeout_seconds,
                max_retries=self._config.max_retries,
                retry_backoff_base=self._config.retry_backoff_base,
                send_fn=cloud_send_fn,
                on_error=lambda msg: self._record_telemetry_error(
                    "cloud.export", RuntimeError(msg)
                ),
            )
            atexit.register(_atexit_close_client, weakref.ref(self))

        self._registry = ProviderRegistry()
        for _prov in (
            OpenAIProvider(),
            OpenRouterProvider(),
            GeminiProvider(),
            GroqProvider(),
            OpenAICompatibleProvider(),
            GenericProvider(),
        ):
            self._registry.register(_prov)
        self._registry.discover_entry_points()

    @classmethod
    def from_env(
        cls,
        *,
        cloud_send_fn: Optional[Callable[..., Any]] = None,
        cost_calculator: Optional[CostCalculator] = None,
        **overrides: Any,
    ) -> "EcoTrace":
        """Create an EcoTrace client from `ECOTRACE_*` / `ADOMO_*` environment variables."""
        cfg = EcoTraceConfig.from_env()
        if overrides:
            cfg_dict = {
                f.name: getattr(cfg, f.name) for f in dataclasses.fields(cfg)
            }
            cfg_dict.update(overrides)
            cfg = EcoTraceConfig(**cfg_dict)
        if cfg.endpoint and cfg.storage == "memory":
            cfg.storage = "cloud"
        return cls(
            config=cfg,
            cost_calculator=cost_calculator,
            cloud_send_fn=cloud_send_fn,
        )

    @property
    def config(self) -> EcoTraceConfig:
        """Return current SDK configuration."""
        return self._config

    @property
    def tracker(self) -> Tracker:
        """Return underlying tracker."""
        return self._tracker

    @property
    def storage(self) -> BaseStorage:
        """Return underlying storage backend."""
        return self._storage

    @property
    def telemetry_error_count(self) -> int:
        """Number of fail-open telemetry errors encountered by this client."""
        return self._tracker.telemetry_error_count

    @property
    def telemetry_errors(self) -> List[Dict[str, str]]:
        """Redacted diagnostic records of internal telemetry failures."""
        return self._tracker.telemetry_errors

    @property
    def cloud_stats(self) -> Optional[Dict[str, Any]]:
        """Return delivery statistics when Cloud export is configured."""
        return self._exporter.stats() if self._exporter is not None else None

    def flush(self, timeout: float = 5.0) -> bool:
        """Flush buffered telemetry events to EcoTrace Cloud (no-op in local mode)."""
        if self._exporter is None:
            return True
        return self._exporter.flush(timeout=timeout)

    def verify_connection(self, *, timeout: float = 5.0) -> Dict[str, Any]:
        """Verify authenticated SDK connectivity with ADOMO Cloud without polluting analytics."""
        if self._exporter is None:
            return {
                "connected": False,
                "status": "not_connected",
                "error": "Cloud endpoint and api_key are not configured",
            }
        res = self._exporter.verify_connection(
            environment=self._config.environment,
            timeout=timeout,
        )
        if not res.get("connected"):
            self._record_telemetry_error(
                "cloud.verify",
                RuntimeError(str(res.get("error") or "SDK verification failed")),
            )
            if not self._config.fail_open:
                raise RuntimeError(str(res.get("error") or "SDK verification failed"))
        return res

    @property
    def providers(self) -> ProviderRegistry:
        """Return the extensible provider adapter registry."""
        return self._registry

    def register_provider(
        self, provider: BaseProvider, *, aliases: Optional[List[str]] = None
    ) -> None:
        """Register a custom provider implementation."""
        self._registry.register(provider, aliases=aliases)

    def get_provider(self, name: str) -> BaseProvider:
        """Get provider by name or alias, or return GenericProvider."""
        return self._registry.get(name)

    def list_providers(self) -> List[str]:
        """List all registered provider names."""
        return self._registry.list_providers()

    def _record_telemetry_error(self, stage: str, exc: BaseException) -> None:
        self._tracker.record_telemetry_error(stage, exc)

    def _emit_fail_open(self, event_name: str, data: Dict[str, Any]) -> None:
        self._tracker._emit_safe(event_name, data)

    def _enqueue_cloud_event(
        self, unified: UnifiedEvent, *, include_content: bool
    ) -> None:
        if self._exporter is None:
            return
        if self._config.environment and not unified.environment:
            unified.environment = self._config.environment
        payload = unified.to_dict(include_content=include_content)
        if not payload.get("tenant_id"):
            payload.pop("tenant_id", None)
        proj_val = payload.get("project_id")
        if not proj_val:
            payload.pop("project_id", None)
        elif not str(proj_val).startswith("proj_"):
            meta = payload.setdefault("metadata", {})
            if isinstance(meta, dict):
                meta.setdefault("sdk_project", str(proj_val))
            payload.pop("project_id", None)
        if include_content:
            payload["capture_content"] = True
        self._exporter.enqueue(payload)

    def _persist_trace_fail_open(self, trace: Trace) -> None:
        if not self._config.enabled:
            return
        try:
            self._storage.save_trace(trace)
            if (
                self._exporter is not None
                and trace.status != TelemetryStatus.RUNNING.value
            ):
                att = trace.final_attempt
                cap = bool(att and att.content_captured)
                unified = UnifiedEvent.from_trace(trace, include_content=cap)
                self._enqueue_cloud_event(unified, include_content=cap)
        except NotImplementedError:
            pass
        except Exception as exc:
            if not self._config.fail_open:
                raise
            self._record_telemetry_error("storage.save_trace", exc)

    def _persist_span_fail_open(self, span: Span, trace: Trace) -> None:
        if not self._config.enabled:
            return
        try:
            try:
                self._storage.save_span(span)
            except Exception:
                # Ensure parent trace exists if span is persisted first
                self._storage.save_trace(trace)
        except NotImplementedError:
            pass
        except Exception as exc:
            if not self._config.fail_open:
                raise
            self._record_telemetry_error("storage.save_span", exc)

    def _persist_attempt_fail_open(
        self, attempt: ProviderAttempt, trace: Trace
    ) -> None:
        if not self._config.enabled:
            return
        try:
            try:
                self._storage.save_attempt(attempt)
            except Exception:
                self._storage.save_trace(trace)
        except NotImplementedError:
            pass
        except Exception as exc:
            if not self._config.fail_open:
                raise
            self._record_telemetry_error("storage.save_attempt", exc)

    def _resolve_capture_content(self, override: Optional[bool] = None) -> bool:
        """Resolve effective content capture obeying global privacy policy."""
        if override is False:
            return False
        if override is True:
            return bool(self._config.capture_content or self._config.allow_capture_override)
        return bool(self._config.capture_content)

    def start_trace(
        self,
        name: str = "ai_request",
        metadata: Optional[Dict[str, Any]] = None,
        *,
        trace_id: Optional[str] = None,
        capture_content: Optional[bool] = None,
    ) -> ActiveTrace:
        """Start a new hierarchical telemetry Trace (metadata-only by default).

        Supports both synchronous (`with eco.start_trace(...) as trace:`) and
        asynchronous (`async with eco.start_trace(...) as trace:`) usage.
        """
        effective_capture = self._resolve_capture_content(capture_content)
        clean_meta = redact_secrets(metadata or {}, config=self._config.redaction)
        kwargs: Dict[str, Any] = {
            "name": name,
            "session_id": self._session.session_id,
            "project": self._config.project,
            "metadata": clean_meta,
        }
        if trace_id is not None:
            kwargs["trace_id"] = trace_id
        trace = Trace(**kwargs)
        return ActiveTrace(
            client=self,
            trace=trace,
            capture_content=effective_capture,
            cost_calculator=self._cost_calculator,
        )

    def get_trace(self, trace_id: str) -> Optional[Trace]:
        """Retrieve a persisted trace with its spans and attempts."""
        return self._storage.get_trace(trace_id)

    def get_traces(
        self,
        project: Optional[str] = None,
        status: Optional[str] = None,
        limit: int = 100,
        offset: int = 0,
    ) -> List[Trace]:
        """Retrieve persisted traces."""
        return self._storage.get_traces(
            session_id=self._session.session_id if project is None else None,
            project=project,
            status=status,
            limit=limit,
            offset=offset,
        )

    def get_attempts(
        self,
        trace_id: Optional[str] = None,
        span_id: Optional[str] = None,
        provider: Optional[str] = None,
        limit: int = 100,
    ) -> List[ProviderAttempt]:
        """Retrieve persisted provider attempts."""
        return self._storage.get_attempts(
            trace_id=trace_id,
            span_id=span_id,
            provider=provider,
            limit=limit,
        )

    def track(
        self,
        provider: str,
        model: str,
        prompt: Union[str, List[Dict[str, Any]]],
        response: Optional[Any] = None,
        latency_ms: Optional[float] = None,
        metadata: Optional[Dict[str, Any]] = None,
        *,
        capture_content: Optional[bool] = None,
        sanitize_content_enabled: Optional[bool] = None,
        status: str = TelemetryStatus.SUCCESS.value,
        error: Optional[Union[BaseException, str]] = None,
    ) -> TrackingResult:
        """Track an AI request/response pair respecting EcoTraceConfig.capture_content."""
        effective_capture = self._resolve_capture_content(capture_content)
        effective_sanitize = (
            self._config.sanitize_content
            if sanitize_content_enabled is None
            else sanitize_content_enabled
        )

        if not self._config.enabled:
            dummy_prompt: Any = ""
            if effective_capture:
                dummy_prompt = (
                    sanitize_content(prompt, config=self._config.redaction)
                    if effective_sanitize
                    else prompt
                )
            dummy_event = RequestEvent(
                provider=provider,
                model=model,
                prompt=dummy_prompt,
                response=None,
                metadata=redact_secrets(metadata or {}, config=self._config.redaction),
                content_captured=effective_capture,
            )
            return TrackingResult(event=dummy_event)

        try:
            provider_impl = self.get_provider(provider)
            req_capture = provider_impl.normalize_request(
                prompt=prompt, model=model, metadata=metadata
            )
            if not effective_sanitize:
                from ecotrace.capture.request import RequestCapture

                unsanitized_prompt: Any = (
                    [{"role": "user", "content": prompt}]
                    if isinstance(prompt, str) and isinstance(req_capture.prompt, list)
                    else prompt
                )
                req_capture = RequestCapture(
                    prompt=unsanitized_prompt,
                    provider=req_capture.provider,
                    model=req_capture.model,
                    metadata=metadata or {},
                    redaction_config=self._config.redaction,
                    sanitize_content_enabled=False,
                )

            resp_capture: Optional[ResponseCapture] = None
            if response is not None:
                if isinstance(response, ResponseCapture):
                    resp_capture = response
                else:
                    resp_capture = provider_impl.normalize_response(response)
                if not effective_capture and isinstance(resp_capture.provider_metadata, dict):
                    for k in ("choices", "candidates", "response", "text", "messages", "prompt"):
                        resp_capture.provider_metadata.pop(k, None)
                if resp_capture.model and (not model or not str(model).strip() or model == "unknown"):
                    req_capture.model = resp_capture.model

            result = self._tracker.track(
                request=req_capture,
                response=resp_capture,
                latency_ms=latency_ms,
                capture_content=effective_capture,
                sanitize_content_enabled=effective_sanitize,
                status=status,
                error=error,
            )
            if self._exporter is not None:
                unified = UnifiedEvent.from_request_event(
                    result.event, include_content=effective_capture
                )
                self._enqueue_cloud_event(unified, include_content=effective_capture)
            return result
        except Exception as exc:
            if not self._config.fail_open:
                raise
            self._record_telemetry_error("client.track", exc)
            fallback_prompt: Any = ""
            if effective_capture:
                fallback_prompt = (
                    sanitize_content(prompt, config=self._config.redaction)
                    if effective_sanitize
                    else prompt
                )
            return TrackingResult(
                event=RequestEvent(
                    provider=provider,
                    model=model,
                    prompt=fallback_prompt,
                    metadata=redact_secrets(metadata or {}, config=self._config.redaction),
                    status=status,
                    content_captured=effective_capture,
                )
            )

    def analyze(
        self,
        similarity_threshold: float = 0.60,
        limit: int = 1000,
        *,
        project: Optional[str] = None,
        all_sessions: bool = False,
    ) -> WorkloadReport:
        """Run full multi-signal workload analysis on tracked events."""
        events = self.get_events(limit=limit, project=project, all_sessions=all_sessions)
        analyzer = WorkloadAnalyzer(similarity_threshold=similarity_threshold)
        return analyzer.analyze_events(events, project=project or self._config.project)

    def analyze_traces(
        self,
        *,
        project: Optional[str] = None,
        provider: Optional[str] = None,
        model: Optional[str] = None,
        request_type: Optional[str] = None,
        time_range: str = "all",
        interval: str = "hour",
        p99_min_samples: int = 20,
        limit: int = 5000,
    ) -> TraceAnalyticsReport:
        """Run trace-aware workload analytics without double-counting retry attempts."""
        traces = self._storage.get_traces(
            session_id=self._session.session_id if project is None else None,
            project=project,
            limit=limit,
        )
        engine = WorkloadAnalyticsEngine(cost_calculator=self._cost_calculator)
        flt = AnalyticsFilter(
            project=project,
            provider=provider,
            model=model,
            request_type=request_type,
            time_range=time_range,
            interval=interval,
            p99_min_samples=p99_min_samples,
        )
        return engine.analyze(traces, flt=flt)

    def detect_inefficiencies(
        self,
        *,
        project: Optional[str] = None,
        limit: int = 5000,
    ) -> DetectionReport:
        """Run all independent inefficiency detectors across persisted traces."""
        traces = self._storage.get_traces(
            session_id=self._session.session_id if project is None else None,
            project=project,
            limit=limit,
        )
        engine = InefficiencyDetectionEngine(cost_calculator=self._cost_calculator)
        return engine.detect(traces, project=project)

    def recommend_optimizations(
        self,
        *,
        project: Optional[str] = None,
        limit: int = 5000,
    ) -> List[StructuredRecommendation]:
        """Generate developer-controlled optimization recommendations from traces."""
        traces = self._storage.get_traces(
            session_id=self._session.session_id if project is None else None,
            project=project,
            limit=limit,
        )
        advisor = OptimizationAdvisor(cost_calculator=self._cost_calculator)
        return advisor.recommend(traces, project=project)

    def measure_optimization(
        self,
        baseline_traces: List[Trace],
        optimized_traces: List[Trace],
    ) -> OptimizationComparison:
        """Compare baseline vs. optimized trace sets without fabricating unmeasured savings."""
        measurer = OptimizationMeasurer(cost_calculator=self._cost_calculator)
        return measurer.compare(baseline_traces, optimized_traces)

    def get_events(
        self,
        provider: Optional[str] = None,
        model: Optional[str] = None,
        limit: int = 1000,
        *,
        project: Optional[str] = None,
        all_sessions: bool = False,
    ) -> List[RequestEvent]:
        """Retrieve tracked events from storage.

        By default returns events from the current client session. Pass `project`
        or `all_sessions=True` to retrieve persisted events across sessions.
        """
        if project is not None or all_sessions:
            try:
                return self._storage.get_events(
                    session_id=None,
                    provider=provider,
                    model=model,
                    limit=limit,
                    project=project,
                )
            except TypeError:
                events = self._storage.get_events(
                    session_id=None,
                    provider=provider,
                    model=model,
                    limit=limit,
                )
                if project is not None:
                    return [e for e in events if e.project == project]
                return events
        return self._storage.get_events(
            session_id=self._session.session_id,
            provider=provider,
            model=model,
            limit=limit,
        )

    def clear(self) -> None:
        """Clear all stored events and traces."""
        self._storage.clear()

    def close(self, timeout: float = 5.0) -> None:
        """Flush cloud exporter (if active) within bounded `timeout` and close underlying storage resources."""
        if getattr(self, "_closed", False):
            return
        self._closed = True
        if self._exporter is not None:
            try:
                self._exporter.close(timeout=timeout)
            except Exception:
                pass
        close_fn = getattr(self._storage, "close", None)
        if callable(close_fn):
            try:
                close_fn()
            except Exception:
                pass

    def __enter__(self) -> EcoTrace:
        return self

    def __exit__(self, *_args: Any) -> None:
        self.close()

    def launch_dashboard(
        self, host: str = "127.0.0.1", port: int = 8000, auto_seed: bool = False
    ) -> None:
        """Launch the EcoTrace developer observability dashboard web server."""
        from ecotrace.dashboard.app import run_dashboard

        if isinstance(self._storage, SQLiteStorage):
            run_dashboard(
                host=host,
                port=port,
                db_path=self._storage._db_path,
                auto_seed=auto_seed,
            )
        else:
            run_dashboard(
                host=host,
                port=port,
                db_path=self._config.storage_path,
                auto_seed=auto_seed,
                storage=self._storage,
            )
