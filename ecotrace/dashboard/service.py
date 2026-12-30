"""Dashboard data querying and analytics service.

Connects directly to EcoTrace storage (SQLite or Memory) and computes
observability metrics using existing deterministic EcoTrace analysis modules.
"""

from __future__ import annotations

import copy
import json
import math
import os
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

from ecotrace.analysis.duplicates import DuplicateDetector
from ecotrace.analysis.efficiency import EfficiencyAnalyzer
from ecotrace.analysis.latency import LatencyAnalyzer
from ecotrace.analysis.tokens import TokenAnalyzer
from ecotrace.analysis.workload import AnalyticsFilter, WorkloadAnalyticsEngine
from ecotrace.detection.engine import InefficiencyDetectionEngine
from ecotrace.impact.carbon import CarbonEstimator
from ecotrace.impact.cost import CostCalculator
from ecotrace.impact.ecoscore import EcoScoreCalculator
from ecotrace.impact.energy import EnergyEstimator
from ecotrace.optimization.advisor import OptimizationAdvisor
from ecotrace.optimization.measurement import OptimizationMeasurer
from ecotrace.optimization.strategies import CachingStrategy
from ecotrace.storage.base import BaseStorage
from ecotrace.storage.models import (
    ProviderAttempt,
    RequestEvent,
    Span,
    TelemetryStatus,
    Trace,
    UsageSource,
)
from ecotrace.storage.sqlite import SQLiteStorage
from ecotrace.utils.hashing import hash_request


class DashboardService:
    """Service providing data models, aggregations, and metrics for the dashboard."""

    def __init__(self, storage: Optional[BaseStorage] = None, db_path: str = "ecotrace.db") -> None:
        self.db_path = db_path
        if storage is not None:
            self.storage = storage
        else:
            self.storage = SQLiteStorage(db_path=db_path)

        # Core EcoTrace analyzer instances
        self.token_analyzer = TokenAnalyzer()
        self.latency_analyzer = LatencyAnalyzer()
        self.duplicate_detector = DuplicateDetector()
        self.efficiency_analyzer = EfficiencyAnalyzer()
        self.cost_calculator = CostCalculator()
        self.energy_estimator = EnergyEstimator()
        self.carbon_estimator = CarbonEstimator()
        self.ecoscore_calculator = EcoScoreCalculator()
        self.caching_strategy = CachingStrategy()

    def _normalize_project(self, project: Optional[str]) -> Optional[str]:
        if project is None:
            return None
        clean = project.strip()
        if not clean or clean.lower() == "all":
            return None
        return clean

    def _get_all_events(
        self, limit: int = 10000, project: Optional[str] = None
    ) -> List[RequestEvent]:
        """Fetch bounded recent events from storage ordered by timestamp descending."""
        proj_arg = self._normalize_project(project)
        if proj_arg is not None:
            try:
                return self.storage.get_events(limit=limit, offset=0, project=proj_arg)  # type: ignore[call-arg]
            except TypeError:
                return [
                    e
                    for e in self.storage.get_events(limit=limit, offset=0)
                    if e.project == proj_arg
                ]
        return self.storage.get_events(limit=limit, offset=0)

    def _count_stored_events(
        self,
        provider: Optional[str] = None,
        model: Optional[str] = None,
        project: Optional[str] = None,
    ) -> int:
        proj_arg = self._normalize_project(project)
        if proj_arg is not None:
            try:
                return self.storage.count_events(  # type: ignore[call-arg]
                    provider=provider, model=model, project=proj_arg
                )
            except TypeError:
                return len(
                    [
                        e
                        for e in self.storage.get_events(
                            provider=provider, model=model, limit=10000, offset=0
                        )
                        if e.project == proj_arg
                    ]
                )
        return self.storage.count_events(provider=provider, model=model)

    def _filter_events_by_time(
        self,
        events: List[RequestEvent],
        time_range: str = "all",
        start_date: Optional[str] = None,
        end_date: Optional[str] = None,
    ) -> List[RequestEvent]:
        """Filter events by pre-defined or custom time range."""
        if not events:
            return []

        now = datetime.now(timezone.utc)
        if time_range == "24h":
            cutoff = now - timedelta(hours=24)
            return [e for e in events if e.timestamp and e.timestamp >= cutoff]
        elif time_range == "7d":
            cutoff = now - timedelta(days=7)
            return [e for e in events if e.timestamp and e.timestamp >= cutoff]
        elif time_range == "30d":
            cutoff = now - timedelta(days=30)
            return [e for e in events if e.timestamp and e.timestamp >= cutoff]
        elif time_range == "custom" and start_date and end_date:
            try:
                start_dt = datetime.fromisoformat(start_date.replace("Z", "+00:00"))
                end_dt = datetime.fromisoformat(end_date.replace("Z", "+00:00"))
                return [e for e in events if e.timestamp and start_dt <= e.timestamp <= end_dt]
            except Exception:
                return events
        return events

    def _calculate_event_cost(self, event: RequestEvent) -> Optional[float]:
        """Return estimated cost using O(1) rate lookup, or None when pricing is unavailable."""
        pricing = self.cost_calculator._pricing.get(event.model)
        if not pricing:
            return None
        input_rate = pricing.get("input", 0.0)
        output_rate = pricing.get("output", 0.0)
        return round(
            (event.input_tokens / 1000.0) * input_rate
            + (event.output_tokens / 1000.0) * output_rate,
            6,
        )

    def _index_fingerprints(self, events: List[RequestEvent]) -> Dict[str, List[RequestEvent]]:
        """Group events by their deterministic non-empty request_hash, sorted chronologically."""
        groups: Dict[str, List[RequestEvent]] = defaultdict(list)
        for e in events:
            if not e.request_hash:
                continue
            groups[e.request_hash].append(e)

        # Sort each group chronologically (oldest first)
        for h in groups:
            groups[h].sort(key=lambda x: x.timestamp or datetime.min.replace(tzinfo=timezone.utc))
        return groups

    def get_overview(
        self, time_range: str = "all", project: Optional[str] = None
    ) -> Dict[str, Any]:
        """Produce the comprehensive Overview KPIs and summary charts."""
        proj_arg = self._normalize_project(project)
        all_events = self._get_all_events(project=proj_arg)
        events = self._filter_events_by_time(all_events, time_range)

        total_requests = len(events)
        token_stats = self.token_analyzer.analyze(events)
        latency_stats = self.latency_analyzer.analyze(events)
        cost_est = self.cost_calculator.estimate(events)
        energy_est = self.energy_estimator.estimate(events)
        carbon_est = self.carbon_estimator.estimate(events)



        # Deterministic Duplicate Analysis
        fp_groups = self._index_fingerprints(events)
        duplicate_count = 0
        wasted_tokens = 0
        wasted_cost = 0.0

        for h, group in fp_groups.items():
            if len(group) > 1:
                repeats = group[1:]
                duplicate_count += len(repeats)
                wasted_tokens += sum(e.total_tokens for e in repeats)

                event_costs = [
                    self._calculate_event_cost(e) for e in repeats
                ]

                if any(cost is None for cost in event_costs):
                    wasted_cost = None
                elif wasted_cost is not None:
                    wasted_cost += sum(event_costs)

        duplicate_rate_pct = (
            duplicate_count / total_requests * 100
            if total_requests > 0
            else 0.0
        )

        # EcoScore calculation
        ecoscore = self.ecoscore_calculator.calculate(
            events=events,
            duplicate_count=duplicate_count,
            wasted_tokens=wasted_tokens,    
        )

        # Timeline aggregation (Requests over time & Tokens over time)
        # Group by hour if <= 2 days, else by day
        timeline_buckets: Dict[str, Dict[str, Any]] = defaultdict(
            lambda: {"requests": 0, "input_tokens": 0, "output_tokens": 0, "cost": 0.0,"cost_unknown": False, "duplicates": 0}
        )

        # Determine interval format
        is_short_range = time_range in ("24h",)
        date_format = "%Y-%m-%d %H:00" if is_short_range else "%Y-%m-%d"

        # Chronological order for timeline
        chronological_events = sorted(
            events, key=lambda x: x.timestamp or datetime.min.replace(tzinfo=timezone.utc)
        )

        seen_hashes: set[str] = set()
        for e in chronological_events:
            ts = e.timestamp or datetime.now(timezone.utc)
            bucket_key = ts.strftime(date_format)
            bucket = timeline_buckets[bucket_key]
            bucket["requests"] += 1
            bucket["input_tokens"] += e.input_tokens
            bucket["output_tokens"] += e.output_tokens
            event_cost = self._calculate_event_cost(e)

            if event_cost is None:
                bucket["cost_unknown"] = True
            elif not bucket["cost_unknown"]:
                bucket["cost"] += event_cost

            if e.request_hash:
                if e.request_hash in seen_hashes:
                    bucket["duplicates"] += 1
                seen_hashes.add(e.request_hash)

        timeline_labels = sorted(timeline_buckets.keys())
        request_series = [timeline_buckets[k]["requests"] for k in timeline_labels]
        input_token_series = [timeline_buckets[k]["input_tokens"] for k in timeline_labels]
        output_token_series = [timeline_buckets[k]["output_tokens"] for k in timeline_labels]

        cost_series = [
            None if timeline_buckets[k]["cost_unknown"]
            else round(timeline_buckets[k]["cost"], 4)
            for k in timeline_labels
]
        

        # Model usage summary table & chart
        model_groups: Dict[str, List[RequestEvent]] = defaultdict(list)
        for e in events:
            model_groups[e.model].append(e)

        models_summary: List[Dict[str, Any]] = []
        for model_name, m_events in sorted(
            model_groups.items(), key=lambda x: len(x[1]), reverse=True
        ):
            m_cost = self.cost_calculator.estimate(m_events).total_cost_usd
            m_lat = self.latency_analyzer.analyze(m_events).avg_latency_ms
            m_tokens = sum(e.total_tokens for e in m_events)
            m_provider = m_events[0].provider if m_events else "unknown"

            # model duplicate count
            m_fps = self._index_fingerprints(m_events)
            m_dups = sum(len(g) - 1 for g in m_fps.values() if len(g) > 1)

            models_summary.append({
                "model": model_name,
                "provider": m_provider,
                "requests": len(m_events),
                "tokens": m_tokens,
                "input_tokens": sum(e.input_tokens for e in m_events),
                "output_tokens": sum(e.output_tokens for e in m_events),
                "cost": (
                    round(m_cost, 4)
                    if m_cost is not None
                    else None),

                "avg_latency": round(m_lat, 1),
                "duplicates": m_dups,
            })

        return {
            "kpis": {
                "total_requests": total_requests,
                "total_tokens": token_stats.total_tokens,
                "input_tokens": token_stats.total_input_tokens,
                "output_tokens": token_stats.total_output_tokens,
                "avg_latency_ms": round(latency_stats.avg_latency_ms, 1),
                "estimated_cost_usd": (
                    round(cost_est.total_cost_usd, 4)
                    if cost_est.total_cost_usd is not None
                    else None
                ),
                "duplicate_requests": duplicate_count,
                "duplicate_rate_pct": round(duplicate_rate_pct, 1),
                "ecoscore": {
                    "score": ecoscore.score,
                    "grade": ecoscore.grade,
                    "components": ecoscore.components,
                },
                "energy": {
                    "total_wh": energy_est.total_wh,
                    "total_kwh": energy_est.total_kwh,
                },
                "carbon": {
                    "total_gco2": carbon_est.total_gco2,
                    "total_kgco2": carbon_est.total_kgco2,
                },
                "wasted_tokens": wasted_tokens,
                                "wasted_cost_usd": (
                    round(wasted_cost, 4)
                    if wasted_cost is not None
                    else None
                ),
            },
            "latency_distribution": {
                "avg": round(latency_stats.avg_latency_ms, 1),
                "p50": round(latency_stats.p50_latency_ms, 1),
                "p95": round(latency_stats.p95_latency_ms, 1),
                "p99": round(latency_stats.p99_latency_ms, 1),
                "min": round(latency_stats.min_latency_ms, 1),
                "max": round(latency_stats.max_latency_ms, 1),
            },
            "activity_chart": {
                "labels": timeline_labels,
                "requests": request_series,
            },
            "token_chart": {
                "labels": timeline_labels,
                "input_tokens": input_token_series,
                "output_tokens": output_token_series,
            },
            "cost_chart": {
                "labels": timeline_labels,
                "cost": cost_series,
            },
            "models_summary": models_summary,
            "total_stored_events": self._count_stored_events(project=proj_arg),
            "trace_summary": self._get_trace_summary(project=proj_arg),
        }

    def _get_trace_summary(self, project: Optional[str] = None) -> Dict[str, Any]:
        """Return lightweight SQL-aggregated summary of persisted logical traces."""
        if hasattr(self.storage, "get_trace_aggregate_stats"):
            try:
                return self.storage.get_trace_aggregate_stats(project=project)  # type: ignore[no-any-return]
            except Exception:
                pass
        try:
            total = self.storage.count_traces(project=project)
        except NotImplementedError:
            total = 0
        return {"total_traces": total}

    def get_requests(
        self,
        search: Optional[str] = None,
        provider: Optional[str] = None,
        model: Optional[str] = None,
        duplicate_filter: Optional[str] = None,  # 'all', 'unique', 'repeated'
        time_range: str = "all",
        sort_by: str = "timestamp",  # 'timestamp', 'latency', 'cost', 'tokens'
        sort_order: str = "desc",   # 'asc', 'desc'
        limit: int = 50,
        offset: int = 0,
        project: Optional[str] = None,
        content_consent_fn: Optional[Callable[[Optional[str]], bool]] = None,
    ) -> Dict[str, Any]:
        """Fetch and filter individual request records."""
        proj_arg = self._normalize_project(project)
        total_stored = self._count_stored_events(project=proj_arg)
        prov_arg = provider if (provider and provider != "all") else None
        model_arg = model if (model and model != "all") else None

        if (
            total_stored > 1000
            and not search
            and duplicate_filter in (None, "all")
            and time_range == "all"
            and sort_by == "timestamp"
            and sort_order.lower() == "desc"
        ):
            total_filtered = self._count_stored_events(
                provider=prov_arg, model=model_arg, project=proj_arg
            )
            try:
                paginated = self.storage.get_events(  # type: ignore[call-arg]
                    provider=prov_arg,
                    model=model_arg,
                    limit=limit,
                    offset=offset,
                    project=proj_arg,
                )
            except TypeError:
                paginated = self.storage.get_events(
                    provider=prov_arg, model=model_arg, limit=limit, offset=offset
                )
                if proj_arg is not None:
                    paginated = [e for e in paginated if e.project == proj_arg]

            if hasattr(self.storage, "get_request_hash_occurrences"):
                event_fp_info = self.storage.get_request_hash_occurrences(  # type: ignore[attr-defined]
                    [e.request_hash for e in paginated], project=proj_arg
                )
            else:
                fp_groups = self._index_fingerprints(self._get_all_events(project=proj_arg))
                event_fp_info = {
                    ev.request_id: {
                        "is_duplicate": idx > 0,
                        "occurrence_number": idx + 1,
                        "total_occurrences": len(group),
                    }
                    for group in fp_groups.values()
                    for idx, ev in enumerate(group)
                }

            rows = []
            for e in paginated:
                cost = self._calculate_event_cost(e)
                fp = event_fp_info.get(
                    e.request_id,
                    {"is_duplicate": False, "occurrence_number": 1, "total_occurrences": 1},
                )
                rows.append(
                    {
                        "request_id": e.request_id,
                        "session_id": e.session_id,
                        "project": e.project,
                        "timestamp": e.timestamp.isoformat() if e.timestamp else None,
                        "provider": e.provider,
                        "model": e.model,
                        "request_hash": e.request_hash,
                        "input_tokens": e.input_tokens,
                        "output_tokens": e.output_tokens,
                        "total_tokens": e.total_tokens,
                        "latency_ms": round(e.latency_ms, 1),
                        "estimated_cost_usd": round(cost, 5) if cost is not None else None,
                        "is_duplicate": fp["is_duplicate"],
                        "occurrence_number": fp["occurrence_number"],
                        "total_occurrences": fp["total_occurrences"],
                    }
                )
            if hasattr(self.storage, "get_request_filter_options"):
                filter_opts = self.storage.get_request_filter_options(project=proj_arg)  # type: ignore[attr-defined]
                distinct_providers = list(filter_opts.get("providers", []))
                distinct_models = list(filter_opts.get("models", []))
            else:
                all_ev_for_opts = self._get_all_events(project=proj_arg)
                distinct_providers = sorted(list({e.provider for e in all_ev_for_opts if e.provider}))
                distinct_models = sorted(list({e.model for e in all_ev_for_opts if e.model}))
            return {
                "total": total_filtered,
                "limit": limit,
                "offset": offset,
                "requests": rows,
                "filter_options": {
                    "providers": distinct_providers,
                    "models": distinct_models,
                },
            }

        all_events = self._get_all_events(project=proj_arg)
        events = self._filter_events_by_time(all_events, time_range)

        # Compute occurrence counts across the entire dataset
        fp_groups = self._index_fingerprints(all_events)
        event_fp_info: Dict[str, Dict[str, Any]] = {}

        for h, group in fp_groups.items():
            for idx, e in enumerate(group):
                event_fp_info[e.request_id] = {
                    "is_duplicate": idx > 0,
                    "occurrence_number": idx + 1,
                    "total_occurrences": len(group),
                    "first_seen": group[0].timestamp.isoformat() if group[0].timestamp else None,
                    "last_seen": group[-1].timestamp.isoformat() if group[-1].timestamp else None,
                }

        # Apply search and filters
        filtered: List[RequestEvent] = []
        search_lower = search.strip().lower() if search else None

        for e in events:
            # Provider filter
            if provider and provider != "all" and e.provider.lower() != provider.lower():
                continue

            # Model filter
            if model and model != "all" and e.model.lower() != model.lower():
                continue

            # Duplicate filter
            fp_info = event_fp_info.get(e.request_id, {"is_duplicate": False})
            if duplicate_filter == "unique" and fp_info["is_duplicate"]:
                continue
            if duplicate_filter == "repeated" and not fp_info["is_duplicate"]:
                continue

            # Text search (match raw prompt/response only when content consent allows)
            if search_lower:
                allow_content_search = (
                    True if content_consent_fn is None else bool(content_consent_fn(e.project))
                )
                prompt_str = str(e.prompt).lower() if allow_content_search else ""
                response_str = str(e.response or "").lower() if allow_content_search else ""
                hash_str = str(e.request_hash or "").lower()
                req_id = str(e.request_id).lower()

                if not (
                    search_lower in prompt_str
                    or search_lower in response_str
                    or search_lower in hash_str
                    or search_lower in req_id
                    or search_lower in e.model.lower()
                    or search_lower in e.provider.lower()
                ):
                    continue

            filtered.append(e)

        # Sorting
        reverse = sort_order.lower() == "desc"
        if sort_by == "latency":
            filtered.sort(key=lambda x: x.latency_ms, reverse=reverse)
        elif sort_by == "cost":
            filtered.sort(key=lambda x: self._calculate_event_cost(x) or 0.0, reverse=reverse)
        elif sort_by == "tokens":
            filtered.sort(key=lambda x: x.total_tokens, reverse=reverse)
        else:  # timestamp
            filtered.sort(
                key=lambda x: x.timestamp or datetime.min.replace(tzinfo=timezone.utc),
                reverse=reverse,
            )

        total_filtered = len(filtered)
        paginated = filtered[offset : offset + limit]

        # Serialize rows with computed fields
        rows = []
        for e in paginated:
            fp_info = event_fp_info.get(e.request_id, {
                "is_duplicate": False,
                "occurrence_number": 1,
                "total_occurrences": 1,
            })
            cost = self._calculate_event_cost(e)
            rows.append({
                "request_id": e.request_id,
                "session_id": e.session_id,
                "project": e.project,
                "timestamp": e.timestamp.isoformat() if e.timestamp else None,
                "provider": e.provider,
                "model": e.model,
                "request_hash": e.request_hash,
                "input_tokens": e.input_tokens,
                "output_tokens": e.output_tokens,
                "total_tokens": e.total_tokens,
                "latency_ms": round(e.latency_ms, 1),
                "estimated_cost_usd": (
                    round(cost, 5)
                    if cost is not None
                    else None),
                "is_duplicate": fp_info["is_duplicate"],
                "occurrence_number": fp_info["occurrence_number"],
                "total_occurrences": fp_info["total_occurrences"],
            })

        # Distinct providers & models for filter dropdowns
        distinct_providers = sorted(list({e.provider for e in all_events}))
        distinct_models = sorted(list({e.model for e in all_events}))

        return {
            "total": total_filtered,
            "limit": limit,
            "offset": offset,
            "requests": rows,
            "filter_options": {
                "providers": distinct_providers,
                "models": distinct_models,
            },
        }

    def get_request_details(self, request_id: str) -> Optional[Dict[str, Any]]:
        """Fetch complete details for a single request."""
        event = self.storage.get_event(request_id)
        if event is None:
            return None

        all_events = self._get_all_events()
        fp_groups = self._index_fingerprints(all_events)
        group = fp_groups.get(event.request_hash, []) if event.request_hash else []

        occurrence_idx = 1
        original_request_id = None
        for idx, item in enumerate(group):
            if item.request_id == event.request_id:
                occurrence_idx = idx + 1
            if idx == 0:
                original_request_id = item.request_id

        cost = self._calculate_event_cost(event)

        # Format prompt nicely
        prompt_display = event.prompt
        if isinstance(prompt_display, list):
            prompt_display_formatted = json.dumps(prompt_display, indent=2)
        elif isinstance(prompt_display, dict):
            prompt_display_formatted = json.dumps(prompt_display, indent=2)
        else:
            prompt_display_formatted = str(prompt_display)

        return {
            "basic": {
                "request_id": event.request_id,
                "timestamp": event.timestamp.isoformat() if event.timestamp else None,
                "provider": event.provider,
                "model": event.model,
                "session_id": event.session_id,
                "project": event.project,
            },
            "fingerprint": {
                "hash": event.request_hash,
                "occurrences": len(group) if group else 1,
                "occurrence_number": occurrence_idx,
                "first_seen": group[0].timestamp.isoformat() if group and group[0].timestamp else None,
                "last_seen": group[-1].timestamp.isoformat() if group and group[-1].timestamp else None,
                "original_request_id": original_request_id if occurrence_idx > 1 else None,
            },
            "usage": {
                "input_tokens": event.input_tokens,
                "output_tokens": event.output_tokens,
                "total_tokens": event.total_tokens,
                "latency_ms": round(event.latency_ms, 2),
                "estimated_cost_usd": round(cost, 6) if cost is not None else None,
            },
            "content": {
                "prompt": prompt_display_formatted,
                "response": event.response or "(None)",
            },
            "duplicate_status": {
                "is_duplicate": occurrence_idx > 1,
                "status_label": "Repeated Request" if occurrence_idx > 1 else "Unique Request",
                "occurrence_text": (
                    f"Occurrence #{occurrence_idx} of {len(group)} with this fingerprint"
                    if group
                    else "Unhashed request (not grouped as duplicate)"
                ),
            },
            "metadata": event.metadata or {},
        }

    def get_fingerprints(
        self,
        search: Optional[str] = None,
        provider: Optional[str] = None,
        model: Optional[str] = None,
        sort_by: str = "occurrences",  # 'occurrences', 'tokens', 'cost', 'last_seen'
        sort_order: str = "desc",
        limit: int = 50,
        offset: int = 0,
        project: Optional[str] = None,
        content_consent_fn: Optional[Callable[[Optional[str]], bool]] = None,
    ) -> Dict[str, Any]:
        """Aggregate and analyze request fingerprints."""
        all_events = self._get_all_events(project=project)
        groups = self._index_fingerprints(all_events)

        records = []
        total_unique_fps = len(groups)
        repeated_fps_count = 0
        total_wasted_tokens = 0
        total_wasted_cost: Optional[float] = 0.0

        for h, evts in groups.items():
            occurrences = len(evts)
            repeats = evts[1:] if occurrences > 1 else []
            if occurrences > 1:
                repeated_fps_count += 1
                total_wasted_tokens += sum(e.total_tokens for e in repeats)
                repeat_costs = [self._calculate_event_cost(e) for e in repeats]
                if any(c is None for c in repeat_costs):
                    total_wasted_cost = None
                elif total_wasted_cost is not None:
                    total_wasted_cost += sum(repeat_costs)

            first_evt = evts[0]
            last_evt = evts[-1]
            tot_tokens = sum(e.total_tokens for e in evts)
            all_costs = [self._calculate_event_cost(e) for e in evts]
            if any(c is None for c in all_costs):
                tot_cost = None
            else:
                tot_cost = sum(all_costs)

            if occurrences > 1:
                repeat_costs = [self._calculate_event_cost(e) for e in repeats]
                if any(c is None for c in repeat_costs):
                    potential_savings_cost_usd = None
                else:
                    potential_savings_cost_usd = round(sum(repeat_costs), 5)
            else:
                potential_savings_cost_usd = 0.0

            # Prompt snippet (omitted unless content consent allows)
            consented = (
                True
                if content_consent_fn is None
                else bool(content_consent_fn(first_evt.project))
            )
            if consented:
                p = first_evt.prompt
                if isinstance(p, list):
                    preview: Optional[str] = " ".join(
                        [str(m.get("content", "")) for m in p if isinstance(m, dict)]
                    )
                else:
                    preview = str(p)
                preview = (preview[:100] + "...") if len(preview) > 100 else preview
            else:
                preview = None

            record = {
                "fingerprint": h,
                "occurrences": occurrences,
                "duplicate_count": occurrences - 1,
                "first_seen": first_evt.timestamp.isoformat() if first_evt.timestamp else None,
                "last_seen": last_evt.timestamp.isoformat() if last_evt.timestamp else None,
                "model": first_evt.model,
                "provider": first_evt.provider,
                "prompt_preview": preview,
                "total_tokens": tot_tokens,
                "estimated_cost_usd": round(tot_cost, 5) if tot_cost is not None else None,
                "potential_savings_tokens": sum(e.total_tokens for e in repeats) if occurrences > 1 else 0,
                "potential_savings_cost_usd": potential_savings_cost_usd,
            }

            # Filter
            if provider and provider != "all" and record["provider"].lower() != provider.lower():
                continue
            if model and model != "all" and record["model"].lower() != model.lower():
                continue
            if search:
                s = search.lower()
                preview_search = preview.lower() if (consented and preview) else ""
                if not (s in h.lower() or s in preview_search or s in record["model"].lower()):
                    continue

            records.append(record)

        # Sorting
        reverse = sort_order.lower() == "desc"
        if sort_by == "tokens":
            records.sort(key=lambda x: x["total_tokens"], reverse=reverse)
        elif sort_by == "cost":
            records.sort(key=lambda x: x["estimated_cost_usd"] or 0.0, reverse=reverse)
        elif sort_by == "last_seen":
            records.sort(key=lambda x: x["last_seen"] or "", reverse=reverse)
        elif sort_by == "savings":
            records.sort(key=lambda x: x["potential_savings_tokens"], reverse=reverse)
        else:  # occurrences
            records.sort(key=lambda x: x["occurrences"], reverse=reverse)

        paginated = records[offset : offset + limit]

        return {
            "total": len(records),
            "summary": {
                "unique_fingerprints": total_unique_fps,
                "repeated_fingerprints": repeated_fps_count,
                "potential_savings_tokens": total_wasted_tokens,
                "potential_savings_cost_usd": (
                    round(total_wasted_cost, 4)
                    if total_wasted_cost is not None
                    else None
                ),
            },
            "fingerprints": paginated,
        }

    def get_models_comparison(self, project: Optional[str] = None) -> Dict[str, Any]:
        """Aggregate model performance and cost metrics without ranking or declaring winners."""
        all_events = self._get_all_events(project=project)
        groups: Dict[str, List[RequestEvent]] = defaultdict(list)
        for e in all_events:
            groups[e.model].append(e)

        models_list: List[Dict[str, Any]] = []
        for model_name, evts in groups.items():
            lat_stats = self.latency_analyzer.analyze(evts)
            cost_est = self.cost_calculator.estimate(evts)
            token_stats = self.token_analyzer.analyze(evts)

            # Duplicates for this model
            fp_groups = self._index_fingerprints(evts)
            dups = sum(len(g) - 1 for g in fp_groups.values() if len(g) > 1)
            dup_rate = (dups / len(evts) * 100) if evts else 0.0

            models_list.append({
                "model": model_name,
                "provider": evts[0].provider if evts else "unknown",
                "requests": len(evts),
                "input_tokens": token_stats.total_input_tokens,
                "output_tokens": token_stats.total_output_tokens,
                "total_tokens": token_stats.total_tokens,
                "avg_latency_ms": round(lat_stats.avg_latency_ms, 1),
                "p50_latency_ms": round(lat_stats.p50_latency_ms, 1),
                "p95_latency_ms": round(lat_stats.p95_latency_ms, 1),
                "p99_latency_ms": round(lat_stats.p99_latency_ms, 1),
                "estimated_cost_usd": (round(cost_est.total_cost_usd, 4)if cost_est.total_cost_usd is not None else None),
                "duplicate_count": dups,
                "duplicate_rate_pct": round(dup_rate, 1),
            })

        # Sort naturally by request count descending (standard table default)
        models_list.sort(key=lambda x: x["requests"], reverse=True)

        return {
            "total_models": len(models_list),
            "models": models_list,
        }

    def get_analytics(
        self, time_range: str = "all", project: Optional[str] = None
    ) -> Dict[str, Any]:
        """Detailed analytical views for request volume, tokens, cost, latency, and efficiency."""
        all_events = self._get_all_events(project=project)
        events = self._filter_events_by_time(all_events, time_range)

        # 1. Timeline series (volume, tokens, cost, unique vs repeated)
        timeline: Dict[str, Dict[str, Any]] = defaultdict(
            lambda: {
                "requests": 0,
                "unique_requests": 0,
                "repeated_requests": 0,
                "input_tokens": 0,
                "output_tokens": 0,
                "cost": 0.0,
                "cost_unknown": False,
                "latencies": [],
            }
        )

        date_format = "%Y-%m-%d %H:00" if time_range in ("24h",) else "%Y-%m-%d"
        sorted_events = sorted(events, key=lambda x: x.timestamp or datetime.min.replace(tzinfo=timezone.utc))

        seen_hashes = set()
        for e in sorted_events:
            ts = e.timestamp or datetime.now(timezone.utc)
            bucket = ts.strftime(date_format)
            timeline[bucket]["requests"] += 1
            timeline[bucket]["input_tokens"] += e.input_tokens
            timeline[bucket]["output_tokens"] += e.output_tokens
            
            event_cost = self._calculate_event_cost(e)

            if event_cost is None:
                timeline[bucket]["cost_unknown"] = True
            elif not timeline[bucket]["cost_unknown"]:
                timeline[bucket]["cost"] += event_cost

            timeline[bucket]["latencies"].append(e.latency_ms)

            if e.request_hash:
                if e.request_hash in seen_hashes:
                    timeline[bucket]["repeated_requests"] += 1
                else:
                    timeline[bucket]["unique_requests"] += 1
                    seen_hashes.add(e.request_hash)
            else:
                timeline[bucket]["unique_requests"] += 1

        labels = sorted(timeline.keys())
        requests_series = [timeline[k]["requests"] for k in labels]
        unique_series = [timeline[k]["unique_requests"] for k in labels]
        repeated_series = [timeline[k]["repeated_requests"] for k in labels]
        input_tokens_series = [timeline[k]["input_tokens"] for k in labels]
        output_tokens_series = [timeline[k]["output_tokens"] for k in labels]
        cost_series = [
            None if timeline[k]["cost_unknown"]
            else round(timeline[k]["cost"], 4)
            for k in labels
        ]

        # Latency percentiles over time
        avg_latency_series = []
        for k in labels:
            lats = timeline[k]["latencies"]
            avg_latency_series.append(round(sum(lats) / len(lats), 1) if lats else 0.0)

        # 2. Provider distribution
        provider_counts: Dict[str, int] = defaultdict(int)
        provider_tokens: Dict[str, int] = defaultdict(int)
        provider_cost: Dict[str, float] = defaultdict(float)
        provider_cost_unknown: Dict[str, bool] = defaultdict(bool)
        for e in events:
            provider_counts[e.provider] += 1
            provider_tokens[e.provider] += e.total_tokens
            c = self._calculate_event_cost(e)
            if c is None:
                provider_cost_unknown[e.provider] = True
            elif not provider_cost_unknown[e.provider]:
                provider_cost[e.provider] += c

        # 3. Model distribution
        model_counts: Dict[str, int] = defaultdict(int)
        model_tokens: Dict[str, int] = defaultdict(int)
        for e in events:
            model_counts[e.model] += 1
            model_tokens[e.model] += e.total_tokens

        # 4. Overall Efficiency Report
        fp_groups = self._index_fingerprints(events)
        dups = sum(
            len(g) - 1 for g in fp_groups.values() if len(g) > 1
        )
        wasted_toks = sum(
            sum(e.total_tokens for e in g[1:])
            for g in fp_groups.values()
            if len(g) > 1
        )

        lat_stats = self.latency_analyzer.analyze(events)

        efficiency_report = self.efficiency_analyzer.analyze(
            events=events,
            latency=lat_stats,
        )

        return {
            "timeline": {
                "labels": labels,
                "requests": requests_series,
                "unique_requests": unique_series,
                "repeated_requests": repeated_series,
                "input_tokens": input_tokens_series,
                "output_tokens": output_tokens_series,
                "cost": cost_series,
                "avg_latency": avg_latency_series,
            },
            "providers": {
                "labels": list(provider_counts.keys()),
                "requests": [provider_counts[k] for k in provider_counts],
                "tokens": [provider_tokens[k] for k in provider_counts],
                "cost": [
                    None if provider_cost_unknown[k] else round(provider_cost[k], 4)
                    for k in provider_counts
                ],
            },
            "models": {
                "labels": list(model_counts.keys()),
                "requests": [model_counts[k] for k in model_counts],
                "tokens": [model_tokens[k] for k in model_counts],
            },
            "efficiency": {
                "score": efficiency_report.efficiency_score,
                "total_requests": efficiency_report.total_requests,
                "duplicate_count": efficiency_report.duplicate_count,
                "estimated_wasted_tokens": efficiency_report.estimated_wasted_tokens,
                "unique_ratio": round((len(events) - dups) / len(events), 4) if events else 1.0,
                "recommendations": efficiency_report.recommendations,
            },
            "latency_summary": {
                "avg": round(lat_stats.avg_latency_ms, 1),
                "p50": round(lat_stats.p50_latency_ms, 1),
                "p95": round(lat_stats.p95_latency_ms, 1),
                "p99": round(lat_stats.p99_latency_ms, 1),
                "min": round(lat_stats.min_latency_ms, 1),
                "max": round(lat_stats.max_latency_ms, 1),
            },
        }

    def get_recommendations(
        self,
        project: Optional[str] = None,
        *,
        content_consent_fn: Optional[Callable[[Optional[str]], bool]] = None,
    ) -> List[Dict[str, Any]]:
        """Generate transparent, rule-based recommendations derived strictly from real data."""
        all_events = self._get_all_events(project=project)
        if not all_events:
            return []

        recommendations: List[Dict[str, Any]] = []

        # Rule 1: Overall Caching Opportunity via EcoTrace CachingStrategy
        caching_res = self.caching_strategy.evaluate(all_events)
        if caching_res.applicable:
            dups = caching_res.estimated_savings.get("requests_avoided", caching_res.estimated_savings.get("duplicate_requests", 0))
            wasted_toks = caching_res.estimated_savings.get("tokens_avoided", caching_res.estimated_savings.get("tokens", 0))
            fp_groups = self._index_fingerprints(all_events)
            repeat_costs = [
                self._calculate_event_cost(e)
                for g in fp_groups.values()
                if len(g) > 1
                for e in g[1:]
            ]
            if any(c is None for c in repeat_costs):
                cost_evidence_str = "unpriced"
                cost_impact_str = "unpriced"
            else:
                wasted_cost = sum(repeat_costs)
                cost_evidence_str = f"${wasted_cost:.4f}"
                cost_impact_str = f"${wasted_cost:.4f} in"

            recommendations.append({
                "id": "rec_duplicate_caching",
                "category": "Caching & Latency",
                "priority": "High" if dups >= 5 else "Medium",
                "observation": f"Deterministic request analysis identified {dups} redundant execution(s) across identical request fingerprints.",
                "evidence": f"{dups} duplicate request occurrences detected; {wasted_toks:,} total tokens consumed unnecessarily; {cost_evidence_str} estimated API expenditure on repeated calls.",
                "suggested_action": "Deploy response caching (e.g. in-memory LRU or Redis key-value store) indexed by deterministic SHA-256 request fingerprint with an application-specific TTL.",
                "expected_impact": f"Eliminates up to {wasted_toks:,} redundant tokens, avoids {cost_impact_str} duplicate API costs, and reduces response latency to ~0 ms for cache hits.",
                "confidence": "High (100% deterministic SHA-256 fingerprint match across recorded events)",
            })

        # Rule 2: Top individual high-frequency duplicate fingerprints
        fp_groups = self._index_fingerprints(all_events)
        high_freq_fps = [(h, g) for h, g in fp_groups.items() if len(g) > 2]
        high_freq_fps.sort(key=lambda x: len(x[1]), reverse=True)

        for idx, (h, group) in enumerate(high_freq_fps[:3]):
            cnt = len(group)
            repeats = group[1:]
            w_tokens = sum(e.total_tokens for e in repeats)
            repeat_costs = [self._calculate_event_cost(e) for e in repeats]
            if any(c is None for c in repeat_costs):
                cost_evidence_str = "unpriced"
                cost_impact_str = "unpriced"
            else:
                w_cost = sum(repeat_costs)
                cost_evidence_str = f"${w_cost:.4f}"
                cost_impact_str = f"${w_cost:.4f}"
            model_name = group[0].model
            consented = (
                True
                if content_consent_fn is None
                else bool(content_consent_fn(group[0].project))
            )
            preview_note = ""
            if consented:
                p = group[0].prompt
                preview = str(p)[:80] + ("..." if len(str(p)) > 80 else "")
                preview_note = f" Prompt preview: '{preview}'."

            recommendations.append({
                "id": f"rec_fingerprint_{h[:8]}",
                "category": "Prompt Specific Caching",
                "priority": "Medium",
                "observation": f"Fingerprint '{h[:12]}...' on model '{model_name}' was executed {cnt} times.",
                "evidence": f"{cnt} exact occurrences recorded.{preview_note} Total waste across repetitions: {w_tokens:,} tokens, {cost_evidence_str}.",
                "suggested_action": f"Pin or cache the static output for this prompt in the client application layer before dispatching to {model_name}.",
                "expected_impact": f"Directly saves ~{w_tokens:,} tokens and {cost_impact_str} with zero risk of prompt drift.",
                "confidence": f"High ({cnt} exact matches recorded in local telemetry)",
            })

        # Rule 3: Latency Distribution & Tail Latency
        lat_stats = self.latency_analyzer.analyze(all_events)
        if lat_stats.request_count >= 5 and lat_stats.avg_latency_ms > 0:
            tail_ratio = lat_stats.p99_latency_ms / lat_stats.avg_latency_ms
            if tail_ratio >= 2.5:
                recommendations.append({
                    "id": "rec_tail_latency",
                    "category": "Performance & Reliability",
                    "priority": "Medium",
                    "observation": f"P99 latency ({lat_stats.p99_latency_ms:.1f} ms) is {tail_ratio:.1f}x higher than average latency ({lat_stats.avg_latency_ms:.1f} ms).",
                    "evidence": f"Avg: {lat_stats.avg_latency_ms:.1f} ms, P50: {lat_stats.p50_latency_ms:.1f} ms, P95: {lat_stats.p95_latency_ms:.1f} ms, P99: {lat_stats.p99_latency_ms:.1f} ms, Max: {lat_stats.max_latency_ms:.1f} ms across {lat_stats.request_count} requests.",
                    "suggested_action": "Set aggressive client timeouts with exponential backoff or enable streaming responses to decrease perceived time-to-first-token for long completions.",
                    "expected_impact": "Reduces worst-case wait times for the slowest 1-5% of user-facing requests.",
                    "confidence": f"High (Computed from distribution of {lat_stats.request_count} logged latency measurements)",
                })

        # Rule 4: Model Cost Concentration
        cost_by_model: Dict[str, float] = defaultdict(float)
        tokens_by_model: Dict[str, int] = defaultdict(int)
        model_cost_unknown: Dict[str, bool] = defaultdict(bool)
        for e in all_events:
            c = self._calculate_event_cost(e)
            if c is None:
                model_cost_unknown[e.model] = True
            elif not model_cost_unknown[e.model]:
                cost_by_model[e.model] += c
            tokens_by_model[e.model] += e.total_tokens

        total_cost = sum(cost_by_model.values())
        if total_cost > 0 and not any(model_cost_unknown.values()):
            for m_name, m_cost in cost_by_model.items():
                pct = (m_cost / total_cost) * 100
                if pct >= 65 and len(cost_by_model) > 1:
                    recommendations.append({
                        "id": f"rec_cost_concentration_{m_name}",
                        "category": "Cost Management",
                        "priority": "Low",
                        "observation": f"Model '{m_name}' accounts for {pct:.1f}% of total estimated AI expenditure (${m_cost:.4f} of ${total_cost:.4f}).",
                        "evidence": f"{tokens_by_model[m_name]:,} total tokens consumed on {m_name}, generating ${m_cost:.4f} in estimated fees.",
                        "suggested_action": f"Review whether all requests routed to '{m_name}' strictly require its capabilities or if lightweight models (e.g. mini/flash variants) suffice for simple prompts.",
                        "expected_impact": "Potential 40-70% cost reduction on high-volume, low-complexity subtasks.",
                        "confidence": "Moderate (Requires domain evaluation of prompt complexity)",
                    })

        return recommendations

    def get_settings_info(self) -> Dict[str, Any]:
        """Fetch system, storage, and pricing configuration details."""
        storage_type = "SQLite" if isinstance(self.storage, SQLiteStorage) else "Memory"
        file_size_bytes = 0
        if os.path.exists(self.db_path):
            file_size_bytes = os.path.getsize(self.db_path)

        all_events = self._get_all_events()

        return {
            "storage": {
                "type": storage_type,
                "db_path": self.db_path,
                "file_size_bytes": file_size_bytes,
                "file_size_formatted": f"{file_size_bytes / 1024:.1f} KB" if file_size_bytes < 1048576 else f"{file_size_bytes / 1048576:.2f} MB",
                "total_events": len(all_events),
                "journal_mode": "WAL",
            },
            "pricing": self.cost_calculator._pricing,
            "environmental_constants": {
                "wh_per_1k_tokens": self.energy_estimator._rate,
                "grid_intensity_gco2_kwh": self.carbon_estimator._grid_intensity,
            },
        }

    def clear_database(self) -> None:
        """Clear all stored events and traces from database."""
        self.storage.clear()

    def get_projects(self) -> List[str]:
        """Return sorted distinct non-empty project names across events and traces."""
        if hasattr(self.storage, "get_distinct_projects"):
            try:
                return list(self.storage.get_distinct_projects())  # type: ignore[attr-defined]
            except Exception:
                pass
        projects: set[str] = set()
        for e in self._get_all_events():
            if e.project and e.project.strip():
                projects.add(e.project.strip())
        for t in self._get_all_traces():
            if t.project and t.project.strip():
                projects.add(t.project.strip())
        return sorted(projects)

    def get_live_signature(self, project: Optional[str] = None) -> Dict[str, Any]:
        """Return lightweight counts and timestamps for dashboard auto-refresh checks."""
        proj_arg = self._normalize_project(project)
        if hasattr(self.storage, "get_live_signature"):
            try:
                return dict(self.storage.get_live_signature(project=proj_arg))  # type: ignore[attr-defined]
            except Exception:
                pass
        events = self._get_all_events(project=proj_arg)
        traces = self._get_all_traces(project=proj_arg)
        ev_latest = max((e.timestamp.isoformat() for e in events if e.timestamp), default="")
        tr_latest = max((t.started_at.isoformat() for t in traces if t.started_at), default="")
        return {
            "event_count": len(events),
            "trace_count": len(traces),
            "latest_event_at": ev_latest or None,
            "latest_trace_at": tr_latest or None,
            "signature": f"{len(events)}:{ev_latest}|{len(traces)}:{tr_latest}",
        }

    def _get_all_traces(self, project: Optional[str] = None, limit: int = 10000) -> List[Trace]:
        try:
            return self.storage.get_traces(project=project, limit=limit)
        except NotImplementedError:
            return []

    def _event_to_trace(self, event: RequestEvent) -> Trace:
        """Project an unlinked RequestEvent into a 1-span, 1-attempt Trace view."""
        ts = event.timestamp or datetime.now(timezone.utc)
        trace_id = event.trace_id or f"evt-{event.request_id}"
        span_id = f"span-{event.request_id}"
        attempt_id = event.attempt_id or f"att-{event.request_id}"

        rep_in: Optional[int] = None
        rep_out: Optional[int] = None
        rep_tot: Optional[int] = None
        if event.usage_available:
            rep_in = (
                event.reported_input_tokens
                if event.reported_input_tokens is not None
                else event.input_tokens
            )
            rep_out = (
                event.reported_output_tokens
                if event.reported_output_tokens is not None
                else event.output_tokens
            )
            rep_tot = (
                event.reported_total_tokens
                if event.reported_total_tokens is not None
                else event.total_tokens
            )

        att = ProviderAttempt(
            attempt_id=attempt_id,
            trace_id=trace_id,
            span_id=span_id,
            provider=event.provider,
            model=event.model,
            attempt_number=1,
            started_at=ts,
            ended_at=ts,
            latency_ms=event.latency_ms,
            status=event.status or TelemetryStatus.SUCCESS.value,
            error_type=event.error_type,
            error_message=event.error_message,
            reported_input_tokens=rep_in,
            reported_output_tokens=rep_out,
            reported_total_tokens=rep_tot,
            usage_available=bool(event.usage_available),
            usage_source=(
                event.usage_source
                if event.usage_available
                else UsageSource.UNAVAILABLE.value
            ),
            request_hash=event.request_hash,
            prompt=event.prompt if event.content_captured else None,
            response=event.response if event.content_captured else None,
            content_captured=bool(event.content_captured),
            metadata=dict(event.metadata or {}),
        )
        span = Span(
            span_id=span_id,
            trace_id=trace_id,
            name="llm_request",
            kind="llm",
            started_at=ts,
            ended_at=ts,
            duration_ms=event.latency_ms,
            status=event.status or TelemetryStatus.SUCCESS.value,
            error_type=event.error_type,
            error_message=event.error_message,
            attempts=[att],
        )
        trace_name = "tracked_request"
        if isinstance(event.metadata, dict):
            trace_name = str(
                event.metadata.get("request_type")
                or event.metadata.get("endpoint")
                or event.metadata.get("feature")
                or "tracked_request"
            )
        return Trace(
            trace_id=trace_id,
            session_id=event.session_id,
            project=event.project,
            name=trace_name,
            started_at=ts,
            ended_at=ts,
            duration_ms=event.latency_ms,
            status=event.status or TelemetryStatus.SUCCESS.value,
            error_type=event.error_type,
            error_message=event.error_message,
            metadata={
                **(event.metadata or {}),
                "_source": "request_event",
                "_request_id": event.request_id,
            },
            spans=[span],
            request_event_ids=[event.request_id],
        )

    def _get_combined_traces(
        self, project: Optional[str] = None, limit: int = 10000
    ) -> List[Trace]:
        """Return persisted traces plus unlinked RequestEvents projected as single-attempt traces."""
        proj_arg = self._normalize_project(project)
        persisted = self._get_all_traces(project=proj_arg, limit=limit)
        events = self._get_all_events(limit=limit, project=proj_arg)

        known_trace_ids = {t.trace_id for t in persisted}
        known_event_ids = {eid for t in persisted for eid in t.request_event_ids}

        combined = list(persisted)
        for ev in events:
            if ev.request_id in known_event_ids:
                continue
            if ev.trace_id and ev.trace_id in known_trace_ids:
                continue
            combined.append(self._event_to_trace(ev))

        combined.sort(
            key=lambda t: t.started_at or datetime.min.replace(tzinfo=timezone.utc),
            reverse=True,
        )
        return combined

    def _trace_fingerprint(self, trace: Trace) -> Optional[str]:
        att = trace.final_attempt or (trace.all_attempts[-1] if trace.all_attempts else None)
        if att is None:
            return None
        if att.request_hash:
            return att.request_hash
        if att.content_captured and att.prompt is not None:
            return hash_request(att.prompt, att.model, att.provider)
        return None

    def get_traces(
        self,
        project: Optional[str] = None,
        status: Optional[str] = None,
        provider: Optional[str] = None,
        model: Optional[str] = None,
        search: Optional[str] = None,
        duplicate_filter: Optional[str] = None,
        time_range: str = "all",
        limit: int = 50,
        offset: int = 0,
        content_consent_fn: Optional[Callable[[Optional[str]], bool]] = None,
    ) -> Dict[str, Any]:
        """List logical traces and tracked request events with span/attempt summaries."""
        proj_arg = self._normalize_project(project)
        status_arg = status if (status and status != "all") else None
        prov_arg = provider if (provider and provider != "all") else None
        model_arg = model if (model and model != "all") else None

        all_traces = self._get_combined_traces(project=proj_arg)

        # Compute deterministic duplicate info chronologically across all traces in scope
        fp_groups: Dict[str, List[Trace]] = defaultdict(list)
        for t in sorted(
            all_traces,
            key=lambda x: x.started_at or datetime.min.replace(tzinfo=timezone.utc),
        ):
            fp = self._trace_fingerprint(t)
            if fp:
                fp_groups[fp].append(t)

        dup_info: Dict[str, Dict[str, Any]] = {}
        for _, grp in fp_groups.items():
            for idx, t in enumerate(grp):
                dup_info[t.trace_id] = {
                    "is_duplicate": idx > 0,
                    "occurrence_number": idx + 1,
                    "total_occurrences": len(grp),
                }

        engine = WorkloadAnalyticsEngine(cost_calculator=self.cost_calculator)
        filtered = engine.filter_traces(
            all_traces,
            AnalyticsFilter(
                project=proj_arg,
                provider=prov_arg,
                model=model_arg,
                time_range=time_range,
            ),
        )
        if status_arg:
            filtered = [t for t in filtered if t.status == status_arg]

        if duplicate_filter == "unique":
            filtered = [
                t for t in filtered if not dup_info.get(t.trace_id, {}).get("is_duplicate", False)
            ]
        elif duplicate_filter == "repeated":
            filtered = [
                t for t in filtered if dup_info.get(t.trace_id, {}).get("is_duplicate", False)
            ]

        if search and search.strip():
            s = search.strip().lower()
            matched_search: List[Trace] = []
            for t in filtered:
                att = t.final_attempt
                allow_content_search = (
                    True if content_consent_fn is None else bool(content_consent_fn(t.project))
                )
                prompt_s = (
                    str(att.prompt).lower()
                    if (allow_content_search and att and att.content_captured and att.prompt)
                    else ""
                )
                resp_s = (
                    str(att.response).lower()
                    if (allow_content_search and att and att.content_captured and att.response)
                    else ""
                )
                haystack = " ".join(
                    [
                        t.trace_id.lower(),
                        (t.name or "").lower(),
                        (t.project or "").lower(),
                        (t.session_id or "").lower(),
                        (t.final_provider or "").lower(),
                        (t.final_model or "").lower(),
                        prompt_s,
                        resp_s,
                    ]
                )
                if s in haystack:
                    matched_search.append(t)
            filtered = matched_search

        total = len(filtered)
        page = filtered[offset : offset + limit]

        distinct_providers = sorted(
            {
                a.provider
                for t in all_traces
                for a in t.all_attempts
                if a.provider
            }
        )
        distinct_models = sorted(
            {
                a.model
                for t in all_traces
                for a in t.all_attempts
                if a.model
            }
        )

        rows = []
        for t in page:
            d_info = dup_info.get(
                t.trace_id,
                {"is_duplicate": False, "occurrence_number": 1, "total_occurrences": 1},
            )
            att = t.final_attempt
            source = "request_event" if t.metadata.get("_source") == "request_event" else "trace"
            rows.append(
                {
                    "trace_id": t.trace_id,
                    "source": source,
                    "request_id": t.metadata.get("_request_id"),
                    "name": t.name,
                    "project": t.project,
                    "session_id": t.session_id,
                    "status": t.status,
                    "started_at": t.started_at.isoformat() if t.started_at else None,
                    "ended_at": t.ended_at.isoformat() if t.ended_at else None,
                    "duration_ms": t.duration_ms,
                    "span_count": len(t.spans),
                    "total_attempts": t.total_attempts,
                    "failed_attempts": t.failed_attempts,
                    "successful_attempts": t.successful_attempts,
                    "final_provider": t.final_provider,
                    "final_model": t.final_model,
                    "usage_summary": t.usage_summary,
                    "is_duplicate": d_info["is_duplicate"],
                    "occurrence_number": d_info["occurrence_number"],
                    "total_occurrences": d_info["total_occurrences"],
                    "content_captured": bool(att.content_captured) if att else False,
                }
            )
        return {
            "total": total,
            "limit": limit,
            "offset": offset,
            "traces": rows,
            "filter_options": {
                "providers": distinct_providers,
                "models": distinct_models,
            },
        }

    def get_trace_details(self, trace_id: str) -> Optional[Dict[str, Any]]:
        """Retrieve complete hierarchical trace details (or projected RequestEvent details)."""
        trace: Optional[Trace] = None
        try:
            trace = self.storage.get_trace(trace_id)
        except NotImplementedError:
            trace = None

        if trace is None:
            lookup_id = trace_id[4:] if trace_id.startswith("evt-") else trace_id
            ev = self.storage.get_event(lookup_id)
            if ev is None:
                return None
            trace = self._event_to_trace(ev)

        return trace.to_dict()

    def get_provider_analytics(
        self, time_range: str = "all", project: Optional[str] = None
    ) -> Dict[str, Any]:
        """Compute provider & model analytics across traces and tracked events without double counting."""
        proj_arg = self._normalize_project(project)
        traces = self._get_combined_traces(project=proj_arg)
        engine = WorkloadAnalyticsEngine(cost_calculator=self.cost_calculator)
        report = engine.analyze(
            traces, AnalyticsFilter(project=proj_arg, time_range=time_range)
        )
        data = report.to_dict()
        models_seen = sorted(data.get("model_distribution", {}).keys())
        priced_models = [m for m in models_seen if m in self.cost_calculator._pricing]
        unpriced_models = [m for m in models_seen if m not in self.cost_calculator._pricing]
        data["data_sufficiency"] = {
            "total_requests": report.total_requests,
            "min_samples_for_p95": 5,
            "min_samples_for_p99": report.latency.p99_min_samples,
            "p95_meaningful": report.latency.sample_count >= 5,
            "p99_meaningful": report.latency.p99_meaningful,
            "pricing_configured_models": priced_models,
            "unpriced_models": unpriced_models,
            "cost_note": (
                "Cost values are estimates computed only where model pricing is configured "
                "and provider usage is reported."
            ),
        }
        return data

    def _build_observation_summary(self, traces: List[Trace]) -> Dict[str, Any]:
        """Compute factual observation counts and sufficiency metadata across traces."""
        total = len(traces)
        fps: set[str] = set()
        dup_count = 0
        content_captured_count = 0
        usage_avail_count = 0
        error_count = 0
        in_tokens = 0
        out_tokens = 0
        tot_tokens = 0
        latencies: List[float] = []
        large_prompts = 0

        for t in traces:
            if t.status in (
                TelemetryStatus.ERROR.value,
                TelemetryStatus.TIMEOUT.value,
                TelemetryStatus.CANCELLED.value,
            ):
                error_count += 1
            if t.duration_ms is not None and t.duration_ms >= 0:
                latencies.append(float(t.duration_ms))

            fp = self._trace_fingerprint(t)
            if fp:
                if fp in fps:
                    dup_count += 1
                else:
                    fps.add(fp)

            att = t.final_attempt
            if att and att.content_captured:
                content_captured_count += 1

            u = t.usage_summary
            if u["usage_available"]:
                usage_avail_count += 1
                ri = u.get("reported_input_tokens") or 0
                ro = u.get("reported_output_tokens") or 0
                rt = u.get("reported_total_tokens") or (ri + ro)
                in_tokens += ri
                out_tokens += ro
                tot_tokens += rt
                if ri >= 2000:
                    large_prompts += 1

        return {
            "total_requests": total,
            "unique_fingerprints": len(fps),
            "duplicate_requests": dup_count,
            "content_captured_requests": content_captured_count,
            "usage_available_requests": usage_avail_count,
            "error_requests": error_count,
            "total_input_tokens": in_tokens if usage_avail_count > 0 else None,
            "total_output_tokens": out_tokens if usage_avail_count > 0 else None,
            "total_tokens": tot_tokens if usage_avail_count > 0 else None,
            "avg_input_tokens": round(in_tokens / usage_avail_count, 1) if usage_avail_count > 0 else None,
            "avg_output_tokens": round(out_tokens / usage_avail_count, 1) if usage_avail_count > 0 else None,
            "avg_latency_ms": round(sum(latencies) / len(latencies), 1) if latencies else None,
            "large_prompt_count": large_prompts,
            "similarity_method": (
                "lexical_tfidf_ngram (non-embedding fallback)"
                if content_captured_count >= 2
                else "unavailable (requires >= 2 prompts with capture_content=True)"
            ),
        }

    @staticmethod
    def _apply_trace_content_consent(
        traces: List[Trace],
        content_consent_fn: Optional[Callable[[Optional[str]], bool]],
    ) -> List[Trace]:
        if content_consent_fn is None:
            return traces
        sanitized: List[Trace] = []
        for t in traces:
            if content_consent_fn(t.project):
                sanitized.append(t)
                continue
            t_copy = copy.deepcopy(t)
            for att in t_copy.all_attempts:
                att.prompt = None
                att.response = None
                att.content_captured = False
            sanitized.append(t_copy)
        return sanitized

    def get_intelligence_findings(
        self,
        project: Optional[str] = None,
        *,
        content_consent_fn: Optional[Callable[[Optional[str]], bool]] = None,
    ) -> Dict[str, Any]:
        """Run M3 inefficiency detectors over traces and tracked events with sufficiency diagnostics."""
        proj_arg = self._normalize_project(project)
        traces = self._apply_trace_content_consent(
            self._get_combined_traces(project=proj_arg), content_consent_fn
        )
        det = InefficiencyDetectionEngine(cost_calculator=self.cost_calculator)
        report = det.detect(traces, project=proj_arg).to_dict()

        obs = self._build_observation_summary(traces)
        n = obs["total_requests"]
        if n == 0:
            status = "empty"
        elif n < 3 or (report["finding_count"] == 0 and n < 5):
            status = "low_data"
        else:
            status = "active"

        report["observation_summary"] = obs
        report["analysis_status"] = status
        report["data_sufficiency"] = [
            {
                "analysis": "Exact Duplicate Detection",
                "what_it_analyzes": "Identical prompt/model fingerprints using privacy-preserving SHA-256 hashes.",
                "observations": n,
                "minimum_recommended": 2,
                "sufficient": n >= 2,
                "status_note": (
                    f"Analyzed {n} request(s); detected {obs['duplicate_requests']} exact duplicate(s)."
                    if n >= 2
                    else f"Observed {n} request(s). At least 2 requests are required to detect repeats."
                ),
            },
            {
                "analysis": "Prompt Similarity",
                "what_it_analyzes": "Lexical TF-IDF/n-gram cosine overlap across captured prompts (does not claim semantic embeddings unless sentence-transformers is configured).",
                "observations": obs["content_captured_requests"],
                "minimum_recommended": 2,
                "sufficient": obs["content_captured_requests"] >= 2,
                "status_note": (
                    f"Evaluated {obs['content_captured_requests']} captured prompt(s) via lexical TF-IDF/n-gram cosine overlap."
                    if obs["content_captured_requests"] >= 2
                    else "Requires at least 2 requests with capture_content=True; exact hash-only mode cannot compare phrasing similarity."
                ),
            },
            {
                "analysis": "Context & Token Usage Patterns",
                "what_it_analyzes": "Large input contexts (>= 2,000 reported input tokens), skewed input/output ratios, and repeated system instructions.",
                "observations": obs["usage_available_requests"],
                "minimum_recommended": 3,
                "sufficient": obs["usage_available_requests"] >= 3,
                "status_note": (
                    f"{obs['usage_available_requests']} request(s) include provider-reported token usage."
                    if obs["usage_available_requests"] > 0
                    else "No provider-reported token usage recorded yet; pass full provider JSON/SDK responses to track tokens."
                ),
            },
            {
                "analysis": "Latency & Error Diagnostics",
                "what_it_analyzes": "Slow requests (>= 2,000 ms), retry/fallback overhead, and latency variance (>= 4 samples per provider).",
                "observations": n,
                "minimum_recommended": 4,
                "sufficient": n >= 4,
                "status_note": (
                    f"Evaluated {n} latency measurement(s); {obs['error_requests']} error/timeout request(s) observed."
                ),
            },
        ]
        return report

    def get_optimization_center(
        self,
        project: Optional[str] = None,
        *,
        content_consent_fn: Optional[Callable[[Optional[str]], bool]] = None,
    ) -> Dict[str, Any]:
        """Return M4 structured recommendations over traces and tracked events."""
        proj_arg = self._normalize_project(project)
        traces = self._apply_trace_content_consent(
            self._get_combined_traces(project=proj_arg), content_consent_fn
        )
        advisor = OptimizationAdvisor(cost_calculator=self.cost_calculator)
        recs = advisor.recommend(traces, project=proj_arg)
        obs = self._build_observation_summary(traces)
        n = obs["total_requests"]

        if n == 0:
            status = "empty"
            guidance = (
                "No telemetry recorded yet. Send requests through EcoTrace to unlock caching, "
                "context reduction, model selection, and latency recommendations."
            )
        elif not recs:
            status = "low_data" if n < 5 else "active"
            guidance = (
                f"Analyzed {n} request(s) ({obs['unique_fingerprints']} unique fingerprint(s), "
                f"{obs['duplicate_requests']} duplicate(s)). No optimization triggers met evidence thresholds yet; "
                "record more varied or repeated workload traffic (5+ requests) to surface actionable opportunities."
            )
        else:
            status = "active"
            guidance = (
                f"Generated {len(recs)} evidence-backed recommendation(s) across {n} observed request(s). "
                "All projected savings are estimated opportunities until measured with OptimizationMeasurer."
            )

        return {
            "total": len(recs),
            "recommendations": [r.to_dict() for r in recs],
            "analysis_status": status,
            "observation_summary": obs,
            "guidance": guidance,
        }

    def compare_trace_sets(
        self,
        baseline_trace_ids: List[str],
        optimized_trace_ids: List[str],
    ) -> Dict[str, Any]:
        """Measure before/after differences between two sets of persisted traces."""
        baseline = [t for tid in baseline_trace_ids if (t := self.storage.get_trace(tid)) is not None]
        optimized = [t for tid in optimized_trace_ids if (t := self.storage.get_trace(tid)) is not None]
        measurer = OptimizationMeasurer(cost_calculator=self.cost_calculator)
        return measurer.compare(baseline, optimized).to_dict()

    def close(self) -> None:
        """Close storage resources."""
        if hasattr(self.storage, "close"):
            self.storage.close()

