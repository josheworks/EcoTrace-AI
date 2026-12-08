"""SQL-aggregated multi-tenant Analytics & Optimization Savings Engine."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from ecotrace.exceptions import ValidationError
from ecotrace.impact.cost import CostCalculator
from ecotrace.platform.event_store import CloudTelemetryRepository, to_utc_iso
from ecotrace.storage.database import DatabaseAdapter

VALID_TIME_RANGES = ("1h", "24h", "7d", "30d", "all", "custom")


def _build_time_filter(
    *,
    tenant_id: str,
    project_id: Optional[str],
    time_range: str = "all",
    start_time: Optional[datetime] = None,
    end_time: Optional[datetime] = None,
) -> Tuple[str, List[Any]]:
    clauses = ["tenant_id = ?"]
    params: List[Any] = [tenant_id]
    if project_id:
        clauses.append("project_id = ?")
        params.append(project_id)

    if time_range not in VALID_TIME_RANGES:
        raise ValidationError(
            f"Unsupported time_range {time_range!r}; expected one of {VALID_TIME_RANGES}"
        )

    eff_start = start_time
    eff_end = end_time
    if eff_start is None and time_range in ("1h", "24h", "7d", "30d"):
        now = datetime.now(timezone.utc)
        deltas = {
            "1h": timedelta(hours=1),
            "24h": timedelta(hours=24),
            "7d": timedelta(days=7),
            "30d": timedelta(days=30),
        }
        eff_start = now - deltas[time_range]

    if eff_start is not None:
        clauses.append("timestamp >= ?")
        params.append(to_utc_iso(eff_start))
    if eff_end is not None:
        clauses.append("timestamp <= ?")
        params.append(to_utc_iso(eff_end))

    return " AND ".join(clauses), params


class CloudAnalyticsEngine:
    """Computes tenant-scoped analytics directly in SQL without loading all events into memory."""

    def __init__(
        self,
        db: DatabaseAdapter,
        *,
        cost_calculator: Optional[CostCalculator] = None,
    ) -> None:
        self._db = db
        self._repo = CloudTelemetryRepository(db)
        self._cost_calculator = cost_calculator or CostCalculator()

    def _estimate_model_cost(
        self,
        model: str,
        input_tokens: Optional[int],
        output_tokens: Optional[int],
    ) -> Optional[float]:
        if input_tokens is None or output_tokens is None:
            return None
        pricing = self._cost_calculator._pricing.get(model)
        if not pricing:
            return None
        return round(
            (input_tokens / 1000.0) * pricing.get("input", 0.0)
            + (output_tokens / 1000.0) * pricing.get("output", 0.0),
            6,
        )

    def get_overview(
        self,
        *,
        tenant_id: str,
        project_id: Optional[str] = None,
        time_range: str = "all",
        start_time: Optional[datetime] = None,
        end_time: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        analytics = self.get_analytics(
            tenant_id=tenant_id,
            project_id=project_id,
            time_range=time_range,
            start_time=start_time,
            end_time=end_time,
        )
        savings = self.get_savings(tenant_id=tenant_id, project_id=project_id)
        return {
            "tenant_id": tenant_id,
            "project_id": project_id,
            "time_range": time_range,
            "observed": analytics["observed"],
            "duplicates": analytics["duplicates"],
            "estimated": analytics["estimated"],
            "verified": savings["verified"],
            "model_usage": analytics["model_usage"],
            "provider_usage": analytics["provider_usage"],
            "daily_trends": analytics["daily_trends"],
        }

    def get_analytics(
        self,
        *,
        tenant_id: str,
        project_id: Optional[str] = None,
        time_range: str = "all",
        start_time: Optional[datetime] = None,
        end_time: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        where, params = _build_time_filter(
            tenant_id=tenant_id,
            project_id=project_id,
            time_range=time_range,
            start_time=start_time,
            end_time=end_time,
        )

        # 1. Core aggregate KPIs in SQL
        row = self._db.fetchone(
            f"""
            SELECT
                COUNT(*) AS total_requests,
                SUM(CASE WHEN request_status IN ('error', 'timeout', 'cancelled') THEN 1 ELSE 0 END) AS error_requests,
                AVG(latency_ms) AS avg_latency_ms,
                SUM(input_tokens) AS total_input_tokens,
                SUM(output_tokens) AS total_output_tokens,
                SUM(total_tokens) AS total_tokens,
                COUNT(total_tokens) AS events_with_tokens,
                SUM(total_cost) AS reported_total_cost,
                COUNT(total_cost) AS events_with_cost
            FROM unified_events
            WHERE {where}
            """,
            params,
        )

        total_requests = int(row["total_requests"]) if row else 0
        error_requests = int(row["error_requests"] or 0) if row else 0
        error_rate_pct = (
            round((error_requests / total_requests) * 100.0, 2)
            if total_requests > 0
            else 0.0
        )
        avg_latency_ms = (
            round(float(row["avg_latency_ms"]), 2)
            if (row and row["avg_latency_ms"] is not None)
            else None
        )
        has_tokens = bool(row and row["events_with_tokens"] > 0)
        has_reported_cost = bool(row and row["events_with_cost"] > 0)

        # 2. Model-wise & Provider-wise usage in SQL
        model_rows = self._db.fetchall(
            f"""
            SELECT
                provider,
                model,
                COUNT(*) AS requests,
                SUM(CASE WHEN request_status IN ('error', 'timeout', 'cancelled') THEN 1 ELSE 0 END) AS errors,
                SUM(input_tokens) AS input_tokens,
                SUM(output_tokens) AS output_tokens,
                SUM(total_tokens) AS total_tokens,
                SUM(total_cost) AS reported_cost,
                AVG(latency_ms) AS avg_latency_ms
            FROM unified_events
            WHERE {where}
            GROUP BY provider, model
            ORDER BY requests DESC
            """,
            params,
        )

        model_usage: List[Dict[str, Any]] = []
        estimated_cost_sum = 0.0
        all_models_priced = bool(model_rows)
        for mr in model_rows:
            in_tok = int(mr["input_tokens"]) if mr["input_tokens"] is not None else None
            out_tok = int(mr["output_tokens"]) if mr["output_tokens"] is not None else None
            tot_tok = int(mr["total_tokens"]) if mr["total_tokens"] is not None else None
            rep_cost = float(mr["reported_cost"]) if mr["reported_cost"] is not None else None
            est_cost = rep_cost
            if est_cost is None:
                est_cost = self._estimate_model_cost(mr["model"], in_tok, out_tok)
            if est_cost is None:
                all_models_priced = False
            else:
                estimated_cost_sum += est_cost

            model_usage.append(
                {
                    "provider": mr["provider"],
                    "model": mr["model"],
                    "requests": int(mr["requests"]),
                    "error_count": int(mr["errors"] or 0),
                    "input_tokens": in_tok,
                    "output_tokens": out_tok,
                    "total_tokens": tot_tok,
                    "reported_cost_usd": round(rep_cost, 6) if rep_cost is not None else None,
                    "estimated_cost_usd": round(est_cost, 6) if est_cost is not None else None,
                    "avg_latency_ms": (
                        round(float(mr["avg_latency_ms"]), 2)
                        if mr["avg_latency_ms"] is not None
                        else None
                    ),
                }
            )

        provider_rows = self._db.fetchall(
            f"""
            SELECT
                provider,
                COUNT(*) AS requests,
                SUM(CASE WHEN request_status IN ('error', 'timeout', 'cancelled') THEN 1 ELSE 0 END) AS errors,
                SUM(input_tokens) AS input_tokens,
                SUM(output_tokens) AS output_tokens,
                SUM(total_tokens) AS total_tokens,
                SUM(total_cost) AS reported_cost,
                AVG(latency_ms) AS avg_latency_ms
            FROM unified_events
            WHERE {where}
            GROUP BY provider
            ORDER BY requests DESC
            """,
            params,
        )
        provider_usage = [
            {
                "provider": pr["provider"],
                "requests": int(pr["requests"]),
                "error_count": int(pr["errors"] or 0),
                "input_tokens": int(pr["input_tokens"]) if pr["input_tokens"] is not None else None,
                "output_tokens": int(pr["output_tokens"]) if pr["output_tokens"] is not None else None,
                "total_tokens": int(pr["total_tokens"]) if pr["total_tokens"] is not None else None,
                "reported_cost_usd": (
                    round(float(pr["reported_cost"]), 6)
                    if pr["reported_cost"] is not None
                    else None
                ),
                "avg_latency_ms": (
                    round(float(pr["avg_latency_ms"]), 2)
                    if pr["avg_latency_ms"] is not None
                    else None
                ),
            }
            for pr in provider_rows
        ]

        # 3. Project-wise usage in SQL
        proj_rows = self._db.fetchall(
            f"""
            SELECT
                project_id,
                COUNT(*) AS requests,
                SUM(total_tokens) AS total_tokens,
                SUM(total_cost) AS reported_cost,
                AVG(latency_ms) AS avg_latency_ms
            FROM unified_events
            WHERE {where}
            GROUP BY project_id
            ORDER BY requests DESC
            """,
            params,
        )
        project_usage = [
            {
                "project_id": p["project_id"],
                "requests": int(p["requests"]),
                "total_tokens": int(p["total_tokens"]) if p["total_tokens"] is not None else None,
                "reported_cost_usd": (
                    round(float(p["reported_cost"]), 6)
                    if p["reported_cost"] is not None
                    else None
                ),
                "avg_latency_ms": (
                    round(float(p["avg_latency_ms"]), 2)
                    if p["avg_latency_ms"] is not None
                    else None
                ),
            }
            for p in proj_rows
        ]

        # 4. Daily & Weekly trends using SQL substring/date prefix (compatible across SQLite & Postgres)
        day_rows = self._db.fetchall(
            f"""
            SELECT
                SUBSTR(timestamp, 1, 10) AS day,
                COUNT(*) AS requests,
                SUM(input_tokens) AS input_tokens,
                SUM(output_tokens) AS output_tokens,
                SUM(total_tokens) AS total_tokens,
                SUM(total_cost) AS reported_cost,
                AVG(latency_ms) AS avg_latency_ms
            FROM unified_events
            WHERE {where}
            GROUP BY SUBSTR(timestamp, 1, 10)
            ORDER BY day ASC
            """,
            params,
        )
        daily_trends = [
            {
                "date": dr["day"],
                "requests": int(dr["requests"]),
                "input_tokens": int(dr["input_tokens"]) if dr["input_tokens"] is not None else None,
                "output_tokens": int(dr["output_tokens"]) if dr["output_tokens"] is not None else None,
                "total_tokens": int(dr["total_tokens"]) if dr["total_tokens"] is not None else None,
                "reported_cost_usd": (
                    round(float(dr["reported_cost"]), 6)
                    if dr["reported_cost"] is not None
                    else None
                ),
                "avg_latency_ms": (
                    round(float(dr["avg_latency_ms"]), 2)
                    if dr["avg_latency_ms"] is not None
                    else None
                ),
            }
            for dr in day_rows
        ]

        # Aggregate daily trends into ISO weekly buckets cleanly
        weekly_map: Dict[str, Dict[str, Any]] = {}
        for d in daily_trends:
            try:
                iso_year, iso_week, _ = datetime.fromisoformat(d["date"]).isocalendar()
                wkey = f"{iso_year}-W{iso_week:02d}"
            except ValueError:
                wkey = d["date"]
            b = weekly_map.setdefault(
                wkey,
                {
                    "week": wkey,
                    "requests": 0,
                    "input_tokens": None,
                    "output_tokens": None,
                    "total_tokens": None,
                    "reported_cost_usd": None,
                },
            )
            b["requests"] += d["requests"]
            if d["input_tokens"] is not None:
                b["input_tokens"] = (b["input_tokens"] or 0) + d["input_tokens"]
            if d["output_tokens"] is not None:
                b["output_tokens"] = (b["output_tokens"] or 0) + d["output_tokens"]
            if d["total_tokens"] is not None:
                b["total_tokens"] = (b["total_tokens"] or 0) + d["total_tokens"]
            if d["reported_cost_usd"] is not None:
                b["reported_cost_usd"] = round(
                    (b["reported_cost_usd"] or 0.0) + d["reported_cost_usd"], 6
                )
        weekly_trends = list(weekly_map.values())

        # 5. Duplicate & Optimization Opportunity metrics (SQL-computed)
        dup_row = self._db.fetchone(
            f"""
            SELECT
                COUNT(*) AS hashed_events,
                COUNT(DISTINCT normalized_prompt_hash) AS unique_hashes
            FROM unified_events
            WHERE {where} AND normalized_prompt_hash IS NOT NULL
            """,
            params,
        )
        hashed_events = int(dup_row["hashed_events"]) if dup_row else 0
        unique_hashes = int(dup_row["unique_hashes"]) if dup_row else 0
        duplicate_requests = max(0, hashed_events - unique_hashes)
        duplicate_rate_pct = (
            round((duplicate_requests / total_requests) * 100.0, 2)
            if total_requests > 0
            else 0.0
        )

        # Detection summary for repeated tokens & estimated potential savings
        det_clauses = ["tenant_id = ?"]
        det_params: List[Any] = [tenant_id]
        if project_id:
            det_clauses.append("project_id = ?")
            det_params.append(project_id)
        det_where = " AND ".join(det_clauses)
        det_row = self._db.fetchone(
            f"""
            SELECT
                COUNT(*) AS total_opportunities,
                SUM(CASE WHEN detection_type = 'exact_duplicate' THEN repeated_tokens ELSE 0 END) AS repeated_tokens,
                SUM(estimated_cost_impact) AS estimated_savings_usd
            FROM detections
            WHERE {det_where}
            """,
            det_params,
        )
        opportunities = int(det_row["total_opportunities"] or 0) if det_row else 0
        repeated_tokens = (
            int(det_row["repeated_tokens"])
            if (det_row and det_row["repeated_tokens"] is not None)
            else None
        )
        est_savings = (
            round(float(det_row["estimated_savings_usd"]), 6)
            if (det_row and det_row["estimated_savings_usd"] is not None)
            else None
        )

        reported_cost_val = (
            round(float(row["reported_total_cost"]), 6)
            if (has_reported_cost and row and row["reported_total_cost"] is not None)
            else None
        )

        return {
            "tenant_id": tenant_id,
            "project_id": project_id,
            "time_range": time_range,
            "observed": {
                "metric_type": "observed",
                "total_requests": total_requests,
                "total_input_tokens": int(row["total_input_tokens"]) if (has_tokens and row and row["total_input_tokens"] is not None) else None,
                "total_output_tokens": int(row["total_output_tokens"]) if (has_tokens and row and row["total_output_tokens"] is not None) else None,
                "total_tokens": int(row["total_tokens"]) if (has_tokens and row and row["total_tokens"] is not None) else None,
                "reported_cost_usd": reported_cost_val,
                "avg_latency_ms": avg_latency_ms,
                "error_count": error_requests,
                "error_rate_pct": error_rate_pct,
            },
            "duplicates": {
                "metric_type": "observed",
                "duplicate_requests": duplicate_requests,
                "duplicate_rate_pct": duplicate_rate_pct,
                "unique_prompt_hashes": unique_hashes,
                "repeated_token_consumption": repeated_tokens,
            },
            "estimated": {
                "metric_type": "estimated",
                "note": "Estimated metrics are projections and are never presented as verified savings.",
                "estimated_total_cost_usd": (
                    round(estimated_cost_sum, 6)
                    if (model_rows and all_models_priced)
                    else None
                ),
                "identified_optimization_opportunities": opportunities,
                "estimated_potential_savings_usd": est_savings,
            },
            "model_usage": model_usage,
            "provider_usage": provider_usage,
            "project_usage": project_usage,
            "daily_trends": daily_trends,
            "weekly_trends": weekly_trends,
        }

    def get_savings(
        self,
        *,
        tenant_id: str,
        project_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Return strictly separated Estimated Opportunities vs Verified Measured Savings."""
        det_clauses = ["tenant_id = ?"]
        det_params: List[Any] = [tenant_id]
        if project_id:
            det_clauses.append("project_id = ?")
            det_params.append(project_id)
        det_where = " AND ".join(det_clauses)

        det_row = self._db.fetchone(
            f"""
            SELECT
                COUNT(*) AS opportunities,
                SUM(repeated_tokens) AS repeated_tokens,
                SUM(estimated_cost_impact) AS estimated_cost_usd
            FROM detections
            WHERE {det_where}
            """,
            det_params,
        )

        opt_row = self._db.fetchone(
            f"""
            SELECT
                COUNT(*) AS total_records,
                SUM(CASE WHEN verified = 1 THEN 1 ELSE 0 END) AS verified_count,
                SUM(CASE WHEN verified = 1 AND tokens_saved > 0 THEN 1 ELSE 0 END) AS positive_verified_count,
                SUM(CASE WHEN verified = 1 THEN tokens_saved ELSE NULL END) AS verified_tokens_saved,
                SUM(CASE WHEN verified = 1 THEN cost_saved_usd ELSE NULL END) AS verified_cost_saved_usd
            FROM optimization_records
            WHERE {det_where}
            """,
            det_params,
        )
        records = self._repo.list_optimization_records(
            tenant_id=tenant_id, project_id=project_id, limit=50
        )

        verified_count = int(opt_row["verified_count"] or 0) if opt_row else 0
        pos_verified = int(opt_row["positive_verified_count"] or 0) if opt_row else 0
        success_rate = (
            round((pos_verified / verified_count) * 100.0, 2)
            if verified_count > 0
            else None
        )

        return {
            "tenant_id": tenant_id,
            "project_id": project_id,
            "estimated": {
                "metric_type": "estimated",
                "identified_opportunities": int(det_row["opportunities"] or 0) if det_row else 0,
                "estimated_tokens_avoidable": (
                    int(det_row["repeated_tokens"])
                    if (det_row and det_row["repeated_tokens"] is not None)
                    else None
                ),
                "estimated_cost_savings_usd": (
                    round(float(det_row["estimated_cost_usd"]), 6)
                    if (det_row and det_row["estimated_cost_usd"] is not None)
                    else None
                ),
            },
            "verified": {
                "metric_type": "verified",
                "verified_optimizations": verified_count,
                "actual_tokens_saved": (
                    int(opt_row["verified_tokens_saved"])
                    if (opt_row and opt_row["verified_tokens_saved"] is not None)
                    else None
                ),
                "actual_cost_saved_usd": (
                    round(float(opt_row["verified_cost_saved_usd"]), 6)
                    if (opt_row and opt_row["verified_cost_saved_usd"] is not None)
                    else None
                ),
                "optimization_success_rate_pct": success_rate,
            },
            "records": records,
        }

    def measure_and_record_optimization(
        self,
        *,
        tenant_id: str,
        project_id: str,
        title: str,
        category: str,
        baseline_start: datetime,
        baseline_end: datetime,
        optimized_start: datetime,
        optimized_end: datetime,
        notes: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Measure actual before/after savings across persisted events in two time windows."""
        if baseline_end <= baseline_start:
            raise ValidationError("baseline_end must be after baseline_start")
        if optimized_end <= optimized_start:
            raise ValidationError("optimized_end must be after optimized_start")

        base_stats = self._query_window_stats(tenant_id, project_id, baseline_start, baseline_end)
        opt_stats = self._query_window_stats(tenant_id, project_id, optimized_start, optimized_end)

        valid = base_stats["requests"] > 0 and opt_stats["requests"] > 0
        tokens_saved: Optional[int] = None
        cost_saved: Optional[float] = None
        latency_delta: Optional[float] = None

        if valid:
            if base_stats["total_tokens"] is not None and opt_stats["total_tokens"] is not None:
                tokens_saved = base_stats["total_tokens"] - opt_stats["total_tokens"]
            if base_stats["total_cost"] is not None and opt_stats["total_cost"] is not None:
                cost_saved = round(base_stats["total_cost"] - opt_stats["total_cost"], 6)
            if base_stats["avg_latency"] is not None and opt_stats["avg_latency"] is not None:
                latency_delta = round(base_stats["avg_latency"] - opt_stats["avg_latency"], 2)

        return self._repo.create_optimization_record(
            tenant_id=tenant_id,
            project_id=project_id,
            title=title,
            category=category,
            baseline_start=baseline_start,
            baseline_end=baseline_end,
            optimized_start=optimized_start,
            optimized_end=optimized_end,
            baseline_requests=base_stats["requests"],
            optimized_requests=opt_stats["requests"],
            tokens_saved=tokens_saved,
            cost_saved_usd=cost_saved,
            latency_delta_ms=latency_delta,
            verified=valid,
            status="verified" if valid else "insufficient_data",
            notes=notes,
        )

    def _query_window_stats(
        self,
        tenant_id: str,
        project_id: str,
        start_time: datetime,
        end_time: datetime,
    ) -> Dict[str, Any]:
        row = self._db.fetchone(
            """
            SELECT
                COUNT(*) AS requests,
                SUM(total_tokens) AS total_tokens,
                SUM(total_cost) AS total_cost,
                AVG(latency_ms) AS avg_latency
            FROM unified_events
            WHERE tenant_id = ? AND project_id = ? AND timestamp >= ? AND timestamp <= ?
            """,
            (tenant_id, project_id, to_utc_iso(start_time), to_utc_iso(end_time)),
        )
        return {
            "requests": int(row["requests"]) if row else 0,
            "total_tokens": int(row["total_tokens"]) if (row and row["total_tokens"] is not None) else None,
            "total_cost": float(row["total_cost"]) if (row and row["total_cost"] is not None) else None,
            "avg_latency": float(row["avg_latency"]) if (row and row["avg_latency"] is not None) else None,
        }
