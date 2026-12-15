"""SQL-aggregated multi-tenant Analytics & Optimization Savings Engine."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta, timezone
import logging
from typing import Any, Dict, List, Optional, Tuple

from ecotrace.analysis.latency import LatencyAnalyzer
from ecotrace.events.schema import UnifiedEvent
from ecotrace.exceptions import StorageError, ValidationError
from ecotrace.impact.cost import CostCalculator
from ecotrace.platform.event_store import CloudTelemetryRepository, to_utc_datetime, to_utc_iso
from ecotrace.storage.database import DatabaseAdapter
from ecotrace.storage.models import TelemetryStatus, Trace
from ecotrace.utils.sanitization import sanitize_error_message

_analytics_logger = logging.getLogger("ecotrace.platform.analytics")

VALID_TIME_RANGES = ("1h", "24h", "7d", "30d", "all", "custom")
P95_MIN_SAMPLES = 5
P99_MIN_SAMPLES = 20
MAX_DAILY_TREND_BUCKETS = 366
MAX_HOURLY_TREND_BUCKETS = 500
MAX_LATENCY_MERGE_SAMPLES = 20_000

_EFF_HASH_SQL = "COALESCE(NULLIF(normalized_prompt_hash, ''), NULLIF(prompt_hash, ''))"


def resolve_time_bounds(
    *,
    time_range: str = "all",
    start_time: Optional[datetime] = None,
    end_time: Optional[datetime] = None,
    now: Optional[datetime] = None,
) -> Tuple[Optional[datetime], Optional[datetime]]:
    """Validate and resolve time-window filters into UTC datetime bounds."""
    if time_range not in VALID_TIME_RANGES:
        raise ValidationError(
            f"Unsupported time_range {time_range!r}; expected one of {VALID_TIME_RANGES}"
        )
    eff_start = to_utc_datetime(start_time) if start_time is not None else None
    eff_end = to_utc_datetime(end_time) if end_time is not None else None
    if eff_start is not None and eff_end is not None and eff_end < eff_start:
        raise ValidationError("end_time must be on or after start_time")

    if eff_start is None and time_range in ("1h", "24h", "7d", "30d"):
        ref = to_utc_datetime(now) if now is not None else datetime.now(timezone.utc)
        deltas = {
            "1h": timedelta(hours=1),
            "24h": timedelta(hours=24),
            "7d": timedelta(days=7),
            "30d": timedelta(days=30),
        }
        eff_start = ref - deltas[time_range]
    return eff_start, eff_end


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

    eff_start, eff_end = resolve_time_bounds(
        time_range=time_range, start_time=start_time, end_time=end_time
    )

    if eff_start is not None:
        clauses.append("timestamp >= ?")
        params.append(to_utc_iso(eff_start))
    if eff_end is not None:
        clauses.append("timestamp <= ?")
        params.append(to_utc_iso(eff_end))

    return " AND ".join(clauses), params


def compute_latency_distribution(
    sorted_values: List[float],
    *,
    p95_min_samples: int = P95_MIN_SAMPLES,
    p99_min_samples: int = P99_MIN_SAMPLES,
) -> Dict[str, Any]:
    """Compute honest latency stats and sample-size-gated percentiles from sorted non-negative latencies."""
    n = len(sorted_values)
    if n == 0:
        return {
            "sample_count": 0,
            "avg_ms": None,
            "p50_ms": None,
            "p95_ms": None,
            "p99_ms": None,
            "min_ms": None,
            "max_ms": None,
            "p95_meaningful": False,
            "p99_meaningful": False,
            "p95_min_samples": p95_min_samples,
            "p99_min_samples": p99_min_samples,
        }
    p95_ok = n >= p95_min_samples
    p99_ok = n >= p99_min_samples
    return {
        "sample_count": n,
        "avg_ms": round(sum(sorted_values) / n, 2),
        "p50_ms": round(LatencyAnalyzer._percentile(sorted_values, 50), 2),
        "p95_ms": round(LatencyAnalyzer._percentile(sorted_values, 95), 2) if p95_ok else None,
        "p99_ms": round(LatencyAnalyzer._percentile(sorted_values, 99), 2) if p99_ok else None,
        "min_ms": round(sorted_values[0], 2),
        "max_ms": round(sorted_values[-1], 2),
        "p95_meaningful": p95_ok,
        "p99_meaningful": p99_ok,
        "p95_min_samples": p95_min_samples,
        "p99_min_samples": p99_min_samples,
    }


def _gate_pg_latency_row(
    row: Optional[Any],
    *,
    p95_min_samples: int = P95_MIN_SAMPLES,
    p99_min_samples: int = P99_MIN_SAMPLES,
) -> Dict[str, Any]:
    n = int(row["sample_count"] or 0) if row else 0
    if n == 0:
        return compute_latency_distribution([], p95_min_samples=p95_min_samples, p99_min_samples=p99_min_samples)
    p95_ok = n >= p95_min_samples
    p99_ok = n >= p99_min_samples
    return {
        "sample_count": n,
        "avg_ms": round(float(row["avg_ms"]), 2) if row["avg_ms"] is not None else None,
        "p50_ms": round(float(row["p50_ms"]), 2) if row["p50_ms"] is not None else None,
        "p95_ms": round(float(row["p95_ms"]), 2) if (p95_ok and row["p95_ms"] is not None) else None,
        "p99_ms": round(float(row["p99_ms"]), 2) if (p99_ok and row["p99_ms"] is not None) else None,
        "min_ms": round(float(row["min_ms"]), 2) if row["min_ms"] is not None else None,
        "max_ms": round(float(row["max_ms"]), 2) if row["max_ms"] is not None else None,
        "p95_meaningful": p95_ok,
        "p99_meaningful": p99_ok,
        "p95_min_samples": p95_min_samples,
        "p99_min_samples": p99_min_samples,
    }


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
        self._pg_percentile_supported: Optional[bool] = None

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

    def _compute_mixed_cost_from_agg(
        self,
        *,
        model: str,
        requests: int,
        reported_cost: Optional[float],
        events_with_reported_cost: int,
        uncosted_input_tokens: int,
        uncosted_output_tokens: int,
        uncosted_missing_tokens_events: int,
    ) -> Tuple[Optional[float], Optional[float], int, int]:
        """Return `(reported_cost_usd, estimated_cost_usd, costed_events, uncosted_events)`."""
        rep_usd = round(float(reported_cost), 6) if (events_with_reported_cost > 0 and reported_cost is not None) else None
        if requests <= 0:
            return None, None, 0, 0

        missing_cost_events = max(0, requests - events_with_reported_cost)
        if missing_cost_events == 0:
            return rep_usd, rep_usd, requests, 0

        pricing = self._cost_calculator._pricing.get(model)
        if pricing:
            fallback_est = (
                (uncosted_input_tokens / 1000.0) * pricing.get("input", 0.0)
                + (uncosted_output_tokens / 1000.0) * pricing.get("output", 0.0)
            )
            priced_uncosted = max(0, missing_cost_events - uncosted_missing_tokens_events)
            costed_events = events_with_reported_cost + priced_uncosted
            uncosted_events = max(0, requests - costed_events)
            if costed_events == 0:
                return rep_usd, None, 0, requests
            total_est = round((rep_usd or 0.0) + fallback_est, 6)
            return rep_usd, total_est, costed_events, uncosted_events

        costed_events = events_with_reported_cost
        uncosted_events = missing_cost_events
        return rep_usd, rep_usd, costed_events, uncosted_events

    def _fetch_cloud_latency_rows(
        self,
        where: str,
        params: List[Any],
        *,
        total_count: int = 0,
        provider: Optional[str] = None,
        model: Optional[str] = None,
    ) -> List[Tuple[str, str, float]]:
        """Fetch raw or rank-stratified `(provider, model, latency_ms)` samples when combining with legacy latencies."""
        scoped_where = where
        scoped_params = list(params)
        if provider is not None:
            scoped_where = f"{scoped_where} AND provider = ?"
            scoped_params.append(provider)
        if model is not None:
            scoped_where = f"{scoped_where} AND model = ?"
            scoped_params.append(model)

        if total_count > MAX_LATENCY_MERGE_SAMPLES:
            stride = max(2, (total_count + MAX_LATENCY_MERGE_SAMPLES - 1) // MAX_LATENCY_MERGE_SAMPLES)
            is_pg = self._db.dialect == "postgres"
            cast_type = "BIGINT" if is_pg else "INTEGER"
            # Escape '%' as '%%' for psycopg pyformat placeholders on PostgreSQL while keeping '%' for SQLite.
            mod_op = "%%" if is_pg else "%"
            rows = self._db.fetchall(
                f"""
                SELECT provider, model, latency_ms
                FROM (
                    SELECT
                        provider,
                        model,
                        latency_ms,
                        ROW_NUMBER() OVER (ORDER BY latency_ms ASC) AS rn
                    FROM unified_events
                    WHERE {scoped_where} AND latency_ms IS NOT NULL AND latency_ms >= 0
                ) ranked_lat
                WHERE ((rn - 1) {mod_op} CAST(? AS {cast_type})) = 0
                """,
                [*scoped_params, stride],
            )
        else:
            rows = self._db.fetchall(
                f"""
                SELECT provider, model, latency_ms
                FROM unified_events
                WHERE {scoped_where} AND latency_ms IS NOT NULL AND latency_ms >= 0
                ORDER BY latency_ms ASC
                """,
                scoped_params,
            )
        return [
            (str(r["provider"]), str(r["model"]), float(r["latency_ms"]))
            for r in rows
        ]

    @staticmethod
    def _aggregate_weekly_trends(daily_trends: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Roll up daily trend buckets cleanly into ISO week buckets including weighted latency."""
        weekly_map: Dict[str, Dict[str, Any]] = {}
        lat_sums: Dict[str, float] = defaultdict(float)
        lat_counts: Dict[str, int] = defaultdict(int)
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
                    "unique_requests": 0,
                    "repeated_requests": 0,
                    "input_tokens": None,
                    "output_tokens": None,
                    "total_tokens": None,
                    "reported_cost_usd": None,
                    "estimated_cost_usd": None,
                    "latency_sample_count": 0,
                    "avg_latency_ms": None,
                },
            )
            b["requests"] += d["requests"]
            b["unique_requests"] += d["unique_requests"]
            b["repeated_requests"] += d["repeated_requests"]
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
            if d["estimated_cost_usd"] is not None:
                b["estimated_cost_usd"] = round(
                    (b["estimated_cost_usd"] or 0.0) + d["estimated_cost_usd"], 6
                )
            d_avg = d.get("avg_latency_ms")
            if d_avg is not None:
                if "latency_sample_count" in d and d["latency_sample_count"] is not None:
                    d_lat_cnt = int(d["latency_sample_count"])
                else:
                    d_lat_cnt = int(d.get("requests") or 0)
                if d_lat_cnt > 0:
                    lat_sums[wkey] += float(d_avg) * d_lat_cnt
                    lat_counts[wkey] += d_lat_cnt

        for wkey, b in weekly_map.items():
            wc = lat_counts.get(wkey, 0)
            b["latency_sample_count"] = wc
            b["avg_latency_ms"] = round(lat_sums[wkey] / wc, 2) if wc > 0 else None
        return list(weekly_map.values())

    def _supports_pg_percentile(self) -> bool:
        """Detect native PostgreSQL `PERCENTILE_CONT` inside a savepoint so pooled connections stay healthy."""
        if self._db.dialect != "postgres":
            return False
        if self._pg_percentile_supported is not None:
            return self._pg_percentile_supported
        with self._db.connection() as conn:
            cur = conn.cursor()
            try:
                cur.execute("SAVEPOINT sp_pg_pct")
                cur.execute("SELECT PERCENTILE_CONT(0.5) WITHIN GROUP (ORDER BY 1)")
                cur.fetchone()
                cur.execute("RELEASE SAVEPOINT sp_pg_pct")
                self._pg_percentile_supported = True
            except Exception:
                try:
                    cur.execute("ROLLBACK TO SAVEPOINT sp_pg_pct")
                except Exception:
                    pass
                self._pg_percentile_supported = False
        return bool(self._pg_percentile_supported)

    def _fetch_latency_stats(
        self, where: str, params: List[Any]
    ) -> Tuple[Dict[str, Any], Dict[Tuple[str, str], Dict[str, Any]], Dict[str, Dict[str, Any]]]:
        """Compute overall, per-(provider, model), and per-provider latency distributions."""
        if self._supports_pg_percentile():
            ov_row = self._db.fetchone(
                f"""
                SELECT
                    COUNT(latency_ms) AS sample_count,
                    AVG(latency_ms) AS avg_ms,
                    MIN(latency_ms) AS min_ms,
                    MAX(latency_ms) AS max_ms,
                    PERCENTILE_CONT(0.50) WITHIN GROUP (ORDER BY latency_ms) AS p50_ms,
                    PERCENTILE_CONT(0.95) WITHIN GROUP (ORDER BY latency_ms) AS p95_ms,
                    PERCENTILE_CONT(0.99) WITHIN GROUP (ORDER BY latency_ms) AS p99_ms
                FROM unified_events
                WHERE {where} AND latency_ms IS NOT NULL AND latency_ms >= 0
                """,
                params,
            )
            model_rows = self._db.fetchall(
                f"""
                SELECT
                    provider,
                    model,
                    COUNT(latency_ms) AS sample_count,
                    AVG(latency_ms) AS avg_ms,
                    MIN(latency_ms) AS min_ms,
                    MAX(latency_ms) AS max_ms,
                    PERCENTILE_CONT(0.50) WITHIN GROUP (ORDER BY latency_ms) AS p50_ms,
                    PERCENTILE_CONT(0.95) WITHIN GROUP (ORDER BY latency_ms) AS p95_ms,
                    PERCENTILE_CONT(0.99) WITHIN GROUP (ORDER BY latency_ms) AS p99_ms
                FROM unified_events
                WHERE {where} AND latency_ms IS NOT NULL AND latency_ms >= 0
                GROUP BY provider, model
                """,
                params,
            )
            prov_rows = self._db.fetchall(
                f"""
                SELECT
                    provider,
                    COUNT(latency_ms) AS sample_count,
                    AVG(latency_ms) AS avg_ms,
                    MIN(latency_ms) AS min_ms,
                    MAX(latency_ms) AS max_ms,
                    PERCENTILE_CONT(0.50) WITHIN GROUP (ORDER BY latency_ms) AS p50_ms,
                    PERCENTILE_CONT(0.95) WITHIN GROUP (ORDER BY latency_ms) AS p95_ms,
                    PERCENTILE_CONT(0.99) WITHIN GROUP (ORDER BY latency_ms) AS p99_ms
                FROM unified_events
                WHERE {where} AND latency_ms IS NOT NULL AND latency_ms >= 0
                GROUP BY provider
                """,
                params,
            )
            overall = _gate_pg_latency_row(ov_row)
            by_model = {
                (str(r["provider"]), str(r["model"])): _gate_pg_latency_row(r)
                for r in model_rows
            }
            by_prov = {
                str(r["provider"]): _gate_pg_latency_row(r)
                for r in prov_rows
            }
            return overall, by_model, by_prov

        # SQLite (and SQLite-backed DBAPI test doubles): fetch only pre-sorted latency floats
        lat_rows = self._db.fetchall(
            f"""
            SELECT provider, model, latency_ms
            FROM unified_events
            WHERE {where} AND latency_ms IS NOT NULL AND latency_ms >= 0
            ORDER BY latency_ms ASC
            """,
            params,
        )
        all_lats: List[float] = []
        model_lats: Dict[Tuple[str, str], List[float]] = defaultdict(list)
        prov_lats: Dict[str, List[float]] = defaultdict(list)
        for lr in lat_rows:
            val = float(lr["latency_ms"])
            prov = str(lr["provider"])
            mod = str(lr["model"])
            all_lats.append(val)
            model_lats[(prov, mod)].append(val)
            prov_lats[prov].append(val)

        return (
            compute_latency_distribution(all_lats),
            {k: compute_latency_distribution(v) for k, v in model_lats.items()},
            {k: compute_latency_distribution(v) for k, v in prov_lats.items()},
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
            "latency_distribution": analytics["latency_distribution"],
            "duplicates": analytics["duplicates"],
            "estimated": analytics["estimated"],
            "verified": savings["verified"],
            "model_usage": analytics["model_usage"],
            "provider_usage": analytics["provider_usage"],
            "daily_trends": analytics["daily_trends"],
            "hourly_trends": analytics["hourly_trends"],
            "duplicate_groups": analytics["duplicate_groups"],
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
                SUM(CASE WHEN request_status = 'success' THEN 1 ELSE 0 END) AS success_requests,
                SUM(CASE WHEN request_status IN ('error', 'timeout', 'cancelled') THEN 1 ELSE 0 END) AS error_requests,
                SUM(CASE WHEN request_status = 'running' THEN 1 ELSE 0 END) AS running_requests,
                SUM(input_tokens) AS total_input_tokens,
                SUM(output_tokens) AS total_output_tokens,
                SUM(total_tokens) AS total_tokens,
                COUNT(total_tokens) AS events_with_tokens,
                SUM(CASE WHEN input_tokens IS NOT NULL OR output_tokens IS NOT NULL OR total_tokens IS NOT NULL THEN 1 ELSE 0 END) AS usage_available_events,
                SUM(total_cost) AS reported_total_cost,
                COUNT(total_cost) AS events_with_cost,
                MIN(timestamp) AS min_ts,
                MAX(timestamp) AS max_ts
            FROM unified_events
            WHERE {where}
            """,
            params,
        )

        total_requests = int(row["total_requests"]) if row else 0
        success_requests = int(row["success_requests"] or 0) if row else 0
        error_requests = int(row["error_requests"] or 0) if row else 0
        running_requests = int(row["running_requests"] or 0) if row else 0
        completed_requests = success_requests + error_requests
        success_rate_pct = (
            round((success_requests / completed_requests) * 100.0, 2)
            if completed_requests > 0
            else None
        )
        error_rate_pct = (
            round((error_requests / total_requests) * 100.0, 2)
            if total_requests > 0
            else 0.0
        )
        has_tokens = bool(row and row["events_with_tokens"] > 0)
        usage_available_events = int(row["usage_available_events"] or 0) if row else 0
        has_reported_cost = bool(row and row["events_with_cost"] > 0)

        # 2. Latency distributions (overall, per-model, per-provider)
        lat_overall, lat_by_model, lat_by_prov = self._fetch_latency_stats(where, params)
        avg_latency_ms = lat_overall["avg_ms"]

        # 3. Per-model duplicate counts in SQL (never group empty/NULL hashes)
        model_dup_rows = self._db.fetchall(
            f"""
            SELECT
                provider,
                model,
                COUNT(*) AS hashed_events,
                COUNT(DISTINCT {_EFF_HASH_SQL}) AS unique_hashes
            FROM unified_events
            WHERE {where} AND {_EFF_HASH_SQL} IS NOT NULL
            GROUP BY provider, model
            """,
            params,
        )
        model_dup_map: Dict[Tuple[str, str], Tuple[int, int]] = {}
        prov_dup_map: Dict[str, int] = defaultdict(int)
        for dr in model_dup_rows:
            hashed = int(dr["hashed_events"] or 0)
            uniq = int(dr["unique_hashes"] or 0)
            dups = max(0, hashed - uniq)
            key = (str(dr["provider"]), str(dr["model"]))
            model_dup_map[key] = (dups, uniq)
            prov_dup_map[str(dr["provider"])] += dups

        # 4. Model-wise & Provider-wise usage with exact mixed reported+estimated cost
        model_rows = self._db.fetchall(
            f"""
            SELECT
                provider,
                model,
                COUNT(*) AS requests,
                SUM(CASE WHEN request_status = 'success' THEN 1 ELSE 0 END) AS successes,
                SUM(CASE WHEN request_status IN ('error', 'timeout', 'cancelled') THEN 1 ELSE 0 END) AS errors,
                SUM(input_tokens) AS input_tokens,
                SUM(output_tokens) AS output_tokens,
                SUM(total_tokens) AS total_tokens,
                SUM(CASE WHEN input_tokens IS NOT NULL OR output_tokens IS NOT NULL OR total_tokens IS NOT NULL THEN 1 ELSE 0 END) AS usage_events,
                SUM(total_cost) AS reported_cost,
                COUNT(total_cost) AS events_with_reported_cost,
                SUM(CASE WHEN total_cost IS NULL AND input_tokens IS NOT NULL AND output_tokens IS NOT NULL THEN input_tokens ELSE 0 END) AS uncosted_input_tokens,
                SUM(CASE WHEN total_cost IS NULL AND input_tokens IS NOT NULL AND output_tokens IS NOT NULL THEN output_tokens ELSE 0 END) AS uncosted_output_tokens,
                SUM(CASE WHEN total_cost IS NULL AND (input_tokens IS NULL OR output_tokens IS NULL) THEN 1 ELSE 0 END) AS uncosted_missing_tokens_events
            FROM unified_events
            WHERE {where}
            GROUP BY provider, model
            ORDER BY requests DESC, provider ASC, model ASC
            """,
            params,
        )

        model_usage: List[Dict[str, Any]] = []
        prov_est_cost_map: Dict[str, float] = defaultdict(float)
        prov_costed_map: Dict[str, int] = defaultdict(int)
        estimated_cost_sum = 0.0
        total_costed_events = 0
        total_uncosted_events = 0

        for mr in model_rows:
            prov = str(mr["provider"])
            mod = str(mr["model"])
            reqs = int(mr["requests"])
            errs = int(mr["errors"] or 0)
            in_tok = int(mr["input_tokens"]) if mr["input_tokens"] is not None else None
            out_tok = int(mr["output_tokens"]) if mr["output_tokens"] is not None else None
            tot_tok = int(mr["total_tokens"]) if mr["total_tokens"] is not None else None

            rep_cost, est_cost, m_costed, m_uncosted = self._compute_mixed_cost_from_agg(
                model=mod,
                requests=reqs,
                reported_cost=mr["reported_cost"],
                events_with_reported_cost=int(mr["events_with_reported_cost"] or 0),
                uncosted_input_tokens=int(mr["uncosted_input_tokens"] or 0),
                uncosted_output_tokens=int(mr["uncosted_output_tokens"] or 0),
                uncosted_missing_tokens_events=int(mr["uncosted_missing_tokens_events"] or 0),
            )
            total_costed_events += m_costed
            total_uncosted_events += m_uncosted
            if est_cost is not None:
                estimated_cost_sum += est_cost
                prov_est_cost_map[prov] += est_cost
            prov_costed_map[prov] += m_costed

            mlat = lat_by_model.get((prov, mod), compute_latency_distribution([]))
            m_dups, m_uniq = model_dup_map.get((prov, mod), (0, 0))
            m_dup_rate = round((m_dups / reqs) * 100.0, 2) if reqs > 0 else 0.0

            model_usage.append(
                {
                    "provider": prov,
                    "model": mod,
                    "requests": reqs,
                    "error_count": errs,
                    "error_rate_pct": round((errs / reqs) * 100.0, 2) if reqs > 0 else 0.0,
                    "usage_available_events": int(mr["usage_events"] or 0),
                    "input_tokens": in_tok,
                    "output_tokens": out_tok,
                    "total_tokens": tot_tok,
                    "reported_cost_usd": rep_cost,
                    "estimated_cost_usd": est_cost,
                    "costed_events": m_costed,
                    "uncosted_events": m_uncosted,
                    "avg_latency_ms": mlat["avg_ms"],
                    "p50_latency_ms": mlat["p50_ms"],
                    "p95_latency_ms": mlat["p95_ms"],
                    "p99_latency_ms": mlat["p99_ms"],
                    "min_latency_ms": mlat["min_ms"],
                    "max_latency_ms": mlat["max_ms"],
                    "latency_sample_count": mlat["sample_count"],
                    "p95_meaningful": mlat["p95_meaningful"],
                    "p99_meaningful": mlat["p99_meaningful"],
                    "latency_sampled": False,
                    "percentiles_estimated": False,
                    "duplicate_requests": m_dups,
                    "duplicate_count": m_dups,
                    "duplicate_rate_pct": m_dup_rate,
                    "unique_prompt_hashes": m_uniq,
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
                SUM(CASE WHEN input_tokens IS NOT NULL OR output_tokens IS NOT NULL OR total_tokens IS NOT NULL THEN 1 ELSE 0 END) AS usage_events,
                SUM(total_cost) AS reported_cost,
                COUNT(total_cost) AS events_with_reported_cost
            FROM unified_events
            WHERE {where}
            GROUP BY provider
            ORDER BY requests DESC, provider ASC
            """,
            params,
        )
        provider_usage: List[Dict[str, Any]] = []
        for pr in provider_rows:
            prov = str(pr["provider"])
            reqs = int(pr["requests"])
            errs = int(pr["errors"] or 0)
            plat = lat_by_prov.get(prov, compute_latency_distribution([]))
            p_dups = prov_dup_map.get(prov, 0)
            has_p_rep = int(pr["events_with_reported_cost"] or 0) > 0 and pr["reported_cost"] is not None
            p_costed = prov_costed_map.get(prov, 0)
            provider_usage.append(
                {
                    "provider": prov,
                    "requests": reqs,
                    "error_count": errs,
                    "error_rate_pct": round((errs / reqs) * 100.0, 2) if reqs > 0 else 0.0,
                    "usage_available_events": int(pr["usage_events"] or 0),
                    "input_tokens": int(pr["input_tokens"]) if pr["input_tokens"] is not None else None,
                    "output_tokens": int(pr["output_tokens"]) if pr["output_tokens"] is not None else None,
                    "total_tokens": int(pr["total_tokens"]) if pr["total_tokens"] is not None else None,
                    "reported_cost_usd": round(float(pr["reported_cost"]), 6) if has_p_rep else None,
                    "estimated_cost_usd": round(prov_est_cost_map[prov], 6) if p_costed > 0 else None,
                    "avg_latency_ms": plat["avg_ms"],
                    "p50_latency_ms": plat["p50_ms"],
                    "p95_latency_ms": plat["p95_ms"],
                    "p99_latency_ms": plat["p99_ms"],
                    "min_latency_ms": plat["min_ms"],
                    "max_latency_ms": plat["max_ms"],
                    "latency_sample_count": plat["sample_count"],
                    "p95_meaningful": plat["p95_meaningful"],
                    "p99_meaningful": plat["p99_meaningful"],
                    "latency_sampled": False,
                    "percentiles_estimated": False,
                    "duplicate_requests": p_dups,
                    "duplicate_rate_pct": round((p_dups / reqs) * 100.0, 2) if reqs > 0 else 0.0,
                }
            )

        # 5. Project-wise usage in SQL
        proj_rows = self._db.fetchall(
            f"""
            SELECT
                project_id,
                COUNT(*) AS requests,
                SUM(total_tokens) AS total_tokens,
                SUM(total_cost) AS reported_cost,
                COUNT(total_cost) AS events_with_reported_cost,
                AVG(CASE WHEN latency_ms >= 0 THEN latency_ms ELSE NULL END) AS avg_latency_ms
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
                    if (int(p["events_with_reported_cost"] or 0) > 0 and p["reported_cost"] is not None)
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

        # 6. Single-pass Hourly + Daily + Weekly trends with exact unique vs repeated requests & mixed cost
        hour_rows = self._db.fetchall(
            f"""
            WITH ranked AS (
                SELECT
                    timestamp,
                    model,
                    input_tokens,
                    output_tokens,
                    total_tokens,
                    total_cost,
                    latency_ms,
                    CASE
                        WHEN {_EFF_HASH_SQL} IS NULL THEN 1
                        ELSE ROW_NUMBER() OVER (
                            PARTITION BY {_EFF_HASH_SQL}
                            ORDER BY timestamp ASC, event_id ASC
                        )
                    END AS occ_rn
                FROM unified_events
                WHERE {where}
            )
            SELECT
                SUBSTR(timestamp, 1, 13) AS hour_prefix,
                model,
                COUNT(*) AS requests,
                SUM(CASE WHEN occ_rn = 1 THEN 1 ELSE 0 END) AS unique_requests,
                SUM(CASE WHEN occ_rn > 1 THEN 1 ELSE 0 END) AS repeated_requests,
                SUM(input_tokens) AS input_tokens,
                SUM(output_tokens) AS output_tokens,
                SUM(total_tokens) AS total_tokens,
                SUM(total_cost) AS reported_cost,
                COUNT(total_cost) AS events_with_reported_cost,
                SUM(CASE WHEN total_cost IS NULL AND input_tokens IS NOT NULL AND output_tokens IS NOT NULL THEN input_tokens ELSE 0 END) AS uncosted_input_tokens,
                SUM(CASE WHEN total_cost IS NULL AND input_tokens IS NOT NULL AND output_tokens IS NOT NULL THEN output_tokens ELSE 0 END) AS uncosted_output_tokens,
                SUM(CASE WHEN total_cost IS NULL AND (input_tokens IS NULL OR output_tokens IS NULL) THEN 1 ELSE 0 END) AS uncosted_missing_tokens_events,
                SUM(CASE WHEN latency_ms >= 0 THEN latency_ms ELSE 0 END) AS sum_latency_ms,
                COUNT(CASE WHEN latency_ms >= 0 THEN 1 ELSE NULL END) AS lat_count
            FROM ranked
            GROUP BY SUBSTR(timestamp, 1, 13), model
            ORDER BY hour_prefix ASC
            """,
            params,
        )

        day_model_agg: Dict[Tuple[str, str], Dict[str, Any]] = {}
        hour_buckets: Dict[str, Dict[str, Any]] = {}
        for hmr in hour_rows:
            raw_hour_prefix = str(hmr["hour_prefix"])
            day = raw_hour_prefix[:10]
            mod = str(hmr["model"])
            hp = raw_hour_prefix.replace("T", " ") + ":00"

            hb = hour_buckets.setdefault(
                hp,
                {
                    "hour": hp,
                    "requests": 0,
                    "unique_requests": 0,
                    "repeated_requests": 0,
                    "input_tokens": None,
                    "output_tokens": None,
                    "total_tokens": None,
                    "reported_cost_usd": None,
                    "estimated_cost_usd": None,
                    "sum_latency_ms": 0.0,
                    "lat_count": 0,
                },
            )
            reqs = int(hmr["requests"])
            uniq = int(hmr["unique_requests"] or 0)
            reps = int(hmr["repeated_requests"] or 0)
            ev_rep_cost = int(hmr["events_with_reported_cost"] or 0)
            u_in = int(hmr["uncosted_input_tokens"] or 0)
            u_out = int(hmr["uncosted_output_tokens"] or 0)
            u_miss = int(hmr["uncosted_missing_tokens_events"] or 0)
            s_lat = float(hmr["sum_latency_ms"] or 0.0)
            l_cnt = int(hmr["lat_count"] or 0)

            hb["requests"] += reqs
            hb["unique_requests"] += uniq
            hb["repeated_requests"] += reps
            if hmr["input_tokens"] is not None:
                hb["input_tokens"] = (hb["input_tokens"] or 0) + int(hmr["input_tokens"])
            if hmr["output_tokens"] is not None:
                hb["output_tokens"] = (hb["output_tokens"] or 0) + int(hmr["output_tokens"])
            if hmr["total_tokens"] is not None:
                hb["total_tokens"] = (hb["total_tokens"] or 0) + int(hmr["total_tokens"])
            hb["sum_latency_ms"] += s_lat
            hb["lat_count"] += l_cnt

            rep_c, est_c, _, _ = self._compute_mixed_cost_from_agg(
                model=mod,
                requests=reqs,
                reported_cost=hmr["reported_cost"],
                events_with_reported_cost=ev_rep_cost,
                uncosted_input_tokens=u_in,
                uncosted_output_tokens=u_out,
                uncosted_missing_tokens_events=u_miss,
            )
            if rep_c is not None:
                hb["reported_cost_usd"] = round((hb["reported_cost_usd"] or 0.0) + rep_c, 6)
            if est_c is not None:
                hb["estimated_cost_usd"] = round((hb["estimated_cost_usd"] or 0.0) + est_c, 6)

            dma = day_model_agg.setdefault(
                (day, mod),
                {
                    "day": day,
                    "model": mod,
                    "requests": 0,
                    "unique_requests": 0,
                    "repeated_requests": 0,
                    "input_tokens": None,
                    "output_tokens": None,
                    "total_tokens": None,
                    "reported_cost": None,
                    "events_with_reported_cost": 0,
                    "uncosted_input_tokens": 0,
                    "uncosted_output_tokens": 0,
                    "uncosted_missing_tokens_events": 0,
                    "sum_latency_ms": 0.0,
                    "lat_count": 0,
                },
            )
            dma["requests"] += reqs
            dma["unique_requests"] += uniq
            dma["repeated_requests"] += reps
            if hmr["input_tokens"] is not None:
                dma["input_tokens"] = (dma["input_tokens"] or 0) + int(hmr["input_tokens"])
            if hmr["output_tokens"] is not None:
                dma["output_tokens"] = (dma["output_tokens"] or 0) + int(hmr["output_tokens"])
            if hmr["total_tokens"] is not None:
                dma["total_tokens"] = (dma["total_tokens"] or 0) + int(hmr["total_tokens"])
            if hmr["reported_cost"] is not None:
                dma["reported_cost"] = (dma["reported_cost"] or 0.0) + float(hmr["reported_cost"])
            dma["events_with_reported_cost"] += ev_rep_cost
            dma["uncosted_input_tokens"] += u_in
            dma["uncosted_output_tokens"] += u_out
            dma["uncosted_missing_tokens_events"] += u_miss
            dma["sum_latency_ms"] += s_lat
            dma["lat_count"] += l_cnt

        day_buckets: Dict[str, Dict[str, Any]] = {}
        for (day, mod), dmr in day_model_agg.items():
            b = day_buckets.setdefault(
                day,
                {
                    "date": day,
                    "requests": 0,
                    "unique_requests": 0,
                    "repeated_requests": 0,
                    "input_tokens": None,
                    "output_tokens": None,
                    "total_tokens": None,
                    "reported_cost_usd": None,
                    "estimated_cost_usd": None,
                    "sum_latency_ms": 0.0,
                    "lat_count": 0,
                },
            )
            reqs = dmr["requests"]
            b["requests"] += reqs
            b["unique_requests"] += dmr["unique_requests"]
            b["repeated_requests"] += dmr["repeated_requests"]
            if dmr["input_tokens"] is not None:
                b["input_tokens"] = (b["input_tokens"] or 0) + dmr["input_tokens"]
            if dmr["output_tokens"] is not None:
                b["output_tokens"] = (b["output_tokens"] or 0) + dmr["output_tokens"]
            if dmr["total_tokens"] is not None:
                b["total_tokens"] = (b["total_tokens"] or 0) + dmr["total_tokens"]
            b["sum_latency_ms"] += dmr["sum_latency_ms"]
            b["lat_count"] += dmr["lat_count"]

            rep_c, est_c, _, _ = self._compute_mixed_cost_from_agg(
                model=mod,
                requests=reqs,
                reported_cost=dmr["reported_cost"],
                events_with_reported_cost=dmr["events_with_reported_cost"],
                uncosted_input_tokens=dmr["uncosted_input_tokens"],
                uncosted_output_tokens=dmr["uncosted_output_tokens"],
                uncosted_missing_tokens_events=dmr["uncosted_missing_tokens_events"],
            )
            if rep_c is not None:
                b["reported_cost_usd"] = round((b["reported_cost_usd"] or 0.0) + rep_c, 6)
            if est_c is not None:
                b["estimated_cost_usd"] = round((b["estimated_cost_usd"] or 0.0) + est_c, 6)

        daily_trends: List[Dict[str, Any]] = []
        for day in sorted(day_buckets.keys()):
            b = day_buckets[day]
            lc = b.pop("lat_count")
            sl = b.pop("sum_latency_ms")
            b["latency_sample_count"] = lc
            b["avg_latency_ms"] = round(sl / lc, 2) if lc > 0 else None
            daily_trends.append(b)

        hourly_trends: List[Dict[str, Any]] = []
        for hp in sorted(hour_buckets.keys()):
            hb = hour_buckets[hp]
            lc = hb.pop("lat_count")
            sl = hb.pop("sum_latency_ms")
            hb["latency_sample_count"] = lc
            hb["avg_latency_ms"] = round(sl / lc, 2) if lc > 0 else None
            hourly_trends.append(hb)

        weekly_trends = self._aggregate_weekly_trends(daily_trends)
        daily_trends_truncated = len(daily_trends) > MAX_DAILY_TREND_BUCKETS
        if daily_trends_truncated:
            daily_trends = daily_trends[-MAX_DAILY_TREND_BUCKETS:]
        hourly_trends_truncated = len(hourly_trends) > MAX_HOURLY_TREND_BUCKETS
        if hourly_trends_truncated:
            hourly_trends = hourly_trends[-MAX_HOURLY_TREND_BUCKETS:]

        # 7. Duplicate & Repeated-Request Analytics (SQL-computed over filtered window)
        dup_row = self._db.fetchone(
            f"""
            SELECT
                COUNT(*) AS hashed_events,
                COUNT(DISTINCT {_EFF_HASH_SQL}) AS unique_hashes
            FROM unified_events
            WHERE {where} AND {_EFF_HASH_SQL} IS NOT NULL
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

        # Privacy-safe repeated prompt hash groups + repeated token/cost totals
        rep_group_rows = self._db.fetchall(
            f"""
            WITH ranked AS (
                SELECT
                    provider,
                    model,
                    {_EFF_HASH_SQL} AS eff_hash,
                    timestamp,
                    event_id,
                    input_tokens,
                    output_tokens,
                    total_tokens,
                    total_cost,
                    ROW_NUMBER() OVER (
                        PARTITION BY {_EFF_HASH_SQL}
                        ORDER BY timestamp ASC, event_id ASC
                    ) AS occ_rn
                FROM unified_events
                WHERE {where} AND {_EFF_HASH_SQL} IS NOT NULL
            )
            SELECT
                eff_hash,
                MIN(provider) AS provider,
                MIN(model) AS model,
                COUNT(*) AS occurrences,
                SUM(CASE WHEN occ_rn > 1 THEN 1 ELSE 0 END) AS duplicate_count,
                MIN(timestamp) AS first_seen,
                MAX(timestamp) AS last_seen,
                SUM(total_tokens) AS total_tokens,
                SUM(CASE WHEN occ_rn > 1 THEN total_tokens ELSE NULL END) AS repeated_tokens,
                COUNT(CASE WHEN occ_rn > 1 AND total_tokens IS NOT NULL THEN 1 ELSE NULL END) AS repeated_with_tokens,
                SUM(CASE WHEN occ_rn > 1 THEN total_cost ELSE NULL END) AS repeated_reported_cost,
                COUNT(CASE WHEN occ_rn > 1 AND total_cost IS NOT NULL THEN 1 ELSE NULL END) AS repeated_with_reported_cost,
                SUM(CASE WHEN occ_rn > 1 AND total_cost IS NULL AND input_tokens IS NOT NULL AND output_tokens IS NOT NULL THEN input_tokens ELSE 0 END) AS repeated_uncosted_in,
                SUM(CASE WHEN occ_rn > 1 AND total_cost IS NULL AND input_tokens IS NOT NULL AND output_tokens IS NOT NULL THEN output_tokens ELSE 0 END) AS repeated_uncosted_out,
                SUM(CASE WHEN occ_rn > 1 AND total_cost IS NULL AND (input_tokens IS NULL OR output_tokens IS NULL) THEN 1 ELSE 0 END) AS repeated_uncosted_missing_tok
            FROM ranked
            GROUP BY eff_hash
            HAVING COUNT(*) > 1
            ORDER BY duplicate_count DESC, total_tokens DESC
            LIMIT 50
            """,
            params,
        )

        duplicate_groups: List[Dict[str, Any]] = []
        repeated_tokens_sum = 0
        has_repeated_tokens = False
        repeated_cost_sum = 0.0
        has_repeated_cost = False
        for rg in rep_group_rows:
            dups_cnt = int(rg["duplicate_count"] or 0)
            rep_tok_cnt = int(rg["repeated_with_tokens"] or 0)
            rep_tok = int(rg["repeated_tokens"]) if (rep_tok_cnt > 0 and rg["repeated_tokens"] is not None) else None
            if rep_tok is not None:
                repeated_tokens_sum += rep_tok
                has_repeated_tokens = True
            _, rep_est_cost, rep_costed, _ = self._compute_mixed_cost_from_agg(
                model=str(rg["model"]),
                requests=dups_cnt,
                reported_cost=rg["repeated_reported_cost"],
                events_with_reported_cost=int(rg["repeated_with_reported_cost"] or 0),
                uncosted_input_tokens=int(rg["repeated_uncosted_in"] or 0),
                uncosted_output_tokens=int(rg["repeated_uncosted_out"] or 0),
                uncosted_missing_tokens_events=int(rg["repeated_uncosted_missing_tok"] or 0),
            )
            if rep_est_cost is not None and rep_costed > 0:
                repeated_cost_sum += rep_est_cost
                has_repeated_cost = True
            duplicate_groups.append(
                {
                    "fingerprint_hash": rg["eff_hash"],
                    "provider": rg["provider"],
                    "model": rg["model"],
                    "occurrences": int(rg["occurrences"]),
                    "duplicate_count": dups_cnt,
                    "first_seen": rg["first_seen"],
                    "last_seen": rg["last_seen"],
                    "total_tokens": int(rg["total_tokens"]) if rg["total_tokens"] is not None else None,
                    "repeated_tokens": rep_tok,
                    "potential_savings_cost_usd": rep_est_cost,
                }
            )

        # Detection summary for optimization opportunities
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
                SUM(estimated_cost_impact) AS estimated_savings_usd
            FROM detections
            WHERE {det_where}
            """,
            det_params,
        )
        opportunities = int(det_row["total_opportunities"] or 0) if det_row else 0
        est_savings = (
            round(repeated_cost_sum, 6)
            if has_repeated_cost
            else (
                round(float(det_row["estimated_savings_usd"]), 6)
                if (det_row and det_row["estimated_savings_usd"] is not None)
                else None
            )
        )

        if duplicate_requests == 0:
            repeated_tokens_val: Optional[int] = 0
        elif has_repeated_tokens:
            repeated_tokens_val = repeated_tokens_sum
        else:
            repeated_tokens_val = None

        reported_cost_val = (
            round(float(row["reported_total_cost"]), 6)
            if (has_reported_cost and row and row["reported_total_cost"] is not None)
            else None
        )
        cost_coverage_pct = (
            round((total_costed_events / total_requests) * 100.0, 2)
            if total_requests > 0
            else None
        )
        if total_requests == 0 or total_costed_events == 0:
            cost_completeness = "unavailable"
        elif total_uncosted_events == 0:
            cost_completeness = "complete"
        else:
            cost_completeness = "partial"

        return {
            "tenant_id": tenant_id,
            "project_id": project_id,
            "time_range": time_range,
            "observed": {
                "metric_type": "observed",
                "total_requests": total_requests,
                "success_count": success_requests,
                "error_count": error_requests,
                "running_count": running_requests,
                "success_rate_pct": success_rate_pct,
                "error_rate_pct": error_rate_pct,
                "total_input_tokens": int(row["total_input_tokens"]) if (has_tokens and row and row["total_input_tokens"] is not None) else None,
                "total_output_tokens": int(row["total_output_tokens"]) if (has_tokens and row and row["total_output_tokens"] is not None) else None,
                "total_tokens": int(row["total_tokens"]) if (has_tokens and row and row["total_tokens"] is not None) else None,
                "usage_available_events": usage_available_events,
                "usage_coverage_pct": (
                    round((usage_available_events / total_requests) * 100.0, 2)
                    if total_requests > 0
                    else None
                ),
                "reported_cost_usd": reported_cost_val,
                "avg_latency_ms": avg_latency_ms,
                "p50_latency_ms": lat_overall["p50_ms"],
                "p95_latency_ms": lat_overall["p95_ms"],
                "p99_latency_ms": lat_overall["p99_ms"],
                "min_latency_ms": lat_overall["min_ms"],
                "max_latency_ms": lat_overall["max_ms"],
                "latency_sample_count": lat_overall["sample_count"],
                "p95_meaningful": lat_overall["p95_meaningful"],
                "p99_meaningful": lat_overall["p99_meaningful"],
                "min_timestamp": row["min_ts"] if row else None,
                "max_timestamp": row["max_ts"] if row else None,
            },
            "latency_distribution": lat_overall,
            "duplicates": {
                "metric_type": "observed",
                "duplicate_requests": duplicate_requests,
                "duplicate_rate_pct": duplicate_rate_pct,
                "unique_prompt_hashes": unique_hashes,
                "hashed_events": hashed_events,
                "unhashed_events": max(0, total_requests - hashed_events),
                "repeated_token_consumption": repeated_tokens_val,
                "repeated_fingerprints_count": len(duplicate_groups),
            },
            "duplicate_groups": duplicate_groups,
            "estimated": {
                "metric_type": "estimated",
                "note": "Estimated metrics combine provider-reported cost where present with model pricing estimates where missing; they are never presented as verified savings.",
                "estimated_total_cost_usd": (
                    round(estimated_cost_sum, 6)
                    if total_costed_events > 0
                    else None
                ),
                "cost_completeness": cost_completeness,
                "cost_coverage_pct": cost_coverage_pct,
                "costed_events": total_costed_events,
                "uncosted_events": total_uncosted_events,
                "identified_optimization_opportunities": opportunities,
                "estimated_potential_savings_usd": est_savings,
            },
            "model_usage": model_usage,
            "provider_usage": provider_usage,
            "project_usage": project_usage,
            "daily_trends": daily_trends,
            "hourly_trends": hourly_trends,
            "weekly_trends": weekly_trends,
            "daily_trends_truncated": daily_trends_truncated,
            "hourly_trends_truncated": hourly_trends_truncated,
        }

    def _find_matching_cloud_ids(
        self,
        *,
        tenant_id: str,
        project_id: Optional[str],
        candidate_ids: List[str],
        chunk_size: int = 200,
    ) -> set[str]:
        """Execute bounded, indexed `IN (...)` checks against unified_events(event_id, trace_id)."""
        cleaned = [str(cid) for cid in dict.fromkeys(candidate_ids) if cid]
        if not cleaned:
            return set()

        scope_sql = "tenant_id = ?"
        scope_params: List[Any] = [tenant_id]
        if project_id:
            scope_sql += " AND project_id = ?"
            scope_params.append(project_id)

        matched: set[str] = set()
        step = max(1, min(chunk_size, 400))
        for idx in range(0, len(cleaned), step):
            chunk = cleaned[idx : idx + step]
            ph = ", ".join(["?"] * len(chunk))
            ev_rows = self._db.fetchall(
                f"SELECT event_id FROM unified_events WHERE {scope_sql} AND event_id IN ({ph})",
                [*scope_params, *chunk],
            )
            for r in ev_rows:
                if r["event_id"]:
                    matched.add(str(r["event_id"]))
            remaining = [cid for cid in chunk if cid not in matched]
            if remaining:
                ph2 = ", ".join(["?"] * len(remaining))
                tr_rows = self._db.fetchall(
                    f"SELECT trace_id FROM unified_events WHERE {scope_sql} AND trace_id IN ({ph2})",
                    [*scope_params, *remaining],
                )
                for r in tr_rows:
                    if r["trace_id"]:
                        matched.add(str(r["trace_id"]))
        return matched

    def _find_recorded_ledger_ids(
        self,
        *,
        project_id: Optional[str],
        trace_ids: List[str],
        chunk_size: int = 200,
    ) -> set[str]:
        """Check in bounded chunks which legacy trace IDs already exist in usage_ledger."""
        cleaned = [str(tid) for tid in dict.fromkeys(trace_ids) if tid]
        if not project_id or not cleaned:
            return set()
        matched: set[str] = set()
        step = max(1, min(chunk_size, 400))
        try:
            for idx in range(0, len(cleaned), step):
                chunk = cleaned[idx : idx + step]
                ph = ", ".join(["?"] * len(chunk))
                rows = self._db.fetchall(
                    f"SELECT trace_id FROM usage_ledger WHERE project_id = ? AND status != 'pending' AND trace_id IN ({ph})",
                    [project_id, *chunk],
                )
                for r in rows:
                    if r["trace_id"]:
                        matched.add(str(r["trace_id"]))
        except StorageError:
            raise
        except Exception as exc:
            raise StorageError(
                f"Failed querying recorded usage ledger IDs: {sanitize_error_message(exc)}"
            ) from exc
        return matched

    def _fetch_ledger_retry_summary(
        self,
        *,
        project_id: Optional[str],
        start_time: Optional[datetime],
        end_time: Optional[datetime],
    ) -> Optional[Dict[str, Any]]:
        """Read project usage/retry aggregates cleanly from usage_ledger when not supplied."""
        if not project_id:
            return None
        clauses = ["project_id = ?", "status != 'pending'"]
        params: List[Any] = [project_id]
        if start_time is not None:
            clauses.append("trace_started_at >= ?")
            params.append(to_utc_iso(start_time))
        if end_time is not None:
            clauses.append("trace_started_at <= ?")
            params.append(to_utc_iso(end_time))
        where = " AND ".join(clauses)
        try:
            row = self._db.fetchone(
                f"""
                SELECT
                    COALESCE(SUM(logical_requests), 0) AS logical_requests,
                    COALESCE(SUM(provider_attempts), 0) AS provider_attempts,
                    COALESCE(SUM(retry_attempts), 0) AS retry_attempts,
                    COALESCE(SUM(fallback_attempts), 0) AS fallback_attempts,
                    COALESCE(SUM(CASE WHEN retry_attempts > 0 THEN 1 ELSE 0 END), 0) AS requests_with_retries
                FROM usage_ledger
                WHERE {where}
                """,
                params,
            )
            if not row:
                return None
            return {
                "logical_requests": int(row["logical_requests"] or 0),
                "provider_attempts": int(row["provider_attempts"] or 0),
                "retry_attempts": int(row["retry_attempts"] or 0),
                "fallback_attempts": int(row["fallback_attempts"] or 0),
                "requests_with_retries": int(row["requests_with_retries"] or 0),
            }
        except StorageError:
            raise
        except Exception as exc:
            raise StorageError(
                f"Failed querying project retry ledger summary: {sanitize_error_message(exc)}"
            ) from exc

    def get_reconciled_analytics(
        self,
        *,
        tenant_id: str,
        project_id: Optional[str] = None,
        time_range: str = "all",
        start_time: Optional[datetime] = None,
        end_time: Optional[datetime] = None,
        interval: str = "hour",
        legacy_traces: Optional[List[Trace]] = None,
        ledger_usage: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Reconcile Cloud `unified_events` analytics with non-overlapping legacy `traces` without unbounded ID loads."""
        cloud = self.get_analytics(
            tenant_id=tenant_id,
            project_id=project_id,
            time_range=time_range,
            start_time=start_time,
            end_time=end_time,
        )

        eff_start, eff_end = resolve_time_bounds(
            time_range=time_range, start_time=start_time, end_time=end_time
        )

        # Bounded, indexed deduplication: filter candidate legacy traces first, then batch IN lookups
        legacy_only: List[Trace] = []
        if legacy_traces:
            scoped_candidates: List[Trace] = []
            seen_legacy_ids: set[str] = set()
            for tr in legacy_traces:
                if not tr.trace_id or tr.trace_id in seen_legacy_ids:
                    continue
                if project_id and tr.project != project_id:
                    continue
                ts = to_utc_datetime(tr.started_at)
                if eff_start is not None and ts < eff_start:
                    continue
                if eff_end is not None and ts > eff_end:
                    continue
                seen_legacy_ids.add(tr.trace_id)
                scoped_candidates.append(tr)

            if scoped_candidates:
                matched_cloud_ids = self._find_matching_cloud_ids(
                    tenant_id=tenant_id,
                    project_id=project_id,
                    candidate_ids=[tr.trace_id for tr in scoped_candidates],
                )
                legacy_only = [
                    tr for tr in scoped_candidates if tr.trace_id not in matched_cloud_ids
                ]

        unledgered_legacy: List[Trace] = legacy_only
        eff_ledger = ledger_usage
        retry_error: Optional[str] = None
        if isinstance(eff_ledger, dict) and eff_ledger.get("__error__"):
            retry_error = sanitize_error_message(eff_ledger["__error__"])
            eff_ledger = None

        if retry_error is None:
            try:
                if eff_ledger is None and project_id:
                    eff_ledger = self._fetch_ledger_retry_summary(
                        project_id=project_id,
                        start_time=eff_start,
                        end_time=eff_end,
                    )
                if legacy_only and eff_ledger is not None and project_id:
                    recorded_legacy_ids = self._find_recorded_ledger_ids(
                        project_id=project_id,
                        trace_ids=[tr.trace_id for tr in legacy_only],
                    )
                    if recorded_legacy_ids:
                        unledgered_legacy = [
                            tr for tr in legacy_only if tr.trace_id not in recorded_legacy_ids
                        ]
            except Exception as exc:
                retry_error = sanitize_error_message(exc)
                _analytics_logger.warning(
                    "Retry ledger reconciliation failed for project %s: %s",
                    project_id,
                    retry_error,
                )

        if legacy_only:
            where, params = _build_time_filter(
                tenant_id=tenant_id,
                project_id=project_id,
                time_range=time_range,
                start_time=start_time,
                end_time=end_time,
            )
            cloud = self._merge_legacy_traces_into_cloud(
                cloud,
                legacy_only,
                cloud_where=where,
                cloud_params=params,
            )

        if retry_error is not None:
            safe_client_err = "Retry ledger query failed; retry metrics unavailable."
            retry_summary: Dict[str, Any] = {
                "available": False,
                "complete": False,
                "status": "error",
                "error": safe_client_err,
                "total_attempts": None,
                "retry_attempts": None,
                "fallback_attempts": None,
                "requests_with_retries": None,
                "retry_rate_pct": None,
            }
            retry_reconciliation = {
                "complete": False,
                "status": "error",
                "error": safe_client_err,
            }
            warnings_list = [safe_client_err]
        else:
            retry_summary = self._compute_retry_summary(
                total_requests=cloud["observed"]["total_requests"],
                ledger_usage=eff_ledger,
                unledgered_legacy=unledgered_legacy,
            )
            retry_reconciliation = {
                "complete": True,
                "status": "complete",
                "error": None,
            }
            warnings_list = []

        cloud = dict(cloud)
        cloud["retry_summary"] = retry_summary
        cloud["retry_reconciliation"] = retry_reconciliation
        cloud["data_complete"] = retry_reconciliation["complete"]
        cloud["warnings"] = warnings_list
        cloud["reconciled_legacy_traces"] = len(legacy_only)

        report_dict = self._build_compatible_analytics_report(
            cloud,
            interval=interval,
            ledger_usage=eff_ledger,
            retry_summary=retry_summary,
        )
        return {
            "analytics": report_dict,
            **cloud,
        }

    @staticmethod
    def _compute_retry_summary(
        *,
        total_requests: int,
        ledger_usage: Optional[Dict[str, Any]],
        unledgered_legacy: List[Trace],
    ) -> Dict[str, Any]:
        """Compute distinct `requests_with_retries` and `retry_rate_pct` without confusing attempts with requests."""
        base_attempts = 0
        base_retries = 0
        base_fallbacks = 0
        base_req_with_retries = 0
        if ledger_usage is not None:
            base_attempts = int(ledger_usage.get("provider_attempts") or 0)
            base_retries = int(ledger_usage.get("retry_attempts") or 0)
            base_fallbacks = int(ledger_usage.get("fallback_attempts") or 0)
            base_req_with_retries = int(ledger_usage.get("requests_with_retries") or 0)

        leg_attempts = 0
        leg_retries = 0
        leg_fallbacks = 0
        leg_req_with_retries = 0
        for tr in unledgered_legacy:
            atts = tr.all_attempts
            leg_attempts += max(1, len(atts))
            tr_retries = sum(1 for a in atts if a.is_retry)
            tr_fallbacks = sum(1 for a in atts if a.is_fallback)
            leg_retries += tr_retries
            leg_fallbacks += tr_fallbacks
            if tr_retries > 0:
                leg_req_with_retries += 1

        total_attempts = base_attempts + leg_attempts
        if total_requests > 0 and total_attempts < total_requests:
            total_attempts = total_requests
        retry_attempts = base_retries + leg_retries
        fallback_attempts = base_fallbacks + leg_fallbacks
        req_with_retries = base_req_with_retries + leg_req_with_retries
        if total_requests > 0:
            req_with_retries = min(total_requests, req_with_retries)
            retry_rate_pct: Optional[float] = round((req_with_retries / total_requests) * 100.0, 2)
        else:
            req_with_retries = 0
            retry_rate_pct = None

        return {
            "available": True,
            "complete": True,
            "status": "complete",
            "error": None,
            "total_attempts": total_attempts if total_requests > 0 else 0,
            "retry_attempts": retry_attempts,
            "fallback_attempts": fallback_attempts,
            "requests_with_retries": req_with_retries,
            "retry_rate_pct": retry_rate_pct,
        }

    def _merge_legacy_traces_into_cloud(
        self,
        cloud: Dict[str, Any],
        legacy_traces: List[Trace],
        *,
        cloud_where: Optional[str] = None,
        cloud_params: Optional[List[Any]] = None,
    ) -> Dict[str, Any]:
        """Merge non-overlapping legacy Trace rows into Cloud analytics with exact latency percentiles and trends."""
        synthetic_events: List[UnifiedEvent] = [
            UnifiedEvent.from_trace(
                tr,
                tenant_id=cloud["tenant_id"],
                project_id=tr.project or cloud.get("project_id") or "",
                include_content=False,
            )
            for tr in legacy_traces
        ]

        obs = dict(cloud["observed"])
        dup = dict(cloud["duplicates"])
        est = dict(cloud["estimated"])

        obs["total_requests"] += len(synthetic_events)
        for ev, tr in zip(synthetic_events, legacy_traces):
            if ev.request_status == TelemetryStatus.SUCCESS.value:
                obs["success_count"] += 1
            elif ev.request_status in (
                TelemetryStatus.ERROR.value,
                TelemetryStatus.TIMEOUT.value,
                TelemetryStatus.CANCELLED.value,
            ):
                obs["error_count"] += 1
            elif ev.request_status == TelemetryStatus.RUNNING.value:
                obs["running_count"] += 1

            if ev.usage_available:
                obs["usage_available_events"] += 1
                if ev.input_tokens is not None:
                    obs["total_input_tokens"] = (obs["total_input_tokens"] or 0) + ev.input_tokens
                if ev.output_tokens is not None:
                    obs["total_output_tokens"] = (obs["total_output_tokens"] or 0) + ev.output_tokens
                if ev.total_tokens is not None:
                    obs["total_tokens"] = (obs["total_tokens"] or 0) + ev.total_tokens

            ev_cost = ev.total_cost
            if ev_cost is not None:
                obs["reported_cost_usd"] = round((obs["reported_cost_usd"] or 0.0) + ev_cost, 6)
            else:
                ev_cost = self._estimate_model_cost(ev.model, ev.input_tokens, ev.output_tokens)
            if ev_cost is not None:
                est["estimated_total_cost_usd"] = round((est["estimated_total_cost_usd"] or 0.0) + ev_cost, 6)
                est["costed_events"] += 1
            else:
                est["uncosted_events"] += 1

        total_reqs = obs["total_requests"]
        completed = obs["success_count"] + obs["error_count"]
        obs["success_rate_pct"] = round((obs["success_count"] / completed) * 100.0, 2) if completed > 0 else None
        obs["error_rate_pct"] = round((obs["error_count"] / total_reqs) * 100.0, 2) if total_reqs > 0 else 0.0
        obs["usage_coverage_pct"] = round((obs["usage_available_events"] / total_reqs) * 100.0, 2) if total_reqs > 0 else None
        est["cost_coverage_pct"] = round((est["costed_events"] / total_reqs) * 100.0, 2) if total_reqs > 0 else None
        if total_reqs == 0 or est["costed_events"] == 0:
            est["cost_completeness"] = "unavailable"
        elif est["uncosted_events"] == 0:
            est["cost_completeness"] = "complete"
        else:
            est["cost_completeness"] = "partial"

        # Collect combined Cloud + legacy latency distributions whenever legacy adds latencies
        legacy_lat_triples: List[Tuple[str, str, float]] = [
            (ev.provider, ev.model, float(ev.latency_ms))
            for ev in synthetic_events
            if ev.latency_ms is not None and ev.latency_ms >= 0
        ]
        recomputed_prov_lats: Dict[str, Dict[str, Any]] = {}
        recomputed_mod_lats: Dict[Tuple[str, str], Dict[str, Any]] = {}
        lat_dist = dict(cloud["latency_distribution"])
        lat_dist.setdefault("sampled_merge", False)
        lat_dist.setdefault("percentiles_estimated", False)
        obs.setdefault("latency_percentiles_estimated", False)

        pre_prov_lat = {p["provider"]: p for p in cloud.get("provider_usage", [])}
        pre_mod_lat = {(m["provider"], m["model"]): m for m in cloud.get("model_usage", [])}

        if legacy_lat_triples:
            cloud_lat_cnt = int(obs.get("latency_sample_count") or 0)
            cloud_lat_avg = obs.get("avg_latency_ms")
            cloud_lat_min = obs.get("min_latency_ms")
            cloud_lat_max = obs.get("max_latency_ms")
            cloud_lat_triples: List[Tuple[str, str, float]] = []
            if cloud_lat_cnt > 0 and cloud_where is not None and cloud_params is not None:
                cloud_lat_triples = self._fetch_cloud_latency_rows(
                    cloud_where, cloud_params, total_count=cloud_lat_cnt
                )
            combined_triples = cloud_lat_triples + legacy_lat_triples
            all_lats = sorted(val for _, _, val in combined_triples)
            lat_dist = compute_latency_distribution(all_lats)
            sampled_global = cloud_lat_cnt > MAX_LATENCY_MERGE_SAMPLES
            if sampled_global:
                leg_vals = [v for _, _, v in legacy_lat_triples]
                exact_count = cloud_lat_cnt + len(leg_vals)
                cloud_sum = float(cloud_lat_avg) * cloud_lat_cnt if cloud_lat_avg is not None else 0.0
                lat_dist["sample_count"] = exact_count
                lat_dist["avg_ms"] = round((cloud_sum + sum(leg_vals)) / exact_count, 2)
                cands_min = [v for v in (cloud_lat_min, min(leg_vals)) if v is not None]
                cands_max = [v for v in (cloud_lat_max, max(leg_vals)) if v is not None]
                lat_dist["min_ms"] = round(min(cands_min), 2) if cands_min else lat_dist["min_ms"]
                lat_dist["max_ms"] = round(max(cands_max), 2) if cands_max else lat_dist["max_ms"]
                lat_dist["p95_meaningful"] = exact_count >= P95_MIN_SAMPLES
                lat_dist["p99_meaningful"] = exact_count >= P99_MIN_SAMPLES
                lat_dist["sampled_merge"] = True
                lat_dist["percentiles_estimated"] = True
            else:
                lat_dist["sampled_merge"] = False
                lat_dist["percentiles_estimated"] = False

            obs["avg_latency_ms"] = lat_dist["avg_ms"]
            obs["p50_latency_ms"] = lat_dist["p50_ms"]
            obs["p95_latency_ms"] = lat_dist["p95_ms"]
            obs["p99_latency_ms"] = lat_dist["p99_ms"]
            obs["min_latency_ms"] = lat_dist["min_ms"]
            obs["max_latency_ms"] = lat_dist["max_ms"]
            obs["latency_sample_count"] = lat_dist["sample_count"]
            obs["p95_meaningful"] = lat_dist["p95_meaningful"]
            obs["p99_meaningful"] = lat_dist["p99_meaningful"]
            obs["latency_percentiles_estimated"] = bool(lat_dist["percentiles_estimated"])

            cloud_prov_vals: Dict[str, List[float]] = defaultdict(list)
            cloud_mod_vals: Dict[Tuple[str, str], List[float]] = defaultdict(list)
            for prov, mod, val in cloud_lat_triples:
                cloud_prov_vals[prov].append(val)
                cloud_mod_vals[(prov, mod)].append(val)

            leg_prov_vals: Dict[str, List[float]] = defaultdict(list)
            leg_mod_vals: Dict[Tuple[str, str], List[float]] = defaultdict(list)
            for prov, mod, val in legacy_lat_triples:
                leg_prov_vals[prov].append(val)
                leg_mod_vals[(prov, mod)].append(val)

            def _merge_bucket_latency(
                pre_entry: Optional[Dict[str, Any]],
                leg_vals: List[float],
                fallback_cloud_vals: List[float],
                *,
                provider_filter: str,
                model_filter: Optional[str] = None,
            ) -> Dict[str, Any]:
                pre_n = int(pre_entry.get("latency_sample_count") or 0) if pre_entry else 0
                pre_avg = pre_entry.get("avg_latency_ms") if pre_entry else None
                pre_min = pre_entry.get("min_latency_ms") if pre_entry else None
                pre_max = pre_entry.get("max_latency_ms") if pre_entry else None

                if pre_n == 0:
                    dist = compute_latency_distribution(sorted(leg_vals))
                    dist["latency_sampled"] = False
                    dist["percentiles_estimated"] = False
                    return dist

                if not sampled_global:
                    dist = compute_latency_distribution(sorted(fallback_cloud_vals + leg_vals))
                    dist["latency_sampled"] = False
                    dist["percentiles_estimated"] = False
                    return dist

                scoped_rows: List[Tuple[str, str, float]] = []
                if cloud_where is not None and cloud_params is not None:
                    scoped_rows = self._fetch_cloud_latency_rows(
                        cloud_where,
                        cloud_params,
                        total_count=pre_n,
                        provider=provider_filter,
                        model=model_filter,
                    )

                if pre_n <= MAX_LATENCY_MERGE_SAMPLES and len(scoped_rows) == pre_n:
                    dist = compute_latency_distribution(
                        sorted([v for _, _, v in scoped_rows] + leg_vals)
                    )
                    dist["latency_sampled"] = False
                    dist["percentiles_estimated"] = False
                    return dist

                cloud_sample_vals = (
                    [v for _, _, v in scoped_rows] if scoped_rows else list(fallback_cloud_vals)
                )
                dist = compute_latency_distribution(sorted(cloud_sample_vals + leg_vals))
                exact_n = pre_n + len(leg_vals)
                cloud_sum = float(pre_avg) * pre_n if pre_avg is not None else 0.0
                dist["sample_count"] = exact_n
                dist["avg_ms"] = round((cloud_sum + sum(leg_vals)) / exact_n, 2)
                cands_min = [v for v in (pre_min, min(leg_vals)) if v is not None]
                cands_max = [v for v in (pre_max, max(leg_vals)) if v is not None]
                dist["min_ms"] = round(min(cands_min), 2) if cands_min else dist["min_ms"]
                dist["max_ms"] = round(max(cands_max), 2) if cands_max else dist["max_ms"]
                dist["p95_meaningful"] = exact_n >= P95_MIN_SAMPLES
                dist["p99_meaningful"] = exact_n >= P99_MIN_SAMPLES
                dist["latency_sampled"] = True
                dist["percentiles_estimated"] = True
                return dist

            for prov, leg_vals in leg_prov_vals.items():
                recomputed_prov_lats[prov] = _merge_bucket_latency(
                    pre_prov_lat.get(prov),
                    leg_vals,
                    cloud_prov_vals.get(prov, []),
                    provider_filter=prov,
                )
            for (prov, mod), leg_vals in leg_mod_vals.items():
                recomputed_mod_lats[(prov, mod)] = _merge_bucket_latency(
                    pre_mod_lat.get((prov, mod)),
                    leg_vals,
                    cloud_mod_vals.get((prov, mod), []),
                    provider_filter=prov,
                    model_filter=mod,
                )

        # Recompute duplicate_rate_pct across expanded total_requests
        dup_reqs = int(dup.get("duplicate_requests") or 0)
        dup["duplicate_rate_pct"] = round((dup_reqs / total_reqs) * 100.0, 2) if total_reqs > 0 else 0.0

        # Merge provider_usage, model_usage, daily_trends, hourly_trends, weekly_trends
        prov_map = {p["provider"]: dict(p) for p in cloud["provider_usage"]}
        mod_map = {(m["provider"], m["model"]): dict(m) for m in cloud["model_usage"]}
        day_map = {d["date"]: dict(d) for d in cloud.get("daily_trends", [])}
        hour_map = {h["hour"]: dict(h) for h in cloud.get("hourly_trends", [])}
        day_lat_adds: Dict[str, List[float]] = defaultdict(list)
        hour_lat_adds: Dict[str, List[float]] = defaultdict(list)

        for ev in synthetic_events:
            ev_cost = ev.total_cost if ev.total_cost is not None else self._estimate_model_cost(ev.model, ev.input_tokens, ev.output_tokens)
            is_err = 1 if ev.request_status in ("error", "timeout", "cancelled") else 0

            pb = prov_map.setdefault(
                ev.provider,
                {
                    "provider": ev.provider,
                    "requests": 0,
                    "error_count": 0,
                    "error_rate_pct": 0.0,
                    "usage_available_events": 0,
                    "input_tokens": None,
                    "output_tokens": None,
                    "total_tokens": None,
                    "reported_cost_usd": None,
                    "estimated_cost_usd": None,
                    "avg_latency_ms": None,
                    "p50_latency_ms": None,
                    "p95_latency_ms": None,
                    "p99_latency_ms": None,
                    "min_latency_ms": None,
                    "max_latency_ms": None,
                    "latency_sample_count": 0,
                    "p95_meaningful": False,
                    "p99_meaningful": False,
                    "latency_sampled": False,
                    "percentiles_estimated": False,
                    "duplicate_requests": 0,
                    "duplicate_rate_pct": 0.0,
                },
            )
            pb["requests"] += 1
            pb["error_count"] += is_err
            pb["error_rate_pct"] = round((pb["error_count"] / pb["requests"]) * 100.0, 2)
            pb["duplicate_rate_pct"] = round((pb.get("duplicate_requests", 0) / pb["requests"]) * 100.0, 2)
            if ev.usage_available:
                pb["usage_available_events"] += 1
                if ev.input_tokens is not None:
                    pb["input_tokens"] = (pb["input_tokens"] or 0) + ev.input_tokens
                if ev.output_tokens is not None:
                    pb["output_tokens"] = (pb["output_tokens"] or 0) + ev.output_tokens
                if ev.total_tokens is not None:
                    pb["total_tokens"] = (pb["total_tokens"] or 0) + ev.total_tokens
            if ev.total_cost is not None:
                pb["reported_cost_usd"] = round((pb["reported_cost_usd"] or 0.0) + ev.total_cost, 6)
            if ev_cost is not None:
                pb["estimated_cost_usd"] = round((pb["estimated_cost_usd"] or 0.0) + ev_cost, 6)

            mb = mod_map.setdefault(
                (ev.provider, ev.model),
                {
                    "provider": ev.provider,
                    "model": ev.model,
                    "requests": 0,
                    "error_count": 0,
                    "error_rate_pct": 0.0,
                    "usage_available_events": 0,
                    "input_tokens": None,
                    "output_tokens": None,
                    "total_tokens": None,
                    "reported_cost_usd": None,
                    "estimated_cost_usd": None,
                    "costed_events": 0,
                    "uncosted_events": 0,
                    "avg_latency_ms": None,
                    "p50_latency_ms": None,
                    "p95_latency_ms": None,
                    "p99_latency_ms": None,
                    "min_latency_ms": None,
                    "max_latency_ms": None,
                    "latency_sample_count": 0,
                    "p95_meaningful": False,
                    "p99_meaningful": False,
                    "latency_sampled": False,
                    "percentiles_estimated": False,
                    "duplicate_requests": 0,
                    "duplicate_count": 0,
                    "duplicate_rate_pct": 0.0,
                    "unique_prompt_hashes": 0,
                },
            )
            mb["requests"] += 1
            mb["error_count"] += is_err
            mb["error_rate_pct"] = round((mb["error_count"] / mb["requests"]) * 100.0, 2)
            mb["duplicate_rate_pct"] = round((mb.get("duplicate_requests", 0) / mb["requests"]) * 100.0, 2)
            if ev.usage_available:
                mb["usage_available_events"] += 1
                if ev.input_tokens is not None:
                    mb["input_tokens"] = (mb["input_tokens"] or 0) + ev.input_tokens
                if ev.output_tokens is not None:
                    mb["output_tokens"] = (mb["output_tokens"] or 0) + ev.output_tokens
                if ev.total_tokens is not None:
                    mb["total_tokens"] = (mb["total_tokens"] or 0) + ev.total_tokens
            if ev.total_cost is not None:
                mb["reported_cost_usd"] = round((mb["reported_cost_usd"] or 0.0) + ev.total_cost, 6)
            if ev_cost is not None:
                mb["estimated_cost_usd"] = round((mb["estimated_cost_usd"] or 0.0) + ev_cost, 6)
                mb["costed_events"] += 1
            else:
                mb["uncosted_events"] += 1

            ts_iso = to_utc_iso(ev.timestamp)
            day_key = ts_iso[:10]
            hour_key = ts_iso[:13].replace("T", " ") + ":00"

            for bucket_map, bucket_key, key_field in (
                (day_map, day_key, "date"),
                (hour_map, hour_key, "hour"),
            ):
                b_entry = bucket_map.setdefault(
                    bucket_key,
                    {
                        key_field: bucket_key,
                        "requests": 0,
                        "unique_requests": 0,
                        "repeated_requests": 0,
                        "input_tokens": None,
                        "output_tokens": None,
                        "total_tokens": None,
                        "reported_cost_usd": None,
                        "estimated_cost_usd": None,
                        "latency_sample_count": 0,
                        "avg_latency_ms": None,
                    },
                )
                b_entry["requests"] += 1
                b_entry["unique_requests"] += 1
                if ev.input_tokens is not None:
                    b_entry["input_tokens"] = (b_entry["input_tokens"] or 0) + ev.input_tokens
                if ev.output_tokens is not None:
                    b_entry["output_tokens"] = (b_entry["output_tokens"] or 0) + ev.output_tokens
                if ev.total_tokens is not None:
                    b_entry["total_tokens"] = (b_entry["total_tokens"] or 0) + ev.total_tokens
                if ev.total_cost is not None:
                    b_entry["reported_cost_usd"] = round((b_entry["reported_cost_usd"] or 0.0) + ev.total_cost, 6)
                if ev_cost is not None:
                    b_entry["estimated_cost_usd"] = round((b_entry["estimated_cost_usd"] or 0.0) + ev_cost, 6)

            if ev.latency_ms is not None and ev.latency_ms >= 0:
                lat_val = float(ev.latency_ms)
                day_lat_adds[day_key].append(lat_val)
                hour_lat_adds[hour_key].append(lat_val)

        # Apply recomputed latencies to affected provider_usage & model_usage entries
        for prov, plat in recomputed_prov_lats.items():
            if prov in prov_map:
                pb = prov_map[prov]
                pb["avg_latency_ms"] = plat["avg_ms"]
                pb["p50_latency_ms"] = plat["p50_ms"]
                pb["p95_latency_ms"] = plat["p95_ms"]
                pb["p99_latency_ms"] = plat["p99_ms"]
                pb["min_latency_ms"] = plat["min_ms"]
                pb["max_latency_ms"] = plat["max_ms"]
                pb["latency_sample_count"] = plat["sample_count"]
                pb["p95_meaningful"] = plat["p95_meaningful"]
                pb["p99_meaningful"] = plat["p99_meaningful"]
                pb["latency_sampled"] = bool(plat.get("latency_sampled", False))
                pb["percentiles_estimated"] = bool(plat.get("percentiles_estimated", False))

        for key, mlat in recomputed_mod_lats.items():
            if key in mod_map:
                mb = mod_map[key]
                mb["avg_latency_ms"] = mlat["avg_ms"]
                mb["p50_latency_ms"] = mlat["p50_ms"]
                mb["p95_latency_ms"] = mlat["p95_ms"]
                mb["p99_latency_ms"] = mlat["p99_ms"]
                mb["min_latency_ms"] = mlat["min_ms"]
                mb["max_latency_ms"] = mlat["max_ms"]
                mb["latency_sample_count"] = mlat["sample_count"]
                mb["p95_meaningful"] = mlat["p95_meaningful"]
                mb["p99_meaningful"] = mlat["p99_meaningful"]
                mb["latency_sampled"] = bool(mlat.get("latency_sampled", False))
                mb["percentiles_estimated"] = bool(mlat.get("percentiles_estimated", False))

        for b_map, lat_adds in ((day_map, day_lat_adds), (hour_map, hour_lat_adds)):
            for bk, vals in lat_adds.items():
                entry = b_map[bk]
                prev_n = int(entry.get("latency_sample_count") or 0)
                prev_avg = entry.get("avg_latency_ms")
                prev_sum = (float(prev_avg) * prev_n) if (prev_n > 0 and prev_avg is not None) else 0.0
                new_n = prev_n + len(vals)
                entry["latency_sample_count"] = new_n
                entry["avg_latency_ms"] = round((prev_sum + sum(vals)) / new_n, 2) if new_n > 0 else None

        daily_trends = [day_map[k] for k in sorted(day_map.keys())]
        hourly_trends = [hour_map[k] for k in sorted(hour_map.keys())]

        weekly_trends = self._aggregate_weekly_trends(daily_trends)
        daily_trends_truncated = len(daily_trends) > MAX_DAILY_TREND_BUCKETS
        if daily_trends_truncated:
            daily_trends = daily_trends[-MAX_DAILY_TREND_BUCKETS:]
        hourly_trends_truncated = len(hourly_trends) > MAX_HOURLY_TREND_BUCKETS
        if hourly_trends_truncated:
            hourly_trends = hourly_trends[-MAX_HOURLY_TREND_BUCKETS:]

        cloud = dict(cloud)
        cloud["observed"] = obs
        cloud["latency_distribution"] = lat_dist
        cloud["duplicates"] = dup
        cloud["estimated"] = est
        cloud["provider_usage"] = sorted(prov_map.values(), key=lambda x: x["requests"], reverse=True)
        cloud["model_usage"] = sorted(mod_map.values(), key=lambda x: x["requests"], reverse=True)
        cloud["daily_trends"] = daily_trends
        cloud["hourly_trends"] = hourly_trends
        cloud["weekly_trends"] = weekly_trends
        cloud["daily_trends_truncated"] = daily_trends_truncated
        cloud["hourly_trends_truncated"] = hourly_trends_truncated
        return cloud

    @staticmethod
    def _build_compatible_analytics_report(
        cloud: Dict[str, Any],
        *,
        interval: str = "hour",
        ledger_usage: Optional[Dict[str, Any]] = None,
        retry_summary: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Build backward-compatible `TraceAnalyticsReport`-shaped `analytics` dict from reconciled Cloud metrics."""
        obs = cloud["observed"]
        est = cloud["estimated"]
        lat = cloud["latency_distribution"]
        total_req = obs["total_requests"]

        if retry_summary is not None:
            if not retry_summary.get("available", True):
                total_attempts: Optional[int] = None
                retry_attempts: Optional[int] = None
                fallback_attempts: Optional[int] = None
                requests_with_retries: Optional[int] = None
                retry_rate_pct: Optional[float] = None
            else:
                total_attempts = int(retry_summary["total_attempts"])
                retry_attempts = int(retry_summary["retry_attempts"])
                fallback_attempts = int(retry_summary["fallback_attempts"])
                requests_with_retries = int(retry_summary["requests_with_retries"])
                retry_rate_pct = retry_summary["retry_rate_pct"]
        elif ledger_usage is not None and total_req > 0:
            total_attempts = max(total_req, int(ledger_usage.get("provider_attempts") or 0))
            retry_attempts = int(ledger_usage.get("retry_attempts") or 0)
            fallback_attempts = int(ledger_usage.get("fallback_attempts") or 0)
            requests_with_retries = min(total_req, int(ledger_usage.get("requests_with_retries") or (1 if retry_attempts > 0 else 0)))
            retry_rate_pct = round((requests_with_retries / total_req) * 100.0, 2)
        else:
            total_attempts = total_req
            retry_attempts = 0
            fallback_attempts = 0
            requests_with_retries = 0
            retry_rate_pct = 0.0 if total_req > 0 else None
        usage_avail_events = obs.get("usage_available_events", 0)
        coverage_pct = (
            round((usage_avail_events / total_req) * 100.0, 2)
            if total_req > 0
            else None
        )

        provider_distribution: Dict[str, Dict[str, Any]] = {}
        cost_by_provider: Dict[str, Optional[float]] = {}
        for p in cloud.get("provider_usage", []):
            pname = p["provider"]
            provider_distribution[pname] = {
                "logical_requests": p["requests"],
                "attempts": p["requests"],
                "successful_attempts": max(0, p["requests"] - p["error_count"]),
                "failed_attempts": p["error_count"],
                "reported_input_tokens": p["input_tokens"],
                "reported_output_tokens": p["output_tokens"],
                "reported_total_tokens": p["total_tokens"],
                "usage_available_attempts": p["usage_available_events"],
                "latency_sample_count": p["latency_sample_count"],
                "avg_latency_ms": p["avg_latency_ms"],
                "p50_latency_ms": p["p50_latency_ms"],
                "p95_latency_ms": p["p95_latency_ms"],
                "p99_meaningful": p["p99_meaningful"],
                "p99_latency_ms": p["p99_latency_ms"],
                "latency_sampled": bool(p.get("latency_sampled", False)),
                "percentiles_estimated": bool(p.get("percentiles_estimated", False)),
                "failure_rate_pct": p["error_rate_pct"],
                "cost_usd": p["estimated_cost_usd"],
            }
            cost_by_provider[pname] = p["estimated_cost_usd"]

        model_distribution: Dict[str, Dict[str, Any]] = {}
        cost_by_model: Dict[str, Optional[float]] = {}
        for m in cloud.get("model_usage", []):
            mname = m["model"]
            prev = model_distribution.get(mname)
            if prev is None:
                model_distribution[mname] = {
                    "logical_requests": m["requests"],
                    "attempts": m["requests"],
                    "successful_attempts": max(0, m["requests"] - m["error_count"]),
                    "failed_attempts": m["error_count"],
                    "providers": [m["provider"]],
                    "reported_input_tokens": m["input_tokens"],
                    "reported_output_tokens": m["output_tokens"],
                    "reported_total_tokens": m["total_tokens"],
                    "usage_available_attempts": m["usage_available_events"],
                    "latency_sample_count": m["latency_sample_count"],
                    "avg_latency_ms": m["avg_latency_ms"],
                    "p50_latency_ms": m["p50_latency_ms"],
                    "p95_latency_ms": m["p95_latency_ms"],
                    "p99_meaningful": m["p99_meaningful"],
                    "p99_latency_ms": m["p99_latency_ms"],
                    "latency_sampled": bool(m.get("latency_sampled", False)),
                    "percentiles_estimated": bool(m.get("percentiles_estimated", False)),
                    "failure_rate_pct": m["error_rate_pct"],
                    "cost_usd": m["estimated_cost_usd"],
                }
                cost_by_model[mname] = m["estimated_cost_usd"]
            else:
                prev["logical_requests"] += m["requests"]
                prev["attempts"] += m["requests"]
                prev["successful_attempts"] += max(0, m["requests"] - m["error_count"])
                prev["failed_attempts"] += m["error_count"]
                if m["provider"] not in prev["providers"]:
                    prev["providers"].append(m["provider"])
                if m["input_tokens"] is not None:
                    prev["reported_input_tokens"] = (prev["reported_input_tokens"] or 0) + m["input_tokens"]
                if m["output_tokens"] is not None:
                    prev["reported_output_tokens"] = (prev["reported_output_tokens"] or 0) + m["output_tokens"]
                if m["total_tokens"] is not None:
                    prev["reported_total_tokens"] = (prev["reported_total_tokens"] or 0) + m["total_tokens"]
                if m["estimated_cost_usd"] is not None:
                    prev["cost_usd"] = round((prev["cost_usd"] or 0.0) + m["estimated_cost_usd"], 6)
                    cost_by_model[mname] = prev["cost_usd"]

        series_source = cloud.get("hourly_trends", []) if interval == "hour" else cloud.get("daily_trends", [])
        time_series = [
            {
                "bucket": item.get("hour") or item.get("date"),
                "requests": item["requests"],
                "unique_requests": item.get("unique_requests", item["requests"]),
                "repeated_requests": item.get("repeated_requests", 0),
                "total_tokens": item["total_tokens"],
                "avg_latency_ms": item["avg_latency_ms"],
                "reported_cost_usd": item["reported_cost_usd"],
                "estimated_cost_usd": item["estimated_cost_usd"],
            }
            for item in series_source
        ]

        return {
            "total_requests": total_req,
            "successful_requests": obs["success_count"],
            "failed_requests": obs["error_count"],
            "running_requests": obs["running_count"],
            "success_rate_pct": obs["success_rate_pct"],
            "total_attempts": total_attempts,
            "retry_attempts": retry_attempts,
            "fallback_attempts": fallback_attempts,
            "requests_with_retries": requests_with_retries,
            "retry_rate_pct": retry_rate_pct,
            "avg_attempts_per_request": (
                round(total_attempts / total_req, 3)
                if (total_req > 0 and total_attempts is not None)
                else None
            ),
            "request_frequency_per_hour": None,
            "request_frequency_per_minute": None,
            "latency": {
                "sample_count": lat["sample_count"],
                "avg_ms": lat["avg_ms"],
                "median_ms": lat["p50_ms"],
                "p95_ms": lat["p95_ms"],
                "p99_ms": lat["p99_ms"],
                "p95_meaningful": lat["p95_meaningful"],
                "p99_meaningful": lat["p99_meaningful"],
                "p95_min_samples": lat["p95_min_samples"],
                "p99_min_samples": lat["p99_min_samples"],
                "min_ms": lat["min_ms"],
                "max_ms": lat["max_ms"],
            },
            "tokens": {
                "total_input_tokens": obs["total_input_tokens"],
                "total_output_tokens": obs["total_output_tokens"],
                "total_tokens": obs["total_tokens"],
                "usage_available_attempts": usage_avail_events,
                "usage_unavailable_attempts": max(0, total_req - usage_avail_events),
                "total_attempts": total_attempts,
                "reported_usage_coverage_pct": coverage_pct,
            },
            "total_cost_usd": est["estimated_total_cost_usd"],
            "provider_distribution": provider_distribution,
            "model_distribution": model_distribution,
            "cost_by_provider": cost_by_provider,
            "cost_by_model": cost_by_model,
            "time_series": time_series,
            "grouped_by_project": {
                p["project_id"]: {
                    "requests": p["requests"],
                    "total_tokens": p["total_tokens"],
                    "reported_cost_usd": p["reported_cost_usd"],
                    "avg_latency_ms": p["avg_latency_ms"],
                }
                for p in cloud.get("project_usage", [])
            },
            "grouped_by_request_type": {},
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
                AVG(CASE WHEN latency_ms >= 0 THEN latency_ms ELSE NULL END) AS avg_latency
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
