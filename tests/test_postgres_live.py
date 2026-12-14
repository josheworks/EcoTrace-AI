"""Gated Live PostgreSQL Integration Tests (Requires ECOTRACE_DATABASE_URL + psycopg/psycopg2).

These tests NEVER use SQLite or fake DBAPI doubles for database storage. They remain
SKIPPED unless a real PostgreSQL DSN is supplied via ECOTRACE_DATABASE_URL and a
PostgreSQL driver (`psycopg` or `psycopg2`) is installed.
"""

from __future__ import annotations

import hashlib
import json
import os
import unittest
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Any
from unittest.mock import patch

import httpx
from fastapi.testclient import TestClient

from ecotrace import ProviderAttempt, Span, TelemetryStatus, Trace
from ecotrace.dashboard.app import create_app
from ecotrace.platform.deployment import DeploymentConfig
from ecotrace.storage.database import DatabaseAdapter
from ecotrace.storage.postgres import PostgresStorage


def _has_pg_driver() -> bool:
    for mod in ("psycopg", "psycopg2"):
        try:
            __import__(mod)
            return True
        except ImportError:
            continue
    return False


_PG_DSN = (os.environ.get("ECOTRACE_DATABASE_URL") or "").strip()
_LIVE_PG_READY = bool(_PG_DSN and _has_pg_driver())


@unittest.skipUnless(
    _LIVE_PG_READY,
    "Live PostgreSQL integration tests require ECOTRACE_DATABASE_URL and psycopg/psycopg2",
)
class TestLivePostgresIntegration(unittest.TestCase):
    """End-to-end verification against a live PostgreSQL instance (e.g., Neon 18.7)."""

    def setUp(self) -> None:
        self.dsn = _PG_DSN
        self.run_tag = uuid.uuid4().hex[:10]
        self._created_org_ids: list[str] = []
        self._created_proj_ids: list[str] = []
        self._created_trace_ids: list[str] = []
        self._created_bucket_keys: list[str] = []

    def _track_key_bucket(self, raw_api_key: str) -> None:
        if raw_api_key:
            digest = hashlib.sha256(raw_api_key.encode("utf-8")).hexdigest()[:16]
            self._created_bucket_keys.append(f"key:{digest}")

    def tearDown(self) -> None:
        if not _LIVE_PG_READY:
            return
        db: DatabaseAdapter | None = None
        try:
            db = DatabaseAdapter(
                backend="postgres",
                dsn=self.dsn,
                pool_size=1,
                max_overflow=0,
                run_migrations=False,
            )
            rows = db.fetchall(
                "SELECT table_name FROM information_schema.tables WHERE table_schema = current_schema()"
            )
            existing = {r["table_name"] for r in rows}

            def _del_if(tbl: str, col: str, vals: list[str]) -> None:
                if tbl in existing and vals:
                    placeholders = ", ".join(["?"] * len(vals))
                    try:
                        db.execute(f"DELETE FROM {tbl} WHERE {col} IN ({placeholders})", tuple(vals))
                    except Exception:
                        pass

            for tbl in (
                "unified_events",
                "detections",
                "optimization_records",
                "usage_ledger",
                "sdk_event_counters",
                "audit_logs",
                "api_keys",
                "projects",
            ):
                _del_if(tbl, "project_id", self._created_proj_ids)

            _del_if("organizations", "org_id", self._created_org_ids)
            for tbl in ("provider_attempts", "spans", "request_events", "traces"):
                _del_if(tbl, "trace_id", self._created_trace_ids)
            if "traces" in existing:
                try:
                    db.execute("DELETE FROM traces WHERE project LIKE ?", (f"pg_live_{self.run_tag}%",))
                except Exception:
                    pass
            _del_if("rate_limit_buckets", "bucket_key", self._created_bucket_keys)
        except Exception:
            # Never mask an original test failure during cleanup
            pass
        finally:
            if db is not None:
                try:
                    db.close()
                except Exception:
                    pass

    def _new_app(
        self,
        *,
        rate_limit_requests: int = 300,
        rate_limit_window_seconds: int = 60,
        upstream_allowlist: list[str] | None = None,
        ingestion_timeout_seconds: float = 10.0,
    ) -> Any:
        cfg = DeploymentConfig(
            mode="saas",
            storage_backend="postgres",
            database_url=self.dsn,
            admin_token="live-pg-admin",
            workers=2,
            rate_limit_requests=rate_limit_requests,
            rate_limit_window_seconds=rate_limit_window_seconds,
            rate_limit_backend="database",
            ingestion_timeout_seconds=ingestion_timeout_seconds,
            proxy_allowed_upstreams=upstream_allowlist or [],
        )
        return create_app(deployment_config=cfg)

    @staticmethod
    def _close_app(app: Any) -> None:
        for attr in ("pipeline", "service", "usage_ledger", "platform_store"):
            obj = getattr(app.state, attr, None)
            if obj is None:
                continue
            try:
                if attr == "pipeline":
                    obj.stop()
                else:
                    obj.close()
            except Exception:
                pass

    def test_live_pg_concurrent_migrations_and_repeated_startup(self) -> None:
        # Round 1: Concurrent migration startup across 4 separate PostgreSQL connections
        def _boot_adapter(_: int) -> list[int]:
            adp = DatabaseAdapter(
                backend="postgres", dsn=self.dsn, pool_size=2, max_overflow=2
            )
            try:
                return adp.get_applied_versions()
            finally:
                adp.close()

        with ThreadPoolExecutor(max_workers=4) as pool:
            round1 = list(pool.map(_boot_adapter, range(4)))
        for versions in round1:
            self.assertEqual(versions, [100, 101, 102, 103, 104, 105, 106, 107])

        # Round 2: Repeated concurrent migration startup against already-initialized schema
        with ThreadPoolExecutor(max_workers=4) as pool:
            round2 = list(pool.map(_boot_adapter, range(4)))
        for versions in round2:
            self.assertEqual(versions, [100, 101, 102, 103, 104, 105, 106, 107])

        # PostgresStorage CRUD, error rollback, and broken-connection recovery
        pg = PostgresStorage(self.dsn)
        try:
            proj_name = f"pg_live_{self.run_tag}_storage"
            trace_id = f"tr_{self.run_tag}_1"
            self._created_trace_ids.append(trace_id)
            tr = Trace(
                trace_id=trace_id,
                project=proj_name,
                name="pg_live_trace",
                started_at=datetime.now(timezone.utc),
                status=TelemetryStatus.SUCCESS.value,
                spans=[
                    Span(
                        trace_id=trace_id,
                        name="llm",
                        attempts=[
                            ProviderAttempt(
                                provider="openai",
                                model="gpt-4o-mini",
                                reported_input_tokens=10,
                                reported_output_tokens=5,
                                reported_total_tokens=15,
                                usage_available=True,
                                status=TelemetryStatus.SUCCESS.value,
                            )
                        ],
                    )
                ],
            )
            pg.save_trace(tr)
            fetched = pg.get_trace(tr.trace_id)
            self.assertIsNotNone(fetched)
            assert fetched is not None
            self.assertEqual(len(fetched.spans[0].attempts), 1)

            # Force closed connection and verify automatic reconnect on next read
            pg._conn.close()
            self.assertIsNotNone(pg.get_trace(tr.trace_id))
        finally:
            pg.close()

    def test_live_pg_concurrent_quota_retries_tokens_and_isolation(self) -> None:
        app1 = self._new_app()
        app2 = self._new_app()
        c1 = TestClient(app1)
        c2 = TestClient(app2)
        try:
            org_a = c1.post(
                "/api/v1/organizations",
                headers={"X-Admin-Token": "live-pg-admin"},
                json={"name": f"Live PG Alpha {self.run_tag}", "max_logical_requests": 3},
            ).json()
            org_b = c1.post(
                "/api/v1/organizations",
                headers={"X-Admin-Token": "live-pg-admin"},
                json={"name": f"Live PG Beta {self.run_tag}"},
            ).json()
            org_tok = c1.post(
                "/api/v1/organizations",
                headers={"X-Admin-Token": "live-pg-admin"},
                json={"name": f"Live PG Tokens {self.run_tag}", "max_reported_tokens": 100},
            ).json()

            self._created_org_ids.extend(
                [
                    org_a["organization"]["org_id"],
                    org_b["organization"]["org_id"],
                    org_tok["organization"]["org_id"],
                ]
            )
            self._created_proj_ids.extend(
                [
                    org_a["project"]["project_id"],
                    org_b["project"]["project_id"],
                    org_tok["project"]["project_id"],
                ]
            )

            key_a = org_a["api_key"]
            key_b = org_b["api_key"]
            key_tok = org_tok["api_key"]
            self._track_key_bucket(key_a)
            self._track_key_bucket(key_b)
            self._track_key_bucket(key_tok)

            # 6 concurrent ingestion requests across 2 app instances with quota=3
            def _ingest(idx: int) -> tuple[int, str]:
                cli = c1 if idx % 2 == 0 else c2
                eid = f"pg_{self.run_tag}_{idx}"
                r = cli.post(
                    "/api/v1/ingest/events",
                    headers={"X-API-Key": key_a},
                    json={"event_id": eid, "provider": "openai", "model": "gpt-4o-mini"},
                )
                return r.status_code, eid

            with ThreadPoolExecutor(max_workers=6) as pool:
                outcomes = list(pool.map(_ingest, range(6)))

            codes = [c for c, _ in outcomes]
            accepted_eids = [eid for c, eid in outcomes if c == 200]
            self.assertEqual(codes.count(200), 3, f"Expected 3 accepted, got {outcomes}")
            self.assertEqual(codes.count(429), 3, f"Expected 3 rejected, got {outcomes}")

            # Verify no partial telemetry records or over-consumption occurred
            self.assertEqual(
                c2.get("/api/v1/usage", headers={"X-API-Key": key_a}).json()["logical_requests"],
                3,
            )
            self.assertEqual(
                c2.get("/api/v1/events", headers={"X-API-Key": key_a}).json()["total"],
                3,
            )

            # Idempotent retry of already-recorded event succeeds without consuming extra quota
            replay = c2.post(
                "/api/v1/ingest/events",
                headers={"X-API-Key": key_a},
                json={"event_id": accepted_eids[0], "provider": "openai", "model": "gpt-4o-mini"},
            )
            self.assertEqual(replay.status_code, 200)
            self.assertTrue(replay.json()["duplicate_replay"])
            self.assertEqual(
                c1.get("/api/v1/usage", headers={"X-API-Key": key_a}).json()["logical_requests"],
                3,
            )

            # Token quota boundary enforcement across workers
            r_tok1 = c1.post(
                "/api/v1/ingest/events",
                headers={"X-API-Key": key_tok},
                json={
                    "event_id": f"pg_tok_{self.run_tag}_1",
                    "provider": "openai",
                    "model": "gpt-4o-mini",
                    "input_tokens": 60,
                    "output_tokens": 40,
                    "total_tokens": 100,
                },
            )
            self.assertEqual(r_tok1.status_code, 200)

            r_tok_over = c2.post(
                "/api/v1/ingest/events",
                headers={"X-API-Key": key_tok},
                json={
                    "event_id": f"pg_tok_{self.run_tag}_2",
                    "provider": "openai",
                    "model": "gpt-4o-mini",
                    "input_tokens": 1,
                    "output_tokens": 0,
                    "total_tokens": 1,
                },
            )
            self.assertEqual(r_tok_over.status_code, 429)

            # Replay at exact token boundary succeeds without double-counting
            r_tok_replay = c2.post(
                "/api/v1/ingest/events",
                headers={"X-API-Key": key_tok},
                json={
                    "event_id": f"pg_tok_{self.run_tag}_1",
                    "provider": "openai",
                    "model": "gpt-4o-mini",
                    "input_tokens": 60,
                    "output_tokens": 40,
                    "total_tokens": 100,
                },
            )
            self.assertEqual(r_tok_replay.status_code, 200)
            self.assertTrue(r_tok_replay.json()["duplicate_replay"])
            tok_usage = c1.get("/api/v1/usage", headers={"X-API-Key": key_tok}).json()
            self.assertEqual(tok_usage["tokens"]["total_tokens"], 100)
            self.assertEqual(tok_usage["logical_requests"], 1)

            # Tenant isolation
            self.assertEqual(
                c2.get("/api/v1/usage", headers={"X-API-Key": key_b}).json()["logical_requests"],
                0,
            )
            self.assertEqual(
                c2.get(
                    f"/api/v1/events?project_id={org_a['project']['project_id']}",
                    headers={"X-API-Key": key_b},
                ).status_code,
                403,
            )
        finally:
            self._close_app(app1)
            self._close_app(app2)

    def test_live_pg_concurrent_proxy_quota_across_instances(self) -> None:
        app1 = self._new_app(upstream_allowlist=["mock.upstream.local"])
        app2 = self._new_app(upstream_allowlist=["mock.upstream.local"])
        c1 = TestClient(app1)
        c2 = TestClient(app2)
        try:
            org_p = c1.post(
                "/api/v1/organizations",
                headers={"X-Admin-Token": "live-pg-admin"},
                json={"name": f"Live PG Proxy {self.run_tag}", "max_logical_requests": 2},
            ).json()
            self._created_org_ids.append(org_p["organization"]["org_id"])
            self._created_proj_ids.append(org_p["project"]["project_id"])
            key_p = org_p["api_key"]
            self._track_key_bucket(key_p)

            async def _fake_send(
                self_client: httpx.AsyncClient, request: httpx.Request, **kwargs: Any
            ) -> httpx.Response:
                body = json.dumps(
                    {
                        "id": "chatcmpl-pg-live",
                        "model": "gpt-4o-mini",
                        "choices": [
                            {
                                "index": 0,
                                "message": {"role": "assistant", "content": "ok"},
                                "finish_reason": "stop",
                            }
                        ],
                        "usage": {
                            "prompt_tokens": 10,
                            "completion_tokens": 5,
                            "total_tokens": 15,
                        },
                    }
                ).encode("utf-8")
                return httpx.Response(
                    200,
                    content=body,
                    headers={"content-type": "application/json"},
                    request=request,
                )

            with (
                patch(
                    "ecotrace.platform.proxy._resolve_and_validate_ips",
                    return_value="93.184.216.34",
                ),
                patch.object(httpx.AsyncClient, "send", new=_fake_send),
            ):
                def _call_proxy(idx: int) -> int:
                    cli = c1 if idx % 2 == 0 else c2
                    r = cli.post(
                        "/v1/chat/completions",
                        headers={
                            "X-ECOTRACE-KEY": key_p,
                            "X-ECOTRACE-UPSTREAM-URL": "https://mock.upstream.local/v1/chat/completions",
                            "Authorization": "Bearer sk-upstream-dummy",
                        },
                        json={
                            "model": "gpt-4o-mini",
                            "messages": [{"role": "user", "content": f"hi {idx}"}],
                        },
                    )
                    return r.status_code

                with ThreadPoolExecutor(max_workers=5) as pool:
                    codes = list(pool.map(_call_proxy, range(5)))

            self.assertEqual(codes.count(200), 2, f"Expected 2 proxy 200s, got {codes}")
            self.assertEqual(codes.count(429), 3, f"Expected 3 proxy 429s, got {codes}")

            usage = c2.get("/api/v1/usage", headers={"X-API-Key": key_p}).json()
            self.assertEqual(usage["logical_requests"], 2)
            self.assertEqual(usage["tokens"]["total_tokens"], 30)
            events = c1.get("/api/v1/events", headers={"X-API-Key": key_p}).json()
            self.assertEqual(events["total"], 2)
        finally:
            self._close_app(app1)
            self._close_app(app2)

    def test_live_pg_shared_database_rate_limiter_across_instances(self) -> None:
        # Unthrottled admin app creates org/key so IP rate limit bucket isn't polluted
        app_admin = self._new_app(rate_limit_requests=300)
        app1 = self._new_app(rate_limit_requests=3, rate_limit_window_seconds=60)
        app2 = self._new_app(rate_limit_requests=3, rate_limit_window_seconds=60)
        c_admin = TestClient(app_admin)
        c1 = TestClient(app1)
        c2 = TestClient(app2)
        try:
            org = c_admin.post(
                "/api/v1/organizations",
                headers={"X-Admin-Token": "live-pg-admin"},
                json={"name": f"Live PG RL {self.run_tag}"},
            ).json()
            self._created_org_ids.append(org["organization"]["org_id"])
            self._created_proj_ids.append(org["project"]["project_id"])
            key_rl = org["api_key"]
            self._track_key_bucket(key_rl)

            def _hit(idx: int) -> int:
                cli = c1 if idx % 2 == 0 else c2
                return cli.get(
                    "/api/v1/usage",
                    headers={"X-API-Key": key_rl},
                ).status_code

            with ThreadPoolExecutor(max_workers=6) as pool:
                codes = list(pool.map(_hit, range(6)))

            self.assertEqual(codes.count(200), 3, f"Expected 3 allowed across instances, got {codes}")
            self.assertEqual(codes.count(429), 3, f"Expected 3 rate-limited across instances, got {codes}")
        finally:
            self._close_app(app_admin)
            self._close_app(app1)
            self._close_app(app2)

    def test_live_pg_analytics_percentiles_duplicates_mixed_cost_and_consistency(self) -> None:
        app = self._new_app(rate_limit_requests=300, ingestion_timeout_seconds=300.0)
        c = TestClient(app)
        try:
            org_a = c.post(
                "/api/v1/organizations",
                headers={"X-Admin-Token": "live-pg-admin"},
                json={"name": f"Live PG Analytics A {self.run_tag}", "capture_content_allowed": True},
            ).json()
            org_b = c.post(
                "/api/v1/organizations",
                headers={"X-Admin-Token": "live-pg-admin"},
                json={"name": f"Live PG Analytics B {self.run_tag}"},
            ).json()
            self._created_org_ids.extend([org_a["organization"]["org_id"], org_b["organization"]["org_id"]])
            self._created_proj_ids.extend([org_a["project"]["project_id"], org_b["project"]["project_id"]])
            key_a = org_a["api_key"]
            key_b = org_b["api_key"]
            self._track_key_bucket(key_a)
            self._track_key_bucket(key_b)

            # Ingest 22 events into Org A in a single batch (20+ for P99, mixed reported+estimated cost,
            # 2 unhashed events, and 2 exact-duplicate prompt events)
            events = []
            for i in range(20):
                meta = {"attempts": 2} if i == 2 else ({"attempts": 3} if i == 3 else {})
                events.append(
                    {
                        "event_id": f"pg_an_{self.run_tag}_{i}",
                        "provider": "openai",
                        "model": "gpt-4o-mini",
                        "prompt": "PG duplicate prompt" if i in (0, 1) else f"PG unique prompt {i}",
                        "input_tokens": 100,
                        "output_tokens": 50,
                        "total_cost": 0.005 if i == 0 else None,
                        "latency_ms": float(50 + i * 10),
                        "metadata": meta,
                    }
                )
            for j in range(2):
                events.append(
                    {
                        "event_id": f"pg_unh_{self.run_tag}_{j}",
                        "provider": "openai",
                        "model": "gpt-4o-mini",
                        "input_tokens": 40,
                        "output_tokens": 10,
                        "latency_ms": None,
                    }
                )
            # Two 11-event batches keep each request well below 300s over remote Neon WAN round-trips
            for chunk in (events[:11], events[11:]):
                batch_res = c.post(
                    "/api/v1/ingest/batch",
                    headers={"X-API-Key": key_a},
                    json={"events": chunk},
                )
                self.assertEqual(batch_res.status_code, 200, batch_res.text)

            an = c.get("/api/v1/analytics", headers={"X-API-Key": key_a}).json()
            ov = c.get("/api/v1/overview", headers={"X-API-Key": key_a}).json()
            us = c.get("/api/v1/usage", headers={"X-API-Key": key_a}).json()

            # Verify native PostgreSQL PERCENTILE_CONT path ran cleanly
            self.assertTrue(app.state.analytics_engine._pg_percentile_supported)

            # Verify Migration 107 latency composite index & modulo parameter typing on live PostgreSQL
            strat_rows = app.state.analytics_engine._fetch_cloud_latency_rows(
                "tenant_id = ? AND project_id = ?",
                [org_a["organization"]["org_id"], org_a["project"]["project_id"]],
                total_count=25_000,
            )
            self.assertGreater(len(strat_rows), 0)
            explain_rows = app.state.db.fetchall(
                """
                EXPLAIN SELECT latency_ms FROM unified_events
                WHERE tenant_id = ? AND project_id = ? AND latency_ms IS NOT NULL AND latency_ms >= 0
                """,
                [org_a["organization"]["org_id"], org_a["project"]["project_id"]],
            )
            self.assertGreater(len(explain_rows), 0)

            # Consistency across /analytics, /overview, and /usage
            self.assertEqual(an["observed"]["total_requests"], 22)
            self.assertEqual(an["analytics"]["total_requests"], 22)
            self.assertEqual(ov["observed"]["total_requests"], 22)
            self.assertEqual(us["logical_requests"], 22)
            self.assertEqual(an["analytics"]["total_attempts"], 25)
            self.assertEqual(us["total_attempts"], 25)
            self.assertEqual(an["analytics"]["retry_attempts"], 3)
            self.assertEqual(us["retry_attempts"], 3)
            self.assertEqual(an["analytics"]["requests_with_retries"], 2)
            self.assertEqual(us["requests_with_retries"], 2)
            self.assertAlmostEqual(an["analytics"]["retry_rate_pct"], round((2 / 22) * 100.0, 2), places=2)
            self.assertAlmostEqual(us["retry_rate_pct"], round((2 / 22) * 100.0, 2), places=2)

            expected_tokens = 20 * 150 + 2 * 50
            self.assertEqual(an["observed"]["total_tokens"], expected_tokens)
            self.assertEqual(us["tokens"]["total_tokens"], expected_tokens)

            # Latency percentiles (20 valid latency samples, 2 missing excluded)
            self.assertEqual(an["observed"]["latency_sample_count"], 20)
            self.assertTrue(an["observed"]["p95_meaningful"])
            self.assertTrue(an["observed"]["p99_meaningful"])
            self.assertAlmostEqual(an["observed"]["min_latency_ms"], 50.0, places=2)
            self.assertAlmostEqual(an["observed"]["max_latency_ms"], 240.0, places=2)
            self.assertIsNotNone(an["observed"]["p50_latency_ms"])
            self.assertIsNotNone(an["observed"]["p95_latency_ms"])
            self.assertIsNotNone(an["observed"]["p99_latency_ms"])

            # Duplicates: only the 2 matching prompt hashes count as 1 duplicate; 2 unhashed excluded
            self.assertEqual(an["duplicates"]["duplicate_requests"], 1)
            self.assertEqual(an["duplicates"]["unhashed_events"], 2)
            self.assertEqual(an["model_usage"][0]["duplicate_requests"], 1)

            # Mixed reported ($0.005) + estimated cost
            est_19_mini = 19 * ((100 / 1000.0) * 0.00015 + (50 / 1000.0) * 0.0006)
            est_2_unh = 2 * ((40 / 1000.0) * 0.00015 + (10 / 1000.0) * 0.0006)
            expected_total_cost = round(0.005 + est_19_mini + est_2_unh, 6)
            self.assertAlmostEqual(an["observed"]["reported_cost_usd"], 0.005, places=6)
            self.assertAlmostEqual(an["estimated"]["estimated_total_cost_usd"], expected_total_cost, places=6)
            self.assertAlmostEqual(us["total_cost_usd"], expected_total_cost, places=6)

            # Tenant isolation on live PostgreSQL
            an_b = c.get("/api/v1/analytics", headers={"X-API-Key": key_b}).json()
            self.assertEqual(an_b["observed"]["total_requests"], 0)
            self.assertEqual(an_b["model_usage"], [])
        finally:
            self._close_app(app)
