"""Phase 6.5 Hardening Tests: PG Reliability (DBAPI), Usage Metering, Quotas & Shared Rate Limiting."""

from __future__ import annotations

import os
import sqlite3
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, List, Tuple
from unittest.mock import patch

from fastapi.testclient import TestClient

from ecotrace import ProviderAttempt, Span, TelemetryStatus, Trace
from ecotrace.dashboard.app import create_app
from ecotrace.exceptions import StorageError
from ecotrace.platform.deployment import DeploymentConfig
from ecotrace.platform.security import DatabaseRateLimiter
from ecotrace.storage.database import DatabaseAdapter
from ecotrace.storage.postgres import PostgresStorage
from tests.test_cloud_phase1_phase2 import _FakePGConn, _FakePGCursor
from tests.test_phase7_proxy_live import (
    _MockUpstreamState,
    _patch_mock_upstream_network,
    _start_mock_upstream,
)

ROOT = Path(__file__).resolve().parent.parent


class _ResilientFakePGConn(_FakePGConn):
    """Fake PG connection with rollback, broken/closed tracking, and SQL logging."""

    def __init__(
        self,
        *,
        db_path: str = ":memory:",
        query_log: List[str] | None = None,
    ) -> None:
        self._db = sqlite3.connect(db_path, check_same_thread=False)
        self.closed = False
        self.broken = False
        self.rollback_calls = 0
        self.fail_next = False
        self.fail_as_operational = False
        self.fail_select_1 = False
        self._query_log = query_log

    def cursor(self) -> Any:
        parent = self

        class _Cur(_FakePGCursor):
            def execute(self, sql: str, params: Tuple[Any, ...] = ()) -> None:
                if parent._query_log is not None:
                    parent._query_log.append(sql)
                if parent.fail_select_1 and sql.strip().upper() == "SELECT 1":
                    raise RuntimeError("simulated dead idle socket")
                if parent.fail_next:
                    parent.fail_next = False
                    if parent.fail_as_operational:
                        parent.fail_as_operational = False
                        raise ConnectionResetError("simulated connection reset")
                    raise ValueError("simulated SQL constraint error")
                super().execute(sql, params)

        return _Cur(self._db)

    def rollback(self) -> None:
        self.rollback_calls += 1
        self._db.rollback()

    def close(self) -> None:
        self.closed = True
        super().close()


class TestPhase65Hardening(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self.db_path = tmp.name
        tmp.close()

    def tearDown(self) -> None:
        for ext in ("", "-wal", "-shm"):
            p = f"{self.db_path}{ext}"
            if os.path.exists(p):
                try:
                    os.unlink(p)
                except OSError:
                    pass

    # --- 1. PostgresStorage & DatabaseAdapter Pool Reliability (DBAPI Contract) ---

    def test_postgres_storage_runtime_reconnect_rollback_and_bulk_get_traces(self) -> None:
        conns: List[_ResilientFakePGConn] = []
        queries: List[str] = []
        tmp_pg = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        pg_file = tmp_pg.name
        tmp_pg.close()

        def _connect(_dsn: str) -> _ResilientFakePGConn:
            c = _ResilientFakePGConn(db_path=pg_file, query_log=queries)
            conns.append(c)
            return c

        pg = PostgresStorage("postgresql://fake/hardening", connect_fn=_connect)
        try:
            # Verify runtime reconnect inside CRUD operations (not just _ensure_conn)
            tr1 = Trace(
                trace_id="tr-pg-rec-1",
                project="alpha",
                name="chat",
                started_at=datetime.now(timezone.utc),
                status=TelemetryStatus.SUCCESS.value,
                spans=[
                    Span(
                        trace_id="tr-pg-rec-1",
                        name="llm",
                        attempts=[
                            ProviderAttempt(
                                provider="openai",
                                model="gpt-4o-mini",
                                status=TelemetryStatus.SUCCESS.value,
                            )
                        ],
                    )
                ],
            )
            pg.save_trace(tr1)

            # Mark connection broken and verify save_trace + get_trace recover transparently
            conns[-1].broken = True
            tr2 = Trace(trace_id="tr-pg-rec-2", project="alpha", name="chat2")
            pg.save_trace(tr2)
            self.assertGreaterEqual(len(conns), 2)
            self.assertIsNotNone(pg.get_trace("tr-pg-rec-2"))

            # Simulate non-connection SQL error -> must call rollback() without breaking future calls
            active_conn = conns[-1]
            active_conn.fail_next = True
            with self.assertRaises(ValueError):
                pg.get_trace("tr-pg-rec-1")
            self.assertGreaterEqual(active_conn.rollback_calls, 1)
            # Subsequent read works cleanly
            self.assertIsNotNone(pg.get_trace("tr-pg-rec-1"))

            # Simulate connection error -> must reset connection so next call opens a new one
            prev_len = len(conns)
            conns[-1].fail_next = True
            conns[-1].fail_as_operational = True
            with self.assertRaises(ConnectionResetError):
                pg.count_traces(project="alpha")
            self.assertIsNotNone(pg.get_trace("tr-pg-rec-1"))
            self.assertGreater(len(conns), prev_len)

            # Verify bulk get_traces avoids N+1 queries for 8 traces
            for i in range(6):
                pg.save_trace(
                    Trace(
                        trace_id=f"tr-bulk-{i}",
                        project="alpha",
                        name="bulk",
                        spans=[Span(trace_id=f"tr-bulk-{i}", name="s")],
                    )
                )
            queries.clear()
            fetched = pg.get_traces(project="alpha", limit=20)
            self.assertEqual(len(fetched), 8)
            # Should execute 3 queries total (traces, spans IN (...), attempts IN (...)), not 1 + 2*8 = 17
            self.assertLessEqual(len(queries), 3)
        finally:
            pg.close()
            for ext in ("", "-wal", "-shm"):
                p = f"{pg_file}{ext}"
                if os.path.exists(p):
                    try:
                        os.unlink(p)
                    except OSError:
                        pass

    def test_database_adapter_pool_pre_ping_and_bounded_overflow(self) -> None:
        conns: List[_ResilientFakePGConn] = []

        def _connect(_dsn: str) -> _ResilientFakePGConn:
            c = _ResilientFakePGConn()
            conns.append(c)
            return c

        pg_db = DatabaseAdapter(
            backend="postgres",
            dsn="postgresql://fake/pool",
            connect_fn=_connect,
            pool_size=1,
            max_overflow=1,
            pool_timeout=0.15,
            pool_pre_ping_interval=0.01,
        )
        try:
            # Let idle pooled connection exceed pre-ping interval, then fail SELECT 1 on it
            time.sleep(0.02)
            conns[0].fail_select_1 = True
            row = pg_db.fetchone("SELECT 1 AS ok")
            self.assertEqual(int(row[0]), 1)
            self.assertTrue(conns[0].closed)
            self.assertGreaterEqual(len(conns), 2)

            # Bounded overflow: pool_size=1 + max_overflow=1 allows max 2 concurrent checkouts
            with pg_db.connection():
                with pg_db.connection():
                    with self.assertRaises(StorageError):
                        with pg_db.connection():
                            pass
        finally:
            pg_db.close()

    # --- 2. Usage Metering & Quota Enforcement across SDK, Batch & Proxy ---

    def test_usage_ledger_and_quotas_for_sdk_and_batch_with_retry_idempotency(self) -> None:
        app = create_app(
            db_path=self.db_path,
            deployment_config=DeploymentConfig(
                mode="saas",
                sqlite_path=self.db_path,
                admin_token="adm-p65",
                rate_limit_requests=500,
            ),
        )
        client = TestClient(app)
        try:
            org_a = client.post(
                "/api/v1/organizations",
                headers={"X-Admin-Token": "adm-p65"},
                json={"name": "Quota Org A", "max_logical_requests": 3, "max_reported_tokens": 100},
            ).json()
            key_a = org_a["api_key"]
            proj_a = org_a["project"]["project_id"]

            org_b = client.post(
                "/api/v1/organizations",
                headers={"X-Admin-Token": "adm-p65"},
                json={"name": "Quota Org B"},
            ).json()
            key_b = org_b["api_key"]

            # 1. Single event ingestion records usage + idempotent retry does NOT double-count
            ev1 = {
                "event_id": "evt_q_1",
                "provider": "openai",
                "model": "gpt-4o-mini",
                "input_tokens": 10,
                "output_tokens": 5,
                "total_tokens": 15,
            }
            r1 = client.post("/api/v1/ingest/events", headers={"X-API-Key": key_a}, json=ev1)
            self.assertEqual(r1.status_code, 200)
            r1_dup = client.post("/api/v1/ingest/events", headers={"X-API-Key": key_a}, json=ev1)
            self.assertEqual(r1_dup.status_code, 200)
            self.assertTrue(r1_dup.json()["duplicate_replay"])

            u1 = client.get("/api/v1/usage", headers={"X-API-Key": key_a}).json()
            self.assertEqual(u1["logical_requests"], 1)
            self.assertEqual(u1["sdk_events_recorded"], 1)
            self.assertEqual(u1["tokens"]["total_tokens"], 15)

            # 2. Batch ingestion with replay + 2 new events (reaches quota 3/3) + 1 over-quota -> 207
            batch = client.post(
                "/api/v1/ingest/batch",
                headers={"X-API-Key": key_a},
                json={
                    "events": [
                        ev1,  # replay -> duplicate_ignored, not counted
                        {"event_id": "evt_q_2", "provider": "openai", "model": "gpt-4o-mini", "input_tokens": 10, "output_tokens": 10},
                        {"event_id": "evt_q_3", "provider": "openai", "model": "gpt-4o-mini", "input_tokens": 10, "output_tokens": 10},
                        {"event_id": "evt_q_4", "provider": "openai", "model": "gpt-4o-mini", "input_tokens": 10, "output_tokens": 10},
                    ]
                },
            )
            self.assertEqual(batch.status_code, 207)
            bj = batch.json()
            self.assertEqual(bj["accepted_count"], 2)
            self.assertEqual(bj["duplicate_count"], 1)
            self.assertEqual(bj["rejected_count"], 1)
            self.assertEqual(bj["errors"][0]["code"], "quota_exceeded")

            # Verify /api/v1/usage and /api/v1/usage/audit accuracy
            u2 = client.get("/api/v1/usage", headers={"X-API-Key": key_a}).json()
            self.assertEqual(u2["logical_requests"], 3)
            self.assertEqual(u2["sdk_events_recorded"], 3)
            self.assertEqual(u2["tokens"]["total_tokens"], 55)
            aud = client.get("/api/v1/usage/audit", headers={"X-API-Key": key_a}).json()
            self.assertEqual(aud["total"], 3)

            # 3. At quota boundary (3/3): retry of already-recorded event succeeds, new event returns 429
            retry_ok = client.post("/api/v1/ingest/events", headers={"X-API-Key": key_a}, json=ev1)
            self.assertEqual(retry_ok.status_code, 200)
            self.assertTrue(retry_ok.json()["duplicate_replay"])

            blocked = client.post(
                "/api/v1/ingest/events",
                headers={"X-API-Key": key_a},
                json={"event_id": "evt_q_5", "provider": "openai", "model": "gpt-4o-mini"},
            )
            self.assertEqual(blocked.status_code, 429)
            self.assertEqual(blocked.json()["error"]["code"], "quota_exceeded")

            # Tenant B remains unaffected
            b_ok = client.post(
                "/api/v1/ingest/events",
                headers={"X-API-Key": key_b},
                json={"provider": "openai", "model": "gpt-4o-mini", "input_tokens": 200, "output_tokens": 50},
            )
            self.assertEqual(b_ok.status_code, 200)
            self.assertEqual(
                client.get("/api/v1/usage", headers={"X-API-Key": key_b}).json()["logical_requests"],
                1,
            )

            # Raising quota via PATCH /api/v1/projects/me unlocks further ingestion
            patch_res = client.patch(
                "/api/v1/projects/me",
                headers={"X-API-Key": key_a},
                json={"max_logical_requests": 5},
            )
            self.assertEqual(patch_res.status_code, 200)
            self.assertEqual(patch_res.json()["project"]["max_logical_requests"], 5)
            after_raise = client.post(
                "/api/v1/ingest/events",
                headers={"X-API-Key": key_a},
                json={"event_id": "evt_q_6", "provider": "openai", "model": "gpt-4o-mini", "input_tokens": 50, "output_tokens": 10},
            )
            self.assertEqual(after_raise.status_code, 200)

            # Token quota (55 + 60 = 115 >= 100) now blocks next request
            tok_blocked = client.post(
                "/api/v1/ingest/events",
                headers={"X-API-Key": key_a},
                json={"event_id": "evt_q_7", "provider": "openai", "model": "gpt-4o-mini"},
            )
            self.assertEqual(tok_blocked.status_code, 429)
            self.assertIn("token", tok_blocked.json()["detail"].lower())
            self.assertEqual(proj_a, org_a["project"]["project_id"])
        finally:
            app.state.pipeline.stop()
            app.state.service.close()
            app.state.usage_ledger.close()
            app.state.platform_store.close()
            app.state.db.close()

    def test_proxy_usage_tracking_and_quota_enforcement_blocks_upstream(self) -> None:
        upstream_state = _MockUpstreamState()
        upstream_srv, upstream_port = _start_mock_upstream(upstream_state)
        net_patch = _patch_mock_upstream_network(upstream_port)
        app = create_app(
            db_path=self.db_path,
            deployment_config=DeploymentConfig(
                mode="saas",
                sqlite_path=self.db_path,
                admin_token="adm-px",
                rate_limit_requests=500,
                proxy_allowed_upstreams=["https://mock-upstream.ecotrace.test"],
            ),
        )
        client = TestClient(app)
        try:
            org = client.post(
                "/api/v1/organizations",
                headers={"X-Admin-Token": "adm-px"},
                json={"name": "Proxy Quota Org", "max_logical_requests": 2},
            ).json()
            key = org["api_key"]
            headers = {
                "X-API-Key": key,
                "Authorization": "Bearer sk-upstream-secret",
                "X-EcoTrace-Upstream-URL": "https://mock-upstream.ecotrace.test/v1",
            }

            for idx in range(2):
                r = client.post(
                    "/v1/chat/completions",
                    headers=headers,
                    json={"model": "gpt-4o-mini", "messages": [{"role": "user", "content": f"hi {idx}"}]},
                )
                self.assertEqual(r.status_code, 200)

            self.assertEqual(len(upstream_state.requests), 2)
            usage = client.get("/api/v1/usage", headers={"X-API-Key": key}).json()
            self.assertEqual(usage["logical_requests"], 2)
            self.assertEqual(usage["tokens"]["total_tokens"], 40)

            # 3rd proxy call must be blocked BEFORE dialing upstream
            blocked = client.post(
                "/proxy/openrouter/v1/chat/completions",
                headers=headers,
                json={"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "over quota"}]},
            )
            self.assertEqual(blocked.status_code, 429)
            self.assertEqual(blocked.json()["error"]["code"], "quota_exceeded")
            self.assertEqual(len(upstream_state.requests), 2)
        finally:
            app.state.pipeline.stop()
            app.state.service.close()
            app.state.usage_ledger.close()
            app.state.platform_store.close()
            app.state.db.close()
            upstream_srv.shutdown()
            upstream_srv.server_close()
            net_patch.close()

    def test_concurrent_ingestion_and_db_failure_safety(self) -> None:
        app = create_app(
            db_path=self.db_path,
            deployment_config=DeploymentConfig(
                mode="saas",
                sqlite_path=self.db_path,
                admin_token="adm-conc",
                rate_limit_requests=500,
                default_max_logical_requests=5,
            ),
        )
        client = TestClient(app, raise_server_exceptions=False)
        try:
            org = client.post(
                "/api/v1/organizations",
                headers={"X-Admin-Token": "adm-conc"},
                json={"name": "Concurrent Org"},
            ).json()
            key = org["api_key"]

            def _send(idx: int) -> int:
                res = client.post(
                    "/api/v1/ingest/events",
                    headers={"X-API-Key": key},
                    json={"event_id": f"evt_conc_{idx}", "provider": "openai", "model": "gpt-4o-mini"},
                )
                return res.status_code

            with ThreadPoolExecutor(max_workers=6) as pool:
                codes = list(pool.map(_send, range(12)))

            self.assertTrue(all(c in (200, 429) for c in codes))
            self.assertEqual(codes.count(200), 5)
            self.assertEqual(codes.count(429), 7)
            usage = client.get("/api/v1/usage", headers={"X-API-Key": key}).json()
            self.assertEqual(usage["logical_requests"], 5)

            # Simulated StorageError during quota check -> safe 503 without internal leak
            with patch.object(app.state.usage_ledger, "check_quota", side_effect=StorageError("sqlite3 locked")):
                err_res = client.post(
                    "/api/v1/ingest/events",
                    headers={"X-API-Key": key},
                    json={"event_id": "evt_db_fail", "provider": "openai", "model": "gpt-4o-mini"},
                )
                self.assertEqual(err_res.status_code, 503)
                self.assertNotIn("sqlite3", err_res.text.lower())
        finally:
            app.state.pipeline.stop()
            app.state.service.close()
            app.state.usage_ledger.close()
            app.state.platform_store.close()
            app.state.db.close()

    # --- 3. Multi-Worker Shared Rate Limiter & Render Configuration ---

    def test_database_rate_limiter_shared_across_workers_and_render_config(self) -> None:
        # Two separate FastAPI app instances sharing the same SQLite DB simulate 2 Uvicorn workers
        cfg1 = DeploymentConfig(
            mode="saas",
            sqlite_path=self.db_path,
            admin_token="adm-rl",
            workers=2,
            rate_limit_requests=3,
            rate_limit_window_seconds=60,
            rate_limit_backend="auto",
            trusted_proxies=["10.0.0.0/8"],
        )
        cfg2 = DeploymentConfig(
            mode="saas",
            sqlite_path=self.db_path,
            admin_token="adm-rl",
            workers=2,
            rate_limit_requests=3,
            rate_limit_window_seconds=60,
            rate_limit_backend="auto",
            trusted_proxies=["10.0.0.0/8"],
        )
        app1 = create_app(db_path=self.db_path, deployment_config=cfg1)
        app2 = create_app(db_path=self.db_path, deployment_config=cfg2)
        c1 = TestClient(app1)
        c2 = TestClient(app2)
        try:
            self.assertIsInstance(
                DatabaseRateLimiter(app1.state.db, limit=3, window_seconds=60),
                DatabaseRateLimiter,
            )
            # Requests split across worker 1 and worker 2 must share the 3-request limit
            self.assertEqual(c1.get("/api/v1/overview").status_code, 401)
            self.assertEqual(c2.get("/api/v1/overview").status_code, 401)
            self.assertEqual(c1.get("/api/v1/overview").status_code, 401)
            r4 = c2.get("/api/v1/overview")
            self.assertEqual(r4.status_code, 429)
            self.assertIn("Retry-After", r4.headers)

            # Verify render.yaml carries database rate limiter & trusted proxy configuration
            render_text = (ROOT / "render.yaml").read_text(encoding="utf-8")
            self.assertIn("ECOTRACE_RATE_LIMIT_BACKEND", render_text)
            self.assertIn("ECOTRACE_TRUSTED_PROXIES", render_text)
            self.assertIn("ECOTRACE_STORAGE_BACKEND", render_text)
        finally:
            for a in (app1, app2):
                a.state.pipeline.stop()
                a.state.service.close()
                a.state.usage_ledger.close()
                a.state.platform_store.close()
                a.state.db.close()


if __name__ == "__main__":
    unittest.main()
