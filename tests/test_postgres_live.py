"""Gated Live PostgreSQL Integration Tests (Requires ECOTRACE_DATABASE_URL + psycopg/psycopg2).

These tests NEVER use SQLite or fake DBAPI doubles for database storage. They remain
SKIPPED unless a real PostgreSQL DSN is supplied via ECOTRACE_DATABASE_URL and a
PostgreSQL driver (`psycopg` or `psycopg2`) is installed.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import sys
import unittest
import uuid
import warnings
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
from ecotrace.utils.sanitization import sanitize_error_message

logger = logging.getLogger(__name__)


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
        self._created_apps: list[Any] = []
        self._test_body_failed = False
        self._baseline_failure_count = self._current_failure_count()

    def _callTestMethod(self, method: Any) -> None:
        try:
            super()._callTestMethod(method)
            self._test_body_failed = False
        except unittest.SkipTest:
            raise
        except BaseException:
            self._test_body_failed = True
            raise

    @staticmethod
    def _is_pytest_skip_excinfo(entry: Any) -> bool:
        skip_types: tuple[type[BaseException], ...] = (unittest.SkipTest,)
        try:
            from _pytest.outcomes import Skipped as _PytestSkipped

            skip_types = (unittest.SkipTest, _PytestSkipped)
        except Exception:
            pass

        exc_val = getattr(entry, "value", None)
        if exc_val is not None:
            return isinstance(exc_val, skip_types)
        exc_type = getattr(entry, "type", None)
        if isinstance(exc_type, type) and issubclass(exc_type, skip_types):
            return True
        if isinstance(entry, tuple):
            if len(entry) >= 2 and entry[1] is not None:
                return isinstance(entry[1], skip_types)
            if len(entry) >= 1 and isinstance(entry[0], type):
                return issubclass(entry[0], skip_types)
        return False

    def _current_failure_count(self) -> int:
        outcome = getattr(self, "_outcome", None)
        if outcome is None:
            return 0
        result = getattr(outcome, "result", None)
        if result is not None:
            errors = getattr(result, "errors", None) or ()
            failures = getattr(result, "failures", None) or ()
            excinfo = getattr(result, "_excinfo", None) or ()
            non_skip_excinfo = sum(
                1 for entry in excinfo if not self._is_pytest_skip_excinfo(entry)
            )
            return len(errors) + len(failures) + non_skip_excinfo
        return sum(1 for _, exc in (getattr(outcome, "errors", None) or ()) if exc is not None)

    def _had_test_failure(self) -> bool:
        if getattr(self, "_test_body_failed", False):
            return True
        return self._current_failure_count() > getattr(self, "_baseline_failure_count", 0)

    def _track_key_bucket(self, raw_api_key: str) -> None:
        if raw_api_key:
            digest = hashlib.sha256(raw_api_key.encode("utf-8")).hexdigest()[:16]
            self._created_bucket_keys.append(f"key:{digest}")

    def tearDown(self) -> None:
        cleanup_errors: list[str] = []
        for app in list(getattr(self, "_created_apps", ())):
            cleanup_errors.extend(self._close_app(app))

        if _LIVE_PG_READY:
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
                        except Exception as exc:
                            cleanup_errors.append(f"DELETE {tbl}: {sanitize_error_message(str(exc))}")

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
                    except Exception as exc:
                        cleanup_errors.append(f"DELETE traces by tag: {sanitize_error_message(str(exc))}")
                _del_if("rate_limit_buckets", "bucket_key", self._created_bucket_keys)
            except Exception as exc:
                cleanup_errors.append(f"cleanup connection/query failed: {sanitize_error_message(str(exc))}")
            finally:
                if db is not None:
                    try:
                        db.close()
                    except Exception as exc:
                        cleanup_errors.append(f"cleanup db.close() failed: {sanitize_error_message(str(exc))}")

        if cleanup_errors:
            msg = f"Live PostgreSQL tearDown cleanup encountered errors: {'; '.join(cleanup_errors)}"
            logger.warning("%s", msg)
            warnings.warn(msg, RuntimeWarning, stacklevel=2)
            if not self._had_test_failure():
                self.fail(msg)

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
        app = create_app(deployment_config=cfg)
        self._created_apps.append(app)
        return app

    @staticmethod
    def _close_app(app: Any) -> list[str]:
        errors: list[str] = []
        if app is None:
            return errors
        state = getattr(app, "state", None)
        if state is None:
            return errors

        closed_refs: set[tuple[str, int]] | None = getattr(state, "_cleanup_closed_refs", None)
        if closed_refs is None:
            closed_refs = set()
            try:
                setattr(state, "_cleanup_closed_refs", closed_refs)
            except Exception:
                closed_refs = None

        for attr, method in (
            ("retention_scheduler", "stop"),
            ("pipeline", "stop"),
            ("service", "close"),
            ("usage_ledger", "close"),
            ("platform_store", "close"),
            ("db", "close"),
        ):
            obj = getattr(state, attr, None)
            if obj is None:
                continue
            ref = (attr, id(obj))
            if closed_refs is not None and ref in closed_refs:
                continue
            if attr == "db" and getattr(obj, "_closed", False):
                if closed_refs is not None:
                    closed_refs.add(ref)
                continue
            fn = getattr(obj, method, None)
            if not callable(fn):
                continue
            try:
                fn()
            except Exception as exc:
                safe_err = sanitize_error_message(str(exc))
                errors.append(f"close app.state.{attr}: {safe_err}")
                logger.warning("Failed closing app.state.%s: %s", attr, safe_err)
            finally:
                if closed_refs is not None:
                    closed_refs.add(ref)
        return errors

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
            self.assertEqual(versions, [100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110])

        # Round 2: Repeated concurrent migration startup against already-initialized schema
        with ThreadPoolExecutor(max_workers=4) as pool:
            round2 = list(pool.map(_boot_adapter, range(4)))
        for versions in round2:
            self.assertEqual(versions, [100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110])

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

    def test_phase10a_key_creation_session_csrf_and_audit_rollback(self) -> None:
        app = self._new_app()
        try:
            c = TestClient(app, raise_server_exceptions=False)
            org_res = c.post(
                "/api/v1/organizations",
                headers={"X-Admin-Token": "live-pg-admin"},
                json={"name": f"PG10A_{self.run_tag}"},
            )
            self.assertEqual(org_res.status_code, 200, org_res.text)
            org = org_res.json()
            org_id = org["organization"]["org_id"]
            proj_id = org["project"]["project_id"]
            admin_key = org["api_key"]
            self._created_org_ids.append(org_id)
            self._created_proj_ids.append(proj_id)

            # Verify bounded statement_timeout is active on live PG connections
            row = app.state.db.fetchone("SHOW statement_timeout")
            self.assertIsNotNone(row)

            # Session + CSRF key creation & listing
            sess_res = c.post("/api/v1/auth/session", headers={"X-API-Key": admin_key})
            self.assertEqual(sess_res.status_code, 200)
            csrf = sess_res.json()["csrf_token"]

            self.assertEqual(
                c.post("/api/v1/projects/keys", json={"name": "no-csrf"}).status_code,
                403,
            )
            k_res = c.post(
                "/api/v1/projects/keys",
                headers={"X-CSRF-Token": csrf},
                json={"name": "pg-live-key", "scopes": ["ingest", "dashboard"]},
            )
            self.assertEqual(k_res.status_code, 200, k_res.text)
            keys_before = len(c.get("/api/v1/projects/keys").json()["keys"])
            self.assertEqual(keys_before, 2)

            # Failed audit log insertion rolls back key issuance on live PG
            with patch.object(
                app.state.platform_store,
                "record_audit_log",
                side_effect=RuntimeError("simulated live PG audit failure"),
            ):
                fail_res = c.post(
                    "/api/v1/projects/keys",
                    headers={"X-CSRF-Token": csrf},
                    json={"name": "should-rollback-pg"},
                )
                self.assertEqual(fail_res.status_code, 500)
            keys_after = len(c.get("/api/v1/projects/keys").json()["keys"])
            self.assertEqual(keys_after, keys_before)
        finally:
            self._close_app(app)


class TestPostgresLiveCleanupHelpers(unittest.TestCase):
    """Offline regression tests for TestLivePostgresIntegration cleanup, pooling, & tearDown behavior."""

    @staticmethod
    def _make_mock_pg_pool_adapter(created_conns: list[Any]) -> DatabaseAdapter:
        class _FakePGConn:
            def __init__(self) -> None:
                self.closed = False
                self.broken = False
                self.close_calls = 0

            def cursor(self) -> Any:
                class _Cur:
                    def execute(self, _sql: str, _params: Any = ()) -> None:
                        return None

                    def fetchone(self) -> tuple[int]:
                        return (1,)

                    def fetchall(self) -> list[Any]:
                        return []

                return _Cur()

            def commit(self) -> None:
                return None

            def rollback(self) -> None:
                return None

            def close(self) -> None:
                self.close_calls += 1
                self.closed = True

        def _connect(_dsn: str) -> _FakePGConn:
            c = _FakePGConn()
            created_conns.append(c)
            return c

        return DatabaseAdapter(
            backend="postgres",
            dsn="postgresql://user:secret@localhost:5432/testdb",
            connect_fn=_connect,
            pool_size=2,
            max_overflow=0,
            pool_pre_ping_interval=0.0,
            run_migrations=False,
        )

    @staticmethod
    def _make_fake_app(
        call_log: list[str],
        *,
        label: str = "app",
        real_db: DatabaseAdapter | None = None,
        fail_on: dict[str, BaseException] | None = None,
    ) -> Any:
        failures = fail_on or {}

        class _Recorder:
            def __init__(self, name: str, closed_flag: bool = False) -> None:
                self._name = name
                self._closed = closed_flag
                self.calls = 0

            def stop(self) -> None:
                self.calls += 1
                call_log.append(f"{label}.{self._name}.stop")
                if self._name in failures:
                    raise failures[self._name]
                self._closed = True

            def close(self) -> None:
                self.calls += 1
                call_log.append(f"{label}.{self._name}.close")
                if self._name in failures:
                    raise failures[self._name]
                self._closed = True

        class _State:
            pass

        class _App:
            pass

        state = _State()
        state.retention_scheduler = _Recorder("retention_scheduler")
        state.pipeline = _Recorder("pipeline")
        state.service = _Recorder("service")
        state.usage_ledger = _Recorder("usage_ledger")
        state.platform_store = _Recorder("platform_store")
        state.db = real_db if real_db is not None else _Recorder("db")

        app = _App()
        app.state = state
        return app

    def test_close_app_closes_real_pg_adapter_pool_after_dependents_and_is_idempotent(self) -> None:
        from ecotrace.exceptions import StorageError

        created_conns: list[Any] = []
        real_db = self._make_mock_pg_pool_adapter(created_conns)
        # Check out two connections simultaneously so _pg_pool holds 2 open pooled connections
        with real_db.connection() as _c1:
            with real_db.connection() as _c2:
                pass
        self.assertEqual(len(created_conns), 2)
        self.assertTrue(all(not c.closed for c in created_conns))

        call_log: list[str] = []
        app = self._make_fake_app(call_log, real_db=real_db)

        errs = TestLivePostgresIntegration._close_app(app)
        self.assertEqual(errs, [])
        self.assertEqual(
            call_log,
            [
                "app.retention_scheduler.stop",
                "app.pipeline.stop",
                "app.service.close",
                "app.usage_ledger.close",
                "app.platform_store.close",
            ],
        )
        self.assertTrue(real_db._closed)
        self.assertTrue(all(c.closed and c.close_calls == 1 for c in created_conns))
        with self.assertRaises(StorageError):
            with real_db.connection():
                pass

        # Repeated calls must be safe and must not double-close pooled connections or dependents.
        self.assertEqual(TestLivePostgresIntegration._close_app(app), [])
        self.assertEqual(TestLivePostgresIntegration._close_app(None), [])
        self.assertTrue(all(c.close_calls == 1 for c in created_conns))
        self.assertEqual(app.state.pipeline.calls, 1)

    def test_new_app_registration_and_teardown_closes_all_multi_instance_apps(self) -> None:
        conns1: list[Any] = []
        conns2: list[Any] = []
        db1 = self._make_mock_pg_pool_adapter(conns1)
        db2 = self._make_mock_pg_pool_adapter(conns2)
        call_log: list[str] = []
        app1 = self._make_fake_app(call_log, label="app1", real_db=db1)
        app2 = self._make_fake_app(call_log, label="app2", real_db=db2)

        case = TestLivePostgresIntegration("runTest")
        case.setUp()
        case.dsn = "postgresql://user:secret@localhost:5432/testdb"
        with patch("tests.test_postgres_live.create_app", side_effect=[app1, app2]):
            created1 = case._new_app()
            created2 = case._new_app()

        self.assertIs(created1, app1)
        self.assertIs(created2, app2)
        self.assertEqual(len(case._created_apps), 2)

        with patch("tests.test_postgres_live._LIVE_PG_READY", False):
            case.tearDown()

        self.assertTrue(db1._closed)
        self.assertTrue(db2._closed)
        self.assertTrue(all(c.closed and c.close_calls == 1 for c in conns1 + conns2))

        # Calling tearDown again remains safe and idempotent.
        with patch("tests.test_postgres_live._LIVE_PG_READY", False):
            case.tearDown()
        self.assertTrue(all(c.close_calls == 1 for c in conns1 + conns2))

    def test_teardown_surfaces_delete_db_close_and_app_close_errors_sanitized(self) -> None:
        call_log: list[str] = []
        conns_ok: list[Any] = []
        db2 = self._make_mock_pg_pool_adapter(conns_ok)
        app1 = self._make_fake_app(
            call_log,
            label="app1",
            fail_on={"service": RuntimeError("service close failed postgresql://u:appsecret@h/db")},
        )
        app2 = self._make_fake_app(call_log, label="app2", real_db=db2)

        executed_sql: list[str] = []

        class _FailingCleanupDB:
            def fetchall(self, _sql: str) -> list[dict[str, str]]:
                return [{"table_name": "projects"}, {"table_name": "organizations"}]

            def execute(self, sql: str, _params: Any = ()) -> int:
                executed_sql.append(sql)
                if "DELETE FROM projects" in sql:
                    raise RuntimeError("delete failed on postgresql://u:delsecret@h/db")
                return 0

            def close(self) -> None:
                raise RuntimeError("close failed on postgresql://u:closesecret@h/db")

        case = TestLivePostgresIntegration("runTest")
        case.setUp()
        case._created_apps.extend([app1, app2])
        case._created_proj_ids.append("proj-1")
        case._created_org_ids.append("org-1")

        with patch("tests.test_postgres_live._LIVE_PG_READY", True), patch(
            "tests.test_postgres_live.DatabaseAdapter",
            return_value=_FailingCleanupDB(),
        ), warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            with self.assertRaises(AssertionError) as ctx:
                case.tearDown()

        # Remaining resources on app1 and all of app2 closed despite app1.service failure
        self.assertTrue(app1.state.db._closed)
        self.assertTrue(db2._closed)
        self.assertTrue(all(c.closed for c in conns_ok))
        # Remaining tables still attempted despite projects DELETE failure
        self.assertTrue(any("DELETE FROM organizations" in s for s in executed_sql))

        self.assertEqual(len(caught), 1)
        warn_msg = str(caught[0].message)
        fail_msg = str(ctx.exception)
        for text in (warn_msg, fail_msg):
            self.assertIn("close app.state.service", text)
            self.assertIn("DELETE projects", text)
            self.assertIn("cleanup db.close() failed", text)
            for secret in ("appsecret", "delsecret", "closesecret"):
                self.assertNotIn(secret, text)

    def test_had_test_failure_and_no_masking_under_unittest_pytest_and_pdb(self) -> None:
        class _SampleCase(TestLivePostgresIntegration):
            __unittest_skip__ = False

            def test_body_fails(self) -> None:
                self.assertEqual(1, 2, "original body failure")

            def test_body_passes(self) -> None:
                self.assertEqual(1, 1)

            def test_body_skips(self) -> None:
                self.skipTest("skipped inside body")

        class _PytestLikeResult:
            """Mimics pytest _pytest.unittest.TestCaseFunction (_excinfo without .errors/.failures)."""

            def __init__(self, initial_excinfo: Any = None) -> None:
                if initial_excinfo is not None:
                    self._excinfo = initial_excinfo

            def startTest(self, _test: Any) -> None:
                return None

            def stopTest(self, _test: Any) -> None:
                return None

            def addSuccess(self, _test: Any) -> None:
                return None

            def addSkip(self, _test: Any, reason: str) -> None:
                try:
                    from _pytest.outcomes import skip as _pytest_skip

                    _pytest_skip(reason)
                except BaseException:
                    exc_info = sys.exc_info()
                    try:
                        from _pytest._code import ExceptionInfo as _PytestExceptionInfo

                        wrapped: Any = _PytestExceptionInfo.from_exc_info(exc_info)  # type: ignore[arg-type]
                    except Exception:
                        wrapped = exc_info
                    self.__dict__.setdefault("_excinfo", []).append(wrapped)

            def addDuration(self, _test: Any, _elapsed: float) -> None:
                return None

            def addFailure(self, _test: Any, exc_info: Any) -> None:
                self.__dict__.setdefault("_excinfo", []).append(exc_info)

            def addError(self, _test: Any, exc_info: Any) -> None:
                self.__dict__.setdefault("_excinfo", []).append(exc_info)

        # 1. Standard unittest failing test + failing DB cleanup -> only original failure, RuntimeWarning emitted
        with patch("tests.test_postgres_live._LIVE_PG_READY", True), patch(
            "tests.test_postgres_live.DatabaseAdapter",
            side_effect=RuntimeError("cleanup failed postgresql://u:p@ss@host/db"),
        ), warnings.catch_warnings(record=True) as caught_ut:
            warnings.simplefilter("always")
            ut_res = unittest.TestResult()
            _SampleCase("test_body_fails").run(ut_res)

        self.assertEqual(len(ut_res.failures), 1)
        self.assertEqual(len(ut_res.errors), 0)
        self.assertIn("original body failure", ut_res.failures[0][1])
        self.assertEqual(len(caught_ut), 1)
        self.assertNotIn("p@ss", str(caught_ut[0].message))

        # 2. Pytest-style TestCaseFunction (_excinfo) failing test + failing DB cleanup -> no second failure
        with patch("tests.test_postgres_live._LIVE_PG_READY", True), patch(
            "tests.test_postgres_live.DatabaseAdapter",
            side_effect=RuntimeError("cleanup failed"),
        ), warnings.catch_warnings(record=True) as caught_pt:
            warnings.simplefilter("always")
            pt_res = _PytestLikeResult()
            _SampleCase("test_body_fails").run(pt_res)

        self.assertEqual(len(getattr(pt_res, "_excinfo", ())), 1)
        self.assertIn("original body failure", str(pt_res._excinfo[0][1]))
        self.assertEqual(len(caught_pt), 1)

        # Verify None and empty _excinfo handling on passing tests in pytest-style result
        for init_exc in (None, []):
            with patch("tests.test_postgres_live._LIVE_PG_READY", True), patch(
                "tests.test_postgres_live.DatabaseAdapter",
                side_effect=RuntimeError("cleanup failed on pass"),
            ), warnings.catch_warnings(record=True) as caught_pass:
                warnings.simplefilter("always")
                pass_res = _PytestLikeResult(initial_excinfo=init_exc)
                _SampleCase("test_body_passes").run(pass_res)

            self.assertEqual(len(getattr(pass_res, "_excinfo", ())), 1)
            self.assertIn("cleanup failed on pass", str(pass_res._excinfo[0][1]))
            self.assertEqual(len(caught_pass), 1)

        # 3. Pytest --pdb deferred teardown (self._outcome cleared to None after failing test method)
        pdb_case = _SampleCase("test_body_fails")
        pdb_case.setUp()
        with self.assertRaises(AssertionError):
            pdb_case._callTestMethod(pdb_case.test_body_fails)
        pdb_case._outcome = None
        with patch("tests.test_postgres_live._LIVE_PG_READY", True), patch(
            "tests.test_postgres_live.DatabaseAdapter",
            side_effect=RuntimeError("deferred pdb cleanup failure"),
        ), warnings.catch_warnings(record=True) as caught_pdb:
            warnings.simplefilter("always")
            pdb_case.tearDown()  # Must warn only, not mask/fail
        self.assertEqual(len(caught_pdb), 1)
        self.assertIn("deferred pdb cleanup failure", str(caught_pdb[0].message))

        # 4. Mid-body skipTest does NOT falsely suppress cleanup failure reporting
        with patch("tests.test_postgres_live._LIVE_PG_READY", True), patch(
            "tests.test_postgres_live.DatabaseAdapter",
            side_effect=RuntimeError("cleanup failed after skip"),
        ), warnings.catch_warnings(record=True) as caught_skip:
            warnings.simplefilter("always")
            skip_res = unittest.TestResult()
            _SampleCase("test_body_skips").run(skip_res)
        self.assertEqual(len(skip_res.failures), 1)
        self.assertEqual(len(caught_skip), 1)

        # 5. Pytest-style TestCaseFunction with real Skipped ExceptionInfo in _excinfo:
        # skip entry is ignored by _current_failure_count(), cleanup error is still reported,
        # while genuine failure entries in _excinfo continue to count as failures.
        with patch("tests.test_postgres_live._LIVE_PG_READY", True), patch(
            "tests.test_postgres_live.DatabaseAdapter",
            side_effect=RuntimeError("cleanup failed after pytest skip"),
        ), warnings.catch_warnings(record=True) as caught_pt_skip:
            warnings.simplefilter("always")
            pt_skip_res = _PytestLikeResult()
            _SampleCase("test_body_skips").run(pt_skip_res)
        pt_exc = getattr(pt_skip_res, "_excinfo", ())
        self.assertEqual(len(pt_exc), 2)
        self.assertTrue(TestLivePostgresIntegration._is_pytest_skip_excinfo(pt_exc[0]))
        self.assertFalse(TestLivePostgresIntegration._is_pytest_skip_excinfo(pt_exc[1]))
        self.assertIn("cleanup failed after pytest skip", str(caught_pt_skip[0].message))

        # Verify _current_failure_count counts genuine pytest ExceptionInfo failures, ignores Skipped
        try:
            from _pytest._code import ExceptionInfo as _PytestExceptionInfo
            from _pytest.outcomes import Skipped as _PytestSkipped

            try:
                raise _PytestSkipped("skip msg")
            except BaseException:
                skip_ei = _PytestExceptionInfo.from_current()
            try:
                raise AssertionError("real fail")
            except AssertionError:
                fail_ei = _PytestExceptionInfo.from_current()
            probe_case = _SampleCase("test_body_passes")
            probe_case._outcome = type(
                "_FakeOutcome",
                (),
                {
                    "result": type("_FakeRes", (), {"_excinfo": [skip_ei]})(),
                    "errors": (),
                },
            )()
            self.assertEqual(probe_case._current_failure_count(), 0)
            probe_case._outcome.result._excinfo.append(fail_ei)
            self.assertEqual(probe_case._current_failure_count(), 1)
        except ImportError:
            pass

    def test_partial_construction_preserves_external_storage_and_closes_internal_storage(self) -> None:
        from ecotrace.exceptions import StorageError

        def _make_conn_tracker(store_list: list[Any]) -> Any:
            class _MinConn:
                closed = False
                broken = False
                close_calls = 0

                def cursor(self) -> Any:
                    class _C:
                        def execute(self, _sql: str, _params: Any = ()) -> None:
                            return None

                        def fetchone(self) -> Any:
                            return None

                        def fetchall(self) -> list[Any]:
                            return []

                    return _C()

                def commit(self) -> None:
                    return None

                def rollback(self) -> None:
                    return None

                def close(self) -> None:
                    self.close_calls += 1
                    self.closed = True

            def _connect(_dsn: str) -> _MinConn:
                c = _MinConn()
                store_list.append(c)
                return c

            return _connect

        class _TrackingStorage:
            def __init__(self) -> None:
                self.closed = False
                self.close_calls = 0

            def close(self) -> None:
                self.close_calls += 1
                self.closed = True

        cfg = DeploymentConfig(
            mode="saas",
            storage_backend="postgres",
            database_url="postgresql://user:secret@localhost:5432/db",
            admin_token="tok",
        )

        # 1. Externally supplied storage must stay open if create_app fails after service construction
        ext_storage = _TrackingStorage()
        ext_conns: list[Any] = []
        with patch("ecotrace.storage.database.DatabaseAdapter.run_migrations", return_value=None), patch(
            "ecotrace.dashboard.app.PlatformStore",
            side_effect=StorageError("simulated PlatformStore init failure"),
        ):
            with self.assertRaises(StorageError):
                create_app(
                    deployment_config=cfg,
                    storage=ext_storage,  # type: ignore[arg-type]
                    pg_connect_fn=_make_conn_tracker(ext_conns),
                )
        self.assertFalse(ext_storage.closed)
        self.assertEqual(ext_storage.close_calls, 0)
        self.assertGreaterEqual(len(ext_conns), 1)
        self.assertTrue(all(c.closed and c.close_calls == 1 for c in ext_conns))

        # 2. Internally created storage MUST be closed once on the exact same failure path
        internal_storage = _TrackingStorage()
        int_conns: list[Any] = []
        with patch("ecotrace.storage.database.DatabaseAdapter.run_migrations", return_value=None), patch(
            "ecotrace.dashboard.app.PostgresStorage",
            return_value=internal_storage,
        ), patch(
            "ecotrace.dashboard.app.PlatformStore",
            side_effect=StorageError("simulated PlatformStore init failure"),
        ):
            with self.assertRaises(StorageError):
                create_app(
                    deployment_config=cfg,
                    pg_connect_fn=_make_conn_tracker(int_conns),
                )
        self.assertTrue(internal_storage.closed)
        self.assertEqual(internal_storage.close_calls, 1)
        self.assertGreaterEqual(len(int_conns), 1)
        self.assertTrue(all(c.closed and c.close_calls == 1 for c in int_conns))

    def test_partial_construction_closes_pg_pool_and_app_shared_db_and_sanitizes_at_password(self) -> None:
        from ecotrace.exceptions import StorageError

        # 1. DatabaseAdapter closes warmed PG pool if run_migrations fails
        warmed: list[Any] = []

        class _WarmConn:
            closed = False
            broken = False
            close_calls = 0

            def cursor(self) -> Any:
                raise RuntimeError("simulated migration failure")

            def commit(self) -> None:
                return None

            def rollback(self) -> None:
                return None

            def close(self) -> None:
                self.close_calls += 1
                self.closed = True

        def _warm_connect(_dsn: str) -> _WarmConn:
            c = _WarmConn()
            warmed.append(c)
            return c

        with self.assertRaises(RuntimeError):
            DatabaseAdapter(
                backend="postgres",
                dsn="postgresql://user:secret@localhost:5432/db",
                connect_fn=_warm_connect,
                run_migrations=True,
            )
        self.assertEqual(len(warmed), 1)
        self.assertTrue(warmed[0].closed)
        self.assertEqual(warmed[0].close_calls, 1)

        # 2. create_app closes owned shared_db if downstream construction fails mid-setup
        app_conns: list[Any] = []

        class _MinimalPgConn:
            closed = False
            broken = False
            close_calls = 0

            def cursor(self) -> Any:
                class _C:
                    def execute(self, _sql: str, _params: Any = ()) -> None:
                        return None

                    def fetchone(self) -> Any:
                        return None

                    def fetchall(self) -> list[Any]:
                        return []

                return _C()

            def commit(self) -> None:
                return None

            def rollback(self) -> None:
                return None

            def close(self) -> None:
                self.close_calls += 1
                self.closed = True

        def _app_connect(_dsn: str) -> _MinimalPgConn:
            c = _MinimalPgConn()
            app_conns.append(c)
            return c

        cfg = DeploymentConfig(
            mode="saas",
            storage_backend="postgres",
            database_url="postgresql://user:secret@localhost:5432/db",
            admin_token="tok",
        )
        with patch("ecotrace.storage.database.DatabaseAdapter.run_migrations", return_value=None), patch(
            "ecotrace.dashboard.app.PostgresStorage",
            side_effect=StorageError("simulated partial app failure"),
        ):
            with self.assertRaises(StorageError):
                create_app(deployment_config=cfg, pg_connect_fn=_app_connect)

        self.assertGreaterEqual(len(app_conns), 1)
        self.assertTrue(all(c.closed and c.close_calls >= 1 for c in app_conns))

        # 3. URL credential sanitization handles unnormalized '@' in password without over-redacting
        sanitized = sanitize_error_message(
            "connect failed to postgresql://user:p@ss@host.example.com:5432/db for user@example.com"
        )
        self.assertNotIn("p@ss", sanitized)
        self.assertIn("postgresql://[REDACTED]@host.example.com:5432/db", sanitized)
        self.assertIn("user@example.com", sanitized)
