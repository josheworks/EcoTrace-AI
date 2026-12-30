"""Gated Live PostgreSQL Integration Tests (Requires ECOTRACE_DATABASE_URL + psycopg/psycopg2).

These tests NEVER use SQLite or fake DBAPI doubles for database storage. They remain
SKIPPED unless a real PostgreSQL DSN is supplied via ECOTRACE_DATABASE_URL and a
PostgreSQL driver (`psycopg` or `psycopg2`) is installed.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import sys
import unittest
import uuid
import warnings
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from typing import Any
from unittest.mock import patch

import httpx
from fastapi.testclient import TestClient

from ecotrace import ProviderAttempt, Span, TelemetryStatus, Trace
from ecotrace.dashboard.app import create_app
from ecotrace.exceptions import StorageError, TenantConflictError, ValidationError
from ecotrace.platform.deployment import DeploymentConfig
from ecotrace.platform.security import DatabaseRateLimiter
from ecotrace.platform.store import PlatformStore, hash_password, normalize_project_slug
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
        self._created_schemas: list[str] = []
        self._created_apps: list[Any] = []
        self._touched_admin_token = False
        self._pre_admin_buckets: dict[int, tuple[int, str]] = {}
        self._test_body_failed = False
        self._baseline_failure_count = self._current_failure_count()
        if _LIVE_PG_READY:
            self._snapshot_admin_token_buckets()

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

    def _snapshot_admin_token_buckets(self) -> None:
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
                "SELECT table_name FROM information_schema.tables "
                "WHERE table_schema = current_schema() AND table_name = 'rate_limit_buckets'"
            )
            if not rows:
                return
            admin_rows = db.fetchall(
                "SELECT window_start, request_count, updated_at "
                "FROM rate_limit_buckets WHERE bucket_key = ?",
                ("admin:token",),
            )
            self._pre_admin_buckets = {
                int(r["window_start"]): (int(r["request_count"]), str(r["updated_at"]))
                for r in admin_rows
            }
        except Exception:
            self._pre_admin_buckets = {}
        finally:
            if db is not None:
                try:
                    db.close()
                except Exception:
                    pass

    def _track_bucket_key(self, bucket_key: str) -> None:
        if bucket_key and bucket_key not in self._created_bucket_keys:
            self._created_bucket_keys.append(bucket_key)

    def _track_key_bucket(self, key_id: str) -> None:
        if key_id:
            self._track_bucket_key(f"key:{key_id}")

    def _track_dashboard_session_bucket(self, session_id: str) -> None:
        if session_id:
            self._track_bucket_key(f"sess:{session_id}")

    def _track_user_session_bucket(self, session_id: str) -> None:
        if session_id:
            self._track_bucket_key(f"usess:{session_id}")

    def _track_admin_token_bucket(self) -> None:
        self._touched_admin_token = True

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
                for schema_name in list(getattr(self, "_created_schemas", ())):
                    try:
                        db.execute(f'DROP SCHEMA IF EXISTS "{schema_name}" CASCADE')
                    except Exception as exc:
                        cleanup_errors.append(
                            f"DROP SCHEMA {schema_name}: {sanitize_error_message(str(exc))}"
                        )

                rows = db.fetchall(
                    "SELECT table_name FROM information_schema.tables WHERE table_schema = current_schema()"
                )
                existing = {r["table_name"] for r in rows}

                def _collect_bucket_ids(sql: str, params: list[str], prefix: str) -> None:
                    if not params:
                        return
                    try:
                        for row in db.fetchall(sql, tuple(params)):
                            val = row[0]
                            if val:
                                self._track_bucket_key(f"{prefix}:{val}")
                    except Exception as exc:
                        cleanup_errors.append(
                            f"SELECT {prefix} buckets: {sanitize_error_message(str(exc))}"
                        )

                if "api_keys" in existing:
                    if self._created_proj_ids:
                        ph = ", ".join(["?"] * len(self._created_proj_ids))
                        _collect_bucket_ids(
                            f"SELECT key_id FROM api_keys WHERE project_id IN ({ph})",
                            self._created_proj_ids,
                            "key",
                        )
                    if self._created_org_ids:
                        ph = ", ".join(["?"] * len(self._created_org_ids))
                        _collect_bucket_ids(
                            f"SELECT key_id FROM api_keys WHERE tenant_id IN ({ph})",
                            self._created_org_ids,
                            "key",
                        )

                if "dashboard_sessions" in existing:
                    if self._created_proj_ids:
                        ph = ", ".join(["?"] * len(self._created_proj_ids))
                        _collect_bucket_ids(
                            f"SELECT session_id FROM dashboard_sessions WHERE project_id IN ({ph})",
                            self._created_proj_ids,
                            "sess",
                        )
                    if self._created_org_ids:
                        ph = ", ".join(["?"] * len(self._created_org_ids))
                        _collect_bucket_ids(
                            f"SELECT session_id FROM dashboard_sessions WHERE tenant_id IN ({ph})",
                            self._created_org_ids,
                            "sess",
                        )

                if "user_sessions" in existing and self._created_org_ids:
                    ph = ", ".join(["?"] * len(self._created_org_ids))
                    _collect_bucket_ids(
                        f"SELECT session_id FROM user_sessions WHERE active_org_id IN ({ph})",
                        self._created_org_ids,
                        "usess",
                    )
                    _collect_bucket_ids(
                        f"SELECT s.session_id FROM user_sessions s "
                        f"JOIN users u ON u.user_id = s.user_id WHERE u.org_id IN ({ph})",
                        self._created_org_ids,
                        "usess",
                    )

                def _del_if(tbl: str, col: str, vals: list[str]) -> None:
                    if tbl in existing and vals:
                        placeholders = ", ".join(["?"] * len(vals))
                        try:
                            db.execute(f"DELETE FROM {tbl} WHERE {col} IN ({placeholders})", tuple(vals))
                        except Exception as exc:
                            cleanup_errors.append(f"DELETE {tbl}: {sanitize_error_message(str(exc))}")

                for tbl in (
                    "project_sdk_verifications",
                    "dashboard_sessions",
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

                for tbl, col in (
                    ("project_sdk_verifications", "tenant_id"),
                    ("dashboard_sessions", "tenant_id"),
                    ("user_sessions", "active_org_id"),
                    ("organization_memberships", "organization_id"),
                    ("users", "org_id"),
                    ("audit_logs", "tenant_id"),
                    ("api_keys", "tenant_id"),
                    ("projects", "tenant_id"),
                ):
                    _del_if(tbl, col, self._created_org_ids)

                _del_if("organizations", "org_id", self._created_org_ids)
                for tbl in ("provider_attempts", "spans", "request_events", "traces"):
                    _del_if(tbl, "trace_id", self._created_trace_ids)
                if "traces" in existing:
                    try:
                        db.execute("DELETE FROM traces WHERE project LIKE ?", (f"pg_live_{self.run_tag}%",))
                    except Exception as exc:
                        cleanup_errors.append(f"DELETE traces by tag: {sanitize_error_message(str(exc))}")
                _del_if("rate_limit_buckets", "bucket_key", self._created_bucket_keys)

                if "rate_limit_buckets" in existing and getattr(self, "_touched_admin_token", False):
                    try:
                        pre_map = getattr(self, "_pre_admin_buckets", {}) or {}
                        cur_rows = db.fetchall(
                            "SELECT window_start, request_count, updated_at "
                            "FROM rate_limit_buckets WHERE bucket_key = ?",
                            ("admin:token",),
                        )
                        for r in cur_rows:
                            win = int(r["window_start"])
                            if win not in pre_map:
                                db.execute(
                                    "DELETE FROM rate_limit_buckets WHERE bucket_key = ? AND window_start = ?",
                                    ("admin:token", win),
                                )
                            else:
                                prev_cnt, prev_upd = pre_map[win]
                                if int(r["request_count"]) != prev_cnt or str(r["updated_at"]) != prev_upd:
                                    db.execute(
                                        "UPDATE rate_limit_buckets SET request_count = ?, updated_at = ? "
                                        "WHERE bucket_key = ? AND window_start = ?",
                                        (prev_cnt, prev_upd, "admin:token", win),
                                    )
                    except Exception as exc:
                        cleanup_errors.append(
                            f"cleanup admin:token buckets: {sanitize_error_message(str(exc))}"
                        )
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
        mode: str = "saas",
        allow_open_registration: bool = True,
        admin_token: str | None = "live-pg-admin",
        rate_limit_requests: int = 300,
        rate_limit_window_seconds: int = 60,
        auth_rate_limit_requests: int = 100,
        trusted_proxies: list[str] | None = None,
        upstream_allowlist: list[str] | None = None,
        ingestion_timeout_seconds: float = 10.0,
    ) -> Any:
        cfg = DeploymentConfig(
            mode=mode,
            storage_backend="postgres",
            database_url=self.dsn,
            admin_token=admin_token,
            allow_open_registration=allow_open_registration,
            require_dashboard_auth=True,
            workers=2,
            rate_limit_requests=rate_limit_requests,
            rate_limit_window_seconds=rate_limit_window_seconds,
            rate_limit_backend="database",
            auth_rate_limit_requests=auth_rate_limit_requests,
            trusted_proxies=trusted_proxies or [],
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
            self._track_admin_token_bucket()
            self._track_key_bucket(org_a["key_record"]["key_id"])
            self._track_key_bucket(org_b["key_record"]["key_id"])
            self._track_key_bucket(org_tok["key_record"]["key_id"])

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
            self._track_admin_token_bucket()
            self._track_key_bucket(org_p["key_record"]["key_id"])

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
            self._track_admin_token_bucket()
            self._track_key_bucket(org["key_record"]["key_id"])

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
            self._track_admin_token_bucket()
            self._track_key_bucket(org_a["key_record"]["key_id"])
            self._track_key_bucket(org_b["key_record"]["key_id"])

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
            self._track_admin_token_bucket()
            self._track_key_bucket(org["key_record"]["key_id"])

            # Verify bounded statement_timeout is active on live PG connections
            row = app.state.db.fetchone("SHOW statement_timeout")
            self.assertIsNotNone(row)

            # Session + CSRF key creation & listing
            sess_res = c.post("/api/v1/auth/session", headers={"X-API-Key": admin_key})
            self.assertEqual(sess_res.status_code, 200)
            self._track_dashboard_session_bucket(sess_res.json()["session_id"])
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

    def _new_isolated_client(
        self,
        app: Any,
        *,
        slot: int = 1,
        raise_server_exceptions: bool = True,
    ) -> tuple[TestClient, str]:
        """Build a TestClient with a unique test-owned X-Forwarded-For IPv6 address and track its buckets."""
        ip = str(
            ipaddress.ip_address(
                f"2001:db8:{self.run_tag[:4]}:{self.run_tag[4:8]}::{slot:x}"
            )
        )
        self._track_bucket_key(f"ip:{ip}")
        self._track_bucket_key(f"auth_ip:{ip}")
        client = TestClient(
            app,
            client=("127.0.0.1", 50000 + slot),
            headers={"X-Forwarded-For": ip},
            raise_server_exceptions=raise_server_exceptions,
        )
        return client, ip

    def _create_isolated_schema(self, prefix: str) -> tuple[str, Any]:
        """Create a disposable PostgreSQL schema inside the connected database and return (name, connect_fn)."""
        import psycopg

        schema_name = f"adomo_mig_{prefix}_{self.run_tag}"
        with psycopg.connect(self.dsn) as conn:
            with conn.cursor() as cur:
                cur.execute(f'CREATE SCHEMA "{schema_name}"')
            conn.commit()
        self._created_schemas.append(schema_name)

        def _connect_schema(dsn_arg: str) -> Any:
            conn = psycopg.connect(dsn_arg, options=f"-c search_path={schema_name}")
            with conn.cursor() as cur:
                cur.execute("SET statement_timeout = 120000")
            conn.commit()
            return conn

        return schema_name, _connect_schema

    def test_live_pg_c2_member_key_escalation_and_cross_project_isolation(self) -> None:
        app = self._new_app(trusted_proxies=["127.0.0.1/32"])
        client, _ = self._new_isolated_client(app, slot=1)
        try:
            owner_res = client.post(
                "/api/v1/auth/signup",
                json={
                    "email": f"c2-owner-{self.run_tag}@example.com",
                    "password": "StrongPass123",
                    "name": "C2 Owner",
                    "organization_name": f"C2 PG Org {self.run_tag}",
                },
            )
            self.assertEqual(owner_res.status_code, 200, owner_res.text)
            owner_data = owner_res.json()
            owner_csrf = owner_data["csrf_token"]
            org_id = owner_data["active_organization"]["org_id"]
            self._created_org_ids.append(org_id)
            self._track_user_session_bucket(owner_data["session_id"])

            p1 = client.post(
                "/api/v1/projects",
                headers={"X-CSRF-Token": owner_csrf},
                json={"name": f"C2 Project One {self.run_tag}"},
            ).json()["project"]["project_id"]
            p2 = client.post(
                "/api/v1/projects",
                headers={"X-CSRF-Token": owner_csrf},
                json={"name": f"C2 Project Two {self.run_tag}"},
            ).json()["project"]["project_id"]
            self._created_proj_ids.extend([p1, p2])

            adm_key_res = client.post(
                f"/api/v1/projects/{p1}/keys",
                headers={"X-CSRF-Token": owner_csrf},
                json={"name": "owner-admin-key", "scopes": ["admin", "ingest", "dashboard"]},
            )
            self.assertEqual(adm_key_res.status_code, 200, adm_key_res.text)
            adm_key_id = adm_key_res.json()["key_record"]["key_id"]
            self._track_key_bucket(adm_key_id)

            store = app.state.platform_store
            with store.transaction() as conn:
                store.create_user(
                    org_id=org_id,
                    email=f"c2-member-{self.run_tag}@example.com",
                    password_hash=hash_password("MemberPass123"),
                    role="member",
                    conn=conn,
                )
                store.create_user(
                    org_id=org_id,
                    email=f"c2-admin-{self.run_tag}@example.com",
                    password_hash=hash_password("AdminPass123"),
                    role="admin",
                    conn=conn,
                )

            # Rival organization + project for cross-tenant boundary check
            client.cookies.clear()
            rival_res = client.post(
                "/api/v1/auth/signup",
                json={
                    "email": f"c2-rival-{self.run_tag}@example.com",
                    "password": "StrongPass123",
                    "name": "Rival Owner",
                    "organization_name": f"Rival PG Org {self.run_tag}",
                },
            )
            self.assertEqual(rival_res.status_code, 200, rival_res.text)
            rival_data = rival_res.json()
            self._created_org_ids.append(rival_data["active_organization"]["org_id"])
            self._track_user_session_bucket(rival_data["session_id"])
            rival_proj = client.post(
                "/api/v1/projects",
                headers={"X-CSRF-Token": rival_data["csrf_token"]},
                json={"name": f"Rival Project {self.run_tag}"},
            ).json()["project"]["project_id"]
            self._created_proj_ids.append(rival_proj)

            # Log in as organization member
            client.cookies.clear()
            m_login = client.post(
                "/api/v1/auth/login",
                json={
                    "email": f"c2-member-{self.run_tag}@example.com",
                    "password": "MemberPass123",
                },
            )
            self.assertEqual(m_login.status_code, 200, m_login.text)
            self._track_user_session_bucket(m_login.json()["session_id"])
            m_csrf = m_login.json()["csrf_token"]

            # 1. Member cannot mint admin-scoped keys via either route
            for url in (f"/api/v1/projects/{p1}/keys", f"/api/v1/projects/keys?project_id={p1}"):
                for bad_scopes in (["admin"], ["ingest", "admin"]):
                    r_esc = client.post(
                        url,
                        headers={"X-CSRF-Token": m_csrf},
                        json={"name": "escalate", "scopes": bad_scopes},
                    )
                    self.assertEqual(r_esc.status_code, 403, r_esc.text)

            # Verify no extra keys persisted in PostgreSQL
            self.assertEqual(len(store.list_api_keys(p1, tenant_id=org_id)), 1)

            # 2. Member cannot rotate or revoke owner's admin-scoped key
            self.assertEqual(
                client.post(
                    f"/api/v1/projects/{p1}/keys/{adm_key_id}/rotate",
                    headers={"X-CSRF-Token": m_csrf},
                    json={"revoke_old": True},
                ).status_code,
                403,
            )
            self.assertEqual(
                client.delete(
                    f"/api/v1/projects/{p1}/keys/{adm_key_id}",
                    headers={"X-CSRF-Token": m_csrf},
                ).status_code,
                403,
            )
            adm_rec_db = store.get_api_key(adm_key_id, project_id=p1, tenant_id=org_id)
            self.assertIsNotNone(adm_rec_db)
            assert adm_rec_db is not None
            self.assertFalse(adm_rec_db.revoked)

            # 3. Policy 3: Member CANNOT mint dashboard-scoped keys, but CAN create ingest-only SDK key on p1,
            #    and it cannot mutate p2 or org resources
            m_dash_res = client.post(
                f"/api/v1/projects/{p1}/keys",
                headers={"X-CSRF-Token": m_csrf},
                json={"name": "member-dash-denied", "scopes": ["ingest", "dashboard"]},
            )
            self.assertEqual(m_dash_res.status_code, 403, m_dash_res.text)
            m_sdk_res = client.post(
                f"/api/v1/projects/{p1}/keys",
                headers={"X-CSRF-Token": m_csrf},
                json={"name": "member-sdk", "scopes": ["ingest"]},
            )
            self.assertEqual(m_sdk_res.status_code, 200, m_sdk_res.text)
            m_sdk_key = m_sdk_res.json()["api_key"]
            self._track_key_bucket(m_sdk_res.json()["key_record"]["key_id"])

            self.assertEqual(
                client.patch(
                    f"/api/v1/projects/{p2}",
                    headers={"X-API-Key": m_sdk_key},
                    json={"name": "Cross Project Hijack"},
                ).status_code,
                403,
            )
            self.assertEqual(
                client.delete(
                    f"/api/v1/projects/{p2}",
                    headers={"X-API-Key": m_sdk_key},
                ).status_code,
                403,
            )
            self.assertEqual(
                client.post(
                    "/api/v1/organizations/projects",
                    headers={"X-API-Key": m_sdk_key},
                    json={"name": "Unauthorized Org Proj"},
                ).status_code,
                403,
            )
            self.assertEqual(
                client.post(
                    "/api/v1/organizations/users",
                    headers={"X-API-Key": m_sdk_key},
                    json={"email": f"rogue-{self.run_tag}@example.com", "role": "owner"},
                ).status_code,
                403,
            )

            # 4. Member session cannot delete p1 or touch cross-org projects
            self.assertEqual(
                client.delete(
                    f"/api/v1/projects/{p1}",
                    headers={"X-CSRF-Token": m_csrf},
                ).status_code,
                403,
            )
            self.assertEqual(
                client.patch(
                    f"/api/v1/projects/{rival_proj}",
                    headers={"X-CSRF-Token": m_csrf},
                    json={"name": "Cross Org Hijack"},
                ).status_code,
                403,
            )

            # 5. Authorized org admin CAN create, rotate (cascading dashboard session revocation), and revoke admin keys
            client.cookies.clear()
            a_login = client.post(
                "/api/v1/auth/login",
                json={
                    "email": f"c2-admin-{self.run_tag}@example.com",
                    "password": "AdminPass123",
                },
            )
            self.assertEqual(a_login.status_code, 200, a_login.text)
            self._track_user_session_bucket(a_login.json()["session_id"])
            a_csrf = a_login.json()["csrf_token"]

            a_create = client.post(
                f"/api/v1/projects/{p1}/keys",
                headers={"X-CSRF-Token": a_csrf},
                json={"name": "admin-created", "scopes": ["admin", "ingest", "dashboard"]},
            )
            self.assertEqual(a_create.status_code, 200, a_create.text)
            a_kid = a_create.json()["key_record"]["key_id"]
            a_raw = a_create.json()["api_key"]
            self._track_key_bucket(a_kid)

            # Bind a dashboard session to a_raw so we can verify rotation revokes it in PG
            dash_cli, _ = self._new_isolated_client(app, slot=2)
            d_sess = dash_cli.post("/api/v1/auth/session", headers={"X-API-Key": a_raw})
            self.assertEqual(d_sess.status_code, 200, d_sess.text)
            d_sid = d_sess.json()["session_id"]
            self._track_dashboard_session_bucket(d_sid)

            a_rot = client.post(
                f"/api/v1/projects/{p1}/keys/{a_kid}/rotate",
                headers={"X-CSRF-Token": a_csrf},
                json={"revoke_old": True},
            )
            self.assertEqual(a_rot.status_code, 200, a_rot.text)
            a_new_kid = a_rot.json()["key_record"]["key_id"]
            self._track_key_bucket(a_new_kid)
            self.assertEqual(a_rot.json()["key_record"]["rotated_from_key_id"], a_kid)

            old_row = store.get_api_key(a_kid, project_id=p1, tenant_id=org_id)
            self.assertIsNotNone(old_row)
            assert old_row is not None
            self.assertTrue(old_row.revoked)
            ds_row = app.state.db.fetchone(
                "SELECT revoked FROM dashboard_sessions WHERE session_id = ?", (d_sid,)
            )
            self.assertEqual(int(ds_row["revoked"]), 1)

            a_rev = client.delete(
                f"/api/v1/projects/{p1}/keys/{a_new_kid}",
                headers={"X-CSRF-Token": a_csrf},
            )
            self.assertEqual(a_rev.status_code, 200, a_rev.text)
            new_row = store.get_api_key(a_new_kid, project_id=p1, tenant_id=org_id)
            self.assertIsNotNone(new_row)
            assert new_row is not None
            self.assertTrue(new_row.revoked)

            audit_actions = [a.action for a in store.list_audit_logs(org_id, project_id=p1)]
            self.assertIn("api_key.created", audit_actions)
            self.assertIn("api_key.rotated", audit_actions)
            self.assertIn("api_key.revoked", audit_actions)
        finally:
            self._close_app(app)

    def test_live_pg_h2_credential_manipulation_rate_limit_and_shared_db_buckets(self) -> None:
        app_admin = self._new_app(rate_limit_requests=300, trusted_proxies=["127.0.0.1/32"])
        app1 = self._new_app(
            rate_limit_requests=3,
            rate_limit_window_seconds=60,
            trusted_proxies=["127.0.0.1/32"],
            upstream_allowlist=["mock.upstream.local"],
        )
        app2 = self._new_app(
            rate_limit_requests=3,
            rate_limit_window_seconds=60,
            trusted_proxies=["127.0.0.1/32"],
        )
        c_admin, _ = self._new_isolated_client(app_admin, slot=10)
        c1, ip1 = self._new_isolated_client(app1, slot=11)
        c2, _ = self._new_isolated_client(app2, slot=11)  # Same IP across 2 instances
        c1_parity, ip2 = self._new_isolated_client(app1, slot=12)
        try:
            with patch("ecotrace.platform.security.time.time", return_value=1_800_000_030.0):
                self._track_admin_token_bucket()
                org = c_admin.post(
                    "/api/v1/organizations",
                    headers={"X-Admin-Token": "live-pg-admin"},
                    json={"name": f"H2 PG Org {self.run_tag}"},
                ).json()
                self._created_org_ids.append(org["organization"]["org_id"])
                self._created_proj_ids.append(org["project"]["project_id"])
                valid_key = org["api_key"]
                key_id = org["key_record"]["key_id"]
                self._track_key_bucket(key_id)

                # Verify admin:token bucket was persisted in PostgreSQL
                adm_bucket = app_admin.state.db.fetchone(
                    "SELECT request_count FROM rate_limit_buckets WHERE bucket_key = ? AND window_start = ?",
                    ("admin:token", 1_800_000_000),
                )
                self.assertIsNotNone(adm_bucket)
                self.assertGreaterEqual(int(adm_bucket["request_count"]), 1)

                # 1. Rotating forged credentials/cookies across app1 & app2 hits the same ip:<ip1> bucket
                fake_attempts = [
                    {"headers": {"X-API-Key": f"et_live_fake_{self.run_tag}_1"}},
                    {"headers": {"X-EcoTrace-Key": f"et_live_fake_{self.run_tag}_2"}},
                    {"headers": {"Authorization": f"Bearer et_live_fake_{self.run_tag}_3"}},
                    {"headers": {"X-Adomo-Key": f"et_live_fake_{self.run_tag}_4"}},
                    {"headers": {"X-Admin-Token": "wrong-admin-token-5"}},
                ]
                statuses = []
                for idx, req_kw in enumerate(fake_attempts):
                    cli = c1 if idx % 2 == 0 else c2
                    if idx == 4:
                        cli.cookies.set("adomo_session", f"adomo_sess_forged_{self.run_tag}")
                    r = cli.get("/api/v1/projects/me", **req_kw)
                    statuses.append(r.status_code)

                self.assertEqual(statuses[:3], [401, 401, 401])
                self.assertEqual(statuses[3], 429)
                self.assertEqual(statuses[4], 429)

                ip_row = app1.state.db.fetchone(
                    "SELECT request_count FROM rate_limit_buckets WHERE bucket_key = ? AND window_start = ?",
                    (f"ip:{ip1}", 1_800_000_000),
                )
                self.assertIsNotNone(ip_row)
                self.assertEqual(int(ip_row["request_count"]), 4)
                fake_key_rows = app1.state.db.fetchall(
                    "SELECT bucket_key FROM rate_limit_buckets WHERE bucket_key LIKE ?",
                    (f"key:%fake_{self.run_tag}%",),
                )
                self.assertEqual(fake_key_rows, [])

                # 2. Valid key gets its own key:{key_id} bucket across instances (not blocked by ip1 exhaustion)
                c1.cookies.clear()
                c2.cookies.clear()
                self.assertEqual(
                    c1.get("/api/v1/projects/me", headers={"X-API-Key": valid_key}).status_code,
                    200,
                )
                self.assertEqual(
                    c2.get("/api/v1/projects/me", headers={"X-EcoTrace-Key": f"  {valid_key}  "}).status_code,
                    200,
                )
                # Whitespace-only X-API-Key falls through to X-Adomo-Key on the same key:{key_id} bucket
                self.assertEqual(
                    c1.get(
                        "/api/v1/projects/me",
                        headers={"X-API-Key": "   \t  ", "X-Adomo-Key": valid_key},
                    ).status_code,
                    200,
                )
                # 4th valid request across instances hits 429 on shared key:{key_id} bucket
                self.assertEqual(
                    c2.get(
                        "/api/v1/projects/me",
                        headers={"Authorization": f"Bearer {valid_key}"},
                    ).status_code,
                    429,
                )
                key_row = app1.state.db.fetchone(
                    "SELECT request_count FROM rate_limit_buckets WHERE bucket_key = ? AND window_start = ?",
                    (f"key:{key_id}", 1_800_000_000),
                )
                self.assertIsNotNone(key_row)
                self.assertEqual(int(key_row["request_count"]), 4)

                # 3. Invalid primary X-API-Key + valid secondary X-EcoTrace-Key fails closed (401)
                # on both platform API and proxy without touching key:{key_id}
                res_bad_pri = c1_parity.get(
                    "/api/v1/projects/me",
                    headers={"X-API-Key": "et_live_invalid_primary", "X-EcoTrace-Key": valid_key},
                )
                self.assertEqual(res_bad_pri.status_code, 401)
                res_proxy_bad = c1_parity.post(
                    "/v1/chat/completions",
                    headers={
                        "X-API-Key": "et_live_invalid_primary",
                        "X-EcoTrace-Key": valid_key,
                        "X-Upstream-Authorization": "Bearer sk-upstream",
                    },
                    json={"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "hi"}]},
                )
                self.assertEqual(res_proxy_bad.status_code, 401)
                ip2_row = app1.state.db.fetchone(
                    "SELECT request_count FROM rate_limit_buckets WHERE bucket_key = ? AND window_start = ?",
                    (f"ip:{ip2}", 1_800_000_000),
                )
                self.assertIsNotNone(ip2_row)
                self.assertEqual(int(ip2_row["request_count"]), 2)

            # 4. Deterministic PostgreSQL DatabaseRateLimiter window rollover
            det_bucket = f"key:det_{self.run_tag}"
            self._track_bucket_key(det_bucket)
            base_win = 1_700_000_040
            clock = {"now": float(base_win + 59)}
            limiter = DatabaseRateLimiter(app1.state.db, limit=3, window_seconds=60)
            with patch("ecotrace.platform.security.time.time", side_effect=lambda: clock["now"]):
                self.assertEqual(limiter.check(det_bucket), (True, 2, 1))
                self.assertEqual(limiter.check(det_bucket), (True, 1, 1))
                self.assertEqual(limiter.check(det_bucket), (True, 0, 1))
                clock["now"] = float(base_win + 59.9)
                self.assertEqual(limiter.check(det_bucket), (False, 0, 1))

                clock["now"] = float(base_win + 60)
                self.assertEqual(limiter.check(det_bucket), (True, 2, 60))
                self.assertEqual(limiter.check(det_bucket), (True, 1, 60))
                self.assertEqual(limiter.check(det_bucket), (True, 0, 60))
                self.assertEqual(limiter.check(det_bucket), (False, 0, 60))
        finally:
            self._close_app(app_admin)
            self._close_app(app1)
            self._close_app(app2)

    def test_live_pg_h5_dual_session_cookies_csrf_logout_and_atomicity(self) -> None:
        app = self._new_app(trusted_proxies=["127.0.0.1/32"])
        client, _ = self._new_isolated_client(app, slot=20)
        try:
            store = app.state.platform_store
            self._track_admin_token_bucket()
            org_res = client.post(
                "/api/v1/organizations",
                headers={"X-Admin-Token": "live-pg-admin"},
                json={"name": f"H5 Dash Org {self.run_tag}"},
            )
            self.assertEqual(org_res.status_code, 200, org_res.text)
            org = org_res.json()
            self._created_org_ids.append(org["organization"]["org_id"])
            self._created_proj_ids.append(org["project"]["project_id"])
            legacy_api_key = org["api_key"]
            legacy_key_id = org["key_record"]["key_id"]
            self._track_key_bucket(legacy_key_id)

            # 1. Create dashboard session (adomo_session)
            dash_res = client.post("/api/v1/auth/session", headers={"X-API-Key": legacy_api_key})
            self.assertEqual(dash_res.status_code, 200, dash_res.text)
            dash_sid = dash_res.json()["session_id"]
            dash_csrf = dash_res.json()["csrf_token"]
            dash_cookie = client.cookies.get("adomo_session", "")
            self._track_dashboard_session_bucket(dash_sid)
            self.assertEqual(client.get("/api/v1/auth/session").json()["session_type"], "api_key")

            # 2. Sign up user in same browser (adomo_user_session + adomo_session coexist)
            user_signup = client.post(
                "/api/v1/auth/signup",
                json={
                    "email": f"h5-dual-{self.run_tag}@example.com",
                    "password": "StrongPass123",
                    "name": "Dual User",
                    "organization_name": f"H5 User Org {self.run_tag}",
                },
            )
            self.assertEqual(user_signup.status_code, 200, user_signup.text)
            u_data = user_signup.json()
            u_org_id = u_data["active_organization"]["org_id"]
            u_uid = u_data["user"]["user_id"]
            u_sid = u_data["session_id"]
            u_csrf = u_data["csrf_token"]
            u_cookie = client.cookies.get("adomo_user_session", "")
            self._created_org_ids.append(u_org_id)
            self._track_user_session_bucket(u_sid)

            client.cookies.clear()
            client.cookies.set("adomo_session", dash_cookie)
            client.cookies.set("adomo_user_session", u_cookie)

            # /auth/me and /auth/session agree on session_type='user' and user CSRF
            me = client.get("/api/v1/auth/me").json()
            sess = client.get("/api/v1/auth/session").json()
            self.assertEqual(sess["session_type"], "user")
            self.assertEqual(sess["csrf_token"], me["csrf_token"])
            self.assertEqual(sess["csrf_token"], u_csrf)

            # State-changing request rejects dash_csrf (403) and accepts user_csrf (200)
            self.assertEqual(
                client.post(
                    "/api/v1/projects",
                    headers={"X-CSRF-Token": dash_csrf},
                    json={"name": "Wrong CSRF Project"},
                ).status_code,
                403,
            )
            ok_proj = client.post(
                "/api/v1/projects",
                headers={"X-CSRF-Token": u_csrf},
                json={"name": f"Dual Cookie Proj {self.run_tag}"},
            )
            self.assertEqual(ok_proj.status_code, 200, ok_proj.text)
            self._created_proj_ids.append(ok_proj.json()["project"]["project_id"])

            # Wrong CSRF or header bypass on logout/delete leaves BOTH sessions active in PostgreSQL
            for bypass_hdrs in (
                {"X-CSRF-Token": dash_csrf},
                {"Authorization": "Bearer arbitrary"},
                {"X-API-Key": legacy_api_key},
            ):
                self.assertEqual(
                    client.post("/api/v1/auth/logout", headers=bypass_hdrs).status_code,
                    403,
                )
                self.assertEqual(
                    client.delete("/api/v1/auth/session", headers=bypass_hdrs).status_code,
                    403,
                )
                self.assertIsNotNone(store.verify_user_session(u_cookie))
                self.assertIsNotNone(store.verify_dashboard_session(dash_cookie))

            # 3. Atomic transaction rollback: simulated audit log failure rolls back BOTH revocations in PostgreSQL
            with patch.object(store, "record_audit_log", side_effect=RuntimeError("pg logout failure")):
                with self.assertRaises(RuntimeError):
                    client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": u_csrf})
            u_row_rb = app.state.db.fetchone(
                "SELECT revoked FROM user_sessions WHERE session_id = ?", (u_sid,)
            )
            d_row_rb = app.state.db.fetchone(
                "SELECT revoked FROM dashboard_sessions WHERE session_id = ?", (dash_sid,)
            )
            self.assertEqual(int(u_row_rb["revoked"]), 0)
            self.assertEqual(int(d_row_rb["revoked"]), 0)

            # Store-level transaction rollback for revoke_dashboard_session
            with self.assertRaises(RuntimeError):
                with store.transaction() as tx_conn:
                    self.assertTrue(store.revoke_dashboard_session(dash_cookie, conn=tx_conn))
                    raise RuntimeError("pg store rollback")
            self.assertIsNotNone(store.verify_dashboard_session(dash_cookie))

            # 4. Valid POST /auth/logout revokes BOTH sessions in PostgreSQL, logs audit event, clears cookies
            r_out = client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": u_csrf})
            self.assertEqual(r_out.status_code, 200)
            set_cookies = "\n".join(r_out.headers.get_list("set-cookie"))
            self.assertIn("adomo_user_session=", set_cookies)
            self.assertIn("adomo_session=", set_cookies)

            u_row_rev = app.state.db.fetchone(
                "SELECT revoked FROM user_sessions WHERE session_id = ?", (u_sid,)
            )
            d_row_rev = app.state.db.fetchone(
                "SELECT revoked FROM dashboard_sessions WHERE session_id = ?", (dash_sid,)
            )
            self.assertEqual(int(u_row_rev["revoked"]), 1)
            self.assertEqual(int(d_row_rev["revoked"]), 1)
            audit_out = app.state.db.fetchone(
                "SELECT action FROM audit_logs WHERE tenant_id = ? AND actor_key_id = ? AND action = 'user.logged_out'",
                (u_org_id, u_uid),
            )
            self.assertIsNotNone(audit_out)

            # Replaying revoked cookies fails
            client.cookies.clear()
            client.cookies.set("adomo_user_session", u_cookie)
            self.assertEqual(client.get("/api/v1/auth/me").status_code, 401)
            client.cookies.clear()
            client.cookies.set("adomo_session", dash_cookie)
            self.assertEqual(client.get("/api/v1/projects/me").status_code, 401)

            # 5. Dual-session DELETE /api/v1/auth/session revokes both & clears cookies
            client.cookies.clear()
            l2 = client.post(
                "/api/v1/auth/login",
                json={"email": f"h5-dual-{self.run_tag}@example.com", "password": "StrongPass123"},
            )
            self.assertEqual(l2.status_code, 200, l2.text)
            u_sid2 = l2.json()["session_id"]
            u_csrf2 = l2.json()["csrf_token"]
            u_cookie2 = client.cookies.get("adomo_user_session", "")
            self._track_user_session_bucket(u_sid2)

            d2 = client.post("/api/v1/auth/session", headers={"X-API-Key": legacy_api_key})
            self.assertEqual(d2.status_code, 200, d2.text)
            d_sid2 = d2.json()["session_id"]
            d_cookie2 = client.cookies.get("adomo_session", "")
            self._track_dashboard_session_bucket(d_sid2)

            client.cookies.clear()
            client.cookies.set("adomo_user_session", u_cookie2)
            client.cookies.set("adomo_session", d_cookie2)
            del_res = client.delete("/api/v1/auth/session", headers={"X-CSRF-Token": u_csrf2})
            self.assertEqual(del_res.status_code, 200)
            self.assertFalse(client.get("/api/v1/auth/session").json()["authenticated"])
            self.assertIsNone(store.verify_user_session(u_cookie2))
            self.assertIsNone(store.verify_dashboard_session(d_cookie2))

            # 6. Read-only rate-limit cookie check (cleanup_invalid=False) does not revoke invalid sessions in PG
            client.cookies.clear()
            l3 = client.post(
                "/api/v1/auth/login",
                json={"email": f"h5-dual-{self.run_tag}@example.com", "password": "StrongPass123"},
            )
            u_sid3 = l3.json()["session_id"]
            u_tok3 = client.cookies.get("adomo_user_session", "")
            self._track_user_session_bucket(u_sid3)

            d3 = client.post("/api/v1/auth/session", headers={"X-API-Key": legacy_api_key})
            d_sid3 = d3.json()["session_id"]
            d_tok3 = client.cookies.get("adomo_session", "")
            self._track_dashboard_session_bucket(d_sid3)

            app.state.db.execute("UPDATE users SET is_active = 0 WHERE user_id = ?", (u_uid,))
            past_iso = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
            app.state.db.execute(
                "UPDATE api_keys SET expires_at = ? WHERE key_id = ?",
                (past_iso, legacy_key_id),
            )

            # Middleware runs _verify_rate_limit_identity(cleanup_invalid=False) before /sdk/verify (401)
            client.cookies.clear()
            client.cookies.set("adomo_user_session", u_tok3)
            self.assertEqual(client.post("/api/v1/sdk/verify").status_code, 401)
            self.assertEqual(
                int(
                    app.state.db.fetchone(
                        "SELECT revoked FROM user_sessions WHERE session_id = ?", (u_sid3,)
                    )["revoked"]
                ),
                0,
            )
            client.cookies.clear()
            client.cookies.set("adomo_session", d_tok3)
            self.assertEqual(client.post("/api/v1/sdk/verify").status_code, 401)
            self.assertEqual(
                int(
                    app.state.db.fetchone(
                        "SELECT revoked FROM dashboard_sessions WHERE session_id = ?", (d_sid3,)
                    )["revoked"]
                ),
                0,
            )

            # Normal auth endpoints still revoke invalid sessions in PG
            client.cookies.clear()
            client.cookies.set("adomo_user_session", u_tok3)
            self.assertEqual(client.get("/api/v1/auth/me").status_code, 401)
            self.assertEqual(
                int(
                    app.state.db.fetchone(
                        "SELECT revoked FROM user_sessions WHERE session_id = ?", (u_sid3,)
                    )["revoked"]
                ),
                1,
            )
            client.cookies.clear()
            client.cookies.set("adomo_session", d_tok3)
            self.assertEqual(client.get("/api/v1/projects/me").status_code, 401)
            self.assertEqual(
                int(
                    app.state.db.fetchone(
                        "SELECT revoked FROM dashboard_sessions WHERE session_id = ?", (d_sid3,)
                    )["revoked"]
                ),
                1,
            )
        finally:
            self._close_app(app)

    def test_live_pg_h7_self_hosted_open_registration_enforcement(self) -> None:
        # 1. self_hosted + allow_open_registration=False -> blocks /auth/signup (403) without DB writes
        app_closed = self._new_app(
            mode="self_hosted",
            allow_open_registration=False,
            trusted_proxies=["127.0.0.1/32"],
        )
        c_closed, _ = self._new_isolated_client(app_closed, slot=30)
        try:
            blocked_email = f"h7-blocked-{self.run_tag}@selfhosted.local"
            r_block = c_closed.post(
                "/api/v1/auth/signup",
                json={
                    "email": blocked_email,
                    "password": "StrongPassword123",
                    "organization_name": f"H7 Blocked {self.run_tag}",
                },
            )
            self.assertEqual(r_block.status_code, 403)
            self.assertIn("disabled", r_block.text.lower())
            self.assertIsNone(app_closed.state.platform_store.get_user_by_email(blocked_email))

            # Admin provisioning still works and persists in PG
            self._track_admin_token_bucket()
            r_adm_org = c_closed.post(
                "/api/v1/organizations",
                headers={"X-Admin-Token": "live-pg-admin"},
                json={"name": f"H7 Admin Org {self.run_tag}"},
            )
            self.assertEqual(r_adm_org.status_code, 200, r_adm_org.text)
            adm_org = r_adm_org.json()
            self._created_org_ids.append(adm_org["organization"]["org_id"])
            self._created_proj_ids.append(adm_org["project"]["project_id"])
            self._track_key_bucket(adm_org["key_record"]["key_id"])
        finally:
            self._close_app(app_closed)

        # 2. self_hosted + allow_open_registration=True -> allows /auth/signup & persists in PG
        app_open = self._new_app(
            mode="self_hosted",
            allow_open_registration=True,
            trusted_proxies=["127.0.0.1/32"],
        )
        c_open, _ = self._new_isolated_client(app_open, slot=31)
        try:
            allowed_email = f"h7-allowed-{self.run_tag}@selfhosted.local"
            r_open = c_open.post(
                "/api/v1/auth/signup",
                json={
                    "email": allowed_email,
                    "password": "StrongPassword123",
                    "organization_name": f"H7 Open Org {self.run_tag}",
                },
            )
            self.assertEqual(r_open.status_code, 200, r_open.text)
            self._created_org_ids.append(r_open.json()["active_organization"]["org_id"])
            self._track_user_session_bucket(r_open.json()["session_id"])
            self.assertIsNotNone(app_open.state.platform_store.get_user_by_email(allowed_email))
        finally:
            self._close_app(app_open)

        # 3. Policy 6: saas + allow_open_registration=False -> customer /auth/signup is blocked (403) without DB writes
        app_saas = self._new_app(
            mode="saas",
            allow_open_registration=False,
            trusted_proxies=["127.0.0.1/32"],
        )
        c_saas, _ = self._new_isolated_client(app_saas, slot=32)
        try:
            saas_email = f"h7-saas-{self.run_tag}@saas.ai"
            r_saas = c_saas.post(
                "/api/v1/auth/signup",
                json={
                    "email": saas_email,
                    "password": "StrongPassword123",
                    "organization_name": f"H7 SaaS Org {self.run_tag}",
                },
            )
            self.assertEqual(r_saas.status_code, 403, r_saas.text)
            self.assertIn("disabled", r_saas.text.lower())
            self.assertIsNone(app_saas.state.platform_store.get_user_by_email(saas_email))
        finally:
            self._close_app(app_saas)

    def test_live_pg_m6_audit_logs_rbac_and_api_key_header_parity(self) -> None:
        app = self._new_app(trusted_proxies=["127.0.0.1/32"])
        client, _ = self._new_isolated_client(app, slot=40)
        try:
            owner_res = client.post(
                "/api/v1/auth/signup",
                json={
                    "email": f"m6-owner-{self.run_tag}@example.com",
                    "password": "StrongPass123",
                    "name": "M6 Owner",
                    "organization_name": f"M6 PG Org {self.run_tag}",
                },
            )
            self.assertEqual(owner_res.status_code, 200, owner_res.text)
            owner_data = owner_res.json()
            owner_csrf = owner_data["csrf_token"]
            org_id = owner_data["active_organization"]["org_id"]
            self._created_org_ids.append(org_id)
            self._track_user_session_bucket(owner_data["session_id"])

            proj_id = client.post(
                "/api/v1/projects",
                headers={"X-CSRF-Token": owner_csrf},
                json={"name": f"M6 Project {self.run_tag}"},
            ).json()["project"]["project_id"]
            self._created_proj_ids.append(proj_id)

            adm_key_res = client.post(
                f"/api/v1/projects/{proj_id}/keys",
                headers={"X-CSRF-Token": owner_csrf},
                json={"name": "m6-admin-key", "scopes": ["admin", "ingest", "dashboard"]},
            ).json()
            adm_key = adm_key_res["api_key"]
            self._track_key_bucket(adm_key_res["key_record"]["key_id"])

            # Create a second org/project to verify cross-tenant audit denial
            client.cookies.clear()
            other_res = client.post(
                "/api/v1/auth/signup",
                json={
                    "email": f"m6-other-{self.run_tag}@example.com",
                    "password": "StrongPass123",
                    "name": "M6 Other",
                    "organization_name": f"M6 Other Org {self.run_tag}",
                },
            )
            self.assertEqual(other_res.status_code, 200, other_res.text)
            self._created_org_ids.append(other_res.json()["active_organization"]["org_id"])
            self._track_user_session_bucket(other_res.json()["session_id"])
            other_proj = client.post(
                "/api/v1/projects",
                headers={"X-CSRF-Token": other_res.json()["csrf_token"]},
                json={"name": f"M6 Other Proj {self.run_tag}"},
            ).json()["project"]["project_id"]
            self._created_proj_ids.append(other_proj)

            store = app.state.platform_store
            with store.transaction() as conn:
                for role in ("admin", "member", "viewer"):
                    store.create_user(
                        org_id=org_id,
                        email=f"m6-{role}-{self.run_tag}@example.com",
                        password_hash=hash_password("UserPass123"),
                        role=role,
                        conn=conn,
                    )

            # Owner & admin can read audit logs; cross-tenant project_id denied (403)
            client.cookies.clear()
            o_login = client.post(
                "/api/v1/auth/login",
                json={"email": f"m6-owner-{self.run_tag}@example.com", "password": "StrongPass123"},
            )
            self.assertEqual(o_login.status_code, 200)
            self._track_user_session_bucket(o_login.json()["session_id"])
            r_owner_logs = client.get("/api/v1/audit-logs")
            self.assertEqual(r_owner_logs.status_code, 200)
            self.assertGreaterEqual(r_owner_logs.json()["total"], 3)
            self.assertEqual(
                client.get(f"/api/v1/audit-logs?project_id={other_proj}").status_code,
                403,
            )

            client.cookies.clear()
            a_login = client.post(
                "/api/v1/auth/login",
                json={"email": f"m6-admin-{self.run_tag}@example.com", "password": "UserPass123"},
            )
            self.assertEqual(a_login.status_code, 200)
            self._track_user_session_bucket(a_login.json()["session_id"])
            self.assertEqual(client.get("/api/v1/audit-logs").status_code, 200)

            # Member and Viewer are denied (403)
            for role in ("member", "viewer"):
                client.cookies.clear()
                u_login = client.post(
                    "/api/v1/auth/login",
                    json={"email": f"m6-{role}-{self.run_tag}@example.com", "password": "UserPass123"},
                )
                self.assertEqual(u_login.status_code, 200)
                self._track_user_session_bucket(u_login.json()["session_id"])
                self.assertEqual(client.get("/api/v1/audit-logs").status_code, 403)

            # Consistent API key header extraction across all 4 header forms on PostgreSQL
            client.cookies.clear()
            for hdr_name, hdr_val in (
                ("X-API-Key", adm_key),
                ("X-EcoTrace-Key", adm_key),
                ("X-Adomo-Key", adm_key),
                ("Authorization", f"Bearer {adm_key}"),
            ):
                self.assertEqual(
                    client.get("/api/v1/audit-logs", headers={hdr_name: hdr_val}).status_code,
                    200,
                )
                self.assertEqual(
                    client.get(f"/api/v1/projects/{proj_id}/keys", headers={hdr_name: hdr_val}).status_code,
                    200,
                )
                r_verif = client.post("/api/v1/sdk/verify", headers={hdr_name: hdr_val})
                self.assertEqual(r_verif.status_code, 200)
                self.assertTrue(r_verif.json()["connected"])
                self.assertEqual(
                    client.get("/api/v1/overview", headers={hdr_name: hdr_val}).status_code,
                    200,
                )

            verif_row = app.state.db.fetchone(
                "SELECT status, key_id FROM project_sdk_verifications WHERE project_id = ?",
                (proj_id,),
            )
            self.assertIsNotNone(verif_row)
            self.assertEqual(verif_row["status"], "connected")
            self.assertEqual(verif_row["key_id"], adm_key_res["key_record"]["key_id"])
        finally:
            self._close_app(app)

    def test_live_pg_migrations_108_109_110_incremental_and_schema_semantics(self) -> None:
        schema_name, connect_schema = self._create_isolated_schema("inc")
        now_iso = datetime.now(timezone.utc).isoformat()

        # 1. Establish controlled pre-108 state (migrations 100..107 applied only)
        import psycopg

        with psycopg.connect(self.dsn, options=f"-c search_path={schema_name}") as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    CREATE TABLE IF NOT EXISTS schema_migrations (
                        version    INTEGER PRIMARY KEY,
                        name       TEXT NOT NULL,
                        applied_at TEXT NOT NULL
                    );
                    """
                )
                for ver in (108, 109, 110):
                    cur.execute(
                        "INSERT INTO schema_migrations (version, name, applied_at) VALUES (%s, %s, %s)",
                        (ver, "pending_test_marker", now_iso),
                    )
            conn.commit()

        adp_107 = DatabaseAdapter(
            backend="postgres",
            dsn=self.dsn,
            connect_fn=connect_schema,
            pool_size=1,
            max_overflow=0,
            run_migrations=True,
        )
        try:
            adp_107.execute("DELETE FROM schema_migrations WHERE version >= 108")
            self.assertEqual(
                adp_107.get_applied_versions(),
                [100, 101, 102, 103, 104, 105, 106, 107],
            )
            # Verify 108-110 tables/columns do NOT exist yet
            pre_tables = {
                r["table_name"]
                for r in adp_107.fetchall(
                    "SELECT table_name FROM information_schema.tables WHERE table_schema = current_schema()"
                )
            }
            self.assertNotIn("organization_memberships", pre_tables)
            self.assertNotIn("user_sessions", pre_tables)
            self.assertNotIn("project_sdk_verifications", pre_tables)
            pre_user_cols = {
                r["column_name"]
                for r in adp_107.fetchall(
                    "SELECT column_name FROM information_schema.columns "
                    "WHERE table_schema = current_schema() AND table_name = 'users'"
                )
            }
            self.assertNotIn("password_hash", pre_user_cols)

            # Insert pre-108 organization, user, and pre-109 project rows
            adp_107.execute(
                "INSERT INTO organizations (org_id, name, slug, created_at, metadata) VALUES (?, ?, ?, ?, ?)",
                ("org_legacy_1", "Legacy Org", "legacy-org", now_iso, "{}"),
            )
            adp_107.execute(
                "INSERT INTO users (user_id, org_id, email, name, role, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                ("usr_legacy_1", "org_legacy_1", "legacy@example.com", "Legacy", "owner", now_iso),
            )
            adp_107.execute(
                "INSERT INTO projects (project_id, tenant_id, name, slug, environment, capture_content_allowed, created_at, metadata) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                ("proj_legacy_1", "org_legacy_1", "Legacy Proj", "legacy-proj", "production", 0, now_iso, "{}"),
            )
        finally:
            adp_107.close()

        # 2. Apply migrations 108, 109, and 110 incrementally using real DatabaseAdapter startup
        adp = DatabaseAdapter(
            backend="postgres",
            dsn=self.dsn,
            connect_fn=connect_schema,
            pool_size=2,
            max_overflow=1,
            run_migrations=True,
        )
        try:
            self.assertEqual(
                adp.get_applied_versions(),
                [100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110],
            )

            # Migration 108 schema & backfill verification
            user_cols = {
                r["column_name"]
                for r in adp.fetchall(
                    "SELECT column_name FROM information_schema.columns "
                    "WHERE table_schema = current_schema() AND table_name = 'users'"
                )
            }
            for col in (
                "password_hash",
                "is_active",
                "email_verified",
                "last_login_at",
                "updated_at",
                "onboarding_step",
                "onboarding_completed",
            ):
                self.assertIn(col, user_cols)

            legacy_user = adp.fetchone("SELECT * FROM users WHERE user_id = ?", ("usr_legacy_1",))
            self.assertIsNotNone(legacy_user)
            self.assertEqual(int(legacy_user["is_active"]), 1)
            self.assertEqual(int(legacy_user["email_verified"]), 0)
            self.assertEqual(legacy_user["onboarding_step"], "welcome")
            self.assertEqual(int(legacy_user["onboarding_completed"]), 0)

            mem_row = adp.fetchone(
                "SELECT * FROM organization_memberships WHERE organization_id = ? AND user_id = ?",
                ("org_legacy_1", "usr_legacy_1"),
            )
            self.assertIsNotNone(mem_row)
            self.assertEqual(mem_row["membership_id"], "mem_usr_legacy_1")
            self.assertEqual(mem_row["role"], "owner")

            tables_after = {
                r["table_name"]
                for r in adp.fetchall(
                    "SELECT table_name FROM information_schema.tables WHERE table_schema = current_schema()"
                )
            }
            self.assertIn("user_sessions", tables_after)
            self.assertIn("project_sdk_verifications", tables_after)

            # Migration 109 schema, slug uniqueness, duplicate & invalid slug handling
            proj_cols = {
                r["column_name"]
                for r in adp.fetchall(
                    "SELECT column_name FROM information_schema.columns "
                    "WHERE table_schema = current_schema() AND table_name = 'projects'"
                )
            }
            self.assertIn("language", proj_cols)
            self.assertIn("updated_at", proj_cols)

            idx_names = {
                r["indexname"]
                for r in adp.fetchall(
                    "SELECT indexname FROM pg_indexes WHERE schemaname = current_schema()"
                )
            }
            for idx in (
                "idx_projects_owner",
                "idx_projects_tenant_slug",
                "idx_sdk_verif_tenant",
                "idx_sdk_verif_project",
            ):
                self.assertIn(idx, idx_names)

            store = PlatformStore(db=adp)
            org_b = store.create_organization("Second Org", slug="second-org")

            # Normalization & duplicate rejection within same tenant
            p_slug = store.create_project("Alpha App", tenant_id="org_legacy_1", slug="Core App!!")
            self.assertEqual(p_slug.slug, "core-app")
            with self.assertRaises(TenantConflictError):
                store.create_project("Alpha Dup", tenant_id="org_legacy_1", slug="core-app")

            # Same slug in a different tenant is permitted
            p_other_tenant = store.create_project("Beta App", tenant_id=org_b.org_id, slug="core-app")
            self.assertEqual(p_other_tenant.slug, "core-app")

            # Direct SQL duplicate non-empty slug violates PostgreSQL partial unique index idx_projects_tenant_slug
            with self.assertRaises(Exception):
                adp.execute(
                    "INSERT INTO projects (project_id, tenant_id, name, slug, created_at) VALUES (?, ?, ?, ?, ?)",
                    ("proj_sql_dup", "org_legacy_1", "SQL Dup", "core-app", now_iso),
                )

            # Empty slugs are exempt from idx_projects_tenant_slug (WHERE slug != '')
            p_empty_1 = store.create_project("No Slug 1", tenant_id="org_legacy_1", auto_slug=False)
            p_empty_2 = store.create_project("No Slug 2", tenant_id="org_legacy_1", auto_slug=False)
            self.assertEqual(p_empty_1.slug, "")
            self.assertEqual(p_empty_2.slug, "")

            # Auto-slug deduplication & invalid name/slug handling
            p_auto = store.create_project("Core App", tenant_id="org_legacy_1", auto_slug=True)
            self.assertEqual(p_auto.slug, "core-app-2")
            with self.assertRaises(ValidationError):
                store.create_project("   ", tenant_id="org_legacy_1")
            self.assertEqual(normalize_project_slug("!!!"), "project")
            self.assertEqual(normalize_project_slug("  My App!! 123 "), "my-app-123")

            # Migration 110: project_sdk_verifications creation, upsert, uniqueness, FK & cascade
            st1 = store.record_sdk_verification(
                tenant_id="org_legacy_1",
                project_id=p_slug.project_id,
                sdk_name="ecotrace-python",
                sdk_version="0.1.2",
                environment="production",
                source="sdk_verify",
            )
            self.assertEqual(st1["status"], "connected")
            self.assertTrue(st1["connected"])
            first_verif = st1["verified_at"]

            st2 = store.record_sdk_verification(
                tenant_id="org_legacy_1",
                project_id=p_slug.project_id,
                sdk_name="ecotrace-python",
                sdk_version="0.1.3",
                source="sdk_ingest",
            )
            self.assertEqual(st2["verified_at"], first_verif)
            self.assertEqual(st2["sdk_version"], "0.1.3")

            # SQL UNIQUE(project_id) enforcement
            with self.assertRaises(Exception):
                adp.execute(
                    "INSERT INTO project_sdk_verifications "
                    "(verification_id, tenant_id, project_id, status, verified_at, last_seen_at) "
                    "VALUES (?, ?, ?, 'connected', ?, ?)",
                    ("verif_dup", "org_legacy_1", p_slug.project_id, now_iso, now_iso),
                )

            # SQL Foreign Key enforcement (invalid tenant_id / invalid project_id)
            with self.assertRaises(Exception):
                adp.execute(
                    "INSERT INTO project_sdk_verifications "
                    "(verification_id, tenant_id, project_id, status, verified_at, last_seen_at) "
                    "VALUES (?, ?, ?, 'connected', ?, ?)",
                    ("verif_bad_fk_1", "org_nonexistent", p_auto.project_id, now_iso, now_iso),
                )
            with self.assertRaises(Exception):
                adp.execute(
                    "INSERT INTO project_sdk_verifications "
                    "(verification_id, tenant_id, project_id, status, verified_at, last_seen_at) "
                    "VALUES (?, ?, ?, 'connected', ?, ?)",
                    ("verif_bad_fk_2", "org_legacy_1", "proj_nonexistent", now_iso, now_iso),
                )

            # ON DELETE CASCADE from projects -> project_sdk_verifications
            adp.execute("DELETE FROM projects WHERE project_id = ?", (p_slug.project_id,))
            self.assertIsNone(
                adp.fetchone(
                    "SELECT verification_id FROM project_sdk_verifications WHERE project_id = ?",
                    (p_slug.project_id,),
                )
            )

            # ON DELETE CASCADE from organizations -> project_sdk_verifications (via tenant_id FK)
            store.record_sdk_connection_error(
                tenant_id=org_b.org_id,
                project_id=p_other_tenant.project_id,
                error_message="Connection timed out",
            )
            self.assertIsNotNone(
                adp.fetchone(
                    "SELECT verification_id FROM project_sdk_verifications WHERE tenant_id = ?",
                    (org_b.org_id,),
                )
            )
            adp.execute("DELETE FROM organizations WHERE org_id = ?", (org_b.org_id,))
            self.assertIsNone(
                adp.fetchone(
                    "SELECT verification_id FROM project_sdk_verifications WHERE tenant_id = ?",
                    (org_b.org_id,),
                )
            )
            # Clean up project row explicitly (projects.tenant_id has no FK cascade in Migration 100)
            self.assertTrue(store.delete_project(p_other_tenant.project_id, tenant_id=org_b.org_id))
        finally:
            adp.close()

    def test_live_pg_migration_failure_rollback(self) -> None:
        schema_name, connect_schema = self._create_isolated_schema("rb")
        now_iso = datetime.now(timezone.utc).isoformat()

        import psycopg

        with psycopg.connect(self.dsn, options=f"-c search_path={schema_name}") as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    CREATE TABLE IF NOT EXISTS schema_migrations (
                        version    INTEGER PRIMARY KEY,
                        name       TEXT NOT NULL,
                        applied_at TEXT NOT NULL
                    );
                    """
                )
                for ver in (109, 110):
                    cur.execute(
                        "INSERT INTO schema_migrations (version, name, applied_at) VALUES (%s, %s, %s)",
                        (ver, "pending_test_marker", now_iso),
                    )
            conn.commit()

        # Apply migrations 100..108 cleanly, then seed duplicate project slugs (valid in 108, invalid in 109)
        adp_108 = DatabaseAdapter(
            backend="postgres",
            dsn=self.dsn,
            connect_fn=connect_schema,
            pool_size=1,
            max_overflow=0,
            run_migrations=True,
        )
        try:
            adp_108.execute("DELETE FROM schema_migrations WHERE version >= 109")
            adp_108.execute(
                "INSERT INTO organizations (org_id, name, slug, created_at, metadata) VALUES (?, ?, ?, ?, ?)",
                ("org_rb_1", "RB Org", "rb-org", now_iso, "{}"),
            )
            adp_108.execute(
                "INSERT INTO projects (project_id, tenant_id, name, slug, created_at) VALUES (?, ?, ?, ?, ?)",
                ("proj_rb_1", "org_rb_1", "Proj 1", "dup-slug", now_iso),
            )
            adp_108.execute(
                "INSERT INTO projects (project_id, tenant_id, name, slug, created_at) VALUES (?, ?, ?, ?, ?)",
                ("proj_rb_2", "org_rb_1", "Proj 2", "dup-slug", now_iso),
            )
        finally:
            adp_108.close()

        # Running migrations now MUST fail inside Migration 109 (CREATE UNIQUE INDEX idx_projects_tenant_slug)
        with self.assertRaises(Exception):
            DatabaseAdapter(
                backend="postgres",
                dsn=self.dsn,
                connect_fn=connect_schema,
                pool_size=1,
                max_overflow=0,
                run_migrations=True,
            )

        # Verify PostgreSQL rolled back ALL Migration 109 DDL (columns, indexes) & did not record 109/110
        adp_verify = DatabaseAdapter(
            backend="postgres",
            dsn=self.dsn,
            connect_fn=connect_schema,
            pool_size=1,
            max_overflow=0,
            run_migrations=False,
        )
        try:
            self.assertEqual(
                adp_verify.get_applied_versions(),
                [100, 101, 102, 103, 104, 105, 106, 107, 108],
            )
            proj_cols = {
                r["column_name"]
                for r in adp_verify.fetchall(
                    "SELECT column_name FROM information_schema.columns "
                    "WHERE table_schema = current_schema() AND table_name = 'projects'"
                )
            }
            self.assertNotIn("language", proj_cols)
            self.assertNotIn("updated_at", proj_cols)

            idx_names = {
                r["indexname"]
                for r in adp_verify.fetchall(
                    "SELECT indexname FROM pg_indexes WHERE schemaname = current_schema()"
                )
            }
            self.assertNotIn("idx_projects_owner", idx_names)
            self.assertNotIn("idx_projects_tenant_slug", idx_names)

            tbl_names = {
                r["table_name"]
                for r in adp_verify.fetchall(
                    "SELECT table_name FROM information_schema.tables WHERE table_schema = current_schema()"
                )
            }
            self.assertNotIn("project_sdk_verifications", tbl_names)

            # Resolve the duplicate slug and confirm incremental migration now succeeds
            adp_verify.execute(
                "UPDATE projects SET slug = ? WHERE project_id = ?",
                ("dup-slug-2", "proj_rb_2"),
            )
        finally:
            adp_verify.close()

        adp_recovered = DatabaseAdapter(
            backend="postgres",
            dsn=self.dsn,
            connect_fn=connect_schema,
            pool_size=1,
            max_overflow=0,
            run_migrations=True,
        )
        try:
            self.assertEqual(
                adp_recovered.get_applied_versions(),
                [100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110],
            )
        finally:
            adp_recovered.close()

    def test_live_pg_duplicate_auth_headers_rejected_and_isolated(self) -> None:
        import asyncio
        from starlette.types import Receive, Scope

        app = self._new_app(
            rate_limit_requests=50,
            trusted_proxies=["127.0.0.1/32"],
            upstream_allowlist=["mock.upstream.local"],
        )
        cli, _ = self._new_isolated_client(app, slot=50)
        try:
            self._track_admin_token_bucket()
            org = cli.post(
                "/api/v1/organizations",
                headers={"X-Admin-Token": "live-pg-admin"},
                json={"name": f"Live PG DupHdr {self.run_tag}"},
            ).json()
            self._created_org_ids.append(org["organization"]["org_id"])
            self._created_proj_ids.append(org["project"]["project_id"])
            valid_key = org["api_key"]
            key_id = org["key_record"]["key_id"]
            self._track_key_bucket(key_id)

            ip = str(
                ipaddress.ip_address(f"2001:db8:{self.run_tag[:4]}:{self.run_tag[4:8]}::51")
            )
            self._track_bucket_key(f"ip:{ip}")
            upstream_calls = 0

            async def _spy_send(
                self_client: httpx.AsyncClient, request: httpx.Request, **kwargs: Any
            ) -> httpx.Response:
                nonlocal upstream_calls
                upstream_calls += 1
                raise AssertionError("Upstream must not be called")

            async def _raw_asgi_post(raw_hdrs: list[tuple[bytes, bytes]]) -> tuple[int, dict[str, Any]]:
                body = json.dumps(
                    {"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "hi"}]}
                ).encode("utf-8")
                scope: Scope = {
                    "type": "http",
                    "asgi": {"version": "3.0"},
                    "http_version": "1.1",
                    "method": "POST",
                    "scheme": "http",
                    "path": "/v1/chat/completions",
                    "raw_path": b"/v1/chat/completions",
                    "query_string": b"",
                    "headers": raw_hdrs,
                    "client": ("127.0.0.1", 55051),
                    "server": ("testserver", 80),
                }
                sent = False

                async def _receive() -> Receive:  # type: ignore[return]
                    nonlocal sent
                    if not sent:
                        sent = True
                        return {"type": "http.request", "body": body, "more_body": False}  # type: ignore[return-value]
                    return {"type": "http.disconnect"}  # type: ignore[return-value]

                status_code = 0
                chunks: list[bytes] = []

                async def _send(msg: Any) -> None:
                    nonlocal status_code
                    if msg["type"] == "http.response.start":
                        status_code = int(msg["status"])
                    elif msg["type"] == "http.response.body":
                        chunks.append(msg.get("body", b""))

                await app(scope, _receive, _send)  # type: ignore[arg-type]
                return status_code, json.loads(b"".join(chunks).decode("utf-8"))

            with (
                patch("ecotrace.platform.proxy._resolve_and_validate_ips", return_value="93.184.216.34"),
                patch.object(httpx.AsyncClient, "send", new=_spy_send),
            ):
                for first_v, second_v in (
                    (b"et_live_invalid_pg", valid_key.encode("ascii")),
                    (valid_key.encode("ascii"), b"et_live_invalid_pg"),
                ):
                    st, res_body = asyncio.run(
                        _raw_asgi_post(
                            [
                                (b"content-type", b"application/json"),
                                (b"x-forwarded-for", ip.encode("ascii")),
                                (b"x-api-key", first_v),
                                (b"x-api-key", second_v),
                                (b"x-ecotrace-upstream-url", b"https://mock.upstream.local/v1/chat/completions"),
                                (b"authorization", b"Bearer sk-upstream-dummy"),
                            ]
                        )
                    )
                    self.assertEqual(st, 400, res_body)
                    self.assertEqual(upstream_calls, 0)

            self.assertIsNone(
                app.state.db.fetchone(
                    "SELECT bucket_key FROM rate_limit_buckets WHERE bucket_key = ?",
                    (f"key:{key_id}",),
                )
            )
            self.assertIsNotNone(
                app.state.db.fetchone(
                    "SELECT bucket_key FROM rate_limit_buckets WHERE bucket_key = ?",
                    (f"ip:{ip}",),
                )
            )
        finally:
            self._close_app(app)

    def test_live_pg_pool_concurrency_keys_and_trace_ingestion(self) -> None:
        tight_db = DatabaseAdapter(
            backend="postgres",
            dsn=self.dsn,
            pool_size=2,
            max_overflow=1,
            pool_timeout=5.0,
        )
        cfg = DeploymentConfig(
            mode="saas",
            storage_backend="postgres",
            database_url=self.dsn,
            admin_token="live-pg-admin",
            require_dashboard_auth=True,
            workers=2,
            rate_limit_requests=500,
            rate_limit_backend="database",
            trusted_proxies=["127.0.0.1/32"],
        )
        app = create_app(deployment_config=cfg, db=tight_db)
        self._created_apps.append(app)
        cli, _ = self._new_isolated_client(app, slot=60, raise_server_exceptions=False)
        try:
            self._track_admin_token_bucket()
            org = cli.post(
                "/api/v1/organizations",
                headers={"X-Admin-Token": "live-pg-admin"},
                json={"name": f"Live PG TightPool {self.run_tag}"},
            ).json()
            org_id = org["organization"]["org_id"]
            proj_id = org["project"]["project_id"]
            adm_key = org["api_key"]
            self._created_org_ids.append(org_id)
            self._created_proj_ids.append(proj_id)
            self._track_key_bucket(org["key_record"]["key_id"])

            def _worker(idx: int) -> list[int]:
                c_res = cli.post(
                    f"/api/v1/projects/{proj_id}/keys",
                    headers={"X-API-Key": adm_key},
                    json={"name": f"pg-pool-k-{idx}", "scopes": ["ingest"]},
                )
                if c_res.status_code != 200:
                    return [c_res.status_code]
                kid = c_res.json()["key_record"]["key_id"]
                r_res = cli.post(
                    f"/api/v1/projects/{proj_id}/keys/{kid}/rotate",
                    headers={"X-API-Key": adm_key},
                    json={"revoke_old": True},
                )
                if r_res.status_code != 200:
                    return [c_res.status_code, r_res.status_code]
                new_kid = r_res.json()["key_record"]["key_id"]
                d_res = cli.delete(
                    f"/api/v1/projects/{proj_id}/keys/{new_kid}",
                    headers={"X-API-Key": adm_key},
                )
                tid = f"tr_pg_pool_{self.run_tag}_{idx}"
                self._created_trace_ids.append(tid)
                t_res = cli.post(
                    "/api/v1/telemetry/traces",
                    headers={"X-API-Key": adm_key},
                    json={"trace_id": tid, "name": "pg_pool_trace", "spans": []},
                )
                return [c_res.status_code, r_res.status_code, d_res.status_code, t_res.status_code]

            # 8 concurrent workers contending over a max-3-connection PG pool
            with ThreadPoolExecutor(max_workers=8) as pool:
                outcomes = list(pool.map(_worker, range(8)))
            for out in outcomes:
                self.assertEqual(out, [200, 200, 200, 200], outcomes)

            # Failure path releases connection & rolls back cleanly
            with patch.object(
                app.state.platform_store,
                "record_audit_log",
                side_effect=RuntimeError("simulated pg failure"),
            ):
                fail_res = cli.post(
                    f"/api/v1/projects/{proj_id}/keys",
                    headers={"X-API-Key": adm_key},
                    json={"name": "pg-pool-fail", "scopes": ["ingest"]},
                )
                self.assertEqual(fail_res.status_code, 500)

            assert tight_db._pg_semaphore is not None
            self.assertEqual(tight_db._pg_semaphore._value, 3)
        finally:
            self._close_app(app)
            tight_db.close()

    def test_live_pg_phase12b_ready_exemption_pool_sizing_and_org_slug_conflict(self) -> None:
        env_updates = {
            "ECOTRACE_MODE": "saas",
            "ECOTRACE_STORAGE_BACKEND": "postgres",
            "ECOTRACE_DATABASE_URL": self.dsn,
            "ECOTRACE_ADMIN_TOKEN": "live-pg-admin",
            "ECOTRACE_REQUIRE_DASHBOARD_AUTH": "true",
            "ECOTRACE_WORKERS": "2",
            "ECOTRACE_RATE_LIMIT_REQUESTS": "5",
            "ECOTRACE_RATE_LIMIT_WINDOW_SECONDS": "60",
            "ECOTRACE_RATE_LIMIT_BACKEND": "database",
            "ECOTRACE_DB_POOL_SIZE": "3",
            "ECOTRACE_DB_MAX_OVERFLOW": "2",
            "ECOTRACE_TRUSTED_PROXIES": "127.0.0.1/32",
        }
        with patch.dict(os.environ, env_updates):
            cfg = DeploymentConfig.from_env()
        self.assertEqual(cfg.db_pool_size, 3)
        self.assertEqual(cfg.db_max_overflow, 2)

        app = create_app(deployment_config=cfg)
        self._created_apps.append(app)
        cli, _ = self._new_isolated_client(app, slot=70, raise_server_exceptions=False)
        try:
            self.assertEqual(app.state.db._pool_size, 3)
            self.assertEqual(app.state.db._max_overflow, 2)
            assert app.state.db._pg_semaphore is not None
            self.assertEqual(app.state.db._pg_semaphore._value, 5)

            # 1. Exhaust IP bucket on ordinary endpoint; /api/v1/ready and /api/v1/health remain exempt
            for _ in range(5):
                self.assertEqual(cli.get("/api/v1/projects").status_code, 401)
            self.assertEqual(cli.get("/api/v1/projects").status_code, 429)

            r_ready = cli.get("/api/v1/ready")
            self.assertEqual(r_ready.status_code, 200)
            self.assertEqual(r_ready.json()["status"], "ready")
            self.assertEqual(r_ready.json()["checks"]["migrations"], "ok")

            r_health = cli.get("/api/v1/health")
            self.assertEqual(r_health.status_code, 200)

            with patch.object(app.state.db, "get_applied_versions", return_value=[100]):
                self.assertEqual(cli.get("/api/v1/ready").status_code, 503)

            # 2. Organization slug conflict -> 409 + clean rollback + non-conflict DB errors stay 500
            self._track_admin_token_bucket()
            slug = f"live-org-{self.run_tag}"
            r_ok = cli.post(
                "/api/v1/organizations",
                headers={"X-Admin-Token": "live-pg-admin"},
                json={"name": f"Live Slug Org 1 {self.run_tag}", "slug": slug},
            )
            self.assertEqual(r_ok.status_code, 200)
            org_id = r_ok.json()["organization"]["org_id"]
            self._created_org_ids.append(org_id)
            self._created_proj_ids.append(r_ok.json()["project"]["project_id"])
            self._track_key_bucket(r_ok.json()["key_record"]["key_id"])

            pre_orgs = app.state.db.fetchone("SELECT COUNT(*) FROM organizations")[0]
            pre_audits = app.state.db.fetchone("SELECT COUNT(*) FROM audit_logs")[0]

            r_dup = cli.post(
                "/api/v1/organizations",
                headers={"X-Admin-Token": "live-pg-admin"},
                json={"name": f"Live Slug Org 2 {self.run_tag}", "slug": slug},
            )
            self.assertEqual(r_dup.status_code, 409)
            self.assertIn("slug", r_dup.json()["detail"].lower())
            self.assertEqual(app.state.db.fetchone("SELECT COUNT(*) FROM organizations")[0], pre_orgs)
            self.assertEqual(app.state.db.fetchone("SELECT COUNT(*) FROM audit_logs")[0], pre_audits)

            # Direct PostgreSQL UniqueViolation race past SELECT pre-check also maps to 409 without leaking raw PG details
            with patch.object(app.state.platform_store, "_fetchone", return_value=None):
                r_race = cli.post(
                    "/api/v1/organizations",
                    headers={"X-Admin-Token": "live-pg-admin"},
                    json={"name": f"Live Slug Race {self.run_tag}", "slug": slug},
                )
                self.assertEqual(r_race.status_code, 409)
                self.assertNotIn("organizations_slug_key", r_race.text)

            with patch.object(
                app.state.platform_store,
                "_exec",
                side_effect=RuntimeError("PG fatal internal connection lost"),
            ):
                r_err = cli.post(
                    "/api/v1/organizations",
                    headers={"X-Admin-Token": "live-pg-admin"},
                    json={"name": f"Live Err Org {self.run_tag}", "slug": f"{slug}-err"},
                )
                self.assertEqual(r_err.status_code, 500)
                self.assertEqual(r_err.json()["error"]["code"], "internal_error")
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

    def test_teardown_cleans_key_sess_usess_and_admin_token_buckets_without_touching_unrelated(
        self,
    ) -> None:
        executed: list[tuple[str, tuple[Any, ...]]] = []

        class _FakeCleanupDB:
            def fetchall(self, sql: str, params: tuple[Any, ...] = ()) -> list[Any]:
                if "information_schema.tables" in sql:
                    return [
                        {"table_name": t}
                        for t in (
                            "organizations",
                            "users",
                            "organization_memberships",
                            "user_sessions",
                            "dashboard_sessions",
                            "project_sdk_verifications",
                            "projects",
                            "api_keys",
                            "audit_logs",
                            "rate_limit_buckets",
                        )
                    ]
                if "FROM api_keys WHERE project_id" in sql:
                    return [("key_owned_1",)]
                if "FROM dashboard_sessions WHERE project_id" in sql:
                    return [("sess_owned_1",)]
                if "FROM user_sessions WHERE active_org_id" in sql:
                    return [("usess_owned_1",)]
                if "FROM rate_limit_buckets WHERE bucket_key = ?" in sql:
                    return [
                        {"window_start": 1000, "request_count": 3, "updated_at": "t_new"},
                        {"window_start": 2000, "request_count": 2, "updated_at": "t_cur"},
                    ]
                return []

            def execute(self, sql: str, params: tuple[Any, ...] = ()) -> int:
                executed.append((sql, tuple(params)))
                return 1

            def close(self) -> None:
                return None

        case = TestLivePostgresIntegration("runTest")
        with patch("tests.test_postgres_live._LIVE_PG_READY", False):
            case.setUp()
        case._created_org_ids.append("org_owned_1")
        case._created_proj_ids.append("proj_owned_1")
        case._track_key_bucket("key_explicit_1")
        case._track_dashboard_session_bucket("sess_explicit_1")
        case._track_user_session_bucket("usess_explicit_1")
        case._track_admin_token_bucket()
        case._pre_admin_buckets = {1000: (1, "t_old")}

        with patch("tests.test_postgres_live._LIVE_PG_READY", True), patch(
            "tests.test_postgres_live.DatabaseAdapter",
            return_value=_FakeCleanupDB(),
        ):
            case.tearDown()

        bucket_del = [
            params
            for sql, params in executed
            if "DELETE FROM rate_limit_buckets WHERE bucket_key IN" in sql
        ]
        self.assertEqual(len(bucket_del), 1)
        deleted_keys = set(bucket_del[0])
        self.assertEqual(
            deleted_keys,
            {
                "key:key_explicit_1",
                "key:key_owned_1",
                "sess:sess_explicit_1",
                "sess:sess_owned_1",
                "usess:usess_explicit_1",
                "usess:usess_owned_1",
            },
        )
        # Window 1000 (existed pre-test) was restored; window 2000 (created by test) was deleted
        self.assertTrue(
            any(
                "UPDATE rate_limit_buckets SET request_count = ?, updated_at = ?" in sql
                and params == (1, "t_old", "admin:token", 1000)
                for sql, params in executed
            )
        )
        self.assertTrue(
            any(
                "DELETE FROM rate_limit_buckets WHERE bucket_key = ? AND window_start = ?" in sql
                and params == ("admin:token", 2000)
                for sql, params in executed
            )
        )
        self.assertTrue(
            any(
                "DELETE FROM audit_logs WHERE tenant_id IN" in sql and params == ("org_owned_1",)
                for sql, params in executed
            )
        )
