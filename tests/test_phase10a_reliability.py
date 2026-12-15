"""Phase 10A Regression Tests: Production Reliability, Atomicity, PostgreSQL Recovery & API Key Stabilization."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import sqlite3
import tempfile
import threading
import time
import unittest
from typing import Any, List
from unittest.mock import patch

from fastapi.testclient import TestClient

from ecotrace.dashboard.app import create_app
from ecotrace.exceptions import StorageError
from ecotrace.platform.deployment import DeploymentConfig
from ecotrace.platform.security import DatabaseRateLimiter
from ecotrace.storage.database import DatabaseAdapter, _default_pg_connect


class _ListLogHandler(logging.Handler):
    def __init__(self) -> None:
        super().__init__()
        self.records: List[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.records.append(self.format(record))


class TestPhase10AReliability(unittest.TestCase):
    """Comprehensive tests for Phase 10A API key stabilization, atomicity, and PG reliability."""

    def _make_saas_app(
        self,
        *,
        rate_limit_backend: str = "memory",
        raise_server_exceptions: bool = True,
    ) -> tuple[Any, str, TestClient]:
        tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        db_path = tmp.name
        tmp.close()
        cfg = DeploymentConfig(
            mode="saas",
            sqlite_path=db_path,
            admin_token="phase10a-admin-token",
            require_dashboard_auth=True,
            allow_open_registration=False,
            rate_limit_requests=500,
            rate_limit_backend=rate_limit_backend,
        )
        app = create_app(db_path=db_path, deployment_config=cfg)
        client = TestClient(app, raise_server_exceptions=raise_server_exceptions)
        return app, db_path, client

    def _cleanup_app(self, app: Any, db_path: str) -> None:
        app.state.pipeline.stop()
        app.state.service.close()
        app.state.usage_ledger.close()
        app.state.platform_store.close()
        app.state.db.close()
        for ext in ("", "-wal", "-shm"):
            p = f"{db_path}{ext}"
            if os.path.exists(p):
                try:
                    os.unlink(p)
                except OSError:
                    pass

    def _provision_org(self, client: TestClient, name: str = "Phase10A Org") -> dict[str, Any]:
        res = client.post(
            "/api/v1/organizations",
            headers={"X-Admin-Token": "phase10a-admin-token"},
            json={"name": name},
        )
        self.assertEqual(res.status_code, 200, res.text)
        return res.json()

    # --- 1. API Key Creation Success & Session/CSRF Compatibility ---

    def test_api_key_creation_success_and_session_csrf_compatibility(self) -> None:
        app, db_path, client = self._make_saas_app()
        try:
            org = self._provision_org(client, "Key Success Org")
            admin_key = org["api_key"]
            project_id = org["project"]["project_id"]

            # 1a. X-API-Key flow (preserved, no CSRF required)
            r_list = client.get("/api/v1/projects/keys", headers={"X-API-Key": admin_key})
            self.assertEqual(r_list.status_code, 200)
            self.assertEqual(len(r_list.json()["keys"]), 1)

            r_create = client.post(
                "/api/v1/projects/keys",
                headers={"X-API-Key": admin_key},
                json={"name": "ci-key", "scopes": ["ingest", "dashboard"], "expires_in_days": 30},
            )
            self.assertEqual(r_create.status_code, 200, r_create.text)
            created_payload = r_create.json()
            self.assertTrue(created_payload["api_key"].startswith("et_live_"))
            self.assertEqual(created_payload["key_record"]["project_id"], project_id)
            self.assertEqual(created_payload["key_record"]["name"], "ci-key")

            # 1b. HttpOnly dashboard session + CSRF flow
            sess_res = client.post(
                "/api/v1/auth/session",
                headers={"X-API-Key": admin_key},
            )
            self.assertEqual(sess_res.status_code, 200)
            csrf = sess_res.json()["csrf_token"]
            self.assertIn("adomo_session", sess_res.cookies)

            r_list_sess = client.get("/api/v1/projects/keys")
            self.assertEqual(r_list_sess.status_code, 200)
            self.assertEqual(len(r_list_sess.json()["keys"]), 2)

            r_create_sess = client.post(
                "/api/v1/projects/keys",
                headers={"X-CSRF-Token": csrf},
                json={"name": "sess-created-key", "scopes": ["ingest"]},
            )
            self.assertEqual(r_create_sess.status_code, 200, r_create_sess.text)
            sess_key_id = r_create_sess.json()["key_record"]["key_id"]

            # Rotate & revoke via session + CSRF
            r_rot = client.post(
                f"/api/v1/projects/keys/{sess_key_id}/rotate",
                headers={"X-CSRF-Token": csrf},
                json={"revoke_old": True, "expires_in_days": 14},
            )
            self.assertEqual(r_rot.status_code, 200, r_rot.text)
            rot_id = r_rot.json()["key_record"]["key_id"]

            r_rev = client.delete(
                f"/api/v1/projects/keys/{rot_id}",
                headers={"X-CSRF-Token": csrf},
            )
            self.assertEqual(r_rev.status_code, 200, r_rev.text)

            # Audit logs recorded for all mutations
            audits = client.get("/api/v1/audit-logs", headers={"X-API-Key": admin_key}).json()["audit_logs"]
            actions = {a["action"] for a in audits}
            self.assertIn("api_key.created", actions)
            self.assertIn("api_key.rotated", actions)
            self.assertIn("api_key.revoked", actions)
            self.assertIn("dashboard_session.created", actions)
        finally:
            self._cleanup_app(app, db_path)

    # --- 2. Invalid Session and CSRF Rejection ---

    def test_invalid_session_and_csrf_rejection(self) -> None:
        app, db_path, client = self._make_saas_app()
        try:
            org = self._provision_org(client, "CSRF Guard Org")
            admin_key = org["api_key"]
            admin_key_id = org["key_record"]["key_id"]
            project_id = org["project"]["project_id"]

            # Invalid session cookie rejected with 401
            client.cookies.set("adomo_session", "adomo_sess_invalid_token_value_123456")
            self.assertEqual(client.get("/api/v1/projects/keys").status_code, 401)
            self.assertEqual(
                client.post(
                    "/api/v1/projects/keys",
                    headers={"X-CSRF-Token": "anything"},
                    json={"name": "bad-sess"},
                ).status_code,
                401,
            )
            client.cookies.clear()

            # Valid session without or with wrong CSRF rejected with 403 and no mutation occurs
            sess_res = client.post("/api/v1/auth/session", headers={"X-API-Key": admin_key})
            self.assertEqual(sess_res.status_code, 200)
            keys_before = len(app.state.platform_store.list_api_keys(project_id))

            for bad_csrf in (None, "", "wrong-csrf-token"):
                hdrs = {"X-CSRF-Token": bad_csrf} if bad_csrf is not None else {}
                r_post = client.post(
                    "/api/v1/projects/keys",
                    headers=hdrs,
                    json={"name": "csrf-blocked"},
                )
                self.assertEqual(r_post.status_code, 403)
                self.assertIn("CSRF", r_post.text)

                self.assertEqual(
                    client.post(
                        f"/api/v1/projects/keys/{admin_key_id}/rotate",
                        headers=hdrs,
                        json={"expires_in_days": 7},
                    ).status_code,
                    403,
                )
                self.assertEqual(
                    client.delete(
                        f"/api/v1/projects/keys/{admin_key_id}",
                        headers=hdrs,
                    ).status_code,
                    403,
                )

            self.assertEqual(len(app.state.platform_store.list_api_keys(project_id)), keys_before)
        finally:
            self._cleanup_app(app, db_path)

    # --- 3. Failed Key Issuance Rollback ---

    def test_failed_key_issuance_rolls_back_org_and_project_mutations(self) -> None:
        app, db_path, client = self._make_saas_app(raise_server_exceptions=False)
        try:
            seed_org = self._provision_org(client, "Seed Org")
            seed_key = seed_org["api_key"]
            orgs_before = len(app.state.platform_store.list_organizations())
            projs_before = len(app.state.platform_store.list_projects())

            # 3a. Organization creation fails during API key issuance -> org & project rolled back
            with patch.object(
                app.state.platform_store,
                "issue_api_key",
                side_effect=StorageError("simulated key issuance failure"),
            ):
                r_org = client.post(
                    "/api/v1/organizations",
                    headers={"X-Admin-Token": "phase10a-admin-token"},
                    json={"name": "Rollback Org"},
                )
                self.assertEqual(r_org.status_code, 500)

                # 3b. Project registration fails during key issuance -> auto-created org & project rolled back
                r_proj = client.post(
                    "/api/v1/projects",
                    headers={"X-Admin-Token": "phase10a-admin-token"},
                    json={"name": "Rollback Standalone Project"},
                )
                self.assertEqual(r_proj.status_code, 500)

                # 3c. Org project creation fails during key issuance -> project rolled back
                r_org_proj = client.post(
                    "/api/v1/organizations/projects",
                    headers={"X-API-Key": seed_key},
                    json={"name": "Rollback Org Project"},
                )
                self.assertEqual(r_org_proj.status_code, 500)

            self.assertEqual(len(app.state.platform_store.list_organizations()), orgs_before)
            self.assertEqual(len(app.state.platform_store.list_projects()), projs_before)

            # 3d. Key rotation fails during revoke_api_key -> newly issued key is rolled back
            seed_proj_id = seed_org["project"]["project_id"]
            seed_key_id = seed_org["key_record"]["key_id"]
            keys_before = len(app.state.platform_store.list_api_keys(seed_proj_id))
            with patch.object(
                app.state.platform_store,
                "revoke_api_key",
                side_effect=StorageError("simulated revoke failure"),
            ):
                r_rot = client.post(
                    f"/api/v1/projects/keys/{seed_key_id}/rotate",
                    headers={"X-API-Key": seed_key},
                    json={"revoke_old": True, "expires_in_days": 10},
                )
                self.assertEqual(r_rot.status_code, 500)
            self.assertEqual(len(app.state.platform_store.list_api_keys(seed_proj_id)), keys_before)
            # Original key still authenticates
            self.assertEqual(
                client.get("/api/v1/projects/keys", headers={"X-API-Key": seed_key}).status_code,
                200,
            )
        finally:
            self._cleanup_app(app, db_path)

    # --- 4. Failed Audit-Log Insertion Rollback ---

    def test_failed_audit_log_insertion_rolls_back_all_related_mutations(self) -> None:
        app, db_path, client = self._make_saas_app(raise_server_exceptions=False)
        try:
            org = self._provision_org(client, "Audit Atomic Org")
            admin_key = org["api_key"]
            admin_key_id = org["key_record"]["key_id"]
            proj_id = org["project"]["project_id"]
            tenant_id = org["organization"]["org_id"]

            orgs_before = len(app.state.platform_store.list_organizations())
            projs_before = len(app.state.platform_store.list_projects())
            keys_before = len(app.state.platform_store.list_api_keys(proj_id))
            audits_before = app.state.platform_store.count_audit_logs(tenant_id)

            # DB-level trigger failure on audit_logs insertion (verifies SQL transaction rollback)
            with app.state.db.connection() as conn:
                conn.execute(
                    """
                    CREATE TRIGGER trg_fail_audit_insert
                    BEFORE INSERT ON audit_logs
                    BEGIN
                        SELECT RAISE(ABORT, 'simulated audit_logs db failure');
                    END;
                    """
                )

            try:
                # 4a. POST /api/v1/projects/keys -> API key must be rolled back
                r_key = client.post(
                    "/api/v1/projects/keys",
                    headers={"X-API-Key": admin_key},
                    json={"name": "should-rollback-key", "scopes": ["ingest"]},
                )
                self.assertEqual(r_key.status_code, 500)
                self.assertEqual(len(app.state.platform_store.list_api_keys(proj_id)), keys_before)

                # 4b. POST /api/v1/organizations -> org, project, key, and first audit log rolled back
                r_org = client.post(
                    "/api/v1/organizations",
                    headers={"X-Admin-Token": "phase10a-admin-token"},
                    json={"name": "Audit Fail Org"},
                )
                self.assertEqual(r_org.status_code, 500)
                self.assertEqual(len(app.state.platform_store.list_organizations()), orgs_before)
                self.assertEqual(len(app.state.platform_store.list_projects()), projs_before)

                # 4c. POST /api/v1/projects -> org, project, key rolled back
                r_proj = client.post(
                    "/api/v1/projects",
                    headers={"X-Admin-Token": "phase10a-admin-token"},
                    json={"name": "Audit Fail Proj"},
                )
                self.assertEqual(r_proj.status_code, 500)
                self.assertEqual(len(app.state.platform_store.list_organizations()), orgs_before)
                self.assertEqual(len(app.state.platform_store.list_projects()), projs_before)

                # 4d. POST /api/v1/organizations/projects -> org project and key rolled back
                r_org_proj = client.post(
                    "/api/v1/organizations/projects",
                    headers={"X-API-Key": admin_key},
                    json={"name": "Audit Fail Org Proj"},
                )
                self.assertEqual(r_org_proj.status_code, 500)
                self.assertEqual(len(app.state.platform_store.list_projects()), projs_before)

                # 4e. Rotate & revoke -> old key remains unrevoked and no rotated key persists
                r_rot = client.post(
                    f"/api/v1/projects/keys/{admin_key_id}/rotate",
                    headers={"X-API-Key": admin_key},
                    json={"revoke_old": True, "expires_in_days": 5},
                )
                self.assertEqual(r_rot.status_code, 500)
                self.assertEqual(len(app.state.platform_store.list_api_keys(proj_id)), keys_before)

                r_rev = client.delete(
                    f"/api/v1/projects/keys/{admin_key_id}",
                    headers={"X-API-Key": admin_key},
                )
                self.assertEqual(r_rev.status_code, 500)
                key_rec = app.state.platform_store.get_api_key(admin_key_id, project_id=proj_id)
                self.assertIsNotNone(key_rec)
                assert key_rec is not None
                self.assertFalse(key_rec.revoked)
            finally:
                with app.state.db.connection() as conn:
                    conn.execute("DROP TRIGGER IF EXISTS trg_fail_audit_insert")

            self.assertEqual(app.state.platform_store.count_audit_logs(tenant_id), audits_before)
            # After trigger removal, key creation succeeds cleanly
            r_ok = client.post(
                "/api/v1/projects/keys",
                headers={"X-API-Key": admin_key},
                json={"name": "post-recovery-key", "scopes": ["ingest"]},
            )
            self.assertEqual(r_ok.status_code, 200)
        finally:
            self._cleanup_app(app, db_path)

    # --- 5. PostgreSQL Connection Recovery, Keepalives, Statement Timeout & Cleanup ---

    def test_default_pg_connect_passes_keepalives_and_sets_statement_timeout(self) -> None:
        connect_calls: List[tuple[str, dict[str, Any]]] = []
        executed_sqls: List[str] = []

        class _Cur:
            def execute(self, sql: str, _params: Any = ()) -> None:
                executed_sqls.append(sql)

            def close(self) -> None:
                return None

        class _Conn:
            def __init__(self) -> None:
                self.commits = 0

            def cursor(self) -> _Cur:
                return _Cur()

            def commit(self) -> None:
                self.commits += 1

            def rollback(self) -> None:
                return None

        class _FakePsycopg:
            @staticmethod
            def connect(dsn: str, **kwargs: Any) -> _Conn:
                connect_calls.append((dsn, kwargs))
                return _Conn()

        with patch("builtins.__import__", return_value=_FakePsycopg()):
            _default_pg_connect("postgresql://u:p@@db.example.com:5432/appdb")

        self.assertEqual(len(connect_calls), 1)
        dsn, kwargs = connect_calls[0]
        self.assertEqual(dsn, "postgresql://u:p%40@db.example.com:5432/appdb")
        self.assertEqual(kwargs.get("connect_timeout"), 10)
        self.assertEqual(kwargs.get("keepalives"), 1)
        self.assertEqual(kwargs.get("keepalives_idle"), 30)
        self.assertEqual(kwargs.get("keepalives_interval"), 10)
        self.assertEqual(kwargs.get("keepalives_count"), 3)
        self.assertTrue(any("SET statement_timeout = 15000" in s for s in executed_sqls))

    def test_postgres_transaction_recovers_stale_pooled_connection_and_sets_timeout(self) -> None:
        tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        sqlite_backing = tmp.name
        tmp.close()

        class _TxStatusInfo:
            def __init__(self, status: int) -> None:
                self.transaction_status = status

        class _FakePGCursor:
            def __init__(self, raw_cur: sqlite3.Cursor, conn_obj: Any) -> None:
                self._raw = raw_cur
                self._conn = conn_obj

            @property
            def description(self) -> Any:
                return self._raw.description

            @property
            def rowcount(self) -> int:
                return self._raw.rowcount

            def execute(self, sql: str, params: Any = ()) -> Any:
                self._conn.sql_log.append(sql)
                if sql.strip().upper() == "SELECT 1" and self._conn.fail_ping:
                    raise ConnectionResetError("SSL connection has been closed unexpectedly")
                if sql.strip().upper().startswith("SET LOCAL STATEMENT_TIMEOUT"):
                    # Simulate PG accepting SET LOCAL on SQLite-backed test double
                    return self
                translated = sql.replace("%s", "?")
                return self._raw.execute(translated, params)

            def fetchone(self) -> Any:
                return self._raw.fetchone()

            def fetchall(self) -> list[Any]:
                return self._raw.fetchall()

            def close(self) -> None:
                self._raw.close()

        class _FakePGConn:
            def __init__(self, path: str, *, fail_ping: bool = False) -> None:
                self._raw = sqlite3.connect(path, check_same_thread=False)
                self._raw.row_factory = sqlite3.Row
                self.closed = False
                self.broken = False
                self.fail_ping = fail_ping
                self.sql_log: List[str] = []
                self.info = _TxStatusInfo(0)

            def cursor(self) -> _FakePGCursor:
                return _FakePGCursor(self._raw.cursor(), self)

            def commit(self) -> None:
                self._raw.commit()

            def rollback(self) -> None:
                self._raw.rollback()

            def close(self) -> None:
                self.closed = True
                self._raw.close()

        conns: List[_FakePGConn] = []

        def _connect(_dsn: str) -> _FakePGConn:
            c = _FakePGConn(sqlite_backing)
            conns.append(c)
            return c

        # Pre-create schema in SQLite backing file so fake PG double tests runtime tx recovery
        DatabaseAdapter(backend="sqlite", db_path=sqlite_backing).close()

        pg_db = DatabaseAdapter(
            backend="postgres",
            dsn="postgresql://user:secret@localhost:5432/adomo",
            connect_fn=_connect,
            pool_size=2,
            max_overflow=2,
            pool_pre_ping_interval=60.0,  # Long interval: transaction() must STILL force pre-ping
            statement_timeout_ms=12_000,
            run_migrations=False,
        )
        try:
            # Make the warmed pooled connection stale (<1s old, well below 60s pre-ping interval)
            stale_conn = conns[0]
            stale_conn.fail_ping = True

            # transaction() discards stale_conn on forced pre-ping and opens a healthy connection
            with pg_db.transaction() as tx_conn:
                self.assertIsNot(tx_conn, stale_conn)
                pg_db.execute(
                    "INSERT INTO organizations (org_id, name, slug, created_at, metadata) VALUES (?, ?, ?, ?, ?)",
                    ("org_pg_1", "PG Org", "pg-org", "2026-01-01T00:00:00+00:00", "{}"),
                    conn=tx_conn,
                )

            self.assertTrue(stale_conn.closed)
            self.assertGreaterEqual(len(conns), 2)
            self.assertTrue(
                any("SET LOCAL statement_timeout = 12000" in s for s in conns[-1].sql_log)
            )
            row = pg_db.fetchone("SELECT name FROM organizations WHERE org_id = ?", ("org_pg_1",))
            self.assertEqual(row["name"], "PG Org")

            # INTRANS connection (transaction_status=2) must be rejected as unusable
            in_trans = _FakePGConn(sqlite_backing)
            in_trans.info = _TxStatusInfo(2)
            self.assertTrue(DatabaseAdapter._pg_conn_unusable(in_trans))
            in_trans.close()

            # CancelledError (BaseException) inside SQLite/PG connection() must roll back cleanly
            with self.assertRaises(asyncio.CancelledError):
                with pg_db.transaction() as tx_conn:
                    pg_db.execute(
                        "INSERT INTO organizations (org_id, name, slug, created_at, metadata) VALUES (?, ?, ?, ?, ?)",
                        ("org_pg_cancel", "Cancel", "cancel", "2026-01-01T00:00:00+00:00", "{}"),
                        conn=tx_conn,
                    )
                    raise asyncio.CancelledError()
            self.assertIsNone(
                pg_db.fetchone("SELECT 1 FROM organizations WHERE org_id = ?", ("org_pg_cancel",))
            )
        finally:
            pg_db.close()
            for ext in ("", "-wal", "-shm"):
                p = f"{sqlite_backing}{ext}"
                if os.path.exists(p):
                    try:
                        os.unlink(p)
                    except OSError:
                        pass

    # --- 6. Safe Exception Logging with Traceback & Redaction ---

    def test_unhandled_exception_logs_sanitized_traceback_without_exposing_secrets(self) -> None:
        app, db_path, client = self._make_saas_app(raise_server_exceptions=False)
        logger = logging.getLogger("ecotrace.api")
        handler = _ListLogHandler()
        logger.addHandler(handler)
        try:
            org = self._provision_org(client, "Log Redaction Org")
            admin_key = org["api_key"]

            secret_dsn = "postgresql://adomo_user:sUpEr_SeCrEt_Pw@db.internal:5432/adomo"
            secret_key = "et_live_abc123def456ghi789jkl012"
            secret_sess = "adomo_sess_xyz987uvw654rst321mno"

            def _boom(*_args: Any, **_kwargs: Any) -> Any:
                raise RuntimeError(
                    f"connect fail {secret_dsn} key={secret_key} sess={secret_sess}"
                )

            with patch.object(app.state.platform_store, "issue_api_key", side_effect=_boom):
                res = client.post(
                    "/api/v1/projects/keys",
                    headers={"X-API-Key": admin_key},
                    json={"name": "boom-key", "scopes": ["ingest"]},
                )

            self.assertEqual(res.status_code, 500)
            body = res.json()
            self.assertEqual(body["error"]["code"], "internal_error")
            self.assertEqual(
                body["error"]["message"],
                "An internal error occurred while processing the request",
            )
            self.assertNotIn("Traceback", res.text)
            self.assertNotIn("sUpEr_SeCrEt_Pw", res.text)
            self.assertNotIn(secret_key, res.text)
            self.assertNotIn(secret_sess, res.text)

            error_logs = [json.loads(r) for r in handler.records if '"unhandled_error"' in r]
            self.assertGreaterEqual(len(error_logs), 1)
            entry = error_logs[-1]
            self.assertEqual(entry["event"], "unhandled_error")
            self.assertEqual(entry["path"], "/api/v1/projects/keys")
            self.assertEqual(entry["error_type"], "RuntimeError")
            self.assertIn("traceback", entry)
            self.assertIn("create_key", entry["traceback"])
            self.assertNotIn("sUpEr_SeCrEt_Pw", entry["traceback"])
            self.assertNotIn(secret_key, entry["traceback"])
            self.assertNotIn(secret_sess, entry["traceback"])
            self.assertNotIn("sUpEr_SeCrEt_Pw", entry["message"])
            self.assertNotIn(secret_key, entry["message"])
            self.assertNotIn(secret_sess, entry["message"])
        finally:
            logger.removeHandler(handler)
            self._cleanup_app(app, db_path)

    # --- 7. Sync Handler Thread Offloading & DatabaseRateLimiter Offloading ---

    def test_db_handlers_and_rate_limiter_offload_from_event_loop_thread(self) -> None:
        app, db_path, client = self._make_saas_app(rate_limit_backend="database")
        try:
            org = self._provision_org(client, "Thread Offload Org")
            admin_key = org["api_key"]
            seen_threads: dict[str, int] = {}
            orig_issue = app.state.platform_store.issue_api_key
            orig_check = DatabaseRateLimiter.check

            def _wrapped_issue(*args: Any, **kwargs: Any) -> Any:
                seen_threads["issue_api_key"] = threading.get_ident()
                return orig_issue(*args, **kwargs)

            def _wrapped_rl_check(self_rl: DatabaseRateLimiter, key: str) -> Any:
                seen_threads["rate_limiter_check"] = threading.get_ident()
                return orig_check(self_rl, key)

            with patch.object(app.state.platform_store, "issue_api_key", side_effect=_wrapped_issue), patch.object(
                DatabaseRateLimiter, "check", autospec=True, side_effect=_wrapped_rl_check
            ):
                caller_thread = threading.get_ident()
                res = client.post(
                    "/api/v1/projects/keys",
                    headers={"X-API-Key": admin_key},
                    json={"name": "offloaded-key", "scopes": ["ingest"]},
                )
            self.assertEqual(res.status_code, 200)
            self.assertNotEqual(seen_threads.get("issue_api_key"), caller_thread)
            self.assertNotEqual(seen_threads.get("rate_limiter_check"), caller_thread)
        finally:
            self._cleanup_app(app, db_path)
