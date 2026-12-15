"""Tests for Phase 1 (UnifiedEvent Schema & Privacy) and Phase 2 (Multi-Tenant DB & Auth)."""

from __future__ import annotations

import os
import sqlite3
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from typing import Any, List, Tuple

from ecotrace.events import (
    CURRENT_SCHEMA_VERSION,
    IntegrationSource,
    UnifiedEvent,
    check_tenant_payload_mismatch,
    validate_and_normalize_event,
)
from ecotrace.exceptions import StorageError, ValidationError
from ecotrace.platform import PlatformStore, hash_api_key
from ecotrace.storage.database import DatabaseAdapter
from ecotrace.storage.models import RequestEvent


class _FakePGCursor:
    """SQLite-backed DBAPI double for verifying PostgreSQL SQL & migrations."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn
        self._last: sqlite3.Cursor | None = None
        self.rowcount = 0
        self.description: Any = None

    def execute(self, sql: str, params: Tuple[Any, ...] = ()) -> None:
        if "information_schema.columns" in sql:
            table, col = params[0], params[1]
            rows = self._conn.execute(f"PRAGMA table_info({table})").fetchall()
            matched = [(r[1],) for r in rows if r[1] == col]

            class _MemCur:
                description = [("column_name",)]
                rowcount = len(matched)

                def __init__(self, data: List[Tuple[str]]) -> None:
                    self._data = data
                    self._idx = 0

                def fetchone(self) -> Any:
                    if self._idx >= len(self._data):
                        return None
                    item = self._data[self._idx]
                    self._idx += 1
                    return item

                def fetchall(self) -> List[Any]:
                    return list(self._data)

            self._last = _MemCur(matched)  # type: ignore[assignment]
            self.description = self._last.description
            self.rowcount = len(matched)
            return

        norm = (
            sql.replace("TIMESTAMPTZ", "TEXT")
            .replace("DOUBLE PRECISION", "REAL")
            .replace("JSONB", "TEXT")
            .replace("::jsonb", "")
            .replace("%s", "?")
        )
        self._last = self._conn.execute(norm, params)
        self.description = self._last.description
        self.rowcount = self._last.rowcount

    def fetchone(self) -> Any:
        return self._last.fetchone() if self._last else None

    def fetchall(self) -> List[Any]:
        return self._last.fetchall() if self._last else []


class _FakePGConn:
    def __init__(self) -> None:
        self._db = sqlite3.connect(":memory:", check_same_thread=False)

    def cursor(self) -> _FakePGCursor:
        return _FakePGCursor(self._db)

    def commit(self) -> None:
        self._db.commit()

    def rollback(self) -> None:
        self._db.rollback()

    def close(self) -> None:
        self._db.close()


class TestPhase1UnifiedEventAndPrivacy(unittest.TestCase):
    def test_valid_event_normalization_and_null_preservation(self) -> None:
        ev = validate_and_normalize_event(
            {
                "provider": "OpenAI",
                "model": "gpt-4o-mini",
                "integration_source": "proxy",
                "endpoint": "/v1/chat/completions?api_key=sk-secret-12345678901234567890",
                "http_method": "post",
                "latency_ms": 142.5,
                "prompt": [{"role": "system", "content": "You are helpful."}, {"role": "user", "content": "Hello"}],
                "response": "Hi there!",
                "response_status": 200,
                "finish_reason": "stop",
                "environment": "production",
                "tags": ["billing", "chat"],
                "metadata": {
                    "Authorization": "Bearer super-secret-jwt-token",
                    "x-api-key": "sk-proj-secret12345678901234567890",
                    "feature": "support",
                },
            },
            tenant_id="org_test1",
            project_id="proj_test1",
            allow_content_capture=False,
        )
        self.assertEqual(ev.schema_version, CURRENT_SCHEMA_VERSION)
        self.assertEqual(ev.tenant_id, "org_test1")
        self.assertEqual(ev.project_id, "proj_test1")
        self.assertEqual(ev.provider, "openai")
        self.assertEqual(ev.integration_source, IntegrationSource.PROXY.value)
        self.assertEqual(ev.http_method, "POST")
        # Usage & cost NOT fabricated when omitted
        self.assertIsNone(ev.input_tokens)
        self.assertIsNone(ev.output_tokens)
        self.assertIsNone(ev.total_tokens)
        self.assertIsNone(ev.total_cost)
        self.assertFalse(ev.usage_available)
        # Hashes computed, raw content NOT stored when allow_content_capture=False
        self.assertIsNotNone(ev.prompt_hash)
        self.assertIsNotNone(ev.normalized_prompt_hash)
        self.assertIn("system_prompt_hash", ev.prompt_metadata)
        self.assertFalse(ev.content_captured)
        self.assertIsNone(ev.prompt)
        self.assertIsNone(ev.response)
        # Auth headers stripped and secrets redacted
        self.assertNotIn("Authorization", ev.metadata)
        self.assertNotIn("x-api-key", ev.metadata)
        self.assertNotIn("sk-secret", ev.endpoint or "")

    def test_content_capture_opt_in_and_redaction(self) -> None:
        ev = validate_and_normalize_event(
            {
                "provider": "openai",
                "model": "gpt-4o",
                "capture_content": True,
                "prompt": "My key is sk-proj-abcdefghijklmnop1234567890",
                "response": "Using Bearer abc.def.ghi",
                "input_tokens": 12,
                "output_tokens": 8,
            },
            tenant_id="org_1",
            project_id="proj_1",
            allow_content_capture=True,
        )
        self.assertTrue(ev.content_captured)
        self.assertEqual(ev.total_tokens, 20)
        self.assertIn("[REDACTED]", str(ev.prompt))
        self.assertIn("[REDACTED]", str(ev.response))

    def test_rejects_malformed_events_and_tenant_mismatch(self) -> None:
        with self.assertRaises(ValidationError):
            validate_and_normalize_event({"model": "gpt-4o"}, tenant_id="o", project_id="p")
        with self.assertRaises(ValidationError):
            validate_and_normalize_event(
                {"provider": "openai", "model": "gpt-4o", "input_tokens": -5},
                tenant_id="o",
                project_id="p",
            )
        with self.assertRaises(ValidationError):
            validate_and_normalize_event(
                {"provider": "openai", "model": "gpt-4o", "schema_version": "9.9"},
                tenant_id="o",
                project_id="p",
            )
        mismatch = check_tenant_payload_mismatch(
            {"tenant_id": "org_other", "provider": "openai", "model": "gpt-4o"},
            auth_tenant_id="org_real",
            auth_project_id="proj_real",
        )
        self.assertIsNotNone(mismatch)

    def test_request_event_projection_preserves_missing_usage(self) -> None:
        req = RequestEvent(provider="groq", model="llama-3.3-70b", prompt="hello")
        unified = UnifiedEvent.from_request_event(req, tenant_id="org_1", project_id="proj_1")
        self.assertIsNone(unified.total_tokens)
        self.assertFalse(unified.content_captured)


class TestPhase2MultiTenantAuthAndDatabase(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self.db_path = tmp.name
        tmp.close()

    def tearDown(self) -> None:
        for suffix in ("", "-wal", "-shm"):
            p = self.db_path + suffix
            if os.path.exists(p):
                os.remove(p)

    def test_org_user_project_key_lifecycle_rotation_expiry_and_scopes(self) -> None:
        store = PlatformStore(db_path=self.db_path)
        try:
            org = store.create_organization("Acme AI")
            usr = store.create_user(org.org_id, "Alice@Acme.ai", name="Alice", role="owner")
            self.assertEqual(usr.email, "alice@acme.ai")

            proj = store.create_project("Prod Chatbot", tenant_id=org.org_id, owner_id=usr.user_id)
            self.assertEqual(proj.tenant_id, org.org_id)

            # Ingest-only key vs Dashboard-only key
            ing_raw, ing_rec = store.issue_api_key(
                proj.project_id, name="sdk-ingest", scopes=("ingest",), key_prefix="et_live_"
            )
            dash_raw, dash_rec = store.issue_api_key(
                proj.project_id, name="ui-reader", scopes=("dashboard",), key_prefix="et_live_"
            )
            self.assertTrue(ing_raw.startswith("et_live_"))
            self.assertNotEqual(ing_rec.key_hash, ing_raw)
            self.assertEqual(ing_rec.key_hash, hash_api_key(ing_raw))

            v_ing = store.verify_api_key(ing_raw)
            v_dash = store.verify_api_key(dash_raw)
            self.assertIsNotNone(v_ing)
            self.assertIsNotNone(v_dash)
            assert v_ing is not None and v_dash is not None
            self.assertTrue(v_ing.has_scope("ingest"))
            self.assertFalse(v_ing.has_scope("dashboard"))
            self.assertFalse(v_ing.has_scope("admin"))
            self.assertTrue(v_dash.has_scope("dashboard"))
            self.assertFalse(v_dash.has_scope("ingest"))

            # Key rotation revokes old key and issues new et_live_ key
            rotated = store.rotate_api_key(
                ing_rec.key_id, project_id=proj.project_id, tenant_id=org.org_id
            )
            self.assertIsNotNone(rotated)
            assert rotated is not None
            new_raw, new_rec = rotated
            self.assertTrue(new_raw.startswith("et_live_"))
            self.assertEqual(new_rec.rotated_from_key_id, ing_rec.key_id)
            self.assertIsNone(store.verify_api_key(ing_raw))
            self.assertIsNotNone(store.verify_api_key(new_raw))

            # Expired key rejected immediately
            exp_raw, _ = store.issue_api_key(
                proj.project_id,
                name="expired",
                scopes=("ingest",),
                expires_at=datetime.now(timezone.utc) - timedelta(seconds=10),
            )
            self.assertIsNone(store.verify_api_key(exp_raw))

            # Audit log recorded
            store.record_audit_log(
                tenant_id=org.org_id,
                project_id=proj.project_id,
                actor_key_id=new_rec.key_id,
                action="key.rotated",
                resource_type="api_key",
                resource_id=new_rec.key_id,
            )
            logs = store.list_audit_logs(org.org_id, project_id=proj.project_id)
            self.assertEqual(len(logs), 1)
            self.assertEqual(logs[0].action, "key.rotated")
        finally:
            store.close()

    def test_postgres_dialect_migrations_and_pooling(self) -> None:
        pg_db = DatabaseAdapter(
            backend="postgres",
            dsn="postgresql://fake/ecotrace",
            connect_fn=lambda _dsn: _FakePGConn(),
            pool_size=2,
        )
        try:
            self.assertTrue(pg_db.ping())
            self.assertEqual(pg_db.get_applied_versions(), [100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110])
            store = PlatformStore(db=pg_db)
            org = store.create_organization("PG Tenant")
            proj = store.create_project("PG Project", tenant_id=org.org_id)
            raw, rec = store.issue_api_key(proj.project_id, scopes=("ingest", "dashboard"))
            self.assertIsNotNone(store.verify_api_key(raw))
            self.assertEqual(rec.tenant_id, org.org_id)

            # Project policy update & cross-tenant isolation
            org_b = store.create_organization("Other Tenant")
            self.assertIsNone(
                store.update_project_policy(
                    proj.project_id,
                    tenant_id=org_b.org_id,
                    retention_days=7,
                )
            )
            updated = store.update_project_policy(
                proj.project_id,
                tenant_id=org.org_id,
                retention_days=30,
                capture_content_allowed=True,
                environment="staging",
            )
            self.assertIsNotNone(updated)
            assert updated is not None
            self.assertEqual(updated.retention_days, 30)
            self.assertTrue(updated.capture_content_allowed)
            self.assertEqual(updated.environment, "staging")

            cleared = store.update_project_policy(
                proj.project_id, tenant_id=org.org_id, retention_days=None
            )
            self.assertIsNotNone(cleared)
            assert cleared is not None
            self.assertIsNone(cleared.retention_days)

            with self.assertRaises(StorageError):
                store.update_project_policy(
                    proj.project_id, tenant_id=org.org_id, retention_days=-1
                )
            with self.assertRaises(StorageError):
                store.update_project_policy(
                    proj.project_id, tenant_id=org.org_id, environment="   "
                )
        finally:
            pg_db.close()

    def test_postgres_pool_discards_broken_connections_and_checks_current_schema(self) -> None:
        observed_sql: List[str] = []
        created_conns: List[Any] = []

        class _TrackingPGConn(_FakePGConn):
            def __init__(self, fail_queries: bool = False) -> None:
                super().__init__()
                self.closed = False
                self.fail_queries = fail_queries

            def cursor(self) -> Any:
                parent = self

                class _Cur(_FakePGCursor):
                    def execute(self, sql: str, params: Tuple[Any, ...] = ()) -> None:
                        observed_sql.append(sql)
                        if parent.fail_queries and "SELECT 1" in sql:
                            raise RuntimeError("simulated broken PG connection")
                        super().execute(sql, params)

                return _Cur(self._db)

            def close(self) -> None:
                self.closed = True
                super().close()

        def _connect(_dsn: str) -> Any:
            # First connection works for migrations, then we'll mark it failing
            c = _TrackingPGConn(fail_queries=False)
            created_conns.append(c)
            return c

        pg_db = DatabaseAdapter(
            backend="postgres",
            dsn="postgresql://fake/ecotrace",
            connect_fn=_connect,
            pool_size=2,
        )
        try:
            # Verify schema-aware column check SQL
            with pg_db.connection() as conn:
                self.assertTrue(pg_db._column_exists(conn, "projects", "tenant_id"))
            self.assertTrue(
                any("table_schema = current_schema()" in s for s in observed_sql)
            )

            # Simulate broken connection during query -> must be closed & discarded, not pooled
            first_conn = created_conns[0]
            first_conn.fail_queries = True
            with self.assertRaises(RuntimeError):
                pg_db.fetchone("SELECT 1 AS ok")
            self.assertTrue(first_conn.closed)

            # Next query creates a fresh healthy connection instead of reusing closed one
            row = pg_db.fetchone("SELECT 1 AS ok")
            self.assertIsNotNone(row)
            self.assertEqual(int(row[0]), 1)
            self.assertGreaterEqual(len(created_conns), 2)
            self.assertFalse(created_conns[-1].closed)

            # Pre-closed connection sitting in pool is also skipped cleanly
            created_conns[-1].closed = True
            row2 = pg_db.fetchone("SELECT 1 AS ok")
            self.assertIsNotNone(row2)
            self.assertEqual(int(row2[0]), 1)
        finally:
            pg_db.close()


if __name__ == "__main__":
    unittest.main()
