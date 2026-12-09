"""Unit tests for PostgreSQL DSN normalization and libpq compatibility."""

from __future__ import annotations

import unittest
from typing import Any, List
from unittest.mock import patch

from ecotrace.exceptions import StorageError
from ecotrace.storage.database import DatabaseAdapter, _default_pg_connect, normalize_postgres_dsn
from ecotrace.storage.postgres import PostgresStorage


class _DummyCursor:
    def __init__(self) -> None:
        self.description = None

    def execute(self, _sql: str, _params: Any = ()) -> None:
        return None

    def fetchall(self) -> List[Any]:
        return [(100,), (101,), (102,)]

    def fetchone(self) -> Any:
        return None


class _DummyPGConn:
    def __init__(self) -> None:
        self.closed = False
        self.broken = False

    def cursor(self) -> _DummyCursor:
        return _DummyCursor()

    def commit(self) -> None:
        return None

    def rollback(self) -> None:
        return None

    def close(self) -> None:
        self.closed = True


class TestPostgresDsnNormalization(unittest.TestCase):
    def test_preserves_valid_uris_and_percent_encoded_passwords(self) -> None:
        valid_dsns = [
            "postgresql://ecotrace_test:simplepass@127.0.0.1:5432/ecotrace_disposable_test",
            "postgres://ecotrace_test:p%40ss%2F%3F@127.0.0.1:5432/ecotrace_disposable_test?sslmode=disable",
            "postgresql://ecotrace_test@127.0.0.1:5432/ecotrace_disposable_test",
            "postgresql:///ecotrace_disposable_test?host=/var/run/postgresql",
            "postgresql://ecotrace_test:p%2540ss@127.0.0.1:5432/ecotrace_disposable_test",
        ]
        for dsn in valid_dsns:
            self.assertEqual(normalize_postgres_dsn(dsn), dsn)

    def test_encodes_literal_at_in_uri_password_without_double_encoding(self) -> None:
        # Trailing '@' in password (previously caused libpq to parse '@127.0.0.1' as Unix socket)
        self.assertEqual(
            normalize_postgres_dsn(
                "postgresql://ecotrace_test:pw@@127.0.0.1:5432/ecotrace_disposable_test"
            ),
            "postgresql://ecotrace_test:pw%40@127.0.0.1:5432/ecotrace_disposable_test",
        )
        # Multiple '@' in password + query string + postgres:// scheme
        self.assertEqual(
            normalize_postgres_dsn(
                "  postgres://user:a@b@c@@127.0.0.1:5432/db?sslmode=require  "
            ),
            "postgres://user:a%40b%40c%40@127.0.0.1:5432/db?sslmode=require",
        )
        # Mixed percent-encoded and literal '@' in password
        self.assertEqual(
            normalize_postgres_dsn(
                "postgresql://user:p%40s@s@127.0.0.1:5432/db"
            ),
            "postgresql://user:p%40s%40s@127.0.0.1:5432/db",
        )
        # IPv6 host preserved
        self.assertEqual(
            normalize_postgres_dsn("postgresql://user:p@ss@[::1]:5432/db"),
            "postgresql://user:p%40ss@[::1]:5432/db",
        )

    def test_preserves_key_value_libpq_dsn(self) -> None:
        kv_dsn = "host=127.0.0.1 port=5432 dbname=ecotrace_disposable_test user=ecotrace_test password='pw@'"
        self.assertEqual(normalize_postgres_dsn(kv_dsn), kv_dsn)

    def test_psycopg_conninfo_parses_normalized_dsn_as_tcp_host(self) -> None:
        try:
            from psycopg.conninfo import conninfo_to_dict
        except ImportError:
            self.skipTest("psycopg not installed")

        raw = "postgresql://ecotrace_test:test@pw@@127.0.0.1:5432/ecotrace_disposable_test"
        normalized = normalize_postgres_dsn(raw)
        parsed = conninfo_to_dict(normalized)
        self.assertEqual(parsed.get("host"), "127.0.0.1")
        self.assertEqual(parsed.get("port"), "5432")
        self.assertEqual(parsed.get("user"), "ecotrace_test")
        self.assertEqual(parsed.get("dbname"), "ecotrace_disposable_test")
        self.assertEqual(parsed.get("password"), "test@pw@")

    def test_database_adapter_and_postgres_storage_pass_normalized_dsn(self) -> None:
        seen_dsns: List[str] = []

        def _fake_connect(dsn: str) -> Any:
            seen_dsns.append(dsn)
            return _DummyPGConn()

        raw = "postgresql://ecotrace_test:pw@@127.0.0.1:5432/ecotrace_disposable_test"
        expected = "postgresql://ecotrace_test:pw%40@127.0.0.1:5432/ecotrace_disposable_test"

        adapter = DatabaseAdapter(
            backend="postgres",
            dsn=raw,
            connect_fn=_fake_connect,
            run_migrations=False,
        )
        adapter.close()

        storage = PostgresStorage(
            raw,
            connect_fn=_fake_connect,
            initialize_schema=False,
        )
        storage._conn.broken = True
        storage._ensure_conn()
        storage.close()

        self.assertEqual(seen_dsns, [expected, expected, expected])

    def test_whitespace_only_dsn_rejected_by_database_adapter(self) -> None:
        with self.assertRaises(StorageError):
            DatabaseAdapter(backend="postgres", dsn="   ", connect_fn=lambda _d: _DummyPGConn())

    def test_default_pg_connect_normalizes_before_calling_driver(self) -> None:
        captured: List[str] = []

        class _FakePsycopg:
            @staticmethod
            def connect(dsn: str) -> Any:
                captured.append(dsn)
                return _DummyPGConn()

        with patch("builtins.__import__", return_value=_FakePsycopg()):
            _default_pg_connect("postgresql://u:p@@127.0.0.1:5432/db")

        self.assertEqual(captured, ["postgresql://u:p%40@127.0.0.1:5432/db"])
