"""Comprehensive M7 tests for Self-Hosted Config, Batch Processor, Metering, Retention, and PostgresStorage."""

from __future__ import annotations

import os
import sqlite3
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from typing import Any, List, Tuple

from ecotrace import EcoTrace, EcoTraceConfig, ProviderAttempt, Span, TelemetryStatus, Trace
from ecotrace.platform import (
    DeploymentConfig,
    TelemetryBatchProcessor,
    UsageMeter,
    enforce_retention,
)
from ecotrace.storage.models import RequestEvent
from ecotrace.storage.postgres import POSTGRES_SCHEMA_SQL, PostgresStorage


class _FakePGCursor:
    """Minimal DBAPI cursor double wrapping SQLite to verify PostgresStorage SQL/bindings."""

    def __init__(self, sqlite_conn: sqlite3.Connection) -> None:
        self._conn = sqlite_conn
        self._last: sqlite3.Cursor | None = None
        self.rowcount = 0

    def execute(self, sql: str, params: Tuple[Any, ...] = ()) -> None:
        # Translate Postgres dialect markers for in-process DBAPI verification
        norm = (
            sql.replace("TIMESTAMPTZ", "TEXT")
            .replace("DOUBLE PRECISION", "REAL")
            .replace("JSONB", "TEXT")
            .replace("::jsonb", "")
            .replace("%s", "?")
        )
        self._last = self._conn.execute(norm, params)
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

    def close(self) -> None:
        self._db.close()


class TestM7DeploymentAndSaaS(unittest.TestCase):
    """Tests deployment config, background batch ingestion, usage metering, retention, and PostgresStorage."""

    def test_deployment_config_from_env_and_validation(self) -> None:
        old = dict(os.environ)
        try:
            os.environ["ECOTRACE_MODE"] = "saas"
            os.environ["ECOTRACE_HOST"] = "0.0.0.0"
            os.environ["ECOTRACE_PORT"] = "9000"
            os.environ["ECOTRACE_STORAGE_BACKEND"] = "postgres"
            os.environ["ECOTRACE_DATABASE_URL"] = "postgresql://localhost/ecotrace"
            os.environ["ECOTRACE_RETENTION_DAYS"] = "30"
            cfg = DeploymentConfig.from_env()
            self.assertEqual(cfg.mode, "saas")
            self.assertEqual(cfg.port, 9000)
            self.assertEqual(cfg.storage_backend, "postgres")
            self.assertEqual(cfg.retention_days, 30)
        finally:
            os.environ.clear()
            os.environ.update(old)

    def test_batch_processor_metering_and_retention(self) -> None:
        eco = EcoTrace(config=EcoTraceConfig(project="batch-proj"))
        meter = UsageMeter()
        proc = TelemetryBatchProcessor(
            eco.storage,
            max_queue_size=100,
            batch_size=5,
            flush_interval_seconds=0.05,
            usage_meter=meter,
        )
        proc.start()

        now = datetime.now(timezone.utc)
        for i in range(7):
            ts = now - timedelta(days=40 if i < 2 else 1)
            tr = Trace(
                trace_id=f"batch-{i}",
                project="batch-proj",
                name="chat",
                started_at=ts,
                ended_at=ts,
                duration_ms=50.0,
                status=TelemetryStatus.SUCCESS.value,
                spans=[
                    Span(
                        name="llm",
                        trace_id=f"batch-{i}",
                        attempts=[
                            ProviderAttempt(
                                provider="openai",
                                model="gpt-4o-mini",
                                status=TelemetryStatus.SUCCESS.value,
                                reported_input_tokens=10,
                                reported_output_tokens=5,
                                reported_total_tokens=15,
                                usage_available=True,
                            )
                        ],
                    )
                ],
            )
            self.assertTrue(proc.enqueue(tr))

        proc.flush_and_stop(timeout=3.0)
        self.assertEqual(proc.processed_count, 7)
        self.assertEqual(eco.storage.count_traces(project="batch-proj"), 7)

        usage = meter.get_usage("batch-proj")
        self.assertEqual(usage["ingested_traces"], 7)
        self.assertEqual(usage["ingested_attempts"], 7)
        self.assertEqual(usage["reported_tokens"], 105)

        expired = enforce_retention(
            eco.storage, project="batch-proj", retention_days=30, now=now
        )
        self.assertEqual(expired, 2)

    def test_postgres_storage_adapter_contract_and_isolation(self) -> None:
        self.assertIn("CREATE TABLE IF NOT EXISTS traces", POSTGRES_SCHEMA_SQL)
        pg = PostgresStorage(
            "postgresql://fake/ecotrace",
            connect_fn=lambda _dsn: _FakePGConn(),
        )
        ev = RequestEvent(
            provider="openai",
            model="gpt-4o-mini",
            prompt="hello pg",
            response="hi",
            project="pg-proj-a",
            input_tokens=5,
            output_tokens=5,
            total_tokens=10,
        )
        pg.save_event(ev)
        fetched = pg.get_event(ev.request_id)
        self.assertIsNotNone(fetched)
        assert fetched is not None
        self.assertEqual(fetched.project, "pg-proj-a")

        tr = Trace(
            trace_id="pg-tr-1",
            project="pg-proj-a",
            name="chat",
            spans=[
                Span(
                    name="llm",
                    trace_id="pg-tr-1",
                    attempts=[
                        ProviderAttempt(
                            provider="groq",
                            model="llama-3.3-70b",
                            status=TelemetryStatus.SUCCESS.value,
                        )
                    ],
                )
            ],
        )
        pg.save_trace(tr)
        deleted = pg.delete_project_data("pg-proj-a")
        self.assertGreaterEqual(deleted, 2)
        self.assertEqual(pg.count_events(), 0)
        pg.close()


if __name__ == "__main__":
    unittest.main()
