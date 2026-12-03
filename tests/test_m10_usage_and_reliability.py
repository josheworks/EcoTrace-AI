"""M10 Reliability, Persistent Usage Ledger, Retention Deletion, and PostgresStorage Tests."""

from __future__ import annotations

import os
import sqlite3
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from typing import Any, List, Tuple

from fastapi.testclient import TestClient

from ecotrace import EcoTrace, EcoTraceConfig, ProviderAttempt, Span, TelemetryStatus, Trace
from ecotrace.dashboard.app import create_app
from ecotrace.platform import (
    DeploymentConfig,
    PersistentUsageLedger,
    QuotaPolicy,
    TelemetryBatchProcessor,
    UsageMeter,
    enforce_retention,
)
from ecotrace.storage.memory import MemoryStorage
from ecotrace.storage.postgres import PostgresStorage
from ecotrace.storage.sqlite import SQLiteStorage


class _FakePGCursor:
    """In-memory SQLite DBAPI adapter simulating PostgreSQL dialect queries."""

    def __init__(self, sqlite_conn: sqlite3.Connection) -> None:
        self._conn = sqlite_conn
        self._last: sqlite3.Cursor | None = None
        self.rowcount = 0

    def execute(self, sql: str, params: Tuple[Any, ...] = ()) -> None:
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


def _sample_trace(
    trace_id: str,
    *,
    project: str = "proj-a",
    started_at: datetime | None = None,
    tokens: int = 30,
    with_retry: bool = False,
) -> Trace:
    ts = started_at or datetime.now(timezone.utc)
    attempts = [
        ProviderAttempt(
            provider="groq",
            model="llama-3.3-70b-versatile",
            attempt_number=1,
            started_at=ts,
            ended_at=ts + timedelta(milliseconds=40),
            latency_ms=40.0,
            status=TelemetryStatus.ERROR.value if with_retry else TelemetryStatus.SUCCESS.value,
            error_type="RateLimitError" if with_retry else None,
            is_retry=False,
            reported_input_tokens=None if with_retry else 20,
            reported_output_tokens=None if with_retry else max(0, tokens - 20),
            reported_total_tokens=None if with_retry else tokens,
            usage_available=not with_retry,
            usage_source="unavailable" if with_retry else "provider_reported",
        )
    ]
    if with_retry:
        attempts.append(
            ProviderAttempt(
                provider="groq",
                model="llama-3.3-70b-versatile",
                attempt_number=2,
                started_at=ts + timedelta(milliseconds=50),
                ended_at=ts + timedelta(milliseconds=90),
                latency_ms=40.0,
                status=TelemetryStatus.SUCCESS.value,
                is_retry=True,
                reported_input_tokens=20,
                reported_output_tokens=max(0, tokens - 20),
                reported_total_tokens=tokens,
                usage_available=True,
                usage_source="provider_reported",
            )
        )
    return Trace(
        trace_id=trace_id,
        project=project,
        name="agent_turn",
        started_at=ts,
        ended_at=ts + timedelta(milliseconds=100),
        duration_ms=100.0,
        status=TelemetryStatus.SUCCESS.value,
        spans=[
            Span(
                trace_id=trace_id,
                name="llm",
                started_at=ts,
                ended_at=ts + timedelta(milliseconds=100),
                duration_ms=100.0,
                status=TelemetryStatus.SUCCESS.value,
                attempts=attempts,
            )
        ],
    )


class TestM10UsageAndReliability(unittest.TestCase):
    """Tests persistent usage ledger, retention deletion, PostgresStorage CRUD, and batch stress."""

    def setUp(self) -> None:
        tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self.db_path = tmp.name
        tmp.close()

    def tearDown(self) -> None:
        for ext in ("", "-wal", "-shm"):
            p = f"{self.db_path}{ext}"
            if os.path.exists(p):
                os.unlink(p)

    def test_persistent_usage_ledger_idempotency_time_bounds_quotas_and_restart(self) -> None:
        t0 = datetime(2026, 1, 10, 12, 0, tzinfo=timezone.utc)
        t1 = t0 + timedelta(hours=2)

        ledger = PersistentUsageLedger(db_path=self.db_path)
        self.assertTrue(ledger.record_trace_ingestion(_sample_trace("tr-1", started_at=t0, tokens=50)))
        # Duplicate trace_id for the same project must be idempotent
        self.assertFalse(ledger.record_trace_ingestion(_sample_trace("tr-1", started_at=t0, tokens=50)))
        self.assertTrue(
            ledger.record_trace_ingestion(
                _sample_trace("tr-2", started_at=t1, tokens=100, with_retry=True)
            )
        )
        ledger.record_sdk_events("proj-a", count=5)
        ledger.close()

        # Reopen across simulated restart
        reopened = PersistentUsageLedger(db_path=self.db_path)
        try:
            usage = reopened.get_project_usage("proj-a")
            self.assertEqual(usage["logical_requests"], 2)
            self.assertEqual(usage["provider_attempts"], 3)
            self.assertEqual(usage["retry_attempts"], 1)
            self.assertEqual(usage["reported_total_tokens"], 150)
            self.assertEqual(usage["sdk_events_recorded"], 5)

            bounded = reopened.get_project_usage(
                "proj-a",
                start_time=t0 + timedelta(hours=1),
                end_time=t1 + timedelta(minutes=1),
            )
            self.assertEqual(bounded["logical_requests"], 1)
            self.assertEqual(bounded["reported_total_tokens"], 100)

            audit = reopened.get_audit_trail("proj-a")
            self.assertEqual(len(audit), 2)
            self.assertEqual(audit[0]["trace_id"], "tr-2")

            q_ok = reopened.check_quota("proj-a", QuotaPolicy(max_logical_requests=5, max_reported_tokens=200))
            self.assertTrue(q_ok.allowed)

            q_tok_fail = reopened.check_quota("proj-a", QuotaPolicy(max_reported_tokens=150))
            self.assertFalse(q_tok_fail.allowed)
            self.assertIn("token", (q_tok_fail.reason or "").lower())

            q_req_fail = reopened.check_quota("proj-a", QuotaPolicy(max_logical_requests=2))
            self.assertFalse(q_req_fail.allowed)
        finally:
            reopened.close()

    def test_api_usage_and_audit_endpoints_persist_across_restarts(self) -> None:
        app1 = create_app(db_path=self.db_path, admin_token="adm-tok")
        try:
            c1 = TestClient(app1)
            proj = c1.post(
                "/api/v1/projects",
                headers={"X-Admin-Token": "adm-tok"},
                json={"name": "billing-test"},
            ).json()
            headers = {"X-API-Key": proj["api_key"]}
            pid = proj["project"]["project_id"]

            r = c1.post(
                "/api/v1/telemetry/traces",
                headers=headers,
                json=_sample_trace("api-tr-1", project=pid, tokens=80).to_dict(),
            )
            self.assertEqual(r.status_code, 200)
            # Duplicate ingestion of the exact same trace_id
            r_dup = c1.post(
                "/api/v1/telemetry/traces",
                headers=headers,
                json=_sample_trace("api-tr-1", project=pid, tokens=80).to_dict(),
            )
            self.assertEqual(r_dup.status_code, 200)
        finally:
            app1.state.usage_ledger.close()
            app1.state.service.close()
            app1.state.platform_store.close()

        # Restart app on the same SQLite DB
        app2 = create_app(db_path=self.db_path, admin_token="adm-tok")
        try:
            c2 = TestClient(app2)
            usage = c2.get("/api/v1/usage", headers=headers)
            self.assertEqual(usage.status_code, 200)
            body = usage.json()
            self.assertEqual(body["source"], "persistent_usage_ledger")
            self.assertEqual(body["logical_requests"], 1)
            self.assertEqual(body["tokens"]["total_tokens"], 80)

            audit = c2.get("/api/v1/usage/audit", headers=headers)
            self.assertEqual(audit.status_code, 200)
            self.assertEqual(len(audit.json()["entries"]), 1)
        finally:
            app2.state.usage_ledger.close()
            app2.state.service.close()
            app2.state.platform_store.close()

    def test_enforce_retention_actually_deletes_expired_records(self) -> None:
        now = datetime(2026, 2, 1, 0, 0, tzinfo=timezone.utc)
        for backend_name, store in (
            ("sqlite", SQLiteStorage(self.db_path)),
            ("memory", MemoryStorage()),
        ):
            try:
                old_tr = _sample_trace(f"{backend_name}-old", started_at=now - timedelta(days=45))
                new_tr = _sample_trace(f"{backend_name}-new", started_at=now - timedelta(days=2))
                store.save_trace(old_tr)
                store.save_trace(new_tr)

                dry = enforce_retention(store, project="proj-a", retention_days=30, now=now, dry_run=True)
                self.assertEqual(dry, 1)
                self.assertEqual(store.count_traces(project="proj-a"), 2)

                deleted = enforce_retention(store, project="proj-a", retention_days=30, now=now)
                self.assertEqual(deleted, 1)
                self.assertEqual(store.count_traces(project="proj-a"), 1)
                self.assertIsNone(store.get_trace(f"{backend_name}-old"))
                self.assertIsNotNone(store.get_trace(f"{backend_name}-new"))
            finally:
                if hasattr(store, "close"):
                    store.close()

    def test_postgres_storage_full_trace_span_attempt_crud_and_retention(self) -> None:
        pg = PostgresStorage("postgresql://fake/db", connect_fn=lambda _dsn: _FakePGConn())
        try:
            now = datetime.now(timezone.utc)
            tr1 = _sample_trace("pg-1", project="alpha", started_at=now - timedelta(days=20), with_retry=True)
            tr2 = _sample_trace("pg-2", project="alpha", started_at=now - timedelta(days=1))
            tr3 = _sample_trace("pg-3", project="beta", started_at=now)
            pg.save_trace(tr1)
            pg.save_trace(tr2)
            pg.save_trace(tr3)

            self.assertEqual(pg.count_traces(project="alpha"), 2)
            self.assertEqual(pg.count_traces(project="beta"), 1)

            fetched = pg.get_trace("pg-1")
            self.assertIsNotNone(fetched)
            assert fetched is not None
            self.assertEqual(len(fetched.spans), 1)
            self.assertEqual(len(fetched.spans[0].attempts), 2)

            alpha_traces = pg.get_traces(project="alpha", limit=1, offset=0)
            self.assertEqual(len(alpha_traces), 1)

            spans = pg.get_spans("pg-1")
            self.assertEqual(len(spans), 1)
            extra_span = Span(trace_id="pg-1", span_id="sp-extra", name="postprocess")
            pg.save_span(extra_span)
            self.assertEqual(len(pg.get_spans("pg-1")), 2)

            extra_att = ProviderAttempt(
                attempt_id="att-extra",
                trace_id="pg-1",
                span_id="sp-extra",
                provider="openrouter",
                model="openai/gpt-4o-mini",
                status=TelemetryStatus.SUCCESS.value,
            )
            pg.save_attempt(extra_att)
            or_attempts = pg.get_attempts(trace_id="pg-1", provider="openrouter")
            self.assertEqual(len(or_attempts), 1)
            self.assertEqual(or_attempts[0].attempt_id, "att-extra")

            deleted = pg.delete_traces_before("alpha", now - timedelta(days=10))
            self.assertEqual(deleted, 1)
            self.assertEqual(pg.count_traces(project="alpha"), 1)
            self.assertEqual(pg.count_traces(project="beta"), 1)
        finally:
            pg.close()

    def test_batch_processor_stress_overflow_failure_and_clean_shutdown(self) -> None:
        # 1) Queue overflow + drop callbacks
        mem = MemoryStorage()
        drops: list[str] = []
        proc_full = TelemetryBatchProcessor(
            mem,
            max_queue_size=2,
            batch_size=10,
            flush_interval_seconds=5.0,
            on_drop=lambda t: drops.append(t.trace_id),
        )
        # Without starting worker, queue fills cleanly at 2
        self.assertTrue(proc_full.enqueue(_sample_trace("q-1")))
        self.assertTrue(proc_full.enqueue(_sample_trace("q-2")))
        self.assertFalse(proc_full.enqueue(_sample_trace("q-3")))
        self.assertEqual(proc_full.dropped_count, 1)
        self.assertEqual(drops, ["q-3"])

        # 2) Failing storage does not crash worker and tracks failed_count + last_error
        class _FlakyStorage(MemoryStorage):
            def __init__(self) -> None:
                super().__init__()
                self.calls = 0

            def save_trace(self, trace: Trace) -> None:
                self.calls += 1
                if trace.trace_id == "bad-1":
                    raise RuntimeError("simulated transient storage error")
                super().save_trace(trace)

        flaky = _FlakyStorage()
        errs: list[BaseException] = []
        proc_flaky = TelemetryBatchProcessor(
            flaky,
            max_queue_size=50,
            batch_size=5,
            flush_interval_seconds=0.05,
            on_error=errs.append,
        )
        with proc_flaky:
            proc_flaky.enqueue(_sample_trace("bad-1"))
            proc_flaky.enqueue(_sample_trace("good-1"))
            proc_flaky.flush(timeout=2.0)

        self.assertEqual(proc_flaky.failed_count, 1)
        self.assertEqual(proc_flaky.processed_count, 1)
        self.assertIn("simulated transient storage error", proc_flaky.last_error or "")
        self.assertEqual(len(errs), 1)
        self.assertEqual(flaky.count_traces(), 1)
        self.assertFalse(proc_flaky.stats()["worker_alive"])

        # 3) 500-trace burst + persistent ledger + zero leaked worker threads
        ledger = PersistentUsageLedger(db_path=self.db_path)
        meter = UsageMeter(ledger=ledger)
        store = SQLiteStorage(self.db_path)
        baseline_threads = threading.active_count()
        try:
            proc_stress = TelemetryBatchProcessor(
                store,
                max_queue_size=1000,
                batch_size=50,
                flush_interval_seconds=0.02,
                usage_meter=meter,
            )
            proc_stress.start()
            for i in range(500):
                self.assertTrue(proc_stress.enqueue(_sample_trace(f"stress-{i}", tokens=10)))
            proc_stress.flush_and_stop(timeout=10.0)
            stats = proc_stress.stats()
            self.assertEqual(stats["processed_count"], 500)
            self.assertEqual(stats["failed_count"], 0)
            self.assertEqual(stats["dropped_count"], 0)
            self.assertFalse(stats["worker_alive"])
            self.assertLessEqual(threading.active_count(), baseline_threads)
            self.assertEqual(store.count_traces(project="proj-a"), 500)
            self.assertEqual(ledger.get_project_usage("proj-a")["logical_requests"], 500)
        finally:
            store.close()
            ledger.close()


if __name__ == "__main__":
    unittest.main()
