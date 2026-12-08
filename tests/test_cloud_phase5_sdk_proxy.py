"""Tests for Phase 5: SDK Cloud Transport, Reliability (Retries/Outages) & Proxy Compatibility."""

from __future__ import annotations

import os
import tempfile
import unittest

from fastapi.testclient import TestClient

from ecotrace import EcoTrace, EcoTraceConfig
from ecotrace.dashboard.app import create_app
from ecotrace.events import IntegrationSource, build_proxy_unified_event
from ecotrace.exceptions import ConfigurationError
from ecotrace.platform.deployment import DeploymentConfig
from ecotrace.transport import CloudEventExporter, TransportResponse


class TestPhase5SDKCloudAndProxy(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self.db_path = tmp.name
        tmp.close()
        self.app = create_app(
            db_path=self.db_path,
            deployment_config=DeploymentConfig(
                mode="saas",
                sqlite_path=self.db_path,
                admin_token="adm-secret",
            ),
        )
        self.client = TestClient(self.app)
        org = self.client.post(
            "/api/v1/organizations",
            headers={"X-Admin-Token": "adm-secret"},
            json={"name": "SDK Tenant", "capture_content_allowed": True},
        ).json()
        self.api_key = org["api_key"]
        self.tenant_id = org["organization"]["org_id"]
        self.project_id = org["project"]["project_id"]

    def tearDown(self) -> None:
        self.app.state.pipeline.stop()
        self.app.state.service.close()
        self.app.state.usage_ledger.close()
        self.app.state.platform_store.close()
        self.app.state.db.close()
        for suffix in ("", "-wal", "-shm"):
            p = self.db_path + suffix
            if os.path.exists(p):
                os.remove(p)

    def _testclient_send_fn(self, url: str, headers: dict, body: bytes, timeout: float) -> TransportResponse:
        path = "/api/v1/ingest/batch"
        resp = self.client.post(path, content=body, headers=headers)
        return TransportResponse(status_code=resp.status_code, body=resp.text)

    def test_sdk_to_cloud_end_to_end_track_and_trace(self) -> None:
        with self.assertRaises(ConfigurationError):
            EcoTrace(endpoint="https://cloud.ecotrace.test")  # missing api_key

        with EcoTrace(
            api_key=self.api_key,
            endpoint="https://cloud.ecotrace.test",
            environment="production",
            batch_size=2,
            flush_interval_seconds=0.05,
            cloud_send_fn=self._testclient_send_fn,
        ) as eco:
            eco.track(
                provider="openai",
                model="gpt-4o-mini",
                prompt="Classify ticket #1",
                response={"choices": [{"message": {"content": "Billing"}}], "usage": {"prompt_tokens": 12, "completion_tokens": 3, "total_tokens": 15}},
                latency_ms=95.0,
            )
            with eco.start_trace(name="rag_chat") as tr:
                with tr.start_span("llm", kind="llm") as sp:
                    sp.record_attempt(
                        provider="openai",
                        model="gpt-4o-mini",
                        prompt="Classify ticket #1",
                        input_tokens=12,
                        output_tokens=3,
                        latency_ms=80.0,
                    )
            eco.flush(timeout=3.0)
            stats = eco.cloud_stats
            self.assertIsNotNone(stats)
            assert stats is not None
            self.assertEqual(stats["sent_count"], 2)
            self.assertEqual(stats["failed_count"], 0)

        # Verify events and exact duplicate detection materialized in Cloud DB
        ov = self.client.get("/api/v1/overview", headers={"X-API-Key": self.api_key}).json()
        self.assertEqual(ov["observed"]["total_requests"], 2)
        self.assertEqual(ov["observed"]["total_tokens"], 30)
        self.assertEqual(ov["duplicates"]["duplicate_requests"], 1)

    def test_retry_backoff_cloud_outage_and_bounded_buffer(self) -> None:
        calls = {"n": 0}

        def flaky_send(_url: str, _headers: dict, _body: bytes, _timeout: float) -> TransportResponse:
            calls["n"] += 1
            if calls["n"] < 3:
                return TransportResponse(status_code=503, body="Service Unavailable")
            return TransportResponse(
                status_code=200,
                body='{"accepted_count": 1, "duplicate_count": 0, "rejected_count": 0}',
            )

        exp = CloudEventExporter(
            endpoint="https://cloud.ecotrace.test",
            api_key=self.api_key,
            batch_size=1,
            flush_interval_seconds=0.02,
            max_retries=3,
            retry_backoff_base=0.01,
            send_fn=flaky_send,
        )
        exp.enqueue({"provider": "openai", "model": "gpt-4o-mini"})
        exp.flush(timeout=3.0)
        st = exp.stats()
        exp.close()
        self.assertEqual(st["retried_count"], 2)
        self.assertEqual(st["sent_count"], 1)
        self.assertEqual(st["failed_count"], 0)

        # Complete outage never blocks host app and tracks failed_count + error diagnostics
        def down_send(_url: str, _headers: dict, _body: bytes, _timeout: float) -> TransportResponse:
            raise TimeoutError("Connection timed out")

        eco = EcoTrace(
            api_key=self.api_key,
            endpoint="https://cloud.ecotrace.test",
            batch_size=1,
            flush_interval_seconds=0.02,
            max_retries=1,
            max_buffer_size=2,
            cloud_send_fn=down_send,
        )
        eco.config.retry_backoff_base = 0.01
        eco.track(provider="openai", model="gpt-4o-mini", prompt="p1")
        eco.flush(timeout=2.0)
        eco.close()
        self.assertGreaterEqual(eco.telemetry_error_count, 1)

        # Bounded buffer accounting (no silent loss)
        slow_exp = CloudEventExporter(
            endpoint="https://cloud.ecotrace.test",
            api_key=self.api_key,
            max_buffer_size=2,
            flush_interval_seconds=5.0,
            send_fn=lambda *_: TransportResponse(status_code=200, body="{}"),
        )
        slow_exp.close()
        accepted = slow_exp.enqueue({"provider": "openai", "model": "gpt-4o"})
        self.assertFalse(accepted)
        self.assertEqual(slow_exp.stats()["dropped_count"], 1)

    def test_proxy_compatible_unified_event_ingestion(self) -> None:
        proxy_evt = build_proxy_unified_event(
            provider="openai",
            model="gpt-4o",
            tenant_id=self.tenant_id,
            project_id=self.project_id,
            endpoint="/v1/chat/completions",
            http_method="POST",
            response_status=200,
            latency_ms=215.0,
            prompt=[{"role": "user", "content": "Proxy health prompt"}],
            usage={"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
            finish_reason="stop",
            metadata={"Authorization": "Bearer secret-upstream-key"},
        )
        self.assertEqual(proxy_evt.integration_source, IntegrationSource.PROXY.value)
        res = self.client.post(
            "/api/v1/ingest/events",
            headers={"X-API-Key": self.api_key},
            json=proxy_evt.to_dict(include_content=False),
        )
        self.assertEqual(res.status_code, 200)
        events = self.client.get(
            "/api/v1/events?integration_source=proxy",
            headers={"X-API-Key": self.api_key},
        ).json()
        self.assertEqual(events["total"], 1)
        self.assertEqual(events["events"][0]["integration_source"], "proxy")
        self.assertNotIn("Authorization", events["events"][0]["metadata"])

    def test_partial_batch_rejection_records_error_and_close_interrupts_backoff(self) -> None:
        errors: list[str] = []

        def partial_send(_url: str, _headers: dict, _body: bytes, _timeout: float) -> TransportResponse:
            return TransportResponse(
                status_code=207,
                body='{"accepted_count": 1, "duplicate_count": 0, "rejected_count": 1}',
            )

        exp = CloudEventExporter(
            endpoint="https://cloud.ecotrace.test",
            api_key=self.api_key,
            batch_size=2,
            flush_interval_seconds=0.02,
            send_fn=partial_send,
            on_error=errors.append,
        )
        exp.enqueue({"provider": "openai", "model": "gpt-4o-mini"})
        exp.enqueue({"provider": "", "model": "gpt-4o-mini"})
        exp.flush(timeout=2.0)
        st = exp.stats()
        exp.close()
        self.assertEqual(st["sent_count"], 1)
        self.assertEqual(st["failed_count"], 1)
        self.assertTrue(any("Partial batch rejection" in e for e in errors))

        # Shutdown interrupts long backoff wait quickly
        import time

        def always_503(_url: str, _headers: dict, _body: bytes, _timeout: float) -> TransportResponse:
            return TransportResponse(status_code=503, body="down")

        slow_retry = CloudEventExporter(
            endpoint="https://cloud.ecotrace.test",
            api_key=self.api_key,
            batch_size=1,
            flush_interval_seconds=0.02,
            max_retries=5,
            retry_backoff_base=8.0,
            send_fn=always_503,
        )
        slow_retry.enqueue({"provider": "openai", "model": "gpt-4o-mini"})
        time.sleep(0.08)
        t0 = time.monotonic()
        slow_retry.close(timeout=2.0)
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 2.0)

    def test_shutdown_drains_and_retries_transient_failure_within_budget(self) -> None:
        attempts = {"n": 0}

        def transient_503(_url: str, headers: dict, body: bytes, timeout: float) -> TransportResponse:
            attempts["n"] += 1
            if attempts["n"] == 1:
                return TransportResponse(status_code=503, body="transient")
            return self._testclient_send_fn(_url, headers, body, timeout)

        eco = EcoTrace(
            api_key=self.api_key,
            endpoint="https://cloud.ecotrace.test",
            batch_size=10,
            flush_interval_seconds=5.0,
            max_retries=2,
            cloud_send_fn=transient_503,
        )
        eco._exporter._backoff_base = 0.03
        eco.track(provider="openai", model="gpt-4o-mini", prompt="shutdown drain retry test")
        eco.close()
        st = eco.cloud_stats
        self.assertIsNotNone(st)
        assert st is not None
        self.assertEqual(st["sent_count"], 1)
        self.assertEqual(st["failed_count"], 0)
        self.assertEqual(st["retried_count"], 1)
        ev = self.client.get("/api/v1/events", headers={"X-API-Key": self.api_key}).json()
        self.assertEqual(ev["total"], 1)


if __name__ == "__main__":
    unittest.main()
