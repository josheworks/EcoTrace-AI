"""Phase 7 (P7-05, P7-06, P7-07) End-to-End Data Accuracy, Reliability & Deployment Tests."""

from __future__ import annotations

import json
import os
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List

import httpx
import uvicorn

from ecotrace import EcoTrace
from ecotrace.dashboard.app import create_app
from ecotrace.platform.deployment import DeploymentConfig
from ecotrace.storage.database import DatabaseAdapter
from tests.test_phase7_proxy_live import (
    _MockUpstreamState,
    _patch_mock_upstream_network,
    _start_mock_upstream,
)

ROOT = Path(__file__).resolve().parent.parent


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class TestPhase7AccuracyAndDeployment(unittest.TestCase):
    def test_p7_05_end_to_end_data_accuracy_sdk_proxy_and_db_ground_truth(self) -> None:
        upstream_state = _MockUpstreamState()
        upstream_srv, upstream_port = _start_mock_upstream(upstream_state)
        upstream_base = "https://mock-upstream.ecotrace.test/v1"
        net_patch = _patch_mock_upstream_network(upstream_port)

        tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        db_path = tmp.name
        tmp.close()

        port = _free_port()
        cfg = DeploymentConfig(
            mode="saas",
            host="127.0.0.1",
            port=port,
            sqlite_path=db_path,
            admin_token="p7-acc-admin",
            rate_limit_requests=500,
            proxy_allowed_upstreams=["https://mock-upstream.ecotrace.test"],
        )
        app = create_app(db_path=db_path, deployment_config=cfg)
        srv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
        t = threading.Thread(target=srv.run, daemon=True)
        t.start()

        base = f"http://127.0.0.1:{port}"
        try:
            deadline = time.monotonic() + 10.0
            while time.monotonic() < deadline:
                try:
                    if httpx.get(f"{base}/api/v1/health", timeout=0.5).status_code == 200:
                        break
                except Exception:
                    time.sleep(0.05)

            # Provision Alpha (Project 1 & Project 2) and Beta (Project 1)
            alpha = httpx.post(
                f"{base}/api/v1/organizations",
                headers={"X-Admin-Token": "p7-acc-admin"},
                json={"name": "Accuracy Alpha", "project_name": "Alpha P1", "capture_content_allowed": True},
            ).json()
            key_a1 = alpha["api_key"]
            proj_a1 = alpha["project"]["project_id"]
            tenant_a = alpha["organization"]["org_id"]

            alpha_p2 = httpx.post(
                f"{base}/api/v1/organizations/projects",
                headers={"X-API-Key": key_a1},
                json={"name": "Alpha P2", "capture_content_allowed": False},
            ).json()
            key_a2 = alpha_p2["api_key"]
            proj_a2 = alpha_p2["project"]["project_id"]

            beta = httpx.post(
                f"{base}/api/v1/organizations",
                headers={"X-Admin-Token": "p7-acc-admin"},
                json={"name": "Accuracy Beta", "project_name": "Beta P1"},
            ).json()
            key_b1 = beta["api_key"]
            proj_b1 = beta["project"]["project_id"]

            # 1. Deterministic SDK events into Alpha P1 (2 exact duplicate prompts + 1 unique)
            with EcoTrace(
                api_key=key_a1,
                endpoint=base,
                project="alpha-p1-sdk",
                capture_content=True,
                batch_size=3,
                flush_interval_seconds=0.05,
            ) as eco:
                for idx in range(2):
                    eco.track(
                        provider="openai",
                        model="gpt-4o-mini",
                        prompt="Deterministic prompt A",
                        response={
                            "choices": [{"message": {"content": "Reply A"}}],
                            "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
                        },
                        latency_ms=100.0 + idx * 20.0,
                    )
                eco.track(
                    provider="openai",
                    model="gpt-4o-mini",
                    prompt="Deterministic prompt B (no usage)",
                    response=None,
                    latency_ms=80.0,
                )
                eco.flush(timeout=5.0)
                self.assertEqual(eco.cloud_stats["sent_count"], 3)

            # 2. Deterministic Proxy events into Alpha P1 (2 events: 15+5=20 tokens each)
            proxy_headers = {
                "X-API-Key": key_a1,
                "Authorization": "Bearer sk-upstream",
                "X-EcoTrace-Upstream-URL": upstream_base,
            }
            for idx in range(2):
                pr = httpx.post(
                    f"{base}/v1/chat/completions",
                    headers=proxy_headers,
                    json={"model": "gpt-4o-mini", "messages": [{"role": "user", "content": f"Proxy msg {idx}"}]},
                    timeout=5.0,
                )
                self.assertEqual(pr.status_code, 200)

            # 3. Direct batch ingestion with timezone (+05:30) and replay idempotency + Beta isolation
            batch_res = httpx.post(
                f"{base}/api/v1/ingest/batch",
                headers={"X-API-Key": key_a1},
                json={
                    "events": [
                        {
                            "event_id": "evt_acc_tz_1",
                            "provider": "openai",
                            "model": "gpt-4o-mini",
                            "timestamp": "2026-11-30T01:00:00+05:30",  # 2026-11-29T19:30:00+00:00
                            "input_tokens": 40,
                            "output_tokens": 10,
                            "total_tokens": 50,
                            "total_cost": 0.005,
                            "latency_ms": 200.0,
                            "prompt": "TZ prompt 1",
                        },
                        {
                            "event_id": "evt_acc_tz_1",  # intentional replay
                            "provider": "openai",
                            "model": "gpt-4o-mini",
                            "timestamp": "2026-11-30T01:00:00+05:30",
                            "input_tokens": 40,
                            "output_tokens": 10,
                            "total_tokens": 50,
                            "total_cost": 0.005,
                            "latency_ms": 200.0,
                            "prompt": "TZ prompt 1",
                        },
                    ]
                },
            )
            self.assertEqual(batch_res.status_code, 200)
            b_json = batch_res.json()
            self.assertEqual(b_json["accepted_count"], 1)
            self.assertEqual(b_json["duplicate_count"], 1)
            self.assertEqual(b_json["rejected_count"], 0)

            # Seed Alpha P2 and Beta P1 separately
            httpx.post(
                f"{base}/api/v1/ingest/events",
                headers={"X-API-Key": key_a2},
                json={"provider": "groq", "model": "llama-3.3-70b", "input_tokens": 100, "output_tokens": 50, "latency_ms": 50.0, "prompt": "Alpha P2"},
            )
            httpx.post(
                f"{base}/api/v1/ingest/events",
                headers={"X-API-Key": key_b1},
                json={"provider": "openai", "model": "gpt-4o", "input_tokens": 500, "output_tokens": 100, "latency_ms": 300.0, "prompt": "Beta P1"},
            )

            # Baseline vs Optimized measurement on Alpha P1
            # Baseline window: 2026-11-29 UTC (evt_acc_tz_1: 50 tokens, $0.005)
            # Optimized window: now-5m..now+5m (3 SDK + 2 Proxy = 5 requests, 15+15+0+20+20=70 tokens, avg tokens/req lower? Wait total diff!)
            now_utc = datetime.now(timezone.utc)
            meas = httpx.post(
                f"{base}/api/v1/savings/measure",
                headers={"X-API-Key": key_a1},
                json={
                    "title": "Prompt caching rollout",
                    "category": "duplicate_request_caching",
                    "baseline_start": "2026-11-29T19:00:00+00:00",
                    "baseline_end": "2026-11-29T20:00:00+00:00",
                    "optimized_start": (now_utc - timedelta(minutes=5)).isoformat(),
                    "optimized_end": (now_utc + timedelta(minutes=5)).isoformat(),
                },
            )
            self.assertEqual(meas.status_code, 200)
            opt_rec = meas.json()["optimization_record"]
            self.assertTrue(opt_rec["verified"])
            self.assertEqual(opt_rec["baseline_requests"], 1)
            self.assertEqual(opt_rec["optimized_requests"], 5)

            # Ground truth SQLite query for Alpha P1
            con = sqlite3.connect(db_path)
            cur = con.cursor()
            gt = cur.execute(
                """
                SELECT COUNT(*), SUM(input_tokens), SUM(output_tokens), SUM(total_tokens),
                       SUM(total_cost), AVG(latency_ms)
                FROM unified_events
                WHERE tenant_id = ? AND project_id = ?
                """,
                (tenant_a, proj_a1),
            ).fetchone()
            det_cnt = cur.execute(
                "SELECT COUNT(*) FROM detections WHERE tenant_id = ? AND project_id = ?",
                (tenant_a, proj_a1),
            ).fetchone()[0]
            con.close()

            # Expected Alpha P1: 3 SDK + 2 Proxy + 1 Batch = 6 persisted rows
            # Tokens: 15 + 15 + None + 20 + 20 + 50 = 120 total (in: 10+10+15+15+40 = 90, out: 5+5+5+5+10 = 30)
            self.assertEqual(gt[0], 6)
            self.assertEqual(gt[1], 90)
            self.assertEqual(gt[2], 30)
            self.assertEqual(gt[3], 120)
            self.assertAlmostEqual(gt[4], 0.005, places=6)

            ov = httpx.get(f"{base}/api/v1/overview", headers={"X-API-Key": key_a1}).json()
            self.assertEqual(ov["observed"]["total_requests"], gt[0])
            self.assertEqual(ov["observed"]["total_input_tokens"], gt[1])
            self.assertEqual(ov["observed"]["total_output_tokens"], gt[2])
            self.assertEqual(ov["observed"]["total_tokens"], gt[3])
            self.assertAlmostEqual(ov["observed"]["reported_cost_usd"], gt[4], places=6)
            self.assertAlmostEqual(ov["observed"]["avg_latency_ms"], round(gt[5], 2), places=2)
            self.assertEqual(ov["duplicates"]["duplicate_requests"], 1)
            self.assertEqual(ov["estimated"]["identified_optimization_opportunities"], det_cnt)

            # Timezone query boundary check for evt_acc_tz_1 (+05:30 -> UTC 2026-11-29T19:30:00)
            tz_ev = httpx.get(
                f"{base}/api/v1/events",
                headers={"X-API-Key": key_a1},
                params={
                    "start_time": "2026-11-30T01:00:00+05:30",
                    "end_time": "2026-11-30T01:00:00+05:30",
                },
            ).json()
            self.assertEqual(tz_ev["total"], 1)
            self.assertEqual(tz_ev["events"][0]["event_id"], "evt_acc_tz_1")

            # Project isolation (Alpha P2 only sees 1 event, 150 tokens)
            ov_a2 = httpx.get(f"{base}/api/v1/overview", headers={"X-API-Key": key_a2}).json()
            self.assertEqual(ov_a2["observed"]["total_requests"], 1)
            self.assertEqual(ov_a2["observed"]["total_tokens"], 150)

            # Tenant isolation (Beta P1 only sees 1 event, 600 tokens)
            ov_b1 = httpx.get(f"{base}/api/v1/overview", headers={"X-API-Key": key_b1}).json()
            self.assertEqual(ov_b1["observed"]["total_requests"], 1)
            self.assertEqual(ov_b1["observed"]["total_tokens"], 600)
            self.assertNotEqual(proj_a1, proj_b1)
        finally:
            srv.should_exit = True
            t.join(timeout=5.0)
            upstream_srv.shutdown()
            upstream_srv.server_close()
            net_patch.close()
            for sfx in ("", "-wal", "-shm"):
                p = db_path + sfx
                if os.path.exists(p):
                    os.remove(p)

    def test_p7_07_live_subprocess_startup_graceful_shutdown_and_restart_persistence(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "deploy_test.db")
            port = _free_port()
            env = dict(os.environ)
            env.update(
                {
                    "ECOTRACE_MODE": "saas",
                    "ECOTRACE_HOST": "127.0.0.1",
                    "ECOTRACE_PORT": str(port),
                    "ECOTRACE_STORAGE_BACKEND": "sqlite",
                    "ECOTRACE_DB_PATH": db_path,
                    "ECOTRACE_ADMIN_TOKEN": "deploy-secret-token-xyz",
                    "ECOTRACE_LOG_LEVEL": "INFO",
                }
            )
            cmd = [
                sys.executable,
                "-m",
                "uvicorn",
                "ecotrace.dashboard.app:create_asgi_app",
                "--factory",
                "--host",
                "127.0.0.1",
                "--port",
                str(port),
            ]
            proc = subprocess.Popen(
                cmd,
                cwd=tmpdir,
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
            )
            base = f"http://127.0.0.1:{port}"
            try:
                deadline = time.monotonic() + 12.0
                healthy = False
                while time.monotonic() < deadline:
                    try:
                        r = httpx.get(f"{base}/api/v1/health", timeout=0.5)
                        if r.status_code == 200:
                            healthy = True
                            break
                    except Exception:
                        time.sleep(0.1)
                self.assertTrue(healthy, "Server failed to become healthy")

                # Check root, /health, /ecotrace/ UI, and unauthenticated SaaS gate
                self.assertEqual(httpx.get(f"{base}/health").status_code, 200)
                ui = httpx.get(f"{base}/ecotrace/")
                self.assertEqual(ui.status_code, 200)
                self.assertIn("view-overview", ui.text)
                self.assertEqual(httpx.get(f"{base}/api/overview").status_code, 401)

                org = httpx.post(
                    f"{base}/api/v1/organizations",
                    headers={"X-Admin-Token": "deploy-secret-token-xyz"},
                    json={"name": "Deploy Org"},
                ).json()
                api_key = org["api_key"]
                ing = httpx.post(
                    f"{base}/api/v1/ingest/events",
                    headers={"X-API-Key": api_key},
                    json={"provider": "openai", "model": "gpt-4o-mini", "prompt": "Survive restart", "input_tokens": 11, "output_tokens": 4},
                )
                self.assertEqual(ing.status_code, 200)
            finally:
                proc.send_signal(signal.SIGTERM)
                out, _ = proc.communicate(timeout=10.0)

            self.assertIn(proc.returncode, (0, -signal.SIGTERM), f"Unexpected shutdown exit:\n{out}")
            self.assertIn("Application shutdown complete.", out)
            self.assertNotIn("deploy-secret-token-xyz", out)
            self.assertNotIn(api_key, out)

            # Restart on same SQLite DB and verify persistence + idempotent migrations
            proc2 = subprocess.Popen(
                cmd,
                cwd=tmpdir,
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
            )
            try:
                deadline = time.monotonic() + 12.0
                while time.monotonic() < deadline:
                    try:
                        if httpx.get(f"{base}/api/v1/health", timeout=0.5).status_code == 200:
                            break
                    except Exception:
                        time.sleep(0.1)
                ov = httpx.get(f"{base}/api/v1/overview", headers={"X-API-Key": api_key})
                self.assertEqual(ov.status_code, 200)
                self.assertEqual(ov.json()["observed"]["total_requests"], 1)
                self.assertEqual(ov.json()["observed"]["total_tokens"], 15)
            finally:
                proc2.send_signal(signal.SIGTERM)
                out2, _ = proc2.communicate(timeout=10.0)
            self.assertIn(proc2.returncode, (0, -signal.SIGTERM), f"Second restart shutdown error:\n{out2}")
            self.assertIn("Application shutdown complete.", out2)

            # Verify migrations idempotent
            db = DatabaseAdapter(backend="sqlite", db_path=db_path)
            try:
                versions = db.get_applied_versions()
                for req_ver in (100, 101, 102):
                    self.assertIn(req_ver, versions)
            finally:
                db.close()

    def test_p7_06_db_connection_failure_and_recovery_and_proxy_env_config(self) -> None:
        from tests.test_cloud_phase1_phase2 import _FakePGConn
        from ecotrace.storage.postgres import PostgresStorage

        conns: List[Any] = []

        class _RecoverablePGConn(_FakePGConn):
            def __init__(self) -> None:
                super().__init__()
                self.closed = False
                self.broken = False

            def close(self) -> None:
                self.closed = True
                super().close()

        def _connect(_dsn: str) -> Any:
            c = _RecoverablePGConn()
            conns.append(c)
            return c

        pg_db = DatabaseAdapter(
            backend="postgres",
            dsn="postgresql://fake/recover",
            connect_fn=_connect,
            pool_size=2,
        )
        try:
            self.assertTrue(pg_db.ping())
            # Mark pooled connection broken (simulating PG restart)
            conns[0].broken = True
            self.assertTrue(pg_db.ping())
            self.assertGreaterEqual(len(conns), 2)
        finally:
            pg_db.close()

        pg_storage = PostgresStorage("postgresql://fake/store", connect_fn=_connect)
        try:
            prev_len = len(conns)
            conns[-1].broken = True
            reconn = pg_storage._ensure_conn()
            self.assertFalse(reconn.broken)
            self.assertEqual(len(conns), prev_len + 1)
        finally:
            pg_storage.close()

        # Verify proxy deployment env configuration parsing
        old_env = dict(os.environ)
        try:
            os.environ["ECOTRACE_PROXY_UPSTREAM_URL"] = "https://openrouter.ai/api/v1"
            os.environ["ECOTRACE_PROXY_TIMEOUT_SECONDS"] = "15.5"
            os.environ["ECOTRACE_PROXY_MAX_RETRIES"] = "2"
            os.environ["ECOTRACE_PROXY_CAPTURE_CONTENT"] = "true"
            os.environ["ECOTRACE_PROXY_ALLOWED_UPSTREAMS"] = "api.openai.com,openrouter.ai"
            dep = DeploymentConfig.from_env()
            self.assertEqual(dep.proxy_upstream_url, "https://openrouter.ai/api/v1")
            self.assertEqual(dep.proxy_timeout_seconds, 15.5)
            self.assertEqual(dep.proxy_max_retries, 2)
            self.assertTrue(dep.proxy_capture_content)
            self.assertEqual(dep.proxy_allowed_upstreams, ["api.openai.com", "openrouter.ai"])
        finally:
            os.environ.clear()
            os.environ.update(old_env)


if __name__ == "__main__":
    unittest.main()
