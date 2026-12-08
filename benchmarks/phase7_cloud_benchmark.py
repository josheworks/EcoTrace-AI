"""Phase 7 (P7-06) Reproducible Cloud Performance & Reliability Benchmark."""

from __future__ import annotations

import os
import resource
import socket
import statistics
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, List

import httpx
import uvicorn

from ecotrace.dashboard.app import create_app
from ecotrace.platform.deployment import DeploymentConfig


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _percentiles(samples_ms: List[float]) -> Dict[str, float]:
    if not samples_ms:
        return {"count": 0, "p50_ms": 0.0, "p95_ms": 0.0, "p99_ms": 0.0, "mean_ms": 0.0}
    ordered = sorted(samples_ms)
    n = len(ordered)

    def _pct(p: float) -> float:
        idx = min(n - 1, max(0, int(round((p / 100.0) * (n - 1)))))
        return round(ordered[idx], 3)

    return {
        "count": n,
        "p50_ms": _pct(50.0),
        "p95_ms": _pct(95.0),
        "p99_ms": _pct(99.0),
        "mean_ms": round(statistics.mean(ordered), 3),
    }


def main() -> None:
    tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
    db_path = tmp.name
    tmp.close()

    port = _free_port()
    cfg = DeploymentConfig(
        mode="saas",
        host="127.0.0.1",
        port=port,
        sqlite_path=db_path,
        admin_token="bench-admin",
        rate_limit_requests=100_000,
        max_batch_size=100,
        log_level="WARNING",
    )
    app = create_app(db_path=db_path, deployment_config=cfg)
    srv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    t = threading.Thread(target=srv.run, daemon=True)
    t.start()

    base = f"http://127.0.0.1:{port}"
    try:
        while True:
            try:
                if httpx.get(f"{base}/api/v1/health", timeout=0.5).status_code == 200:
                    break
            except Exception:
                time.sleep(0.05)

        org = httpx.post(
            f"{base}/api/v1/organizations",
            headers={"X-Admin-Token": "bench-admin"},
            json={"name": "Perf Bench Org", "capture_content_allowed": False},
        ).json()
        headers = {"X-API-Key": org["api_key"]}

        # 1. Single-event ingestion (100 requests)
        single_lat: List[float] = []
        single_errs = 0
        cpu0 = time.process_time()
        wall0 = time.perf_counter()
        with httpx.Client(base_url=base, headers=headers, timeout=10.0) as client:
            for i in range(100):
                t0 = time.perf_counter()
                r = client.post(
                    "/api/v1/ingest/events",
                    json={
                        "provider": "openai",
                        "model": "gpt-4o-mini",
                        "prompt": f"Single bench prompt {i}",
                        "input_tokens": 20,
                        "output_tokens": 10,
                        "latency_ms": 50.0,
                    },
                )
                single_lat.append((time.perf_counter() - t0) * 1000.0)
                if r.status_code != 200:
                    single_errs += 1
        single_wall = time.perf_counter() - wall0
        single_cpu = time.process_time() - cpu0

        # 2. Concurrent ingestion (100 requests across 10 workers)
        conc_lat: List[float] = []
        conc_errs = 0
        conc_lock = threading.Lock()

        def _conc_worker(idx: int) -> None:
            nonlocal conc_errs
            t0 = time.perf_counter()
            r = httpx.post(
                f"{base}/api/v1/ingest/events",
                headers=headers,
                json={
                    "provider": "groq",
                    "model": "llama-3.3-70b",
                    "prompt": f"Concurrent prompt {idx}",
                    "input_tokens": 15,
                    "output_tokens": 5,
                    "latency_ms": 30.0,
                },
                timeout=10.0,
            )
            dt = (time.perf_counter() - t0) * 1000.0
            with conc_lock:
                conc_lat.append(dt)
                if r.status_code != 200:
                    conc_errs += 1

        wall0 = time.perf_counter()
        with ThreadPoolExecutor(max_workers=10) as ex:
            list(ex.map(_conc_worker, range(100)))
        conc_wall = time.perf_counter() - wall0

        # 3. Batch ingestion scales: 1,000 events and 10,000 events (batches of 100)
        batch_results: Dict[str, Any] = {}
        with httpx.Client(base_url=base, headers=headers, timeout=30.0) as client:
            for target_count in (1000, 10000):
                b_lat: List[float] = []
                b_errs = 0
                b_accepted = 0
                w0 = time.perf_counter()
                c0 = time.process_time()
                batches = target_count // 100
                for b in range(batches):
                    events = [
                        {
                            "provider": "openai",
                            "model": "gpt-4o-mini",
                            "prompt": f"Scale {target_count} b{b} i{j % 50}",
                            "input_tokens": 25,
                            "output_tokens": 8,
                            "latency_ms": 40.0,
                        }
                        for j in range(100)
                    ]
                    t0 = time.perf_counter()
                    r = client.post("/api/v1/ingest/batch", json={"events": events})
                    b_lat.append((time.perf_counter() - t0) * 1000.0)
                    if r.status_code in (200, 207):
                        b_accepted += r.json().get("accepted_count", 0)
                    else:
                        b_errs += 1
                w_dt = time.perf_counter() - w0
                c_dt = time.process_time() - c0
                batch_results[f"batch_{target_count}"] = {
                    "events_sent": target_count,
                    "events_accepted": b_accepted,
                    "error_batches": b_errs,
                    "wall_seconds": round(w_dt, 3),
                    "cpu_seconds": round(c_dt, 3),
                    "throughput_events_per_sec": round(b_accepted / max(0.001, w_dt), 2),
                    "batch_latency": _percentiles(b_lat),
                }

        # 4. Query endpoints under ~11,200 persisted events (25 samples each)
        query_results: Dict[str, Any] = {}
        with httpx.Client(base_url=base, headers=headers, timeout=15.0) as client:
            for name, path in (
                ("overview", "/api/v1/overview"),
                ("analytics", "/api/v1/analytics"),
                ("events", "/api/v1/events?limit=50"),
                ("detections", "/api/v1/detections?limit=50"),
            ):
                qlat: List[float] = []
                qerrs = 0
                for _ in range(25):
                    t0 = time.perf_counter()
                    r = client.get(path)
                    qlat.append((time.perf_counter() - t0) * 1000.0)
                    if r.status_code != 200:
                        qerrs += 1
                query_results[name] = {**_percentiles(qlat), "errors": qerrs}

        peak_rss_mb = round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0, 2)
        summary = {
            "single_100": {
                **_percentiles(single_lat),
                "errors": single_errs,
                "wall_seconds": round(single_wall, 3),
                "cpu_seconds": round(single_cpu, 3),
                "throughput_rps": round(100 / max(0.001, single_wall), 2),
            },
            "concurrent_100_10w": {
                **_percentiles(conc_lat),
                "errors": conc_errs,
                "wall_seconds": round(conc_wall, 3),
                "throughput_rps": round(100 / max(0.001, conc_wall), 2),
            },
            **batch_results,
            "queries_at_11200_events": query_results,
            "peak_rss_mb": peak_rss_mb,
        }
        import json as _json
        print(_json.dumps(summary, indent=2))
    finally:
        srv.should_exit = True
        t.join(timeout=5.0)
        for sfx in ("", "-wal", "-shm"):
            p = db_path + sfx
            if os.path.exists(p):
                os.remove(p)


if __name__ == "__main__":
    main()
