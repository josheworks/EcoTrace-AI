"""Benchmark for EcoTrace SDK initialization, instrumentation, and storage overhead (Milestone M8)."""

from __future__ import annotations

import os
import tempfile
import time
import tracemalloc
from typing import Dict

from ecotrace import EcoTrace, EcoTraceConfig


def run_benchmarks(iterations: int = 200) -> Dict[str, float]:
    tracemalloc.start()
    t_init_start = time.perf_counter()
    eco_mem = EcoTrace(config=EcoTraceConfig(project="bench-mem", storage="memory"))
    init_mem_ms = (time.perf_counter() - t_init_start) * 1000.0

    t_mem_start = time.perf_counter()
    for i in range(iterations):
        with eco_mem.start_trace(name="bench") as tr:
            with tr.start_span(name="llm", kind="llm") as sp:
                sp.record_attempt(
                    provider="openai",
                    model="gpt-4o-mini",
                    status="success",
                    latency_ms=12.0,
                    input_tokens=20,
                    output_tokens=10,
                )
    mem_total_ms = (time.perf_counter() - t_mem_start) * 1000.0

    with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tmp:
        db_path = tmp.name

    try:
        eco_sql = EcoTrace(
            config=EcoTraceConfig(
                project="bench-sql", storage="sqlite", storage_path=db_path
            )
        )
        t_sql_start = time.perf_counter()
        for i in range(iterations):
            with eco_sql.start_trace(name="bench") as tr:
                with tr.start_span(name="llm", kind="llm") as sp:
                    sp.record_attempt(
                        provider="openai",
                        model="gpt-4o-mini",
                        status="success",
                        latency_ms=12.0,
                        input_tokens=20,
                        output_tokens=10,
                    )
        sql_total_ms = (time.perf_counter() - t_sql_start) * 1000.0
        eco_sql.storage.close()  # type: ignore[attr-defined]
    finally:
        for suffix in ("", "-wal", "-shm"):
            p = db_path + suffix
            if os.path.exists(p):
                os.remove(p)

    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    return {
        "iterations": float(iterations),
        "init_memory_ms": round(init_mem_ms, 3),
        "memory_trace_per_op_ms": round(mem_total_ms / iterations, 3),
        "sqlite_trace_per_op_ms": round(sql_total_ms / iterations, 3),
        "peak_memory_mb": round(peak_bytes / (1024 * 1024), 3),
    }


if __name__ == "__main__":
    results = run_benchmarks()
    print("EcoTrace SDK Benchmark Results:")
    for k, v in results.items():
        print(f"  {k}: {v}")
