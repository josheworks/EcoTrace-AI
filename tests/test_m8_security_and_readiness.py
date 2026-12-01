"""Comprehensive M8 Security, Concurrency, Recovery, and Readiness tests."""

from __future__ import annotations

import asyncio
import concurrent.futures
import os
import tempfile
import unittest

from ecotrace import EcoTrace, EcoTraceConfig, TelemetryStatus
from ecotrace.utils.validation import (
    ValidationError,
    validate_model,
    validate_positive_number,
    validate_prompt,
    validate_provider,
)


class TestM8SecurityAndReadiness(unittest.TestCase):
    """Verifies credential protection, validation, concurrency, recovery, and overhead bounds."""

    def test_input_validation_guards(self) -> None:
        with self.assertRaises(ValidationError):
            validate_prompt("")
        with self.assertRaises(ValidationError):
            validate_prompt([])
        with self.assertRaises(ValidationError):
            validate_provider("")
        with self.assertRaises(ValidationError):
            validate_model("   ")
        with self.assertRaises(ValidationError):
            validate_positive_number(-1, "latency_ms")

    def test_concurrent_sqlite_writes_and_restart_recovery(self) -> None:
        with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tmp:
            db_path = tmp.name

        try:
            eco = EcoTrace(
                config=EcoTraceConfig(
                    project="conc-proj",
                    storage="sqlite",
                    storage_path=db_path,
                )
            )

            def worker(idx: int) -> str:
                with eco.start_trace(name=f"worker-{idx}") as tr:
                    with tr.start_span(name="llm") as sp:
                        sp.record_attempt(
                            provider="groq",
                            model="llama-3.3-70b",
                            status=TelemetryStatus.SUCCESS.value,
                            latency_ms=10.0 + idx,
                            input_tokens=15,
                            output_tokens=5,
                        )
                return tr.trace.trace_id

            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
                ids = list(pool.map(worker, range(40)))

            self.assertEqual(len(ids), 40)
            self.assertEqual(eco.telemetry_error_count, 0)
            eco.storage.close()  # type: ignore[attr-defined]

            # Restart recovery
            eco2 = EcoTrace(
                config=EcoTraceConfig(
                    project="conc-proj",
                    storage="sqlite",
                    storage_path=db_path,
                )
            )
            traces = eco2.get_traces(project="conc-proj", limit=100)
            self.assertEqual(len(traces), 40)
            eco2.storage.close()  # type: ignore[attr-defined]
        finally:
            for suffix in ("", "-wal", "-shm"):
                p = db_path + suffix
                if os.path.exists(p):
                    try:
                        os.remove(p)
                    except OSError:
                        pass

    def test_concurrent_async_traces_isolated_via_contextvars(self) -> None:
        eco = EcoTrace(config=EcoTraceConfig(project="async-conc"))

        async def run_one(idx: int) -> tuple[str, str]:
            async with eco.start_trace(name=f"task-{idx}") as tr:
                async with tr.start_span(name="llm") as sp:
                    await asyncio.sleep(0.002)
                    sp.record_attempt(
                        provider="openai",
                        model="gpt-4o-mini",
                        status="success",
                        input_tokens=10,
                        output_tokens=5,
                    )
                return tr.trace.trace_id, tr.trace.name

        async def main() -> list[tuple[str, str]]:
            return await asyncio.gather(*(run_one(i) for i in range(15)))

        results = asyncio.run(main())
        self.assertEqual(len(results), 15)
        for tid, expected_name in results:
            stored = eco.get_trace(tid)
            self.assertIsNotNone(stored)
            assert stored is not None
            self.assertEqual(stored.name, expected_name)
            self.assertEqual(stored.total_attempts, 1)

    def test_sdk_overhead_benchmark_runs_within_bounds(self) -> None:
        from benchmarks.sdk_overhead import run_benchmarks

        metrics = run_benchmarks(iterations=50)
        self.assertLess(metrics["memory_trace_per_op_ms"], 5.0)


if __name__ == "__main__":
    unittest.main()
