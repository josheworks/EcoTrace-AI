"""Demonstrate local ADOMO request tracking using the ecotrace SDK."""

from pathlib import Path
from tempfile import TemporaryDirectory

from ecotrace import EcoTrace, EcoTraceConfig


def record_example(storage_path):
    config = EcoTraceConfig(
        project="developer-demo",
        storage="sqlite",
        storage_path=str(storage_path),
    )
    with EcoTrace(config=config) as eco:
        result = eco.track(
            provider="generic",
            model="demo-model",
            prompt="What is Python?",
            response="Python is a programming language.",
            latency_ms=120,
        )
        return result.event, eco.get_events()


def main():
    with TemporaryDirectory() as folder:
        event, events = record_example(Path(folder) / "demo.db")
        print("Request ID:", event.request_id)
        print("Events recorded:", len(events))


if __name__ == "__main__":
    main()
