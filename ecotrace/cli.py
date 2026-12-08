"""Command line interface for EcoTrace AI."""

from __future__ import annotations

import argparse
import os
import sys


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="ecotrace",
        description="EcoTrace AI — LLM Observability & Workload Optimization SDK",
    )
    subparsers = parser.add_subparsers(dest="command", help="Available subcommands")

    dashboard_parser = subparsers.add_parser(
        "dashboard", help="Launch the EcoTrace AI Observability Dashboard"
    )
    dashboard_parser.add_argument(
        "--host",
        "-H",
        default=os.environ.get("ECOTRACE_HOST", "127.0.0.1"),
        help="Host interface to bind (default: 127.0.0.1)",
    )
    dashboard_parser.add_argument(
        "--port",
        "-p",
        type=int,
        default=int(os.environ.get("ECOTRACE_PORT", "8000")),
        help="Port to listen on (default: 8000)",
    )
    dashboard_parser.add_argument(
        "--db",
        default=os.environ.get("ECOTRACE_DB_PATH", "ecotrace.db"),
        help="Path to SQLite database file (default: ecotrace.db)",
    )
    dashboard_parser.add_argument(
        "--seed",
        action="store_true",
        help="Seed realistic sample data into database if empty",
    )

    serve_parser = subparsers.add_parser(
        "serve", help="Run the production EcoTrace Cloud API & Dashboard server"
    )
    serve_parser.add_argument(
        "--host",
        "-H",
        default=os.environ.get("ECOTRACE_HOST", "0.0.0.0"),
        help="Host interface to bind (default: 0.0.0.0)",
    )
    serve_parser.add_argument(
        "--port",
        "-p",
        type=int,
        default=int(os.environ.get("ECOTRACE_PORT", "8000")),
        help="Port to listen on (default: 8000)",
    )
    serve_parser.add_argument(
        "--workers",
        "-w",
        type=int,
        default=int(os.environ.get("ECOTRACE_WORKERS", "1")),
        help="Number of Uvicorn worker processes",
    )

    args = parser.parse_args()

    if args.command == "dashboard":
        from ecotrace.dashboard.app import run_dashboard

        run_dashboard(
            host=args.host,
            port=args.port,
            db_path=args.db,
            auto_seed=args.seed,
        )
    elif args.command == "serve":
        import uvicorn

        uvicorn.run(
            "ecotrace.dashboard.app:create_asgi_app",
            factory=True,
            host=args.host,
            port=args.port,
            workers=max(1, args.workers),
            log_level=os.environ.get("ECOTRACE_LOG_LEVEL", "info").lower(),
        )
    elif args.command is None:
        parser.print_help()
        sys.exit(0)


if __name__ == "__main__":
    main()
