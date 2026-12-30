"""Progress Flowmon MCP server package and CLI entrypoint."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence

from .client import FlowmonClient
from .config import FlowmonSettings
from .server import create_server

__all__ = ["FlowmonClient", "FlowmonSettings", "create_server", "main"]

_LOOPBACK_HOSTS = {"127.0.0.1", "::1", "localhost"}


def main(argv: Sequence[str] | None = None) -> None:
    """CLI entrypoint for running the Progress Flowmon MCP server."""
    parser = argparse.ArgumentParser(
        prog="flowmon-mcp",
        description="MCP server for Progress Flowmon (OS/FCC, FMC, ADS/IDS, FMD, and FPI).",
    )
    parser.add_argument(
        "--transport",
        choices=("stdio", "streamable-http", "sse"),
        default="stdio",
        help="MCP transport protocol (default: stdio).",
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Bind host for streamable-http or sse transport (default: 127.0.0.1).",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8000,
        help="Bind port for streamable-http or sse transport (default: 8000).",
    )
    parser.add_argument(
        "--log-level",
        choices=("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"),
        default="INFO",
        help="Logging verbosity (default: INFO).",
    )
    parser.add_argument(
        "--read-only",
        action="store_true",
        default=None,
        help=(
            "Disable mutating tools and restrict flowmon_api_request to GET "
            "(also configurable via FLOWMON_READ_ONLY=true)."
        ),
    )

    args = parser.parse_args(argv)
    if args.transport != "stdio" and args.host not in _LOOPBACK_HOSTS:
        print(
            f"WARNING: Binding flowmon-mcp ({args.transport}) on non-loopback host "
            f"{args.host!r} without authentication exposes configured Flowmon credentials "
            "to any reachable client. Place it behind an authenticating reverse proxy "
            "and consider --read-only.",
            file=sys.stderr,
        )

    server = create_server(log_level=args.log_level, read_only=args.read_only)

    if args.transport == "stdio":
        server.run(transport="stdio")
    else:
        server.run(transport=args.transport, host=args.host, port=args.port)
