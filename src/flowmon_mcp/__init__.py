"""Progress Flowmon MCP server package and CLI entrypoint."""

from __future__ import annotations

import argparse
from collections.abc import Sequence

from .client import FlowmonClient
from .config import FlowmonSettings
from .server import create_server

__all__ = ["FlowmonClient", "FlowmonSettings", "create_server", "main"]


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

    args = parser.parse_args(argv)
    server = create_server(log_level=args.log_level)

    if args.transport == "stdio":
        server.run(transport="stdio")
    else:
        server.run(transport=args.transport, host=args.host, port=args.port)
