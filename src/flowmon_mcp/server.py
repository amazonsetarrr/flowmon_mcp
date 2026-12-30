"""MCP server assembly, resources, and prompts for Progress Flowmon."""

from __future__ import annotations

import json
import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as pkg_version
from typing import Literal

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ResourceError

from .client import FlowmonClient, FlowmonError
from .config import FlowmonConfigError, FlowmonSettings, parse_bool
from .tools import register_all_tools

LogLevel = Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]

try:
    _PACKAGE_VERSION = pkg_version("flowmon-mcp")
except PackageNotFoundError:  # pragma: no cover
    _PACKAGE_VERSION = "0.1.0"

_INSTRUCTIONS = """
MCP server for Progress Flowmon (Flowmon OS / FCC, FMC, ADS/IDS, FMD, and FPI).

Typical workflows:
1. Discovery: Call `flowmon_get_appliance_info` and `flowmon_list_profiles` first to inspect
   available Flowmon modules, OS version, and FMC profile IDs.
2. Security triage: Use `flowmon_list_ads_events`, `flowmon_get_ads_event`,
   `flowmon_get_ads_events_by_mitre`, and `flowmon_list_ids_events` to inspect anomalies and
   MITRE ATT&CK coverage, then annotate findings with `flowmon_add_ads_event_comment`.
3. Flow & traffic analysis: Use `flowmon_query_statistics` for Top-N talkers/ports/protocols
   and `flowmon_query_flows` for granular flow records over `YYYY-MM-DD HH:MM` intervals.
4. Packet capture: Use `flowmon_list_fpi_probes` and `flowmon_create_fpi_recording` when deep
   packet investigation is required.
5. Fallback: Use `flowmon_api_request` with `GET /rest/methods` or any `/rest/...` endpoint.
""".strip()


def _resolve_read_only(
    read_only: bool | None,
    settings: FlowmonSettings | None,
    client: FlowmonClient | None,
) -> bool:
    if read_only is not None:
        return read_only
    if settings is not None:
        return settings.read_only
    if client is not None and client.configured_read_only is not None:
        return client.configured_read_only
    return parse_bool(
        os.environ.get("FLOWMON_READ_ONLY"),
        default=False,
        name="FLOWMON_READ_ONLY",
    )


def create_server(
    client: FlowmonClient | None = None,
    settings: FlowmonSettings | None = None,
    *,
    log_level: LogLevel = "INFO",
    read_only: bool | None = None,
) -> MCPServer:
    """Create and configure a Progress Flowmon MCPServer instance."""
    owned_client = client is None
    flowmon_client = client or FlowmonClient(settings)
    effective_read_only = _resolve_read_only(read_only, settings, client)

    @asynccontextmanager
    async def lifespan(_server: MCPServer) -> AsyncIterator[dict[str, FlowmonClient]]:
        try:
            yield {"client": flowmon_client}
        finally:
            if owned_client:
                await flowmon_client.aclose()

    mcp = MCPServer(
        name="progress-flowmon",
        title="Progress Flowmon MCP Server",
        description=(
            "Query Progress Flowmon OS/FCC health, FMC network flows & Top-N statistics, "
            "ADS/IDS security anomalies, FMD dashboards, and FPI packet captures."
        ),
        instructions=_INSTRUCTIONS,
        version=_PACKAGE_VERSION,
        lifespan=lifespan,
        log_level=log_level,
    )

    register_all_tools(mcp, flowmon_client, read_only=effective_read_only)
    _register_resources(mcp, flowmon_client)
    _register_prompts(mcp)
    return mcp


def _register_resources(mcp: MCPServer, client: FlowmonClient) -> None:
    @mcp.resource(
        "flowmon://methods",
        name="Flowmon Available REST Methods",
        description=(
            "Dynamic list of REST API endpoints exposed by the connected Flowmon appliance."
        ),
        mime_type="application/json",
    )
    async def flowmon_methods_resource() -> str:
        try:
            data = await client.request("GET", "/rest/methods")
        except (FlowmonError, FlowmonConfigError) as exc:
            raise ResourceError(str(exc)) from exc
        return json.dumps(data, indent=2)

    @mcp.resource(
        "flowmon://version",
        name="Flowmon Appliance Version",
        description="Flowmon OS version and build metadata.",
        mime_type="application/json",
    )
    async def flowmon_version_resource() -> str:
        try:
            data = await client.request("GET", "/rest/version")
        except (FlowmonError, FlowmonConfigError) as exc:
            raise ResourceError(str(exc)) from exc
        return json.dumps(data, indent=2)


def _register_prompts(mcp: MCPServer) -> None:
    @mcp.prompt(
        name="investigate_host",
        description=(
            "Investigate a suspicious or high-traffic host IP across Flowmon ADS, IDS, and FMC."
        ),
    )
    def investigate_host(ip: str, from_time: str, to_time: str) -> str:
        return (
            f"Investigate host {ip} in Progress Flowmon between {from_time} and {to_time}:\n"
            f"1. Call `flowmon_get_ads_host_events_by_type` for ip={ip}.\n"
            f"2. Call `flowmon_list_ads_events` separately with sources=[{ip!r}] "
            f"and with targets=[{ip!r}] (do not combine both filters in one call, "
            f"since combining them only matches self-traffic).\n"
            f"3. Call `flowmon_list_ids_events` separately for src_ip={ip} and dst_ip={ip}.\n"
            f"4. List FMC profiles via `flowmon_list_profiles`, then run `flowmon_query_flows` "
            f"with filter_expr='host {ip}' to inspect top connections, ports, and byte volumes.\n"
            f"Summarize findings, severity, MITRE ATT&CK tactics, and recommended containment."
        )

    @mcp.prompt(
        name="triage_ads_events",
        description="Triage recent Flowmon ADS security anomalies and map them to MITRE ATT&CK.",
    )
    def triage_ads_events(from_time: str, to_time: str) -> str:
        return (
            f"Triage Flowmon ADS events from {from_time} to {to_time}:\n"
            "1. Call `flowmon_get_ads_events_by_mitre` and `flowmon_get_ads_events_by_type`.\n"
            "2. Call `flowmon_get_ads_hosts_summary` to identify top offending/targeted hosts.\n"
            "3. Fetch top events with `flowmon_list_ads_events` and inspect high-priority ones "
            "via `flowmon_get_ads_event`.\n"
            "4. Produce a prioritized incident triage summary."
        )
