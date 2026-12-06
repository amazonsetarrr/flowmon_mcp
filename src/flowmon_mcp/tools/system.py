"""Flowmon OS & Configuration Center (FCC) system health and inventory tools."""

from __future__ import annotations

from typing import Any

from mcp.server.mcpserver import MCPServer

from ..client import FlowmonClient
from ._helpers import READ_ONLY_ANNOTATIONS, as_list, call_flowmon


def register_system_tools(mcp: MCPServer, client: FlowmonClient) -> None:
    """Register Flowmon OS / FCC system tools on the MCP server."""

    @mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
    async def flowmon_get_appliance_info() -> dict[str, Any]:
        """Get Flowmon OS version, current authenticated user, active tenant, and device info."""
        version = await call_flowmon(client, "GET", "/rest/version")
        user = await call_flowmon(client, "GET", "/rest/general/user")
        tenant = await call_flowmon(client, "GET", "/rest/general/tenant")
        device_info = await call_flowmon(client, "GET", "/rest/fcc/device/info")
        return {
            "version": version,
            "user": user,
            "tenant": tenant,
            "device": device_info,
        }

    @mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
    async def flowmon_get_device_health() -> dict[str, Any]:
        """Get Flowmon appliance CPU load, RAM usage, and disk usage (boot, system, data)."""
        overview = await call_flowmon(client, "GET", "/rest/fcc/device")
        ram = await call_flowmon(client, "GET", "/rest/fcc/device/ram")
        return {
            "device": overview,
            "ram": ram,
        }

    @mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
    async def flowmon_get_interfaces() -> list[Any]:
        """List all network/monitoring interfaces and their states on the Flowmon appliance."""
        data = await call_flowmon(client, "GET", "/rest/fcc/interfaces")
        return as_list(data)

    @mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
    async def flowmon_get_exporters(include_status: bool = True) -> dict[str, Any]:
        """List configured flow exporters and optionally their live exporter status."""
        exporters = await call_flowmon(client, "GET", "/rest/fcc/exporters")
        result: dict[str, Any] = {"exporters": as_list(exporters)}
        if include_status:
            status = await call_flowmon(client, "GET", "/rest/fcc/exporters/status")
            result["status"] = status
        return result

    @mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
    async def flowmon_get_system_messages() -> list[Any]:
        """Retrieve system messages and operational notifications from Flowmon OS."""
        data = await call_flowmon(client, "GET", "/rest/messages/find")
        return as_list(data)

    @mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
    async def flowmon_list_tenants() -> dict[str, Any]:
        """List configured Flowmon tenants and identify the currently active tenant."""
        tenants = await call_flowmon(client, "GET", "/rest/fcc/tenants")
        active = await call_flowmon(client, "GET", "/rest/fcc/active-tenant")
        return {
            "active_tenant": active,
            "tenants": as_list(tenants),
        }

    @mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
    async def flowmon_get_license() -> dict[str, Any]:
        """Get the current Flowmon license details and licensed modules."""
        data = await call_flowmon(client, "GET", "/rest/fcc/license")
        return data if isinstance(data, dict) else {"license": data}
