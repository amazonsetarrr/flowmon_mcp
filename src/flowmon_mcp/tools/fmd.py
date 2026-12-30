"""Flowmon Dashboards & Reporting (FMD) tools."""

from __future__ import annotations

from typing import Any

from mcp.server.mcpserver import MCPServer

from ..client import FlowmonClient
from ._helpers import READ_ONLY_ANNOTATIONS, as_list, call_flowmon, validate_path_segment


def register_fmd_tools(mcp: MCPServer, client: FlowmonClient) -> None:
    """Register Flowmon Dashboards & Reporting (FMD) tools on the MCP server."""

    @mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
    async def flowmon_list_dashboards(displayed_only: bool = False) -> list[Any]:
        """List Flowmon FMD dashboards (all defined or currently displayed)."""
        path = (
            "/rest/fmd/overview/displayed-dashboards"
            if displayed_only
            else "/rest/fmd/overview/dashboards"
        )
        data = await call_flowmon(client, "GET", path)
        return as_list(data)

    @mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
    async def flowmon_list_dashboard_widgets(dashboard_id: str | None = None) -> list[Any]:
        """List widgets configured for a dashboard ID (or all accessible widgets if omitted)."""
        params = {"search": {"dashboard": dashboard_id}} if dashboard_id else None
        data = await call_flowmon(client, "GET", "/rest/fmd/overview/widgets/find", params=params)
        return as_list(data)

    @mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
    async def flowmon_get_widget_data(widget_id: str) -> dict[str, Any]:
        """Fetch live display data for a specific Flowmon FMD widget ID."""
        safe_id = validate_path_segment(widget_id, "widget_id")
        data = await call_flowmon(client, "GET", f"/rest/fmd/overview/widgets/{safe_id}")
        return data if isinstance(data, dict) else {"widget": data}

    @mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
    async def flowmon_list_reports() -> list[Any]:
        """List all defined Flowmon FMD reports."""
        data = await call_flowmon(client, "GET", "/rest/fmd/reports")
        return as_list(data)
