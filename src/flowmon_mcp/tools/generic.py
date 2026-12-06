"""Generic Flowmon REST API request tool for endpoints not wrapped individually."""

from __future__ import annotations

from typing import Any, Literal

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from ..client import FlowmonClient
from ._helpers import FLEXIBLE_API_ANNOTATIONS, call_flowmon

_ALLOWED_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE"}


def register_generic_tools(mcp: MCPServer, client: FlowmonClient) -> None:
    """Register the generic Flowmon REST API escape-hatch tool."""

    @mcp.tool(annotations=FLEXIBLE_API_ANNOTATIONS)
    async def flowmon_api_request(
        method: Literal["GET", "POST", "PUT", "PATCH", "DELETE"],
        path: str,
        params: dict[str, Any] | None = None,
        json_body: Any = None,
    ) -> dict[str, Any]:
        """Execute an authenticated request against any `/rest/...` Progress Flowmon API endpoint.

        Use `GET /rest/methods` via this tool to discover all methods exposed by your appliance.
        """
        upper_method = method.upper()
        if upper_method not in _ALLOWED_METHODS:
            raise ToolError(f"Unsupported HTTP method: {method}")

        normalized = path.strip()
        if not normalized.startswith("/rest/") or ".." in normalized:
            raise ToolError(
                "Path must start with '/rest/' and must not contain path traversal segments ('..')."
            )

        data = await call_flowmon(
            client,
            upper_method,
            normalized,
            params=params,
            json_body=json_body,
        )
        return {"method": upper_method, "path": normalized, "data": data}
