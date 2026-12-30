"""Tool registration entrypoint for all Flowmon modules."""

from __future__ import annotations

from mcp.server.mcpserver import MCPServer

from ..client import FlowmonClient
from .ads import register_ads_tools
from .fmc import register_fmc_tools
from .fmd import register_fmd_tools
from .fpi import register_fpi_tools
from .generic import register_generic_tools
from .system import register_system_tools


def register_all_tools(mcp: MCPServer, client: FlowmonClient, *, read_only: bool = False) -> None:
    """Register all Flowmon OS, FMC, ADS/IDS, FMD, FPI, and generic tools."""
    register_system_tools(mcp, client)
    register_fmc_tools(mcp, client)
    register_ads_tools(mcp, client, read_only=read_only)
    register_fmd_tools(mcp, client)
    register_fpi_tools(mcp, client, read_only=read_only)
    register_generic_tools(mcp, client, read_only=read_only)
