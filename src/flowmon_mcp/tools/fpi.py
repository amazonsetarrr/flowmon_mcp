"""Flowmon Packet Investigator (FPI) full-packet capture tools."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from ..client import FlowmonClient
from ._helpers import (
    READ_ONLY_ANNOTATIONS,
    WRITE_ANNOTATIONS,
    as_list,
    call_flowmon,
    normalize_flowmon_time,
)


def register_fpi_tools(
    mcp: MCPServer,
    client: FlowmonClient,
    *,
    read_only: bool = False,
) -> None:
    """Register Flowmon Packet Investigator (FPI) tools on the MCP server."""

    @mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
    async def flowmon_list_fpi_recordings(
        from_time: str | None = None,
        to_time: str | None = None,
        state: int | None = None,
        name: str | None = None,
        description: str | None = None,
    ) -> list[Any]:
        """List or search Flowmon Packet Investigator (FPI) recording requests."""
        filters: dict[str, Any] = {}
        if from_time is not None:
            filters["search[from]"] = normalize_flowmon_time(from_time, include_seconds=True)
        if to_time is not None:
            filters["search[to]"] = normalize_flowmon_time(to_time, include_seconds=True)
        if state is not None:
            filters["search[state]"] = state
        if name is not None:
            filters["search[name]"] = name
        if description is not None:
            filters["search[description]"] = description

        if filters:
            data = await call_flowmon(client, "GET", "/rest/fpi/recordings/find", params=filters)
        else:
            data = await call_flowmon(client, "GET", "/rest/fpi/recordings")
        return as_list(data)

    @mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
    async def flowmon_get_fpi_recording(
        recording_id: int, include_files: bool = True
    ) -> dict[str, Any]:
        """Get details (and optionally captured PCAP file metadata) for an FPI recording."""
        recording = await call_flowmon(client, "GET", f"/rest/fpi/recordings/{recording_id}")
        result: dict[str, Any] = {"recording": recording}
        if include_files:
            files = await call_flowmon(
                client, "GET", f"/rest/fpi/recordings/{recording_id}/list-files"
            )
            result["files"] = as_list(files)
        return result

    if not read_only:

        @mcp.tool(annotations=WRITE_ANNOTATIONS)
        async def flowmon_create_fpi_recording(
            name: str,
            start_time: str,
            stop_time: str,
            probes: list[int],
            rules: list[str],
            description: str = "",
            group_id: str | None = None,
            split_mode: bool = False,
            rotate: bool = True,
        ) -> dict[str, Any]:
            """Schedule a new full-packet capture recording on Flowmon Packet Investigator (FPI).

            Args:
                name: Recording name.
                start_time: Start timestamp (`YYYY-MM-DD HH:MM:SS` or ISO-8601).
                stop_time: Stop timestamp (`YYYY-MM-DD HH:MM:SS` or ISO-8601).
                probes: List of FPI probe IDs (from `flowmon_list_fpi_probes`).
                rules: Filter rules (e.g. `["ip 10.0.0.5"]` or `["port 443"]`).
                description: Optional description.
                group_id: Optional FPI group UUID.
                split_mode: Split into per-rule files (True) or merge into one file (False).
                rotate: Enable ring-buffer rotation.
            """
            if not name.strip():
                raise ToolError("Recording name must not be empty.")
            if not probes:
                raise ToolError("At least one FPI probe ID must be provided.")
            cleaned_rules = [rule.strip() for rule in rules if rule.strip()]
            if not cleaned_rules:
                raise ToolError("At least one non-empty capture rule must be provided.")

            start_str = normalize_flowmon_time(start_time, include_seconds=True)
            stop_str = normalize_flowmon_time(stop_time, include_seconds=True)
            try:
                start_dt = datetime.strptime(start_str, "%Y-%m-%d %H:%M:%S")
                stop_dt = datetime.strptime(stop_str, "%Y-%m-%d %H:%M:%S")
            except ValueError:
                pass
            else:
                if stop_dt <= start_dt:
                    raise ToolError("stop_time must be after start_time.")

            entity: dict[str, Any] = {
                "name": name.strip(),
                "start": start_str,
                "stop": stop_str,
                "probes": probes,
                "rules": [{"value": rule} for rule in cleaned_rules],
                "splitMode": split_mode,
                "rotate": rotate,
            }
            if description:
                entity["description"] = description
            if group_id is not None:
                entity["group"] = group_id

            data = await call_flowmon(
                client,
                "POST",
                "/rest/fpi/recordings",
                json_body={"entity": entity},
            )
            return data if isinstance(data, dict) else {"created": data}

    @mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
    async def flowmon_list_fpi_probes() -> list[Any]:
        """List available Flowmon Packet Investigator (FPI) capture probes."""
        data = await call_flowmon(client, "GET", "/rest/fpi/probes")
        return as_list(data)
