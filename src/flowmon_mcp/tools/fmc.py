"""Flowmon Monitoring Center (FMC) tools for profiles, flows, statistics, charts, and alerts."""

from __future__ import annotations

from typing import Any

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from ..client import FlowmonClient, FlowmonError
from ..config import FlowmonConfigError
from ._helpers import (
    READ_ONLY_ANNOTATIONS,
    as_list,
    call_flowmon,
    normalize_flowmon_time,
    parse_int_id,
)


async def _submit_and_poll_fmc(
    client: FlowmonClient,
    path: str,
    body: dict[str, Any],
    *,
    wait_for_result: bool,
) -> dict[str, Any]:
    created = await call_flowmon(client, "POST", path, json_body=body)
    if not isinstance(created, dict) or "id" not in created:
        return {"raw_response": created}

    result_id = parse_int_id(created["id"])
    if result_id is None:
        return {"raw_response": created}
    if not wait_for_result:
        return {"result_id": result_id, "status": "submitted"}

    try:
        rows = await client.poll_fmc_result(result_id)
    except (FlowmonError, FlowmonConfigError) as exc:
        raise ToolError(str(exc)) from exc
    return {"result_id": result_id, "rows": as_list(rows)}


def register_fmc_tools(mcp: MCPServer, client: FlowmonClient) -> None:
    """Register Flowmon Monitoring Center (FMC) tools on the MCP server."""

    @mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
    async def flowmon_list_profiles() -> list[Any]:
        """List all Flowmon Monitoring Center (FMC) analysis profiles."""
        data = await call_flowmon(client, "GET", "/rest/fmc/profiles")
        return as_list(data)

    @mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
    async def flowmon_get_profile_channels(profile_id: str) -> list[Any]:
        """List all channels configured for a given FMC profile ID or profile name."""
        data = await call_flowmon(
            client,
            "GET",
            "/rest/fmc/profiles/channels",
            params={"profileId": profile_id},
        )
        return as_list(data)

    @mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
    async def flowmon_get_analysis_metadata() -> dict[str, Any]:
        """Get available FMC filter presets, flow columns, protocols, and statistics options."""
        filters = await call_flowmon(client, "GET", "/rest/fmc/analysis/filters")
        nf_columns = await call_flowmon(client, "GET", "/rest/fmc/analysis/nf-columns")
        protocols = await call_flowmon(client, "GET", "/rest/fmc/protocols")
        stats_methods = await call_flowmon(client, "GET", "/rest/fmc/analysis/statistics/methods")
        stats_orders = await call_flowmon(client, "GET", "/rest/fmc/analysis/statistics/order-bys")
        stats_aggs = await call_flowmon(client, "GET", "/rest/fmc/analysis/statistics/aggregations")
        return {
            "saved_filters": as_list(filters),
            "nf_columns": as_list(nf_columns),
            "protocols": as_list(protocols),
            "statistics_methods": as_list(stats_methods),
            "statistics_order_bys": as_list(stats_orders),
            "statistics_aggregations": as_list(stats_aggs),
        }

    @mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
    async def flowmon_query_flows(
        from_time: str,
        to_time: str,
        profile: str,
        channels: list[str] | None = None,
        filter_expr: str | None = None,
        output: list[str] | None = None,
        aggregate_by: list[str] | None = None,
        source_ip_mask: int | None = None,
        target_ip_mask: int | None = None,
        ip_index: str | None = None,
        show_na_values: bool | None = None,
        show_only: int = 100,
        wait_for_result: bool = True,
    ) -> dict[str, Any]:
        """Run an FMC flow listing query and optionally wait for the computed flow records.

        Args:
            from_time: Start time (`YYYY-MM-DD HH:MM` or ISO-8601).
            to_time: End time (`YYYY-MM-DD HH:MM` or ISO-8601).
            profile: FMC profile ID or path (e.g. `all` or profile UUID from flowmon_list_profiles).
            channels: Optional list of channel IDs; defaults to all channels if omitted by API.
            filter_expr: Optional nfdump filter string (e.g. `src ip 10.0.0.1 and dst port 443`).
            output: Optional list of flow fields (e.g. `["ts", "td", "pr", "sa", "da", "byt"]`).
            aggregate_by: Optional aggregation fields (e.g. `["srcip", "dstip"]`).
            source_ip_mask: Optional source IP CIDR mask for aggregation.
            target_ip_mask: Optional target IP CIDR mask for aggregation.
            ip_index: Optional comma-separated IPs for indexed search (requires IP index enabled).
            show_na_values: Include N/A values in results.
            show_only: Maximum number of flows to return (default 100).
            wait_for_result: Poll `/rest/fmc/analysis/results/{id}` until complete (default True).
        """
        search: dict[str, Any] = {
            "from": normalize_flowmon_time(from_time),
            "to": normalize_flowmon_time(to_time),
            "profile": profile,
        }
        if channels is not None:
            search["channels"] = channels
        if filter_expr is not None:
            search["filter"] = filter_expr
        if ip_index is not None:
            search["ipIndex"] = ip_index
        if show_na_values is not None:
            search["showNaValues"] = show_na_values

        listing: dict[str, Any] = {}
        if aggregate_by is not None:
            listing["aggregateBy"] = aggregate_by
        if source_ip_mask is not None:
            listing["sourceIpMask"] = source_ip_mask
        if target_ip_mask is not None:
            listing["targetIpMask"] = target_ip_mask
        if listing:
            search["listing"] = listing

        body: dict[str, Any] = {
            "search": search,
            "showonly": show_only,
        }
        if output is not None:
            body["output"] = output

        return await _submit_and_poll_fmc(
            client, "/rest/fmc/analysis/flows", body, wait_for_result=wait_for_result
        )

    @mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
    async def flowmon_query_statistics(
        from_time: str,
        to_time: str,
        profile: str,
        statistics: str = "ip",
        order_by: str = "bytes",
        channels: list[str] | None = None,
        filter_expr: str | None = None,
        aggregate_by: list[str] | None = None,
        for_statistics: str | None = None,
        bidirectional: bool | None = None,
        limit_column: str | None = None,
        limit_operator: str | None = None,
        limit_value: int | None = None,
        ip_index: str | None = None,
        show_na_values: bool | None = None,
        show_only: int = 20,
        wait_for_result: bool = True,
    ) -> dict[str, Any]:
        """Run an FMC Top-N / aggregated traffic statistics query.

        Args:
            from_time: Start time (`YYYY-MM-DD HH:MM` or ISO-8601).
            to_time: End time (`YYYY-MM-DD HH:MM` or ISO-8601).
            profile: FMC profile ID or path.
            statistics: Statistics type (e.g. `ip`, `srcip`, `dstip`, `port`, `proto`, `record`).
            order_by: Sort metric (e.g. `bytes`, `packets`, `flows`, `fl`, `byt`, `pkt`).
            channels: Optional list of channel IDs.
            filter_expr: Optional nfdump filter string.
            aggregate_by: Optional aggregation fields used when `statistics="record"` or custom.
            for_statistics: Optional `specific.forStatistics` value (e.g. `record`).
            bidirectional: Combine bidirectional flows when supported.
            limit_column: Optional threshold filter column (e.g. `bytes`).
            limit_operator: Optional threshold operator (e.g. `<`, `>`).
            limit_value: Optional numeric threshold value.
            ip_index: Optional comma-separated IPs for IP index search.
            show_na_values: Include N/A values.
            show_only: Top-N row cap (default 20).
            wait_for_result: Poll `/rest/fmc/analysis/results/{id}` until complete (default True).
        """
        search: dict[str, Any] = {
            "from": normalize_flowmon_time(from_time),
            "to": normalize_flowmon_time(to_time),
            "profile": profile,
            "statistics": {
                "statistics": statistics,
                "orderBy": order_by,
            },
        }
        if channels is not None:
            search["channels"] = channels
        if filter_expr is not None:
            search["filter"] = filter_expr
        if ip_index is not None:
            search["ipIndex"] = ip_index
        if show_na_values is not None:
            search["showNaValues"] = show_na_values

        limit_parts = (limit_column, limit_operator, limit_value)
        if any(part is not None for part in limit_parts):
            if not all(part is not None for part in limit_parts):
                raise ToolError(
                    "limit_column, limit_operator, and limit_value must all be provided together."
                )
            search["limit"] = {
                "onColumn": limit_column,
                "operator": limit_operator,
                "value": limit_value,
            }

        specific: dict[str, Any] = {}
        if for_statistics is not None:
            specific["forStatistics"] = for_statistics
        if bidirectional is not None:
            specific["bidirectional"] = int(bidirectional)
        if aggregate_by is not None:
            specific["aggregateBy"] = aggregate_by
        if specific:
            search["specific"] = specific

        body: dict[str, Any] = {
            "search": search,
            "showonly": show_only,
        }
        return await _submit_and_poll_fmc(
            client, "/rest/fmc/analysis/statistics", body, wait_for_result=wait_for_result
        )

    @mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
    async def flowmon_get_analysis_result(result_id: int | None = None) -> Any:
        """Fetch an FMC analysis result by ID, or list the latest saved async results."""
        if result_id is None:
            data = await call_flowmon(client, "GET", "/rest/fmc/analysis/results")
            return as_list(data)
        data = await call_flowmon(client, "GET", f"/rest/fmc/analysis/results/{result_id}")
        return as_list(data)

    @mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
    async def flowmon_get_traffic_chart(
        from_time: str,
        to_time: str,
        profile: str,
        measure: str = "traffic",
    ) -> list[Any]:
        """Get time-series traffic chart values for an FMC profile (`traffic`, `flows`)."""
        body = {
            "search": {
                "from": normalize_flowmon_time(from_time),
                "to": normalize_flowmon_time(to_time),
                "profile": profile,
                "chart": {"measure": measure},
            }
        }
        data = await call_flowmon(client, "POST", "/rest/fmc/analysis/chart", json_body=body)
        return as_list(data)

    @mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
    async def flowmon_get_active_devices(
        from_time: str,
        to_time: str,
        device: str | None = None,
        mac: str | None = None,
        vlan: int | None = None,
        os_name: str | None = None,
        sources: list[str] | None = None,
        show_routers: bool = True,
        limit: int = 500,
    ) -> list[Any]:
        """List active network devices observed by Flowmon within a time range."""
        search: dict[str, Any] = {
            "from": normalize_flowmon_time(from_time),
            "to": normalize_flowmon_time(to_time),
            "showRouters": show_routers,
        }
        if device is not None:
            search["device"] = device
        if mac is not None:
            search["mac"] = mac
        if vlan is not None:
            search["vlan"] = vlan
        if os_name is not None:
            search["os"] = os_name
        if sources is not None:
            search["sources"] = sources

        data = await call_flowmon(
            client,
            "GET",
            "/rest/fmc/active-devices",
            params={"search": search, "limit": limit},
        )
        return as_list(data)

    @mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
    async def flowmon_list_alerts() -> list[Any]:
        """List all configured FMC threshold/traffic alerts."""
        data = await call_flowmon(client, "GET", "/rest/fmc/alerts")
        return as_list(data)
