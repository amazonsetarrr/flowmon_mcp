"""Flowmon Anomaly Detection System (ADS) and IDS security event tools."""

from __future__ import annotations

from typing import Any

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from ..client import FlowmonClient, FlowmonError
from ..config import FlowmonConfigError
from ._helpers import (
    READ_ONLY_ANNOTATIONS,
    WRITE_ANNOTATIONS,
    as_list,
    call_flowmon,
    call_flowmon_with_headers,
    normalize_flowmon_time,
    parse_int_id,
    validate_path_segment,
)


def _build_ads_search(
    *,
    from_time: str | None = None,
    to_time: str | None = None,
    sources: list[str] | None = None,
    targets: list[str] | None = None,
    event_type: str | None = None,
    filter_id: int | None = None,
    perspective_id: int | None = None,
    priorities: list[int] | None = None,
    ip_role: str | None = None,
    min_events: int | None = None,
) -> dict[str, Any] | None:
    search: dict[str, Any] = {}
    if from_time is not None:
        search["from"] = normalize_flowmon_time(from_time)
    if to_time is not None:
        search["to"] = normalize_flowmon_time(to_time)
    if sources is not None:
        search["source"] = sources
    if targets is not None:
        search["target"] = targets
    if event_type is not None:
        search["type"] = event_type
    if filter_id is not None:
        search["filter"] = filter_id
    if perspective_id is not None:
        search["perspective"] = perspective_id
    if priorities is not None:
        search["priority"] = priorities
    if ip_role is not None:
        search["ipRole"] = ip_role
    if min_events is not None:
        search["minEvents"] = min_events
    return search or None


async def _fetch_ads_endpoint(
    client: FlowmonClient,
    path: str,
    params: dict[str, Any],
    *,
    async_mode: bool,
) -> tuple[Any, Any]:
    req_params = dict(params)
    if async_mode:
        req_params["async"] = 1
    data, headers = await call_flowmon_with_headers(client, "GET", path, params=req_params)
    if async_mode and isinstance(data, dict) and "id" in data:
        result_id = parse_int_id(data["id"])
        if result_id is None:
            raise ToolError(f"ADS async endpoint returned non-integer result id: {data['id']!r}")
        try:
            return await client.poll_ads_result(result_id)
        except (FlowmonError, FlowmonConfigError) as exc:
            raise ToolError(str(exc)) from exc
    return data, headers


def register_ads_tools(
    mcp: MCPServer,
    client: FlowmonClient,
    *,
    read_only: bool = False,
) -> None:
    """Register Flowmon ADS and IDS tools on the MCP server."""

    @mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
    async def flowmon_list_ads_events(
        from_time: str | None = None,
        to_time: str | None = None,
        sources: list[str] | None = None,
        targets: list[str] | None = None,
        event_type: str | None = None,
        filter_id: int | None = None,
        perspective_id: int | None = None,
        limit: int = 100,
        offset: int = 0,
        order_by: list[str] | None = None,
        include_count: bool = True,
        async_mode: bool = False,
    ) -> dict[str, Any]:
        """Search and list Flowmon ADS security anomaly events.

        Args:
            from_time: Optional start time (`YYYY-MM-DD HH:MM` or ISO-8601).
            to_time: Optional end time (`YYYY-MM-DD HH:MM` or ISO-8601).
            sources: Optional source IP addresses or wildcards (e.g. `["192.168.1.*"]`).
            targets: Optional target IP addresses or wildcards.
            event_type: Optional ADS event type code (e.g. `ANOMALY`, `PORTSCAN`, `DDOS`).
            filter_id: Optional ADS filter ID.
            perspective_id: Optional ADS perspective ID.
            limit: Max rows to return (default 100, API max 500).
            offset: Pagination offset (default 0).
            order_by: Sort directives (e.g. `["time desc"]`).
            include_count: Request total matching count via `X-FM-TotalCount` header.
            async_mode: Use ADS async execution and poll `/rest/ads/v1/results/{id}`.
        """
        search = _build_ads_search(
            from_time=from_time,
            to_time=to_time,
            sources=sources,
            targets=targets,
            event_type=event_type,
            filter_id=filter_id,
            perspective_id=perspective_id,
        )
        params: dict[str, Any] = {
            "limit": limit,
            "offset": offset,
            "count": int(include_count),
            "orderBy": order_by if order_by is not None else ["time desc"],
            "search": search,
        }
        data, headers = await _fetch_ads_endpoint(
            client, "/rest/ads/v1/events", params, async_mode=async_mode
        )
        events = as_list(data)
        total_header = headers.get("X-FM-TotalCount") if headers is not None else None
        return {
            "events": events,
            "returned": len(events),
            "total_count": int(total_header) if total_header and total_header.isdigit() else None,
        }

    @mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
    async def flowmon_get_ads_event(event_id: int, include_targets: bool = True) -> dict[str, Any]:
        """Get full details for a specific Flowmon ADS event by ID."""
        data = await call_flowmon(
            client,
            "GET",
            f"/rest/ads/v1/event/{event_id}",
            params={"targets": include_targets},
        )
        return data if isinstance(data, dict) else {"event": data}

    if not read_only:

        @mcp.tool(annotations=WRITE_ANNOTATIONS)
        async def flowmon_add_ads_event_comment(event_id: int, comment: str) -> dict[str, Any]:
            """Add an analyst triage comment to a Flowmon ADS event."""
            if not comment.strip():
                raise ToolError("Comment must not be empty")
            data = await call_flowmon(
                client,
                "POST",
                "/rest/ads/v1/event/add-comment",
                params={"id": event_id, "comment": comment},
            )
            return data if isinstance(data, dict) else {"result": data}

    @mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
    async def flowmon_get_ads_events_by_mitre(
        from_time: str | None = None,
        to_time: str | None = None,
        sources: list[str] | None = None,
        targets: list[str] | None = None,
        perspective_id: int | None = None,
        async_mode: bool = False,
    ) -> list[Any]:
        """Get ADS events aggregated by MITRE ATT&CK tactic."""
        search = _build_ads_search(
            from_time=from_time,
            to_time=to_time,
            sources=sources,
            targets=targets,
            perspective_id=perspective_id,
        )
        data, _ = await _fetch_ads_endpoint(
            client,
            "/rest/ads/v1/events/by-mitre",
            {"search": search},
            async_mode=async_mode,
        )
        return as_list(data)

    @mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
    async def flowmon_get_ads_events_by_type(
        from_time: str | None = None,
        to_time: str | None = None,
        sources: list[str] | None = None,
        targets: list[str] | None = None,
        perspective_id: int | None = None,
        limit: int = 20,
        async_mode: bool = False,
    ) -> list[Any]:
        """Get ADS events aggregated by detection method / event type."""
        search = _build_ads_search(
            from_time=from_time,
            to_time=to_time,
            sources=sources,
            targets=targets,
            perspective_id=perspective_id,
        )
        data, _ = await _fetch_ads_endpoint(
            client,
            "/rest/ads/v1/events/by-type",
            {"search": search, "limit": limit},
            async_mode=async_mode,
        )
        return as_list(data)

    @mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
    async def flowmon_get_ads_events_by_source(
        from_time: str | None = None,
        to_time: str | None = None,
        perspective_id: int | None = None,
        limit: int = 20,
        async_mode: bool = False,
    ) -> list[Any]:
        """Get top source IPs ranked by ADS event count."""
        search = _build_ads_search(
            from_time=from_time,
            to_time=to_time,
            perspective_id=perspective_id,
        )
        data, _ = await _fetch_ads_endpoint(
            client,
            "/rest/ads/v1/events/by-source",
            {"search": search, "limit": limit},
            async_mode=async_mode,
        )
        return as_list(data)

    @mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
    async def flowmon_get_ads_hosts_summary(
        from_time: str | None = None,
        to_time: str | None = None,
        perspective_id: int | None = None,
        priorities: list[int] | None = None,
        ip_role: str | None = None,
        min_events: int | None = None,
        limit: int = 20,
        async_mode: bool = False,
    ) -> list[Any]:
        """Get ADS event counts aggregated by host (`As Source` and `As Target`)."""
        search = _build_ads_search(
            from_time=from_time,
            to_time=to_time,
            perspective_id=perspective_id,
            priorities=priorities,
            ip_role=ip_role,
            min_events=min_events,
        )

        data, _ = await _fetch_ads_endpoint(
            client,
            "/rest/ads/v1/events/by-hosts-summary",
            {"search": search, "limit": limit},
            async_mode=async_mode,
        )
        return as_list(data)

    @mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
    async def flowmon_get_ads_host_events_by_type(
        ip: str,
        from_time: str | None = None,
        to_time: str | None = None,
        perspective_id: int | None = None,
        priorities: list[int] | None = None,
    ) -> list[Any]:
        """Get ADS event counts by type for a specific host IP address."""
        search = _build_ads_search(
            from_time=from_time,
            to_time=to_time,
            perspective_id=perspective_id,
            priorities=priorities,
        )

        data = await call_flowmon(
            client,
            "GET",
            "/rest/ads/v1/events/for-host-by-type",
            params={"ip": ip, "search": search},
        )
        return as_list(data)

    @mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
    async def flowmon_get_ads_configuration() -> dict[str, Any]:
        """List ADS detection methods, perspectives, priorities, and false-positive rules."""
        methods = await call_flowmon(client, "GET", "/rest/ads/v1/methods")
        perspectives = await call_flowmon(client, "GET", "/rest/ads/v1/perspectives")
        priorities = await call_flowmon(client, "GET", "/rest/ads/v1/priorities")
        false_positives = await call_flowmon(client, "GET", "/rest/ads/v1/false-positives")
        return {
            "methods": as_list(methods),
            "perspectives": as_list(perspectives),
            "priorities": as_list(priorities),
            "false_positives": as_list(false_positives),
        }

    @mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
    async def flowmon_list_ids_events(
        from_time: str,
        to_time: str,
        src_ip: str | None = None,
        dst_ip: str | None = None,
        signature_id: int | None = None,
        category: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[Any]:
        """List Flowmon IDS (Suricata) events within a required time range."""
        params: dict[str, Any] = {
            "from": normalize_flowmon_time(from_time),
            "to": normalize_flowmon_time(to_time),
            "srcIp": src_ip,
            "dstIp": dst_ip,
            "signatureId": signature_id,
            "category": category,
            "limit": limit,
            "offset": offset,
        }
        data = await call_flowmon(client, "GET", "/rest/ids/v1/events", params=params)
        return as_list(data)

    @mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
    async def flowmon_get_ids_event(event_id: str) -> dict[str, Any]:
        """Get a specific Flowmon IDS event by ID."""
        safe_id = validate_path_segment(event_id, "event_id")
        data = await call_flowmon(client, "GET", f"/rest/ids/v1/events/{safe_id}")
        return data if isinstance(data, dict) else {"event": data}
