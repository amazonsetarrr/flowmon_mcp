"""End-to-end MCP tool, resource, and prompt tests using MockTransport."""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest
from mcp.server.mcpserver.exceptions import ToolError

from flowmon_mcp.client import FlowmonClient
from flowmon_mcp.config import FlowmonSettings
from flowmon_mcp.server import create_server


def _extract_json(result: Any) -> Any:
    """Extract parsed payload from MCPServer.call_tool CallToolResult."""
    sc = getattr(result, "structured_content", None)
    if sc is not None:
        if isinstance(sc, dict) and set(sc.keys()) == {"result"}:
            return sc["result"]
        return sc
    texts = [c.text for c in result.content if hasattr(c, "text")]
    if len(texts) > 1:
        return [json.loads(t) for t in texts]
    joined = "\n".join(texts)
    try:
        return json.loads(joined)
    except ValueError:
        return joined


@pytest.fixture
def mock_flowmon() -> tuple[list[tuple[str, str, dict[str, str], Any]], FlowmonClient]:
    recorded: list[tuple[str, str, dict[str, str], Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/resources/oauth/token":
            return httpx.Response(200, json={"access_token": "test-token", "expires_in": 600})

        body: Any = None
        if request.content:
            try:
                body = json.loads(request.content.decode())
            except ValueError:
                body = request.content.decode()
        recorded.append((request.method, request.url.path, dict(request.url.params), body))

        routes: dict[tuple[str, str], httpx.Response] = {
            ("GET", "/rest/version"): httpx.Response(200, json={"version": "13.01.02"}),
            ("GET", "/rest/methods"): httpx.Response(
                200, json=["/rest/version", "/rest/ads/v1/events"]
            ),
            ("GET", "/rest/general/user"): httpx.Response(200, json={"login": "soc_admin"}),
            ("GET", "/rest/general/tenant"): httpx.Response(200, json={"name": "Default"}),
            ("GET", "/rest/fcc/device/info"): httpx.Response(200, json={"model": "VA"}),
            ("GET", "/rest/fcc/device"): httpx.Response(200, json={"cpu": 12.5}),
            ("GET", "/rest/fcc/device/ram"): httpx.Response(200, json={"used": 40}),
            ("GET", "/rest/fcc/interfaces"): httpx.Response(200, json=[{"name": "eth0"}]),
            ("GET", "/rest/fcc/exporters"): httpx.Response(200, json=[{"id": 1, "port": 3000}]),
            ("GET", "/rest/fcc/exporters/status"): httpx.Response(200, json={"1": "running"}),
            ("GET", "/rest/messages/find"): httpx.Response(200, json=[{"severity": "info"}]),
            ("GET", "/rest/fcc/tenants"): httpx.Response(200, json=[{"id": 1, "name": "Default"}]),
            ("GET", "/rest/fcc/active-tenant"): httpx.Response(200, json={"id": 1}),
            ("GET", "/rest/fcc/license"): httpx.Response(200, json={"modules": ["FMC", "ADS"]}),
            ("GET", "/rest/fmc/profiles"): httpx.Response(200, json=[{"id": "all", "name": "All"}]),
            ("GET", "/rest/fmc/profiles/channels"): httpx.Response(200, json=[{"id": "ch1"}]),
            ("GET", "/rest/fmc/analysis/filters"): httpx.Response(200, json=[]),
            ("GET", "/rest/fmc/analysis/nf-columns"): httpx.Response(200, json=["srcip", "dstip"]),
            ("GET", "/rest/fmc/protocols"): httpx.Response(200, json=["TCP", "UDP"]),
            ("GET", "/rest/fmc/analysis/statistics/methods"): httpx.Response(200, json=["ip"]),
            ("GET", "/rest/fmc/analysis/statistics/order-bys"): httpx.Response(200, json=["bytes"]),
            ("GET", "/rest/fmc/analysis/statistics/aggregations"): httpx.Response(
                200, json=["srcip"]
            ),
            ("POST", "/rest/fmc/analysis/flows"): httpx.Response(200, json={"id": 101}),
            ("GET", "/rest/fmc/analysis/results/101"): httpx.Response(
                200, json=[{"sa": "10.0.0.1", "da": "8.8.8.8", "byt": "512"}]
            ),
            ("POST", "/rest/fmc/analysis/statistics"): httpx.Response(200, json={"id": 102}),
            ("GET", "/rest/fmc/analysis/results/102"): httpx.Response(
                200, json=[{"ip": "10.0.0.1", "byt": "10240"}]
            ),
            ("GET", "/rest/fmc/analysis/results"): httpx.Response(
                200, json=[{"id": 102, "state": 1}]
            ),
            ("POST", "/rest/fmc/analysis/chart"): httpx.Response(
                200, json=[{"channel": {"id": "ch1"}, "values": [[1700000000, 123.4]]}]
            ),
            ("GET", "/rest/fmc/active-devices"): httpx.Response(200, json=[{"ip": "10.0.0.5"}]),
            ("GET", "/rest/fmc/alerts"): httpx.Response(
                200, json=[{"id": 5, "name": "High Traffic"}]
            ),
            ("GET", "/rest/ads/v1/events"): httpx.Response(
                200,
                json=[{"id": 500, "type": "PORTSCAN", "source": "192.168.1.50"}],
                headers={"X-FM-TotalCount": "42"},
            ),
            ("GET", "/rest/ads/v1/event/500"): httpx.Response(
                200, json={"id": 500, "type": "PORTSCAN", "detail": "SYN scan"}
            ),
            ("POST", "/rest/ads/v1/event/add-comment"): httpx.Response(
                200, json={"id": 500, "comments": [{"text": "Investigating"}]}
            ),
            ("GET", "/rest/ads/v1/events/by-mitre"): httpx.Response(
                200, json=[{"tactic": "Discovery", "count": 4}]
            ),
            ("GET", "/rest/ads/v1/events/by-type"): httpx.Response(
                200, json=[{"type": "PORTSCAN", "count": 4}]
            ),
            ("GET", "/rest/ads/v1/events/by-source"): httpx.Response(
                200, json=[{"ip": "192.168.1.50", "count": 4}]
            ),
            ("GET", "/rest/ads/v1/events/by-hosts-summary"): httpx.Response(
                200, json=[{"ip": "192.168.1.50"}]
            ),
            ("GET", "/rest/ads/v1/events/for-host-by-type"): httpx.Response(
                200, json=[{"type": "PORTSCAN", "count": 2}]
            ),
            ("GET", "/rest/ads/v1/methods"): httpx.Response(200, json=[{"id": "PORTSCAN"}]),
            ("GET", "/rest/ads/v1/perspectives"): httpx.Response(
                200, json=[{"id": 1, "name": "Default"}]
            ),
            ("GET", "/rest/ads/v1/priorities"): httpx.Response(
                200, json=[{"id": 1, "name": "High"}]
            ),
            ("GET", "/rest/ads/v1/false-positives"): httpx.Response(204),
            ("GET", "/rest/ids/v1/events"): httpx.Response(
                200, json=[{"id": "ids-1", "signatureId": 2100498}]
            ),
            ("GET", "/rest/ids/v1/events/ids-1"): httpx.Response(200, json={"id": "ids-1"}),
            ("GET", "/rest/fmd/overview/dashboards"): httpx.Response(200, json=[{"id": "dash-1"}]),
            ("GET", "/rest/fmd/overview/displayed-dashboards"): httpx.Response(
                200, json=[{"id": "dash-1"}]
            ),
            ("GET", "/rest/fmd/overview/widgets/find"): httpx.Response(200, json=[{"id": "w-1"}]),
            ("GET", "/rest/fmd/overview/widgets/w-1"): httpx.Response(
                200, json={"id": "w-1", "data": []}
            ),
            ("GET", "/rest/fmd/reports"): httpx.Response(200, json=[{"id": "rep-1"}]),
            ("GET", "/rest/fpi/recordings"): httpx.Response(200, json=[{"id": 11, "name": "cap1"}]),
            ("GET", "/rest/fpi/recordings/find"): httpx.Response(
                200, json=[{"id": 11, "name": "cap1"}]
            ),
            ("GET", "/rest/fpi/recordings/11"): httpx.Response(200, json={"id": 11}),
            ("GET", "/rest/fpi/recordings/11/list-files"): httpx.Response(
                200, json=[{"filename": "cap1.pcap"}]
            ),
            ("POST", "/rest/fpi/recordings"): httpx.Response(201, json={"id": 12}),
            ("GET", "/rest/fpi/probes"): httpx.Response(200, json=[{"id": 2, "name": "probe-1"}]),
        }
        return routes.get((request.method, request.url.path), httpx.Response(404))

    settings = FlowmonSettings(
        base_url="https://flowmon.test",
        username="soc",
        password="pw",
        poll_interval=0.01,
        poll_timeout=1.0,
    )
    client = FlowmonClient(settings, transport=httpx.MockTransport(handler))
    return recorded, client


async def test_server_registers_tools_resources_prompts(
    mock_flowmon: tuple[list[Any], FlowmonClient],
) -> None:
    _, client = mock_flowmon
    server = create_server(client=client)
    try:
        tools = await server.list_tools()
        names = {t.name for t in tools}
        assert {
            "flowmon_get_appliance_info",
            "flowmon_get_device_health",
            "flowmon_list_profiles",
            "flowmon_query_flows",
            "flowmon_query_statistics",
            "flowmon_list_ads_events",
            "flowmon_add_ads_event_comment",
            "flowmon_list_ids_events",
            "flowmon_list_dashboards",
            "flowmon_create_fpi_recording",
            "flowmon_api_request",
        }.issubset(names)

        resources = await server.list_resources()
        assert {str(r.uri) for r in resources} == {"flowmon://methods", "flowmon://version"}

        prompts = await server.list_prompts()
        assert {p.name for p in prompts} == {"investigate_host", "triage_ads_events"}
    finally:
        await client.aclose()


async def test_system_and_fmc_tools(mock_flowmon: tuple[list[Any], FlowmonClient]) -> None:
    recorded, client = mock_flowmon
    server = create_server(client=client)
    try:
        info = _extract_json(await server.call_tool("flowmon_get_appliance_info", {}))
        assert info["version"] == {"version": "13.01.02"}
        assert info["user"] == {"login": "soc_admin"}

        health = _extract_json(await server.call_tool("flowmon_get_device_health", {}))
        assert health["device"]["cpu"] == 12.5

        exporters = _extract_json(await server.call_tool("flowmon_get_exporters", {}))
        assert exporters["status"] == {"1": "running"}

        flows = _extract_json(
            await server.call_tool(
                "flowmon_query_flows",
                {
                    "from_time": "2026-06-01T10:00:00",
                    "to_time": "2026-06-01 12:00",
                    "profile": "all",
                    "filter_expr": "host 10.0.0.1",
                    "output": ["sa", "da", "byt"],
                },
            )
        )
        assert flows["result_id"] == 101
        assert flows["rows"][0]["sa"] == "10.0.0.1"
        flow_post = [r for r in recorded if r[1] == "/rest/fmc/analysis/flows"][0]
        assert flow_post[3]["search"]["from"] == "2026-06-01 10:00"
        assert flow_post[3]["search"]["filter"] == "host 10.0.0.1"

        stats = _extract_json(
            await server.call_tool(
                "flowmon_query_statistics",
                {
                    "from_time": "2026-06-01 10:00",
                    "to_time": "2026-06-01 12:00",
                    "profile": "all",
                    "statistics": "ip",
                    "order_by": "bytes",
                },
            )
        )
        assert stats["result_id"] == 102
        assert stats["rows"][0]["byt"] == "10240"

        chart = _extract_json(
            await server.call_tool(
                "flowmon_get_traffic_chart",
                {"from_time": "2026-06-01 10:00", "to_time": "2026-06-01 12:00", "profile": "all"},
            )
        )
        assert chart[0]["channel"]["id"] == "ch1"
    finally:
        await client.aclose()


async def test_ads_ids_fmd_fpi_and_generic_tools(
    mock_flowmon: tuple[list[Any], FlowmonClient],
) -> None:
    recorded, client = mock_flowmon
    server = create_server(client=client)
    try:
        events = _extract_json(
            await server.call_tool(
                "flowmon_list_ads_events",
                {
                    "from_time": "2026-06-01 00:00",
                    "to_time": "2026-06-01 12:00",
                    "sources": ["192.168.1.*"],
                    "limit": 50,
                },
            )
        )
        assert events["total_count"] == 42
        assert events["returned"] == 1
        assert events["events"][0]["type"] == "PORTSCAN"

        commented = _extract_json(
            await server.call_tool(
                "flowmon_add_ads_event_comment",
                {"event_id": 500, "comment": "Investigating"},
            )
        )
        assert commented["comments"][0]["text"] == "Investigating"

        ads_cfg = _extract_json(await server.call_tool("flowmon_get_ads_configuration", {}))
        assert ads_cfg["false_positives"] == []

        ids_events = _extract_json(
            await server.call_tool(
                "flowmon_list_ids_events",
                {
                    "from_time": "2026-06-01 00:00",
                    "to_time": "2026-06-01 12:00",
                    "src_ip": "10.0.0.5",
                },
            )
        )
        assert ids_events[0]["signatureId"] == 2100498

        widgets = _extract_json(
            await server.call_tool("flowmon_list_dashboard_widgets", {"dashboard_id": "dash-1"})
        )
        assert widgets == [{"id": "w-1"}]

        created_rec = _extract_json(
            await server.call_tool(
                "flowmon_create_fpi_recording",
                {
                    "name": "Incident Cap",
                    "start_time": "2026-06-01T10:00:00",
                    "stop_time": "2026-06-01T10:15:00",
                    "probes": [2],
                    "rules": ["ip 192.168.1.50"],
                },
            )
        )
        assert created_rec["id"] == 12
        rec_post = [r for r in recorded if r[1] == "/rest/fpi/recordings" and r[0] == "POST"][0]
        assert rec_post[3]["entity"]["start"] == "2026-06-01 10:00:00"
        assert rec_post[3]["entity"]["rules"] == [{"value": "ip 192.168.1.50"}]

        methods = _extract_json(
            await server.call_tool(
                "flowmon_api_request", {"method": "GET", "path": "/rest/methods"}
            )
        )
        assert "/rest/version" in methods["data"]

        with pytest.raises(ToolError, match="/rest/"):
            await server.call_tool(
                "flowmon_api_request", {"method": "GET", "path": "/resources/oauth/token"}
            )
    finally:
        await client.aclose()


async def test_all_documented_tools_registered(
    mock_flowmon: tuple[list[Any], FlowmonClient],
) -> None:
    _, client = mock_flowmon
    server = create_server(client=client)
    try:
        tools = await server.list_tools()
        assert len(tools) == 36
    finally:
        await client.aclose()


async def test_read_only_mode_omits_write_tools_and_blocks_non_get(
    mock_flowmon: tuple[list[Any], FlowmonClient],
) -> None:
    _, client = mock_flowmon
    server = create_server(client=client, read_only=True)
    try:
        names = {t.name for t in await server.list_tools()}
        assert "flowmon_add_ads_event_comment" not in names
        assert "flowmon_create_fpi_recording" not in names
        assert "flowmon_api_request" in names

        ok = _extract_json(
            await server.call_tool(
                "flowmon_api_request", {"method": "GET", "path": "/rest/version"}
            )
        )
        assert ok["data"] == {"version": "13.01.02"}

        with pytest.raises(ToolError, match="read-only"):
            await server.call_tool(
                "flowmon_api_request", {"method": "DELETE", "path": "/rest/fpi/recordings/11"}
            )
    finally:
        await client.aclose()


@pytest.mark.parametrize(
    "bad_path",
    [
        "/rest/%2e%2e/resources/oauth/token",
        "/rest/%252e%252e/resources/oauth/token",
        "/rest/version?foo=bar",
        "/rest/version#frag",
        "/rest/..\\resources/oauth/token",
        "https://evil.example/rest/version",
        "/rest/",
    ],
)
async def test_generic_api_rejects_traversal_and_query_paths(
    mock_flowmon: tuple[list[Any], FlowmonClient],
    bad_path: str,
) -> None:
    _, client = mock_flowmon
    server = create_server(client=client)
    try:
        with pytest.raises(ToolError):
            await server.call_tool(
                "flowmon_api_request", {"method": "GET", "path": bad_path}
            )
    finally:
        await client.aclose()


@pytest.mark.parametrize("bad_id", ["../methods", "a/b", "id?x=1", "id#frag", "%2e%2e", "  "])
async def test_path_segment_validation_blocks_injection(
    mock_flowmon: tuple[list[Any], FlowmonClient],
    bad_id: str,
) -> None:
    _, client = mock_flowmon
    server = create_server(client=client)
    try:
        with pytest.raises(ToolError):
            await server.call_tool("flowmon_get_ids_event", {"event_id": bad_id})
        with pytest.raises(ToolError):
            await server.call_tool("flowmon_get_widget_data", {"widget_id": bad_id})
    finally:
        await client.aclose()


async def test_fmc_partial_limit_and_fpi_validation(
    mock_flowmon: tuple[list[Any], FlowmonClient],
) -> None:
    _, client = mock_flowmon
    server = create_server(client=client)
    try:
        with pytest.raises(ToolError, match="limit_column, limit_operator, and limit_value"):
            await server.call_tool(
                "flowmon_query_statistics",
                {
                    "from_time": "2026-06-01 10:00",
                    "to_time": "2026-06-01 12:00",
                    "profile": "all",
                    "limit_column": "bytes",
                },
            )

        with pytest.raises(ToolError, match="Recording name"):
            await server.call_tool(
                "flowmon_create_fpi_recording",
                {
                    "name": "   ",
                    "start_time": "2026-06-01T10:00:00",
                    "stop_time": "2026-06-01T10:15:00",
                    "probes": [2],
                    "rules": ["ip 10.0.0.1"],
                },
            )

        with pytest.raises(ToolError, match="stop_time must be after start_time"):
            await server.call_tool(
                "flowmon_create_fpi_recording",
                {
                    "name": "Bad Window",
                    "start_time": "2026-06-01T10:15:00",
                    "stop_time": "2026-06-01T10:00:00",
                    "probes": [2],
                    "rules": ["ip 10.0.0.1"],
                },
            )
    finally:
        await client.aclose()


def test_normalize_flowmon_time_converts_tz_aware_to_utc() -> None:
    from flowmon_mcp.tools._helpers import normalize_flowmon_time

    assert normalize_flowmon_time("2026-06-01T10:00:00+08:00") == "2026-06-01 02:00"
    assert normalize_flowmon_time("2026-06-01T10:00:00z", include_seconds=True) == (
        "2026-06-01 10:00:00"
    )
    assert normalize_flowmon_time("2026-06-01 10:00") == "2026-06-01 10:00"


async def test_investigate_host_prompt_splits_source_and_target(
    mock_flowmon: tuple[list[Any], FlowmonClient],
) -> None:
    _, client = mock_flowmon
    server = create_server(client=client)
    try:
        prompt = await server.get_prompt(
            "investigate_host",
            {"ip": "10.0.0.9", "from_time": "2026-06-01 00:00", "to_time": "2026-06-01 12:00"},
        )
        text = prompt.messages[0].content.text
        assert "separately with sources=['10.0.0.9'] and with targets=['10.0.0.9']" in text
    finally:
        await client.aclose()


async def test_resource_translates_flowmon_errors() -> None:
    from mcp.server.mcpserver.exceptions import ResourceError

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/resources/oauth/token":
            return httpx.Response(200, json={"access_token": "tok", "expires_in": 600})
        return httpx.Response(500, json={"message": "appliance error"})

    settings = FlowmonSettings(base_url="https://flowmon.test", username="u", password="p")
    client = FlowmonClient(settings, transport=httpx.MockTransport(handler))
    server = create_server(client=client)
    try:
        with pytest.raises(ResourceError, match="appliance error"):
            await server.read_resource("flowmon://version")
    finally:
        await client.aclose()
