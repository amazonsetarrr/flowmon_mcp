# Flowmon MCP Server (unofficial)

> **⚠️ Unofficial project.** This is a community-built MCP server. It is **not** developed, endorsed, supported or affiliated with Progress Software Corporation or Kemp/Flowmon Networks. "Progress" and "Flowmon" are trademarks of their respective owners. Use at your own risk and test against a non-production appliance first.

A [Model Context Protocol](https://modelcontextprotocol.io) (MCP) server that lets AI assistants (Claude Desktop, Cursor, etc.) query a **Progress Flowmon** appliance through its REST API (Flowmon OS/FCC, Monitoring Center, ADS/IDS, Dashboards & Reports, Packet Investigator).

Built against the Flowmon 13.x REST API (OAuth 2.0 password & refresh-token grant via `/resources/oauth/token`). It has been tested only with mocked HTTP responses, not a live appliance.

## Quick installation

Requirements: Python 3.12+ and [uv](https://docs.astral.sh/uv/getting-started/installation/).

```bash
# 1. Get the code
git clone https://github.com/amazonsetarrr/flowmon_mcp.git
cd flowmon_mcp

# 2. Install dependencies
uv sync

# 3. Set connection details
export FLOWMON_URL="https://your-flowmon-appliance"
export FLOWMON_USERNAME="your-username"
export FLOWMON_PASSWORD="your-password"
# export FLOWMON_VERIFY_SSL="/path/to/ca-bundle.pem"  # or "false" only for self-signed lab certs
# export FLOWMON_READ_ONLY="true"                     # optional: disable write tools & non-GET

# 4. Run (stdio transport)
uv run flowmon-mcp
```

Tip: use a dedicated, least-privilege Flowmon account. You can also set `FLOWMON_READ_ONLY=true` (or pass `--read-only`) to omit mutating tools (`flowmon_add_ads_event_comment`, `flowmon_create_fpi_recording`) and restrict `flowmon_api_request` to `GET`.

### Add to Claude Desktop / Cursor

Add this to your MCP client configuration (use the absolute path to your clone):

```json
{
  "mcpServers": {
    "progress-flowmon": {
      "command": "uv",
      "args": ["run", "--directory", "/path/to/flowmon_mcp", "flowmon-mcp"],
      "env": {
        "FLOWMON_URL": "https://flowmon.example.com",
        "FLOWMON_USERNAME": "api_user",
        "FLOWMON_PASSWORD": "your-password",
        "FLOWMON_READ_ONLY": "true"
      }
    }
  }
}
```

(If your appliance uses a self-signed certificate, prefer setting `"FLOWMON_VERIFY_SSL": "/path/to/ca.pem"`; use `"false"` only in isolated test environments.)

## Features

- **Automatic OAuth 2.0 token lifecycle**: Authenticates via `POST /resources/oauth/token`, caches tokens, refreshes via `refresh_token` (with automatic password-grant fallback), and retries once on HTTP `401`.
- **Async query handling**: Automatically polls FMC flow/statistics results (`/rest/fmc/analysis/results/{id}`) and ADS async results (`/rest/ads/v1/results/{id}`).
- **Broad module coverage**:
  - **System / FCC**: `flowmon_get_appliance_info`, `flowmon_get_device_health`, `flowmon_get_interfaces`, `flowmon_get_exporters`, `flowmon_get_system_messages`, `flowmon_list_tenants`, `flowmon_get_license`
  - **FMC (Traffic & Flow Analysis)**: `flowmon_list_profiles`, `flowmon_get_profile_channels`, `flowmon_get_analysis_metadata`, `flowmon_query_flows`, `flowmon_query_statistics`, `flowmon_get_analysis_result`, `flowmon_get_traffic_chart`, `flowmon_get_active_devices`, `flowmon_list_alerts`
  - **ADS & IDS (Security Anomalies)**: `flowmon_list_ads_events`, `flowmon_get_ads_event`, `flowmon_add_ads_event_comment`, `flowmon_get_ads_events_by_mitre`, `flowmon_get_ads_events_by_type`, `flowmon_get_ads_events_by_source`, `flowmon_get_ads_hosts_summary`, `flowmon_get_ads_host_events_by_type`, `flowmon_get_ads_configuration`, `flowmon_list_ids_events`, `flowmon_get_ids_event`
  - **FMD (Dashboards & Reports)**: `flowmon_list_dashboards`, `flowmon_list_dashboard_widgets`, `flowmon_get_widget_data`, `flowmon_list_reports`
  - **FPI (Packet Capture)**: `flowmon_list_fpi_recordings`, `flowmon_get_fpi_recording`, `flowmon_create_fpi_recording`, `flowmon_list_fpi_probes`
  - **Generic Fallback**: `flowmon_api_request` for any `/rest/...` endpoint exposed by your appliance
- **MCP Resources & Prompts**: `flowmon://version`, `flowmon://methods`, `investigate_host`, `triage_ads_events`.

## Configuration

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `FLOWMON_URL` | Yes | — | Base URL of your Flowmon appliance (e.g. `https://flowmon.example.com`) |
| `FLOWMON_USERNAME` | Yes | — | Flowmon username |
| `FLOWMON_PASSWORD` | Yes | — | Flowmon password |
| `FLOWMON_CLIENT_ID` | No | `invea-tech` | OAuth2 client ID |
| `FLOWMON_VERIFY_SSL` | No | `true` | `true`, `false` (self-signed certs), or path to a CA bundle |
| `FLOWMON_TIMEOUT` | No | `30.0` | HTTP request timeout in seconds |
| `FLOWMON_POLL_INTERVAL` | No | `1.0` | Async query polling interval in seconds |
| `FLOWMON_POLL_TIMEOUT` | No | `60.0` | Async query polling timeout in seconds |
| `FLOWMON_READ_ONLY` | No | `false` | When `true`, omits write tools and restricts `flowmon_api_request` to `GET` |

## Other ways to run

```bash
# stdio transport (default, for Claude Desktop / Cursor / CLI MCP clients)
uv run --directory /path/to/flowmon_mcp flowmon-mcp --read-only

# Streamable HTTP transport (loopback only unless behind an authenticating proxy)
uv run --directory /path/to/flowmon_mcp flowmon-mcp --transport streamable-http --host 127.0.0.1 --port 8000
```

> **Security note:** `flowmon-mcp` does not implement MCP-level authentication. Keep `--host` on loopback (`127.0.0.1`/`::1`) or place it behind an authenticating reverse proxy before exposing it on a network.

## Development & Tests

```bash
cd flowmon_mcp
uv run pytest
uv run ruff check .
```

## Disclaimer

Provided "as is", without warranty. Not affiliated with or supported by Progress Software.
