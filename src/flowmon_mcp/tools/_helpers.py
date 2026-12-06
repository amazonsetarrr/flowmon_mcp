"""Shared helpers, annotations, and error wrappers for Flowmon MCP tools."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations

from ..client import FlowmonClient, FlowmonError
from ..config import FlowmonConfigError

READ_ONLY_ANNOTATIONS = ToolAnnotations(
    read_only_hint=True,
    destructive_hint=False,
    idempotent_hint=True,
    open_world_hint=True,
)

WRITE_ANNOTATIONS = ToolAnnotations(
    read_only_hint=False,
    destructive_hint=False,
    idempotent_hint=False,
    open_world_hint=True,
)

FLEXIBLE_API_ANNOTATIONS = ToolAnnotations(
    read_only_hint=False,
    destructive_hint=True,
    idempotent_hint=False,
    open_world_hint=True,
)


def normalize_flowmon_time(value: str, *, include_seconds: bool = False) -> str:
    """Normalize ISO-8601 or Flowmon timestamps into Flowmon's `YYYY-MM-DD HH:MM[:SS]` format."""
    text = value.strip()
    if not text:
        raise ToolError("Timestamp must not be empty")

    # Fast-path common Flowmon formats without losing caller precision.
    fmt = "%Y-%m-%d %H:%M:%S" if include_seconds else "%Y-%m-%d %H:%M"
    for candidate_fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M"):
        try:
            dt = datetime.strptime(text, candidate_fmt)
            return dt.strftime(fmt)
        except ValueError:
            pass

    iso_candidate = text[:-1] + "+00:00" if text.endswith("Z") else text
    try:
        dt = datetime.fromisoformat(iso_candidate)
        return dt.strftime(fmt)
    except ValueError:
        return text


async def call_flowmon(
    client: FlowmonClient,
    method: str,
    path: str,
    *,
    params: dict[str, Any] | None = None,
    json_body: Any = None,
    data: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
) -> Any:
    """Invoke FlowmonClient.request and translate client/config errors into MCP ToolError."""
    try:
        return await client.request(
            method,
            path,
            params=params,
            json_body=json_body,
            data=data,
            headers=headers,
        )
    except (FlowmonError, FlowmonConfigError) as exc:
        raise ToolError(str(exc)) from exc


async def call_flowmon_with_headers(
    client: FlowmonClient,
    method: str,
    path: str,
    *,
    params: dict[str, Any] | None = None,
    json_body: Any = None,
) -> tuple[Any, Any]:
    """Invoke FlowmonClient.request_with_headers and translate errors into MCP ToolError."""
    try:
        return await client.request_with_headers(
            method,
            path,
            params=params,
            json_body=json_body,
        )
    except (FlowmonError, FlowmonConfigError) as exc:
        raise ToolError(str(exc)) from exc


def as_list(value: Any) -> list[Any]:
    """Normalize `None` (e.g. HTTP 204) to an empty list."""
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]
