"""Shared helpers, annotations, and error wrappers for Flowmon MCP tools."""

from __future__ import annotations

import posixpath
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote, unquote, urlsplit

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


def _decode_fully(value: str) -> str:
    """Repeatedly URL-decode until stable (capped to guard against excessive nesting)."""
    current = value
    for _ in range(3):
        decoded = unquote(current)
        if decoded == current:
            return decoded
        current = decoded
    return current


def validate_rest_path(path: str) -> str:
    """Validate that `path` stays strictly under `/rest/` without query, fragment, or traversal."""
    normalized = path.strip()
    if not normalized or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in normalized):
        raise ToolError("Path must be a non-empty '/rest/...' path without control characters.")
    if "\\" in normalized:
        raise ToolError("Path must not contain backslashes.")

    parsed = urlsplit(normalized)
    if parsed.scheme or parsed.netloc:
        raise ToolError("Path must be relative and start with '/rest/'.")
    if parsed.query or parsed.fragment or "?" in normalized or "#" in normalized:
        raise ToolError(
            "Path must not contain query strings or fragments; pass query arguments via 'params'."
        )
    if not parsed.path.startswith("/rest/"):
        raise ToolError("Path must start with '/rest/'.")

    decoded = _decode_fully(parsed.path)
    if "\\" in decoded or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in decoded):
        raise ToolError("Path contains disallowed characters after URL decoding.")
    segments = decoded.split("/")
    if ".." in segments:
        raise ToolError("Path must not contain path traversal segments ('..').")
    resolved = posixpath.normpath(decoded)
    if resolved != "/rest" and not resolved.startswith("/rest/"):
        raise ToolError("Path must stay within '/rest/'.")
    if resolved == "/rest":
        raise ToolError("Path must target an endpoint under '/rest/'.")
    return parsed.path


def validate_path_segment(value: str, name: str) -> str:
    """Validate a single URL path segment and return its percent-encoded form."""
    if not value or not value.strip():
        raise ToolError(f"{name} must not be empty.")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise ToolError(f"{name} must not contain control characters.")
    decoded = _decode_fully(value)
    if (
        "/" in value
        or "\\" in value
        or "?" in value
        or "#" in value
        or value in {".", ".."}
        or "/" in decoded
        or "\\" in decoded
        or "?" in decoded
        or "#" in decoded
        or decoded in {".", ".."}
    ):
        raise ToolError(f"{name} contains invalid path characters: {value!r}")
    return quote(value, safe="")


def parse_int_id(raw_id: Any) -> int | None:
    """Safely convert an API job/result ID to `int`, rejecting booleans and non-numeric values."""
    if raw_id is None or isinstance(raw_id, bool):
        return None
    try:
        return int(raw_id)
    except (TypeError, ValueError):
        return None


def normalize_flowmon_time(value: str, *, include_seconds: bool = False) -> str:
    """Normalize ISO-8601 or Flowmon timestamps into Flowmon's `YYYY-MM-DD HH:MM[:SS]` format.

    Timezone-aware ISO-8601 timestamps (including `Z`) are converted to UTC before formatting.
    Naive timestamps are preserved as given.
    """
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

    iso_candidate = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
    try:
        dt = datetime.fromisoformat(iso_candidate)
    except ValueError:
        return text
    if dt.tzinfo is not None:
        dt = dt.astimezone(UTC)
    return dt.strftime(fmt)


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
