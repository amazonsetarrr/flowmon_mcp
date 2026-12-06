"""Configuration management for the Progress Flowmon MCP server."""

from __future__ import annotations

import os
from dataclasses import dataclass


class FlowmonConfigError(ValueError):
    """Raised when required Flowmon configuration is missing or invalid."""


def _parse_verify_ssl(raw: str | None) -> bool | str:
    if raw is None or raw.strip() == "":
        return True
    normalized = raw.strip().lower()
    if normalized in {"true", "1", "yes", "on"}:
        return True
    if normalized in {"false", "0", "no", "off"}:
        return False
    return raw.strip()


def _parse_positive_float(raw: str | None, default: float, name: str) -> float:
    if raw is None or raw.strip() == "":
        return default
    try:
        value = float(raw)
    except ValueError as exc:
        raise FlowmonConfigError(f"{name} must be a positive number, got {raw!r}") from exc
    if value <= 0:
        raise FlowmonConfigError(f"{name} must be > 0, got {value}")
    return value


@dataclass(frozen=True, slots=True)
class FlowmonSettings:
    """Connection and authentication settings for a Progress Flowmon appliance."""

    base_url: str
    username: str
    password: str
    client_id: str = "invea-tech"
    verify_ssl: bool | str = True
    timeout: float = 30.0
    poll_interval: float = 1.0
    poll_timeout: float = 60.0

    def __post_init__(self) -> None:
        cleaned_url = self.base_url.strip().rstrip("/")
        if not (cleaned_url.startswith("https://") or cleaned_url.startswith("http://")):
            raise FlowmonConfigError(
                "FLOWMON_URL must start with https:// or http:// (e.g. https://flowmon.example.com)"
            )
        object.__setattr__(self, "base_url", cleaned_url)
        if not self.username.strip():
            raise FlowmonConfigError("FLOWMON_USERNAME must not be empty")
        if not self.password:
            raise FlowmonConfigError("FLOWMON_PASSWORD must not be empty")
        if not self.client_id.strip():
            raise FlowmonConfigError("FLOWMON_CLIENT_ID must not be empty")

    @classmethod
    def from_env(cls) -> FlowmonSettings:
        """Load settings from environment variables."""
        missing: list[str] = []
        base_url = os.environ.get("FLOWMON_URL", "").strip()
        username = os.environ.get("FLOWMON_USERNAME", "").strip()
        password = os.environ.get("FLOWMON_PASSWORD", "")

        if not base_url:
            missing.append("FLOWMON_URL")
        if not username:
            missing.append("FLOWMON_USERNAME")
        if not password:
            missing.append("FLOWMON_PASSWORD")

        if missing:
            raise FlowmonConfigError(
                "Missing required Flowmon environment variable(s): "
                + ", ".join(missing)
                + ". Set FLOWMON_URL, FLOWMON_USERNAME, and FLOWMON_PASSWORD."
            )

        return cls(
            base_url=base_url,
            username=username,
            password=password,
            client_id=os.environ.get("FLOWMON_CLIENT_ID", "invea-tech").strip() or "invea-tech",
            verify_ssl=_parse_verify_ssl(os.environ.get("FLOWMON_VERIFY_SSL")),
            timeout=_parse_positive_float(
                os.environ.get("FLOWMON_TIMEOUT"), 30.0, "FLOWMON_TIMEOUT"
            ),
            poll_interval=_parse_positive_float(
                os.environ.get("FLOWMON_POLL_INTERVAL"), 1.0, "FLOWMON_POLL_INTERVAL"
            ),
            poll_timeout=_parse_positive_float(
                os.environ.get("FLOWMON_POLL_TIMEOUT"), 60.0, "FLOWMON_POLL_TIMEOUT"
            ),
        )
