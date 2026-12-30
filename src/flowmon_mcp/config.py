"""Configuration management for the Progress Flowmon MCP server."""

from __future__ import annotations

import math
import os
from dataclasses import dataclass, field
from urllib.parse import urlsplit


class FlowmonConfigError(ValueError):
    """Raised when required Flowmon configuration is missing or invalid."""


def parse_bool(raw: str | None, *, default: bool = False, name: str = "value") -> bool:
    """Parse a boolean environment variable string."""
    if raw is None or raw.strip() == "":
        return default
    normalized = raw.strip().lower()
    if normalized in {"true", "1", "yes", "on"}:
        return True
    if normalized in {"false", "0", "no", "off"}:
        return False
    raise FlowmonConfigError(
        f"{name} must be a boolean (true/false, 1/0, yes/no, on/off), got {raw!r}"
    )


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
    if not math.isfinite(value) or value <= 0:
        raise FlowmonConfigError(f"{name} must be a finite number > 0, got {value}")
    return value


def _validate_positive_finite(value: float, name: str) -> None:
    if not math.isfinite(value) or value <= 0:
        raise FlowmonConfigError(f"{name} must be a finite number > 0, got {value}")


@dataclass(frozen=True, slots=True)
class FlowmonSettings:
    """Connection and authentication settings for a Progress Flowmon appliance."""

    base_url: str
    username: str
    password: str = field(repr=False)
    client_id: str = "invea-tech"
    verify_ssl: bool | str = True
    timeout: float = 30.0
    poll_interval: float = 1.0
    poll_timeout: float = 60.0
    read_only: bool = False

    def __post_init__(self) -> None:
        cleaned_url = self.base_url.strip().rstrip("/")
        parsed = urlsplit(cleaned_url)
        if parsed.scheme not in {"https", "http"} or not parsed.netloc:
            raise FlowmonConfigError(
                "FLOWMON_URL must be a valid https:// or http:// URL "
                "(e.g. https://flowmon.example.com)"
            )
        object.__setattr__(self, "base_url", cleaned_url)
        if not self.username.strip():
            raise FlowmonConfigError("FLOWMON_USERNAME must not be empty")
        if not self.password:
            raise FlowmonConfigError("FLOWMON_PASSWORD must not be empty")
        if not self.client_id.strip():
            raise FlowmonConfigError("FLOWMON_CLIENT_ID must not be empty")
        _validate_positive_finite(self.timeout, "FLOWMON_TIMEOUT")
        _validate_positive_finite(self.poll_interval, "FLOWMON_POLL_INTERVAL")
        _validate_positive_finite(self.poll_timeout, "FLOWMON_POLL_TIMEOUT")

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

        raw_client_id = os.environ.get("FLOWMON_CLIENT_ID")
        client_id = "invea-tech" if raw_client_id is None or raw_client_id == "" else raw_client_id

        return cls(
            base_url=base_url,
            username=username,
            password=password,
            client_id=client_id.strip(),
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
            read_only=parse_bool(
                os.environ.get("FLOWMON_READ_ONLY"),
                default=False,
                name="FLOWMON_READ_ONLY",
            ),
        )
