"""Tests for FlowmonSettings environment configuration parsing and validation."""

from __future__ import annotations

import pytest

from flowmon_mcp.config import FlowmonConfigError, FlowmonSettings


def test_from_env_success_and_normalization(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FLOWMON_URL", "https://flowmon.local///")
    monkeypatch.setenv("FLOWMON_USERNAME", "analyst")
    monkeypatch.setenv("FLOWMON_PASSWORD", "s3cr3t")
    monkeypatch.setenv("FLOWMON_VERIFY_SSL", "false")
    monkeypatch.setenv("FLOWMON_TIMEOUT", "15")
    monkeypatch.setenv("FLOWMON_POLL_INTERVAL", "0.25")
    monkeypatch.setenv("FLOWMON_POLL_TIMEOUT", "20")

    settings = FlowmonSettings.from_env()
    assert settings.base_url == "https://flowmon.local"
    assert settings.username == "analyst"
    assert settings.password == "s3cr3t"
    assert settings.client_id == "invea-tech"
    assert settings.verify_ssl is False
    assert settings.timeout == 15.0
    assert settings.poll_interval == 0.25
    assert settings.poll_timeout == 20.0


def test_from_env_ca_bundle_path(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FLOWMON_URL", "https://flowmon.local")
    monkeypatch.setenv("FLOWMON_USERNAME", "analyst")
    monkeypatch.setenv("FLOWMON_PASSWORD", "s3cr3t")
    monkeypatch.setenv("FLOWMON_VERIFY_SSL", "/etc/ssl/certs/flowmon-ca.pem")

    settings = FlowmonSettings.from_env()
    assert settings.verify_ssl == "/etc/ssl/certs/flowmon-ca.pem"


def test_from_env_missing_required(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("FLOWMON_URL", raising=False)
    monkeypatch.delenv("FLOWMON_USERNAME", raising=False)
    monkeypatch.delenv("FLOWMON_PASSWORD", raising=False)

    with pytest.raises(FlowmonConfigError, match="FLOWMON_URL"):
        FlowmonSettings.from_env()


def test_invalid_url_rejected() -> None:
    with pytest.raises(FlowmonConfigError, match="https://"):
        FlowmonSettings(base_url="flowmon.local", username="u", password="p")


def test_invalid_timeout_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FLOWMON_URL", "https://flowmon.local")
    monkeypatch.setenv("FLOWMON_USERNAME", "u")
    monkeypatch.setenv("FLOWMON_PASSWORD", "p")
    monkeypatch.setenv("FLOWMON_TIMEOUT", "-1")

    with pytest.raises(FlowmonConfigError, match="FLOWMON_TIMEOUT"):
        FlowmonSettings.from_env()
