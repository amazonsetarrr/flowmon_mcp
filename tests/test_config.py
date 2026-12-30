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


def test_password_masked_in_repr() -> None:
    settings = FlowmonSettings(
        base_url="https://flowmon.local",
        username="u",
        password="super-secret",
    )
    assert "super-secret" not in repr(settings)


def test_url_without_host_rejected() -> None:
    with pytest.raises(FlowmonConfigError, match="valid https://"):
        FlowmonSettings(base_url="https://", username="u", password="p")


@pytest.mark.parametrize("bad_value", ["nan", "inf", "-inf", "0"])
def test_non_finite_or_zero_timeout_rejected(
    monkeypatch: pytest.MonkeyPatch, bad_value: str
) -> None:
    monkeypatch.setenv("FLOWMON_URL", "https://flowmon.local")
    monkeypatch.setenv("FLOWMON_USERNAME", "u")
    monkeypatch.setenv("FLOWMON_PASSWORD", "p")
    monkeypatch.setenv("FLOWMON_TIMEOUT", bad_value)

    with pytest.raises(FlowmonConfigError, match="FLOWMON_TIMEOUT"):
        FlowmonSettings.from_env()


def test_direct_settings_validates_positive_finite_fields() -> None:
    with pytest.raises(FlowmonConfigError, match="FLOWMON_POLL_INTERVAL"):
        FlowmonSettings(
            base_url="https://flowmon.local",
            username="u",
            password="p",
            poll_interval=float("nan"),
        )


def test_whitespace_client_id_rejected_from_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FLOWMON_URL", "https://flowmon.local")
    monkeypatch.setenv("FLOWMON_USERNAME", "u")
    monkeypatch.setenv("FLOWMON_PASSWORD", "p")
    monkeypatch.setenv("FLOWMON_CLIENT_ID", "   ")

    with pytest.raises(FlowmonConfigError, match="FLOWMON_CLIENT_ID"):
        FlowmonSettings.from_env()


def test_read_only_env_parsing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FLOWMON_URL", "https://flowmon.local")
    monkeypatch.setenv("FLOWMON_USERNAME", "u")
    monkeypatch.setenv("FLOWMON_PASSWORD", "p")
    monkeypatch.setenv("FLOWMON_READ_ONLY", "true")

    assert FlowmonSettings.from_env().read_only is True

    monkeypatch.setenv("FLOWMON_READ_ONLY", "maybe")
    with pytest.raises(FlowmonConfigError, match="FLOWMON_READ_ONLY"):
        FlowmonSettings.from_env()
