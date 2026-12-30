"""Unit tests for FlowmonClient OAuth2, retries, query encoding, and async polling."""

from __future__ import annotations

import asyncio
import json
import time
from urllib.parse import parse_qs

import httpx
import pytest

from flowmon_mcp.client import FlowmonAPIError, FlowmonAuthError, FlowmonClient
from flowmon_mcp.config import FlowmonSettings


def _settings() -> FlowmonSettings:
    return FlowmonSettings(
        base_url="https://flowmon.test",
        username="soc",
        password="pw",
        poll_interval=0.01,
        poll_timeout=1.0,
    )


async def test_oauth_token_cached_across_requests() -> None:
    token_calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal token_calls
        if request.url.path == "/resources/oauth/token":
            token_calls += 1
            body = parse_qs(request.content.decode())
            assert body["grant_type"] == ["password"]
            assert body["client_id"] == ["invea-tech"]
            return httpx.Response(
                200,
                json={
                    "access_token": "tok-1",
                    "token_type": "bearer",
                    "expires_in": 600,
                    "refresh_token": "ref-1",
                },
            )
        assert request.headers["Authorization"] == "Bearer tok-1"
        return httpx.Response(200, json={"version": "13.01.02"})

    client = FlowmonClient(_settings(), transport=httpx.MockTransport(handler))
    try:
        assert await client.request("GET", "/rest/version") == {"version": "13.01.02"}
        assert await client.request("GET", "/rest/version") == {"version": "13.01.02"}
        assert token_calls == 1
    finally:
        await client.aclose()


async def test_refresh_token_and_401_retry() -> None:
    seen_grants: list[str] = []
    api_attempts = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal api_attempts
        if request.url.path == "/resources/oauth/token":
            body = parse_qs(request.content.decode())
            grant = body["grant_type"][0]
            seen_grants.append(grant)
            if grant == "password":
                return httpx.Response(
                    200,
                    json={
                        "access_token": "tok-old",
                        "expires_in": 600,
                        "refresh_token": "ref-1",
                    },
                )
            if grant == "refresh_token":
                return httpx.Response(
                    200,
                    json={
                        "access_token": "tok-new",
                        "expires_in": 600,
                        "refresh_token": "ref-2",
                    },
                )
        api_attempts += 1
        if api_attempts == 1:
            return httpx.Response(401, json={"error": "token expired"})
        assert request.headers["Authorization"] == "Bearer tok-new"
        return httpx.Response(200, json={"ok": True})

    client = FlowmonClient(_settings(), transport=httpx.MockTransport(handler))
    try:
        result = await client.request("GET", "/rest/general/user")
        assert result == {"ok": True}
        assert seen_grants == ["password", "refresh_token"]
        assert api_attempts == 2
    finally:
        await client.aclose()


async def test_refresh_fallback_to_password_when_refresh_rejected() -> None:
    seen_grants: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/resources/oauth/token":
            body = parse_qs(request.content.decode())
            grant = body["grant_type"][0]
            seen_grants.append(grant)
            if grant == "refresh_token":
                return httpx.Response(400, json={"error_description": "invalid refresh token"})
            return httpx.Response(
                200,
                json={"access_token": "fresh-tok", "expires_in": 600, "refresh_token": "ref-new"},
            )
        return httpx.Response(200, json={"ok": True})

    client = FlowmonClient(_settings(), transport=httpx.MockTransport(handler))
    try:
        await client.request("GET", "/rest/version")
        assert client._token is not None
        client._token.expires_at = time.monotonic() - 10  # force expiry
        await client.request("GET", "/rest/version")
        assert seen_grants == ["password", "refresh_token", "password"]
    finally:
        await client.aclose()


async def test_204_and_error_handling() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/resources/oauth/token":
            return httpx.Response(200, json={"access_token": "tok", "expires_in": 600})
        if request.url.path == "/rest/empty":
            return httpx.Response(204)
        if request.url.path == "/rest/bad":
            return httpx.Response(405, json={"message": "Invalid search object"})
        return httpx.Response(200, json={"params": dict(request.url.params)})

    client = FlowmonClient(_settings(), transport=httpx.MockTransport(handler))
    try:
        assert await client.request("GET", "/rest/empty") is None
        res = await client.request(
            "GET",
            "/rest/ads/v1/events",
            params={"search": {"from": "2026-06-01 10:00"}, "count": True, "skip": None},
        )
        assert json.loads(res["params"]["search"]) == {"from": "2026-06-01 10:00"}
        assert res["params"]["count"] == "1"
        assert "skip" not in res["params"]

        with pytest.raises(FlowmonAPIError, match="HTTP 405: Invalid search object"):
            await client.request("GET", "/rest/bad")
    finally:
        await client.aclose()


async def test_auth_failure_raises_auth_error() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"error_description": "Invalid credentials"})

    client = FlowmonClient(_settings(), transport=httpx.MockTransport(handler))
    try:
        with pytest.raises(FlowmonAuthError, match="Invalid credentials"):
            await client.request("GET", "/rest/version")
    finally:
        await client.aclose()


async def test_poll_fmc_and_ads_results() -> None:
    fmc_calls = 0
    ads_calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal fmc_calls, ads_calls
        if request.url.path == "/resources/oauth/token":
            return httpx.Response(200, json={"access_token": "tok", "expires_in": 600})
        if request.url.path == "/rest/fmc/analysis/results/42":
            fmc_calls += 1
            if fmc_calls == 1:
                return httpx.Response(204)
            return httpx.Response(200, json=[{"srcip": "10.0.0.1", "byt": "1000"}])
        if request.url.path == "/rest/fmc/analysis/results":
            return httpx.Response(200, json=[{"id": 42, "state": 0}])
        if request.url.path == "/rest/ads/v1/results/77":
            ads_calls += 1
            if ads_calls == 1:
                return httpx.Response(202)
            return httpx.Response(
                200,
                json=[{"id": 999, "type": "PORTSCAN"}],
                headers={"X-FM-TotalCount": "1"},
            )
        return httpx.Response(404)

    client = FlowmonClient(_settings(), transport=httpx.MockTransport(handler))
    try:
        fmc_rows = await client.poll_fmc_result(42)
        assert fmc_rows == [{"srcip": "10.0.0.1", "byt": "1000"}]

        ads_rows, headers = await client.poll_ads_result(77)
        assert ads_rows == [{"id": 999, "type": "PORTSCAN"}]
        assert headers["X-FM-TotalCount"] == "1"
    finally:
        await client.aclose()


async def test_concurrent_401_refreshes_only_once() -> None:
    refresh_calls = 0

    async def handler(request: httpx.Request) -> httpx.Response:
        nonlocal refresh_calls
        if request.url.path == "/resources/oauth/token":
            body = parse_qs(request.content.decode())
            if body["grant_type"] == ["password"]:
                return httpx.Response(
                    200,
                    json={"access_token": "tok-old", "expires_in": 600, "refresh_token": "ref-1"},
                )
            refresh_calls += 1
            await asyncio.sleep(0.02)
            return httpx.Response(
                200,
                json={"access_token": "tok-new", "expires_in": 600, "refresh_token": "ref-2"},
            )
        if request.headers["Authorization"] == "Bearer tok-old":
            await asyncio.sleep(0.01)
            return httpx.Response(401, json={"error": "expired"})
        return httpx.Response(200, json={"ok": True})

    client = FlowmonClient(_settings(), transport=httpx.MockTransport(handler))
    try:
        # Warm initial token so both concurrent requests start with tok-old.
        await client._ensure_token()
        results = await asyncio.gather(
            client.request("GET", "/rest/version"),
            client.request("GET", "/rest/version"),
        )
        assert results == [{"ok": True}, {"ok": True}]
        assert refresh_calls == 1
    finally:
        await client.aclose()


@pytest.mark.parametrize(
    "payload",
    [
        ["not", "a", "dict"],
        {"access_token": "tok", "expires_in": "invalid"},
        {"access_token": "tok", "expires_in": -5},
    ],
)
async def test_malformed_oauth_payload_raises_auth_error(payload: object) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=payload)

    client = FlowmonClient(_settings(), transport=httpx.MockTransport(handler))
    try:
        with pytest.raises(FlowmonAuthError):
            await client.request("GET", "/rest/version")
    finally:
        await client.aclose()


async def test_short_lived_token_is_not_immediately_expired() -> None:
    token_calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal token_calls
        if request.url.path == "/resources/oauth/token":
            token_calls += 1
            return httpx.Response(200, json={"access_token": "tok-short", "expires_in": 10})
        return httpx.Response(200, json={"ok": True})

    client = FlowmonClient(_settings(), transport=httpx.MockTransport(handler))
    try:
        await client.request("GET", "/rest/version")
        await client.request("GET", "/rest/version")
        assert token_calls == 1
    finally:
        await client.aclose()


async def test_poll_fmc_string_id_and_error_propagation() -> None:
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        if request.url.path == "/resources/oauth/token":
            return httpx.Response(200, json={"access_token": "tok", "expires_in": 600})
        if request.url.path == "/rest/fmc/analysis/results/42":
            calls += 1
            if calls == 1:
                return httpx.Response(204)
            return httpx.Response(200, json=[{"ok": True}])
        if request.url.path == "/rest/fmc/analysis/results":
            return httpx.Response(200, json=[{"id": "42", "state": 0}])
        return httpx.Response(404)

    client = FlowmonClient(_settings(), transport=httpx.MockTransport(handler))
    try:
        rows = await client.poll_fmc_result(42)
        assert rows == [{"ok": True}]
        assert calls == 2
    finally:
        await client.aclose()

    def error_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/resources/oauth/token":
            return httpx.Response(200, json={"access_token": "tok", "expires_in": 600})
        if request.url.path == "/rest/fmc/analysis/results/99":
            return httpx.Response(204)
        return httpx.Response(500, json={"message": "db down"})

    err_client = FlowmonClient(_settings(), transport=httpx.MockTransport(error_handler))
    try:
        with pytest.raises(FlowmonAPIError, match="db down"):
            await err_client.poll_fmc_result(99)
    finally:
        await err_client.aclose()


async def test_poll_timeout_raises_408() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/resources/oauth/token":
            return httpx.Response(200, json={"access_token": "tok", "expires_in": 600})
        return httpx.Response(202)

    client = FlowmonClient(_settings(), transport=httpx.MockTransport(handler))
    try:
        with pytest.raises(FlowmonAPIError, match="HTTP 408"):
            await client.poll_ads_result(1, poll_interval=0.01, poll_timeout=0.03)
    finally:
        await client.aclose()
