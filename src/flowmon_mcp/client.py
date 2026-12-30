"""Async HTTP + OAuth2 client for the Progress Flowmon REST API."""

from __future__ import annotations

import asyncio
import json
import math
import time
from dataclasses import dataclass
from typing import Any

import httpx

from .config import FlowmonSettings


class FlowmonError(Exception):
    """Base exception for Flowmon client errors."""


class FlowmonAuthError(FlowmonError):
    """Raised when OAuth2 authentication or token refresh fails."""


class FlowmonAPIError(FlowmonError):
    """Raised when the Flowmon API returns an HTTP error or unexpected payload."""

    def __init__(self, status_code: int, method: str, path: str, detail: str) -> None:
        self.status_code = status_code
        self.method = method
        self.path = path
        self.detail = detail
        super().__init__(f"Flowmon API {method} {path} failed with HTTP {status_code}: {detail}")


@dataclass(slots=True)
class _OAuthToken:
    access_token: str
    token_type: str
    refresh_token: str | None
    expires_at: float
    skew_seconds: float = 30.0

    def is_expired(self, skew_seconds: float | None = None) -> bool:
        effective_skew = self.skew_seconds if skew_seconds is None else skew_seconds
        return time.monotonic() >= (self.expires_at - effective_skew)


class FlowmonClient:
    """Async REST client for Progress Flowmon with OAuth2 password/refresh token management."""

    TOKEN_PATH = "/resources/oauth/token"

    def __init__(
        self,
        settings: FlowmonSettings | None = None,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._settings = settings
        self._transport = transport
        self._http: httpx.AsyncClient | None = None
        self._token: _OAuthToken | None = None
        self._auth_lock = asyncio.Lock()

    @property
    def configured_read_only(self) -> bool | None:
        """Return explicit `read_only` from attached settings, or None if not configured yet."""
        return self._settings.read_only if self._settings is not None else None

    def _get_settings(self) -> FlowmonSettings:
        if self._settings is None:
            self._settings = FlowmonSettings.from_env()
        return self._settings

    def _get_http(self) -> httpx.AsyncClient:
        if self._http is None:
            settings = self._get_settings()
            self._http = httpx.AsyncClient(
                base_url=settings.base_url,
                verify=settings.verify_ssl,
                timeout=settings.timeout,
                transport=self._transport,
            )
        return self._http

    async def aclose(self) -> None:
        """Close the underlying HTTP client."""
        if self._http is not None:
            await self._http.aclose()
            self._http = None

    async def _request_token(self, form_data: dict[str, str]) -> _OAuthToken:
        http = self._get_http()
        try:
            resp = await http.post(
                self.TOKEN_PATH,
                data=form_data,
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
        except httpx.HTTPError as exc:
            raise FlowmonAuthError(f"Failed to connect to {self.TOKEN_PATH}: {exc}") from exc

        if resp.status_code >= 400:
            raise FlowmonAuthError(
                f"OAuth token request failed with HTTP {resp.status_code}: {_extract_error(resp)}"
            )

        try:
            payload = resp.json()
        except ValueError as exc:
            raise FlowmonAuthError(
                f"OAuth token endpoint returned non-JSON response: {resp.text[:200]}"
            ) from exc

        if not isinstance(payload, dict):
            raise FlowmonAuthError(
                f"OAuth token response must be a JSON object, got {type(payload).__name__}"
            )

        access_token = payload.get("access_token")
        if not access_token:
            raise FlowmonAuthError("OAuth token response missing 'access_token'")

        raw_expires_in = payload.get("expires_in")
        if raw_expires_in is None:
            expires_in = 600.0
        else:
            try:
                expires_in = float(raw_expires_in)
            except (TypeError, ValueError) as exc:
                raise FlowmonAuthError(
                    f"OAuth token response has invalid 'expires_in': {raw_expires_in!r}"
                ) from exc
            if not math.isfinite(expires_in) or expires_in <= 0:
                raise FlowmonAuthError(
                    f"OAuth token response has invalid 'expires_in': {raw_expires_in!r}"
                )

        skew_seconds = min(30.0, expires_in * 0.1)
        return _OAuthToken(
            access_token=str(access_token),
            token_type=str(payload.get("token_type", "bearer")),
            refresh_token=payload.get("refresh_token"),
            expires_at=time.monotonic() + expires_in,
            skew_seconds=skew_seconds,
        )

    async def _ensure_token(
        self,
        *,
        force_refresh: bool = False,
        failed_access_token: str | None = None,
    ) -> _OAuthToken:
        async with self._auth_lock:
            if self._token is not None and not self._token.is_expired():
                if not force_refresh:
                    return self._token
                # Another coroutine already refreshed the token after our 401.
                if (
                    failed_access_token is not None
                    and self._token.access_token != failed_access_token
                ):
                    return self._token

            settings = self._get_settings()
            if self._token is not None and self._token.refresh_token:
                try:
                    self._token = await self._request_token(
                        {
                            "grant_type": "refresh_token",
                            "client_id": settings.client_id,
                            "refresh_token": self._token.refresh_token,
                        }
                    )
                    return self._token
                except FlowmonAuthError:
                    # Fall back to password grant if refresh token expired or was rejected.
                    self._token = None

            self._token = await self._request_token(
                {
                    "grant_type": "password",
                    "client_id": settings.client_id,
                    "username": settings.username,
                    "password": settings.password,
                }
            )
            return self._token

    async def request_raw(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: Any = None,
        data: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> httpx.Response:
        """Execute an authenticated HTTP request with automatic OAuth2 token refresh."""
        normalized_path = _normalize_path(path)
        cleaned_params = _prepare_query_params(params)
        http = self._get_http()
        used_access_token: str | None = None

        for attempt in range(2):
            token = await self._ensure_token(
                force_refresh=(attempt == 1),
                failed_access_token=used_access_token,
            )
            used_access_token = token.access_token
            req_headers = {"Accept": "application/json"}
            if headers:
                req_headers.update(headers)
            req_headers["Authorization"] = f"Bearer {token.access_token}"

            try:
                resp = await http.request(
                    method.upper(),
                    normalized_path,
                    params=cleaned_params,
                    json=json_body,
                    data=data,
                    headers=req_headers,
                )
            except httpx.HTTPError as exc:
                raise FlowmonAPIError(0, method.upper(), normalized_path, str(exc)) from exc

            if resp.status_code == 401 and attempt == 0:
                continue
            return resp

        raise FlowmonAuthError("Authentication retry exhausted")  # pragma: no cover

    async def request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: Any = None,
        data: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> Any:
        """Execute an authenticated request and return parsed JSON (or None on 204)."""
        normalized_path = _normalize_path(path)
        resp = await self.request_raw(
            method,
            normalized_path,
            params=params,
            json_body=json_body,
            data=data,
            headers=headers,
        )
        return self._decode_response(method.upper(), normalized_path, resp)

    async def request_with_headers(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: Any = None,
        data: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[Any, httpx.Headers]:
        """Execute an authenticated request and return `(decoded_body, response_headers)`."""
        normalized_path = _normalize_path(path)
        resp = await self.request_raw(
            method,
            normalized_path,
            params=params,
            json_body=json_body,
            data=data,
            headers=headers,
        )
        return self._decode_response(method.upper(), normalized_path, resp), resp.headers

    def _decode_response(self, method: str, path: str, resp: httpx.Response) -> Any:
        if resp.status_code == 204:
            return None
        if resp.status_code >= 400:
            raise FlowmonAPIError(resp.status_code, method, path, _extract_error(resp))
        if not resp.content:
            return None
        try:
            return resp.json()
        except ValueError:
            return resp.text

    async def poll_fmc_result(
        self,
        result_id: int,
        *,
        poll_interval: float | None = None,
        poll_timeout: float | None = None,
    ) -> Any:
        """Poll `GET /rest/fmc/analysis/results/{id}` until computed or empty."""
        settings = self._get_settings()
        interval = poll_interval if poll_interval is not None else settings.poll_interval
        timeout = poll_timeout if poll_timeout is not None else settings.poll_timeout
        deadline = time.monotonic() + timeout
        result_path = f"/rest/fmc/analysis/results/{result_id}"

        while True:
            resp = await self.request_raw("GET", result_path)
            if resp.status_code == 200:
                return self._decode_response("GET", result_path, resp)
            if resp.status_code == 204:
                # Verify via /rest/fmc/analysis/results whether job is still pending or truly empty.
                if not await self._is_fmc_job_pending(result_id):
                    return []
            elif resp.status_code != 202:
                return self._decode_response("GET", result_path, resp)

            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise FlowmonAPIError(
                    408,
                    "GET",
                    result_path,
                    f"Timed out after {timeout}s waiting for FMC result {result_id}",
                )
            await asyncio.sleep(min(interval, remaining))

    async def _is_fmc_job_pending(self, result_id: int) -> bool:
        jobs = await self.request("GET", "/rest/fmc/analysis/results")
        if not isinstance(jobs, list):
            return False
        target_id = str(result_id)
        for job in jobs:
            if isinstance(job, dict):
                raw_id = job.get("id")
                if raw_id is not None and str(raw_id) == target_id:
                    # state == 0 typically denotes queued/running; state == 1 denotes finished.
                    return job.get("state") == 0
        return False

    async def poll_ads_result(
        self,
        result_id: int,
        *,
        poll_interval: float | None = None,
        poll_timeout: float | None = None,
    ) -> tuple[Any, httpx.Headers]:
        """Poll `GET /rest/ads/v1/results/{id}` until HTTP 200 or 204."""
        settings = self._get_settings()
        interval = poll_interval if poll_interval is not None else settings.poll_interval
        timeout = poll_timeout if poll_timeout is not None else settings.poll_timeout
        deadline = time.monotonic() + timeout
        result_path = f"/rest/ads/v1/results/{result_id}"

        while True:
            resp = await self.request_raw("GET", result_path)
            if resp.status_code == 200:
                return self._decode_response("GET", result_path, resp), resp.headers
            if resp.status_code == 204:
                return [], resp.headers
            if resp.status_code != 202:
                return self._decode_response("GET", result_path, resp), resp.headers

            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise FlowmonAPIError(
                    408,
                    "GET",
                    result_path,
                    f"Timed out after {timeout}s waiting for ADS async result {result_id}",
                )
            await asyncio.sleep(min(interval, remaining))


def _normalize_path(path: str) -> str:
    return path if path.startswith("/") else f"/{path}"


def _prepare_query_params(params: dict[str, Any] | None) -> dict[str, str | int | float] | None:
    if not params:
        return None
    prepared: dict[str, str | int | float] = {}
    for key, value in params.items():
        if value is None:
            continue
        if isinstance(value, (dict, list)):
            prepared[key] = json.dumps(value, separators=(",", ":"))
        elif isinstance(value, bool):
            prepared[key] = int(value)
        else:
            prepared[key] = value
    return prepared


def _extract_error(resp: httpx.Response) -> str:
    if not resp.content:
        return resp.reason_phrase or "Empty error response"
    try:
        payload = resp.json()
    except ValueError:
        return resp.text.strip()[:500]
    if isinstance(payload, dict):
        for key in ("message", "error_description", "error", "detail", "title"):
            if payload.get(key):
                return str(payload[key])
    return json.dumps(payload)[:500]
