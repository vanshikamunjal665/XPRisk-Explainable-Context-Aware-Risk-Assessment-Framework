"""HTTP client for the XPRisk API (Sprint 5).

The dashboard reads and writes assessments only through this client. It
imports nothing from ``risk_engine``, ``scanners``, ``normalizer``,
``explainability`` or ``backend``: every score, decision and explanation shown
on screen is what the API returned.

Configuration
-------------
``XPRISK_API_URL`` sets the base URL; the default is the local development
server, ``http://127.0.0.1:8000`` (``uvicorn backend.app.main:app --port 8000``).
``XPRISK_API_TIMEOUT`` sets the per-request timeout in seconds (default 15).

Errors
------
Every failure is raised as :class:`ApiError`, so a view needs one ``except``:

* :class:`ApiUnavailable` - the server could not be reached or timed out
  (``status_code`` is ``None``).
* :class:`ApiError` with ``status_code`` - the server answered 4xx/5xx; ``detail``
  is the API's ``{"detail": ...}`` message, flattened to text.
"""

from __future__ import annotations

import os
from typing import Any
from urllib.parse import urlparse

import httpx

DEFAULT_API_URL = "http://127.0.0.1:8000"
API_URL_ENV = "XPRISK_API_URL"
API_TIMEOUT_ENV = "XPRISK_API_TIMEOUT"
DEFAULT_TIMEOUT = 15.0


class ApiError(Exception):
    """The API refused the request, failed, or could not be reached."""

    def __init__(self, detail: str, status_code: int | None = None) -> None:
        super().__init__(detail)
        self.detail = detail
        self.status_code = status_code

    @property
    def not_found(self) -> bool:
        return self.status_code == 404


class ApiUnavailable(ApiError):
    """No HTTP response at all: connection refused, DNS failure, timeout."""


def configured_api_url() -> str:
    return (os.environ.get(API_URL_ENV) or DEFAULT_API_URL).strip().rstrip("/")


def configured_timeout() -> float:
    raw = os.environ.get(API_TIMEOUT_ENV)
    try:
        value = float(raw) if raw else DEFAULT_TIMEOUT
    except ValueError:
        return DEFAULT_TIMEOUT
    return value if value > 0 else DEFAULT_TIMEOUT


def validate_base_url(url: str) -> str:
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError(f"{API_URL_ENV} must be an http(s) URL with a host, got {url!r}")
    return url.rstrip("/")


def _flatten_detail(payload: Any) -> str:
    """FastAPI returns a string, or a list of validation errors for a 422."""

    detail = payload.get("detail", payload) if isinstance(payload, dict) else payload
    if isinstance(detail, list):
        parts = []
        for item in detail:
            if isinstance(item, dict):
                loc = ".".join(str(p) for p in item.get("loc", ()) if p != "body")
                parts.append(f"{loc}: {item.get('msg', '')}" if loc else str(item.get("msg", "")))
            else:
                parts.append(str(item))
        return "; ".join(parts)
    return str(detail)


def _clean(params: dict[str, Any]) -> dict[str, Any]:
    out = {}
    for key, value in params.items():
        if value is None or value == "":
            continue
        out[key] = value.isoformat() if hasattr(value, "isoformat") else value
    return out


class XPRiskClient:
    """Thin, typed-by-convention wrapper over the nine API endpoints.

    ``http`` may be any ``httpx.Client`` (including FastAPI's ``TestClient``), in
    which case ``base_url`` is informational only. Tests use that to talk to an
    in-process app or an ``httpx.MockTransport`` without a live server.
    """

    def __init__(
        self,
        base_url: str | None = None,
        *,
        timeout: float | None = None,
        http: httpx.Client | None = None,
    ) -> None:
        self.base_url = validate_base_url(base_url or configured_api_url())
        self._http = http or httpx.Client(
            base_url=self.base_url,
            timeout=timeout or configured_timeout(),
            headers={"Accept": "application/json", "User-Agent": "xprisk-dashboard"},
        )

    # -- transport ---------------------------------------------------------------

    def _request(self, method: str, path: str, *, params: dict | None = None, json: Any = None) -> Any:
        try:
            response = self._http.request(method, path, params=_clean(params or {}), json=json)
        except httpx.TimeoutException as exc:
            raise ApiUnavailable(f"the XPRisk API at {self.base_url} did not answer in time") from exc
        except httpx.HTTPError as exc:  # connect errors, protocol errors, bad URLs
            raise ApiUnavailable(
                f"cannot reach the XPRisk API at {self.base_url} ({exc.__class__.__name__})"
            ) from exc

        try:
            payload = response.json()
        except ValueError:
            payload = None

        if response.status_code >= 400:
            detail = _flatten_detail(payload) if payload is not None else (response.text[:300] or response.reason_phrase)
            raise ApiError(detail, status_code=response.status_code)
        if payload is None:
            raise ApiError(f"{method} {path} returned a non-JSON response", status_code=response.status_code)
        return payload

    def _get(self, path: str, **params: Any) -> Any:
        return self._request("GET", path, params=params)

    # -- endpoints ---------------------------------------------------------------

    def health(self) -> dict:
        return self._get("/health")

    def list_deployments(
        self,
        *,
        environment: str | None = None,
        decision: str | None = None,
        branch: str | None = None,
        source: str | None = None,
        since: Any = None,
        until: Any = None,
        limit: int = 50,
        offset: int = 0,
    ) -> dict:
        return self._get(
            "/deployments", environment=environment, decision=decision, branch=branch, source=source,
            since=since, until=until, limit=limit, offset=offset,
        )

    def get_deployment(self, deployment_id: int) -> dict:
        return self._get(f"/deployments/{int(deployment_id)}")

    def list_findings(
        self,
        deployment_id: int,
        *,
        tool: str | None = None,
        severity: str | None = None,
        category: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> dict:
        return self._get(
            f"/deployments/{int(deployment_id)}/findings",
            tool=tool, severity=severity, category=category, limit=limit, offset=offset,
        )

    def get_risk(self, deployment_id: int, *, limit: int = 50, offset: int = 0) -> dict:
        return self._get(f"/risk/{int(deployment_id)}", limit=limit, offset=offset)

    def get_explanation(self, deployment_id: int) -> dict:
        return self._get(f"/explanation/{int(deployment_id)}")

    def trends(
        self,
        *,
        environment: str | None = None,
        branch: str | None = None,
        since: Any = None,
        until: Any = None,
        limit: int = 500,
    ) -> dict:
        return self._get("/trends", environment=environment, branch=branch, since=since, until=until, limit=limit)

    def evaluate(self, body: dict) -> dict:
        """``POST /risk/evaluate``: score and persist the supplied reports."""

        return self._request("POST", "/risk/evaluate", json=body)

    def close(self) -> None:
        self._http.close()


def client_from_env() -> XPRiskClient:
    """The client the dashboard uses; tests replace this function."""

    return XPRiskClient()
