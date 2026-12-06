"""HTTP client for the XPRisk API (Sprint 5).

The dashboard reads and writes assessments only through this client. It
imports nothing from ``risk_engine``, ``scanners``, ``normalizer``,
``explainability`` or ``backend``: every score, decision and explanation shown
on screen is what the API returned.

Configuration
-------------
``XPRISK_API_URL`` sets the base URL. It is read from the environment first,
then from Streamlit secrets (``.streamlit/secrets.toml`` locally, the app's
Secrets on Streamlit Community Cloud).

When it is unset, the local development server ``http://127.0.0.1:8000``
(``uvicorn backend.app.main:app --port 8000``) is used, but only in local
development. In production the dashboard refuses to start instead of silently
talking to localhost. Production means ``XPRISK_DASHBOARD_ENV`` (or ``APP_ENV``)
is ``production``/``prod``/``staging``, or the app is running on Streamlit
Community Cloud. A production URL must also be ``https://`` and must not point
at a loopback, unspecified or link-local address. See ``docs/deployment.md``.
``XPRISK_API_TIMEOUT`` sets the per-request timeout in seconds (default 15).
``XPRISK_REPO_SCAN_TIMEOUT`` sets the timeout for ``POST /scan/repository`` only
(default 1200), because that request downloads and scans a whole repository.
``XPRISK_API_TOKEN``, when set, is sent as ``Authorization: Bearer <token>``; an
API started with a token answers 401 to every other request except ``/health``.
The token is read from the environment or Streamlit secrets and is never shown
on screen.

Errors
------
Every failure is raised as :class:`ApiError`, so a view needs one ``except``:

* :class:`ApiUnavailable` - the server could not be reached or timed out
  (``status_code`` is ``None``).
* :class:`ApiError` with ``status_code`` - the server answered 4xx/5xx; ``detail``
  is the API's ``{"detail": ...}`` message, flattened to text.
"""

from __future__ import annotations

import ipaddress
import os
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx

DEFAULT_API_URL = "http://127.0.0.1:8000"
API_URL_ENV = "XPRISK_API_URL"
#: Which environment the dashboard runs in; APP_ENV is accepted as a fallback.
DASHBOARD_ENV_VARS = ("XPRISK_DASHBOARD_ENV", "APP_ENV")
PRODUCTION_ENVIRONMENTS = frozenset({"production", "prod", "staging"})
#: Streamlit Community Cloud checks the repository out under this directory.
STREAMLIT_CLOUD_ROOT = "/mount/src"
API_TIMEOUT_ENV = "XPRISK_API_TIMEOUT"
API_TOKEN_ENV = "XPRISK_API_TOKEN"
DEFAULT_TIMEOUT = 15.0
REPO_SCAN_TIMEOUT_ENV = "XPRISK_REPO_SCAN_TIMEOUT"
DEFAULT_REPO_SCAN_TIMEOUT = 1200.0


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


class DashboardConfigError(ValueError):
    """The dashboard's API configuration is missing or unsafe for this environment."""


def _setting(name: str) -> str:
    """An environment variable, else a top-level Streamlit secret, else ``""``.

    Secrets are read only when a secrets file exists, so a missing file never
    raises or shows Streamlit's "no secrets" error.
    """

    value = os.environ.get(name)
    if value and value.strip():
        return value.strip()
    try:
        import streamlit as st

        if st.secrets.load_if_toml_exists():
            secret = st.secrets.get(name)
            if isinstance(secret, str) and secret.strip():
                return secret.strip()
    except Exception:  # noqa: BLE001 - a malformed or unreadable secrets file is "not set"
        return ""
    return ""


def on_streamlit_cloud() -> bool:
    cwd = Path.cwd().as_posix()
    return cwd == STREAMLIT_CLOUD_ROOT or cwd.startswith(STREAMLIT_CLOUD_ROOT + "/")


def dashboard_environment() -> str:
    for name in DASHBOARD_ENV_VARS:
        value = _setting(name)
        if value:
            return value.lower()
    return "development"


def is_production() -> bool:
    return on_streamlit_cloud() or dashboard_environment() in PRODUCTION_ENVIRONMENTS


def _is_local_host(host: str) -> bool:
    host = host.strip("[]").rstrip(".").lower()
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.is_loopback or ip.is_unspecified or ip.is_link_local


def configured_api_url() -> str:
    """The API base URL for this environment. Raises :class:`DashboardConfigError`.

    Local development may fall back to ``DEFAULT_API_URL``; production never does.
    """

    raw = _setting(API_URL_ENV)
    production = is_production()
    if not raw:
        if production:
            raise DashboardConfigError(
                f"{API_URL_ENV} is not set. In production the dashboard does not fall back to "
                f"{DEFAULT_API_URL}; set {API_URL_ENV} to the backend's https:// URL in the app's "
                "Streamlit secrets (see docs/deployment.md)."
            )
        return DEFAULT_API_URL
    url = raw.rstrip("/")
    try:
        validate_base_url(url)
    except ValueError as exc:
        raise DashboardConfigError(str(exc)) from None
    if production:
        parsed = urlparse(url)
        if parsed.scheme != "https":
            raise DashboardConfigError(f"{API_URL_ENV} must be an https:// URL in production, got {url!r}")
        if _is_local_host(parsed.hostname or ""):
            raise DashboardConfigError(
                f"{API_URL_ENV} points at a local address ({parsed.hostname}); in production it must be "
                "the deployed backend's public https:// URL"
            )
    return url


def configured_timeout() -> float:
    raw = _setting(API_TIMEOUT_ENV)
    try:
        value = float(raw) if raw else DEFAULT_TIMEOUT
    except ValueError:
        return DEFAULT_TIMEOUT
    return value if value > 0 else DEFAULT_TIMEOUT


def configured_repo_scan_timeout() -> float:
    raw = _setting(REPO_SCAN_TIMEOUT_ENV)
    try:
        value = float(raw) if raw else DEFAULT_REPO_SCAN_TIMEOUT
    except ValueError:
        return DEFAULT_REPO_SCAN_TIMEOUT
    return value if value > 0 else DEFAULT_REPO_SCAN_TIMEOUT


def request_headers() -> dict[str, str]:
    headers = {"Accept": "application/json", "User-Agent": "xprisk-dashboard"}
    token = _setting(API_TOKEN_ENV)
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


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
    """Thin, typed-by-convention wrapper over the API endpoints the dashboard uses.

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
            headers=request_headers(),
        )

    # -- transport ---------------------------------------------------------------

    def _request(
        self, method: str, path: str, *, params: dict | None = None, json: Any = None, timeout: float | None = None
    ) -> Any:
        extra = {"timeout": timeout} if timeout is not None else {}
        try:
            response = self._http.request(method, path, params=_clean(params or {}), json=json, **extra)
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
            if response.status_code == 401:
                detail = f"{detail}: start the dashboard with {API_TOKEN_ENV} set to the API's token"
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

    # -- historical analytics (Phase 17) -------------------------------------------

    def analytics_overview(self, *, project: str | None = None, branch: str | None = None,
                           environment: str | None = None, source: str | None = None) -> dict:
        return self._get("/analytics/overview", project=project, branch=branch, environment=environment,
                         source=source)

    def analytics_lifecycle(self, *, state: str | None = None, tool: str | None = None,
                            severity: str | None = None, category: str | None = None,
                            data_origin: str | None = None, project: str | None = None,
                            branch: str | None = None, environment: str | None = None,
                            limit: int = 100, offset: int = 0) -> dict:
        return self._get("/analytics/findings/lifecycle", state=state, tool=tool, severity=severity,
                         category=category, data_origin=data_origin, project=project, branch=branch,
                         environment=environment, limit=limit, offset=offset)

    def analytics_events(self, state: str, *, tool: str | None = None, project: str | None = None,
                         branch: str | None = None, environment: str | None = None, since: Any = None,
                         until: Any = None, limit: int = 100, offset: int = 0) -> dict:
        """``GET /analytics/findings/{new,resolved,recurring}``."""

        if state not in {"new", "resolved", "recurring"}:
            raise ValueError(f"unknown event list: {state!r}")
        return self._get(f"/analytics/findings/{state}", tool=tool, project=project, branch=branch,
                         environment=environment, since=since, until=until, limit=limit, offset=offset)

    def analytics_risk_trends(self, *, project: str | None = None, branch: str | None = None,
                              environment: str | None = None, since: Any = None, until: Any = None,
                              limit: int = 100, offset: int = 0) -> dict:
        return self._get("/analytics/risk-trends", project=project, branch=branch, environment=environment,
                         since=since, until=until, limit=limit, offset=offset)

    def analytics_scanners(self, *, project: str | None = None, branch: str | None = None,
                           environment: str | None = None, limit: int = 200) -> dict:
        return self._get("/analytics/scanners", project=project, branch=branch, environment=environment,
                         limit=limit)

    def analytics_comparison(self, deployment_id: int, *, against: int | None = None, limit: int = 100,
                             offset: int = 0) -> dict:
        return self._get(f"/analytics/assessments/{int(deployment_id)}/comparison",
                         against=int(against) if against else None, limit=limit, offset=offset)

    def evaluate(self, body: dict) -> dict:
        """``POST /risk/evaluate``: score and persist the supplied reports."""

        return self._request("POST", "/risk/evaluate", json=body)

    def start_github_assessment(self, body: dict) -> dict:
        """Dispatch one server-side GitHub Actions assessment."""

        return self._request("POST", "/github-assessments", json=body)

    def github_assessment_status(self, job_id: int) -> dict:
        """Poll one durable GitHub Actions assessment job."""

        return self._get(f"/github-assessments/{int(job_id)}")

    def github_assessment_result(self, job_id: int) -> dict:
        """Read a completed result without dispatching or polling GitHub."""

        return self._get(f"/github-assessments/{int(job_id)}/result")

    def scan_repository(self, body: dict) -> dict:
        """``POST /scan/repository``: download a public GitHub repository and assess it.

        Synchronous and potentially long, so it uses its own timeout.
        """

        return self._request("POST", "/scan/repository", json=body, timeout=configured_repo_scan_timeout())

    def close(self) -> None:
        self._http.close()


def client_from_env() -> XPRiskClient:
    """The client the dashboard uses; tests replace this function."""

    return XPRiskClient()
