"""XPRisk FastAPI application factory.

This module intentionally provides the smallest runnable surface consistent
with the architecture documented in ``backend/app/__init__.py``:

* ``create_app()`` - application factory, so tests can build isolated apps.
* ``app``           - the module-level ASGI application uvicorn serves.
* ``GET /health``   - liveness/readiness summary. It answers even when the
                      database is unreachable; it only *reports* database
                      status, it never crashes on it.

The routers under ``backend/app/api/`` are mounted here. When credentials are
configured (``XPRISK_API_TOKEN`` and/or ``XPRISK_API_TOKENS_FILE``) each is
mounted behind the bearer-token check; outside development and test without
credentials ``create_app`` raises instead of building an open API
(:mod:`backend.app.security`). Nothing in this file performs scanning,
normalization, risk scoring or explanation.

Configuration
-------------
Settings come from :mod:`backend.app.config`, which is the single module in
XPRisk that reads the process environment. This module previously read
``APP_NAME``, ``APP_ENV`` and ``DATABASE_URL`` directly from ``os.environ``; it
now uses the validated ``AppSettings`` object instead, so a malformed value fails
at startup rather than at the first request that happens to need it.

The config import is absolute (``backend.app.config``) rather than relative for a
practical reason: this module must be importable by the ASGI server string
``backend.app.main:app`` with only the repository root on ``sys.path``. An earlier
version used ``from app.config import ...``, which resolves only when ``backend/``
itself is on ``sys.path``. That import passed the test suite, because the test
that imports this module also inserts ``backend`` into ``sys.path``, but it failed
immediately under the documented run command::

    python -m uvicorn backend.app.main:app
    ModuleNotFoundError: No module named 'app'

``tests/test_backend_app.py`` now imports this module the way uvicorn does, so
that class of mismatch cannot come back.
"""

from __future__ import annotations

from functools import lru_cache
from typing import Any

import logging

from fastapi import Depends, FastAPI, Request
from fastapi.responses import JSONResponse
from sqlalchemy.exc import SQLAlchemyError
from fastapi.middleware.cors import CORSMiddleware

from backend.app.api.deployments import router as deployments_router
from backend.app.api.explanations import router as explanations_router
from backend.app.api.analytics import router as analytics_router
from backend.app.api.findings import router as findings_router
from backend.app.api.github_assessments import router as github_assessments_router
from backend.app.api.risk import router as risk_router
from backend.app.api.repository_scan import router as repository_scan_router
from backend.app.api.scan import router as scan_router
from backend.app.api.trends import router as trends_router
from backend.app.config import AppSettings, get_app_settings
from backend.app.dependencies import get_scan_service as _get_scan_service
from backend.app.security import (  # noqa: F401 - UNAUTHENTICATED_NOTICE is re-exported
    AUTHENTICATED_NOTICE,
    UNAUTHENTICATED_NOTICE,
    build_authenticator,
    require_api_token,
)
from backend.app.services.deployment_service import DeploymentNotFound, DeploymentService
from backend.app.services.scan_service import (
    FixtureAccessError,
    MalformedReportError,
    ScanService,
)
from backend.app.services.storage_service import IncompleteAssessmentRecord

logger = logging.getLogger(__name__)

#: Every router except /health. Each is mounted behind require_api_token when
#: credentials are configured (backend/app/security.py; docs/api.md, "Security").
PROTECTED_ROUTERS = (
    scan_router, risk_router, deployments_router, findings_router, explanations_router, trends_router,
    analytics_router,
    github_assessments_router,
    repository_scan_router,
)


@lru_cache(maxsize=1)
def _sqlalchemy_engine(database_url: str):
    """One SQLAlchemy engine per database URL, reused across health checks.

    Creating an engine per request opens a fresh connection pool every time,
    which leaks connections under repeated polling. Caching the engine keeps
    the pool alive and is the standard FastAPI pattern.

    Failures are not cached: if the database is unavailable at startup, a later
    request should still be able to establish a connection.
    """

    from sqlalchemy import create_engine

    from backend.app.database.database import normalize_database_url

    return create_engine(normalize_database_url(database_url), pool_pre_ping=True)


def _database_status(settings: AppSettings) -> str:
    """Return "ok" when the configured database answers ``SELECT 1``."""

    try:
        from sqlalchemy import text

        engine = _sqlalchemy_engine(settings.database_url)
        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))
        return "ok"
    except Exception:  # noqa: BLE001 - health must report, never raise
        return "unavailable"


# Re-exported for compatibility: ``backend.app.api.scan`` and older tests import
# it from here. The providers live in :mod:`backend.app.dependencies`.
get_scan_service = _get_scan_service


def _install_error_handlers(application: FastAPI) -> None:
    """Map domain errors to HTTP statuses in one place.

    Routers stay free of try/except for these, and every endpoint answers the
    same failure the same way: ``{"detail": "..."}`` with a fixed status.
    Database errors never leak the URL, the SQL or the driver message.
    """

    @application.exception_handler(DeploymentNotFound)
    def _not_found(request: Request, exc: DeploymentNotFound) -> JSONResponse:
        return JSONResponse(status_code=404, content={"detail": str(exc)})

    @application.exception_handler(IncompleteAssessmentRecord)
    def _incomplete(request: Request, exc: IncompleteAssessmentRecord) -> JSONResponse:
        return JSONResponse(status_code=409, content={"detail": str(exc)})

    @application.exception_handler(FixtureAccessError)
    def _fixture(request: Request, exc: FixtureAccessError) -> JSONResponse:
        return JSONResponse(status_code=exc.status_code, content={"detail": str(exc)})

    @application.exception_handler(MalformedReportError)
    def _malformed(request: Request, exc: MalformedReportError) -> JSONResponse:
        return JSONResponse(status_code=422, content={"detail": str(exc)})

    @application.exception_handler(Exception)
    def _internal(request: Request, exc: Exception) -> JSONResponse:
        # Same sanitised shape POST /scan has always used: the class name, never
        # the message or traceback, which can carry paths or data.
        logger.exception("unhandled error on %s %s", request.method, request.url.path)
        return JSONResponse(status_code=500, content={"detail": f"internal error: {exc.__class__.__name__}"})

    @application.exception_handler(SQLAlchemyError)
    def _database(request: Request, exc: SQLAlchemyError) -> JSONResponse:
        logger.error("database error on %s %s: %s", request.method, request.url.path, exc.__class__.__name__)
        return JSONResponse(
            status_code=503,
            content={"detail": f"database unavailable or not migrated ({exc.__class__.__name__})"},
        )


def create_app(
    settings: AppSettings | None = None,
    *,
    scan_service: ScanService | None = None,
    deployment_service: DeploymentService | None = None,
) -> FastAPI:
    """Build the ASGI application.

    ``settings``, ``scan_service`` and ``deployment_service`` are injectable so
    tests can supply an isolated configuration and an isolated database instead
    of mutating the process environment. An injected ``scan_service``'s storage
    is also used by the read endpoints, so what one writes the other reads.
    """

    resolved = settings or get_app_settings()
    # Raises ApiTokenRequired when APP_ENV is not development/test and no credential
    # is configured, and ApiAuthConfigError for an unusable token file: such an
    # application is never built, so it can never serve a request.
    authenticator = build_authenticator(resolved)
    application = FastAPI(
        title=resolved.app_name,
        version="0.3.0",
        description=(
            "Explainable, context-aware deployment risk assessment.\n\n"
            f"**Security:** {AUTHENTICATED_NOTICE if authenticator else UNAUTHENTICATED_NOTICE}"
        ),
    )
    application.state.settings = resolved
    application.state.authenticator = authenticator
    # CORS only matters to browser JavaScript calling the API directly (the
    # dashboard calls it server-side). Origins must be listed explicitly: a "*"
    # entry is ignored. Credentials mode stays off because authentication is a
    # Bearer header, never a cookie. CORS does not replace or bypass the token
    # check on any route.
    origins = [o for o in resolved.cors_origin_list if o != "*"]
    if len(origins) != len(resolved.cors_origin_list):
        logger.warning("CORS_ORIGINS contains '*', which is ignored; list the allowed origins explicitly")
    application.add_middleware(
        CORSMiddleware,
        allow_origins=origins,
        allow_credentials=False,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type"],
    )
    if authenticator is None:
        logger.warning("APP_ENV=%s: %s", resolved.app_env.strip(), UNAUTHENTICATED_NOTICE)

    if scan_service is not None:
        application.state.scan_service = scan_service
    if deployment_service is not None:
        application.state.deployment_service = deployment_service
    _install_error_handlers(application)

    @application.get("/health")
    def health() -> dict[str, Any]:
        return {
            "status": "healthy",
            "app": resolved.app_name,
            "environment": resolved.app_env,
            "database": _database_status(resolved),
        }

    guard = [Depends(require_api_token)] if authenticator is not None else []
    for router in PROTECTED_ROUTERS:
        application.include_router(router, dependencies=guard)
    return application


app = create_app()
