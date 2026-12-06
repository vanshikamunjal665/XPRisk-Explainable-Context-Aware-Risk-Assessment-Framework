"""FastAPI dependency providers (Sprint 4).

One :class:`StorageService` (one engine, one connection pool) per application,
shared by the write side (:class:`ScanService`) and the read side
(:class:`DeploymentService`), so a deployment written by ``POST /scan`` is read
back by ``GET /deployments`` from the same database.

Resolution order for each service: whatever ``create_app`` was given (tests
inject these), else one built from the application's ``AppSettings`` on first
use and kept on ``app.state``. Sessions are opened and closed per storage call
inside :class:`StorageService`; nothing here holds a session across a request.
"""

from __future__ import annotations

from typing import Any

from fastapi import Request

from backend.app.config import AppSettings, get_app_settings
from backend.app.services.analytics_service import AnalyticsService
from backend.app.services.deployment_service import DeploymentService
from backend.app.services.repository_scan_service import RepositoryScanService
from backend.app.services.scan_service import FixturePolicy, ScanService
from backend.app.services.storage_service import StorageService


def _settings(request: Request) -> AppSettings:
    return getattr(request.app.state, "settings", None) or get_app_settings()


def get_storage(request: Request) -> StorageService:
    state = request.app.state
    storage = getattr(state, "storage", None)
    if storage is None:
        injected: Any = getattr(state, "scan_service", None)
        storage = getattr(injected, "storage", None)
    if storage is None:
        from backend.app.database.database import make_engine, make_session_factory

        storage = StorageService(make_session_factory(make_engine(_settings(request).database_url)))
    state.storage = storage
    return storage


def get_scan_service(request: Request) -> ScanService:
    """The :class:`ScanService` a request should use.

    Kept on ``app.state`` rather than built per request, because building one
    creates an engine and a connection pool. Tests override it by passing
    ``scan_service=`` to ``create_app`` (or assigning ``app.state.scan_service``).
    The default one enforces the fixture policy for this application's
    ``APP_ENV``: fixture replay is refused in production.
    """

    state = request.app.state
    service = getattr(state, "scan_service", None)
    if service is None:
        service = ScanService(
            storage=get_storage(request),
            fixture_policy=FixturePolicy.for_environment(_settings(request).app_env),
        )
        state.scan_service = service
    return service


def get_deployment_service(request: Request) -> DeploymentService:
    state = request.app.state
    service = getattr(state, "deployment_service", None)
    if service is None:
        service = DeploymentService(get_storage(request))
        state.deployment_service = service
    return service


def get_analytics_service(request: Request) -> AnalyticsService:
    state = request.app.state
    service = getattr(state, "analytics_service", None)
    if service is None:
        service = AnalyticsService(get_storage(request))
        state.analytics_service = service
    return service


def get_repository_scan_service(request: Request) -> RepositoryScanService:
    """The :class:`RepositoryScanService` for ``POST /scan/repository``.

    Kept on ``app.state`` so its concurrency limit is shared by every request.
    It wraps this application's :class:`ScanService`, so repository scans are
    scored and stored by the same pipeline as every other assessment.
    """

    state = request.app.state
    service = getattr(state, "repository_scan_service", None)
    if service is None:
        service = RepositoryScanService(get_scan_service(request), _settings(request))
        state.repository_scan_service = service
    return service
