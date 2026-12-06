"""Dispatch repository URL scans to the configured GitHub Actions workflow."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, status

from backend.app.dependencies import get_scan_service
from backend.app.schemas.repository_scan import RepositoryScanRequest, RepositoryScanResponse
from backend.app.services.github_actions_service import GitHubActionsError, GitHubActionsService
from backend.app.services.repository_scan_service import RepositoryScanError
from backend.app.services.scan_service import ScanService

router = APIRouter(tags=["scan"])


def get_github_actions_service(
    request: Request,
    scan_service: ScanService = Depends(get_scan_service),
) -> GitHubActionsService:
    """Provide a GitHubActionsService; tests can override this dependency."""
    settings = getattr(request.app.state, "settings", None)
    if settings is None:
        from backend.app.config import get_app_settings
        settings = get_app_settings()
    return getattr(request.app.state, "github_actions_service", None) or GitHubActionsService(settings, scan_service)


@router.post(
    "/scan/repository",
    response_model=RepositoryScanResponse,
    status_code=status.HTTP_202_ACCEPTED,
    responses={
        422: {"description": "Invalid repository URL or request"},
        503: {"description": "GitHub Actions could not be dispatched"},
    },
    summary="Dispatch a configured-repository scan to GitHub Actions",
)
def scan_repository(
    payload: RepositoryScanRequest,
    request: Request,
    gh_service: GitHubActionsService = Depends(get_github_actions_service),
) -> RepositoryScanResponse:
    try:
        from backend.app.services.repository_scan_service import parse_github_url

        settings = getattr(request.app.state, "settings", None)
        if settings is None:
            from backend.app.config import get_app_settings
            settings = get_app_settings()
        configured = (settings.github_repository or "").strip().lower()
        if not configured:
            raise GitHubActionsError("GITHUB_REPOSITORY is not configured")
        parsed = parse_github_url(payload.repository_url)
        if parsed.full_name.lower() != configured.lower():
            raise RepositoryScanError("repository URL must match the configured GITHUB_REPOSITORY")
        job = gh_service.start_repository(
            ref=payload.ref,
            scanners=payload.selected_scanners(),
            environment=payload.context.environment,
            exposure=payload.context.exposure,
            change_status=payload.context.change_status,
            request_id=payload.request_id,
        )
        return RepositoryScanResponse(**job)
    except RepositoryScanError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except GitHubActionsError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc