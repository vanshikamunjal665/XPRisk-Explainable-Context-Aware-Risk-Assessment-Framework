"""Authenticated API for dashboard-triggered GitHub Actions assessments."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, status

from backend.app.dependencies import get_scan_service
from backend.app.schemas.github_assessments import (
    GitHubAssessmentRequest,
    GitHubAssessmentResponse,
)
from backend.app.services.github_actions_service import (
    GitHubActionsError,
    GitHubActionsService,
)
from backend.app.services.scan_service import ScanService

router = APIRouter(prefix="/github-assessments", tags=["github-assessments"])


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
    "",
    response_model=GitHubAssessmentResponse,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Dispatch a GitHub Actions assessment",
)
def dispatch_assessment(
    payload: GitHubAssessmentRequest,
    request: Request,
    gh_service: GitHubActionsService = Depends(get_github_actions_service),
) -> GitHubAssessmentResponse:
    try:
        job = gh_service.start(**payload.model_dump())
    except GitHubActionsError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    return GitHubAssessmentResponse(**job)


@router.get(
    "/{job_id:int}",
    response_model=GitHubAssessmentResponse,
    summary="Poll GitHub Actions assessment status",
)
def assessment_status(
    job_id: int,
    request: Request,
    gh_service: GitHubActionsService = Depends(get_github_actions_service),
) -> GitHubAssessmentResponse:
    try:
        job = gh_service.status(job_id)
    except GitHubActionsError as exc:
        if "not found" in str(exc):
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    return GitHubAssessmentResponse(**job)


@router.get(
    "/{job_id:int}/result",
    response_model=GitHubAssessmentResponse,
    summary="Read the completed GitHub Actions assessment result",
)
def assessment_result(
    job_id: int,
    request: Request,
    gh_service: GitHubActionsService = Depends(get_github_actions_service),
) -> GitHubAssessmentResponse:
    """Return the durable result without initiating another GitHub poll."""
    service = gh_service
    job = service._get(job_id)
    if job is None:
        raise HTTPException(status_code=404, detail="assessment job was not found")
    if job.status != "COMPLETED" or not job.result:
        raise HTTPException(status_code=409, detail="assessment result is not available yet")
    return GitHubAssessmentResponse(**service._job_dict(job))