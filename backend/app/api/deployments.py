"""``GET /deployments``, ``GET /deployments/{id}``, ``GET /deployments/{id}/findings``.

Thin by design: validate query parameters, call
:class:`~backend.app.services.deployment_service.DeploymentService`, return a
response model. Not-found and database errors are mapped centrally in
:mod:`backend.app.main` (404 and 503).
"""

from __future__ import annotations

from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Path, Query

from backend.app.dependencies import get_deployment_service
from backend.app.schemas.common import ErrorResponse
from backend.app.schemas.deployments import (
    MAX_DEPLOYMENT_PAGE,
    MAX_FINDING_PAGE,
    CategoryName,
    DecisionName,
    DeploymentDetail,
    DeploymentPage,
    FindingPage,
    SeverityName,
    SourceName,
    ToolName,
)
from backend.app.schemas.scan import Environment
from backend.app.services.deployment_service import DeploymentService

router = APIRouter(prefix="/deployments", tags=["deployments"])

NOT_FOUND = {404: {"model": ErrorResponse, "description": "Unknown deployment id"}}
DB_DOWN = {503: {"model": ErrorResponse, "description": "Database unavailable or not migrated"}}

DeploymentId = Path(..., ge=1, le=2**31 - 1, description="Deployment id")


def check_range(since: datetime | None, until: datetime | None) -> None:
    if since is not None and until is not None and since > until:
        raise HTTPException(status_code=422, detail="'since' must not be later than 'until'")


@router.get("", response_model=DeploymentPage, responses=DB_DOWN, summary="List stored assessments")
def list_deployments(
    environment: Environment | None = None,
    decision: DecisionName | None = Query(None, description="Final decision"),
    branch: str | None = Query(None, max_length=255, description="Exact branch name, as recorded"),
    source: SourceName | None = Query(None, description="scan or evaluate"),
    project: str | None = Query(None, min_length=1, max_length=255, description="Exact project, as recorded"),
    since: datetime | None = Query(None, description="Inclusive lower bound, ISO 8601; naive = UTC"),
    until: datetime | None = Query(None, description="Inclusive upper bound, ISO 8601; naive = UTC"),
    limit: int = Query(50, ge=1, le=MAX_DEPLOYMENT_PAGE),
    offset: int = Query(0, ge=0),
    service: DeploymentService = Depends(get_deployment_service),
) -> DeploymentPage:
    """Newest first. Every filter is optional and filters combine with AND."""

    check_range(since, until)
    return DeploymentPage(**service.list_deployments(
        environment=environment, decision=decision, branch=branch, source=source, project=project,
        since=since, until=until, limit=limit, offset=offset,
    ))


@router.get(
    "/{deployment_id:int}",
    response_model=DeploymentDetail,
    responses={**NOT_FOUND, **DB_DOWN},
    summary="One stored assessment, complete",
)
def get_deployment(
    deployment_id: int = DeploymentId,
    service: DeploymentService = Depends(get_deployment_service),
) -> DeploymentDetail:
    return DeploymentDetail(**service.get_deployment(deployment_id))


@router.get(
    "/{deployment_id:int}/findings",
    response_model=FindingPage,
    responses={**NOT_FOUND, **DB_DOWN},
    summary="A deployment's stored findings",
)
def list_findings(
    deployment_id: int = DeploymentId,
    tool: ToolName | None = None,
    severity: SeverityName | None = None,
    category: CategoryName | None = None,
    limit: int = Query(100, ge=1, le=MAX_FINDING_PAGE),
    offset: int = Query(0, ge=0),
    service: DeploymentService = Depends(get_deployment_service),
) -> FindingPage:
    return FindingPage(**service.list_findings(
        deployment_id, tool=tool, severity=severity, category=category, limit=limit, offset=offset,
    ))
