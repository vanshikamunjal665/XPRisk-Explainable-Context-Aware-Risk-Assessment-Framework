"""``GET /findings``: search stored findings across every deployment.

Read-only and paginated. Each row is a stored finding plus the deployment it
belongs to (id, time, environment, branch, decision). Ordered by deployment,
newest first, then by finding id, so paging is stable while nothing is written.

``finding_uid`` is the stable, reproducible finding id (Sprint 3), so filtering
on it shows every assessment in which the same finding was recorded.
"""

from __future__ import annotations

from datetime import datetime

from fastapi import APIRouter, Depends, Query

from backend.app.api.deployments import DB_DOWN, check_range
from backend.app.dependencies import get_deployment_service
from backend.app.schemas.deployments import (
    MAX_FINDING_PAGE,
    CategoryName,
    FindingSearchPage,
    SeverityName,
    ToolName,
)
from backend.app.schemas.scan import Environment
from backend.app.services.deployment_service import DeploymentService

router = APIRouter(prefix="/findings", tags=["findings"])


@router.get("", response_model=FindingSearchPage, responses=DB_DOWN, summary="Search findings across deployments")
def search_findings(
    tool: ToolName | None = None,
    severity: SeverityName | None = None,
    category: CategoryName | None = None,
    deployment_id: int | None = Query(None, ge=1, le=2**31 - 1, description="Only this deployment's findings"),
    environment: Environment | None = Query(None, description="The deployment's environment"),
    branch: str | None = Query(None, min_length=1, max_length=255,
                               description="The deployment's branch, exact; unrecorded branches never match"),
    finding_uid: str | None = Query(None, min_length=1, max_length=64, description="Stable finding id, exact"),
    rule: str | None = Query(None, min_length=1, max_length=255, description="Scanner rule or vulnerability id, exact"),
    since: datetime | None = Query(None, description="Deployment time, inclusive lower bound, ISO 8601; naive = UTC"),
    until: datetime | None = Query(None, description="Deployment time, inclusive upper bound, ISO 8601; naive = UTC"),
    limit: int = Query(100, ge=1, le=MAX_FINDING_PAGE),
    offset: int = Query(0, ge=0),
    service: DeploymentService = Depends(get_deployment_service),
) -> FindingSearchPage:
    """Every filter is optional and filters combine with AND. An unknown
    ``deployment_id`` matches nothing (an empty page), it is not a 404."""

    check_range(since, until)
    return FindingSearchPage(**service.search_findings(
        tool=tool, severity=severity, category=category, deployment_id=deployment_id,
        environment=environment, branch=branch, finding_uid=finding_uid, rule=rule, since=since, until=until,
        limit=limit, offset=offset,
    ))
