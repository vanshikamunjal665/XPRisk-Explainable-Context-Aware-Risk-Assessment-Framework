"""``GET /trends`` (Sprint 4): stored risk scores over time."""

from __future__ import annotations

from datetime import datetime

from fastapi import APIRouter, Depends, Query

from backend.app.api.deployments import DB_DOWN, check_range
from backend.app.dependencies import get_deployment_service
from backend.app.schemas.scan import Environment
from backend.app.schemas.trends import MAX_TREND_POINTS, TrendResponse
from backend.app.services.deployment_service import DeploymentService

router = APIRouter(prefix="/trends", tags=["trends"])


@router.get("", response_model=TrendResponse, responses=DB_DOWN, summary="Historical risk scores")
def trends(
    environment: Environment | None = None,
    branch: str | None = Query(
        None, max_length=255,
        description="Exact branch name. Deployments stored without a branch never match.",
    ),
    since: datetime | None = Query(None, description="Inclusive, ISO 8601; naive = UTC"),
    until: datetime | None = Query(None, description="Inclusive, ISO 8601; naive = UTC"),
    limit: int = Query(500, ge=1, le=MAX_TREND_POINTS, description="Most recent points to return"),
    service: DeploymentService = Depends(get_deployment_service),
) -> TrendResponse:
    """Oldest first. Branch is reported as recorded; ``null`` means none was recorded."""

    check_range(since, until)
    return TrendResponse(**service.trends(
        environment=environment, branch=branch, since=since, until=until, limit=limit,
    ))
