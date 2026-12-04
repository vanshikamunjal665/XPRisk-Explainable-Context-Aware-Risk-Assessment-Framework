"""``/analytics``: historical security analytics (Phase 17).

Read-only for callers. Each request first processes any stored assessment
whose lifecycle has not been recorded yet (derived rows only; no assessment is
ever modified), then answers from the lifecycle tables.

Comparisons are only made between compatible, complete assessments (see
docs/historical-analytics.md). RESOLVED means "absent from a complete,
compatible later assessment"; it does not prove a vulnerability was fixed.
"""

from __future__ import annotations

from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query

from backend.app.api.deployments import DB_DOWN, NOT_FOUND, DeploymentId, check_range
from backend.app.dependencies import get_analytics_service
from backend.app.schemas.analytics import (
    MAX_ANALYTICS_PAGE,
    ComparisonOut,
    DataOriginName,
    LifecycleEventPage,
    LifecyclePage,
    LifecycleState,
    OverviewOut,
    RiskTrendPage,
    ScannersOut,
)
from backend.app.schemas.deployments import CategoryName, SeverityName, SourceName, ToolName
from backend.app.schemas.scan import Environment
from backend.app.services.analytics_service import AnalyticsService

router = APIRouter(prefix="/analytics", tags=["analytics"])

Project = Query(None, min_length=1, max_length=255, description="Exact project, as recorded (e.g. owner/repo)")
Branch = Query(None, min_length=1, max_length=255, description="Exact branch; unrecorded branches never match")
Since = Query(None, description="Assessment time, inclusive lower bound, ISO 8601; naive = UTC")
Until = Query(None, description="Assessment time, inclusive upper bound, ISO 8601; naive = UTC")
Limit = Query(100, ge=1, le=MAX_ANALYTICS_PAGE)
Offset = Query(0, ge=0)


@router.get("/overview", response_model=OverviewOut, responses=DB_DOWN, summary="Historical summary")
def overview(
    project: str | None = Project,
    branch: str | None = Branch,
    environment: Environment | None = None,
    source: SourceName | None = None,
    service: AnalyticsService = Depends(get_analytics_service),
) -> OverviewOut:
    return OverviewOut(**service.overview(project=project, branch=branch, environment=environment, source=source))


@router.get("/findings/lifecycle", response_model=LifecyclePage, responses=DB_DOWN,
            summary="Current lifecycle state of every tracked finding")
def lifecycle(
    state: LifecycleState | None = None,
    tool: ToolName | None = None,
    severity: SeverityName | None = None,
    category: CategoryName | None = None,
    data_origin: DataOriginName | None = None,
    project: str | None = Project,
    branch: str | None = Branch,
    environment: Environment | None = None,
    source: SourceName | None = None,
    limit: int = Limit,
    offset: int = Offset,
    service: AnalyticsService = Depends(get_analytics_service),
) -> LifecyclePage:
    return LifecyclePage(**service.lifecycle(
        state=state, limit=limit, offset=offset, tool=tool, severity=severity, category=category,
        data_origin=data_origin, project=project, branch=branch, environment=environment, source=source,
    ))


def _events(state: str, service: AnalyticsService, *, since, until, **kwargs) -> LifecycleEventPage:
    check_range(since, until)
    return LifecycleEventPage(**service.events(state, since=since, until=until, **kwargs))


def _event_route(state: str, summary: str):
    def endpoint(
        tool: ToolName | None = None,
        severity: SeverityName | None = None,
        category: CategoryName | None = None,
        data_origin: DataOriginName | None = None,
        deployment_id: int | None = Query(None, ge=1, le=2**31 - 1, description="Only this assessment's events"),
        project: str | None = Project,
        branch: str | None = Branch,
        environment: Environment | None = None,
        source: SourceName | None = None,
        since: datetime | None = Since,
        until: datetime | None = Until,
        limit: int = Limit,
        offset: int = Offset,
        service: AnalyticsService = Depends(get_analytics_service),
    ) -> LifecycleEventPage:
        return _events(state, service, since=since, until=until, tool=tool, severity=severity, category=category,
                       data_origin=data_origin, deployment_id=deployment_id, project=project, branch=branch,
                       environment=environment, source=source, limit=limit, offset=offset)

    endpoint.__name__ = f"{state.lower()}_findings"
    router.add_api_route(f"/findings/{state.lower()}", endpoint, methods=["GET"], response_model=LifecycleEventPage,
                         responses=DB_DOWN, summary=summary)


_event_route("NEW", "Findings first seen in a compatible comparison")
_event_route("RESOLVED", "Findings absent from a complete, compatible later assessment")
_event_route("RECURRING", "Findings seen again after being resolved")


@router.get("/risk-trends", response_model=RiskTrendPage, responses=DB_DOWN, summary="Risk score history")
def risk_trends(
    project: str | None = Project,
    branch: str | None = Branch,
    environment: Environment | None = None,
    source: SourceName | None = None,
    since: datetime | None = Since,
    until: datetime | None = Until,
    limit: int = Limit,
    offset: int = Offset,
    service: AnalyticsService = Depends(get_analytics_service),
) -> RiskTrendPage:
    check_range(since, until)
    return RiskTrendPage(**service.risk_trends(project=project, branch=branch, environment=environment,
                                               source=source, since=since, until=until, limit=limit, offset=offset))


@router.get("/scanners", response_model=ScannersOut, responses=DB_DOWN, summary="Per-scanner history")
def scanners(
    project: str | None = Project,
    branch: str | None = Branch,
    environment: Environment | None = None,
    source: SourceName | None = None,
    since: datetime | None = Since,
    until: datetime | None = Until,
    limit: int = Query(200, ge=1, le=MAX_ANALYTICS_PAGE, description="Most recent assessments to read statuses from"),
    service: AnalyticsService = Depends(get_analytics_service),
) -> ScannersOut:
    check_range(since, until)
    return ScannersOut(**service.scanners(project=project, branch=branch, environment=environment, source=source,
                                          since=since, until=until, limit=limit))


@router.get("/assessments/{deployment_id}/comparison", response_model=ComparisonOut,
            responses={**DB_DOWN, **NOT_FOUND}, summary="Compare an assessment with its baseline or another one")
def comparison(
    deployment_id: int = DeploymentId,
    against: int | None = Query(None, ge=1, le=2**31 - 1,
                                description="Compare with this assessment instead of the recorded baseline"),
    limit: int = Limit,
    offset: int = Offset,
    service: AnalyticsService = Depends(get_analytics_service),
) -> ComparisonOut:
    result = service.comparison(deployment_id, against=against, limit=limit, offset=offset)
    if result is None:
        missing = deployment_id if against is None else f"{deployment_id} or {against}"
        raise HTTPException(status_code=404, detail=f"deployment {missing} not found")
    return ComparisonOut(**result)
