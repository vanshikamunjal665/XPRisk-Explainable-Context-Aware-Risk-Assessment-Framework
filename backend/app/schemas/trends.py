"""Schema for ``GET /trends`` (Sprint 4)."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel

MAX_TREND_POINTS = 5000


class TrendPoint(BaseModel):
    deployment_id: int
    timestamp: datetime
    risk_score: float | None
    decision: str | None
    score_decision: str | None
    environment: str
    #: ``null`` when no branch was recorded for this deployment. Never inferred.
    branch: str | None
    commit_id: str | None


class TrendFilters(BaseModel):
    environment: str | None
    branch: str | None
    since: datetime | None
    until: datetime | None


class TrendSummary(BaseModel):
    min_score: float | None
    max_score: float | None
    mean_score: float | None
    latest_score: float | None
    decisions: dict[str, int]
    points_without_branch: int


class TrendResponse(BaseModel):
    """Stored risk scores over time, oldest first."""

    points: list[TrendPoint]
    count: int
    total_matching: int
    #: True when more deployments matched than ``limit``; the most recent are returned.
    truncated: bool
    filters: TrendFilters
    summary: TrendSummary
