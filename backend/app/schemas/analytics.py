"""Response models for the historical analytics endpoints (Phase 17)."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict

LifecycleState = Literal["NEW", "PERSISTENT", "RESOLVED", "RECURRING", "UNKNOWN"]
ComparisonStatus = Literal["COMPARED", "NO_BASELINE", "NOT_COMPARABLE"]
AssessmentState = Literal["FINDINGS", "NO_FINDINGS", "INCOMPLETE", "SCANNERS_UNAVAILABLE", "NO_SCANNER_DATA",
                          "NOT_RECORDED"]
DataOriginName = Literal["REAL", "FIXTURE"]
MAX_ANALYTICS_PAGE = 1000


class _Out(BaseModel):
    model_config = ConfigDict(extra="forbid")


class AssessmentBrief(_Out):
    deployment_id: int
    timestamp: datetime
    project: str | None
    branch: str | None
    environment: str
    source: str | None
    risk_score: float | None
    decision: str | None
    coverage_level: str | None
    #: REAL, FIXTURE, MIXED or UNKNOWN (not recorded).
    data_origin: str
    #: What the finding count can be taken to mean (docs/historical-analytics.md).
    assessment_state: AssessmentState


class LatestAssessment(AssessmentBrief):
    comparison_status: ComparisonStatus | None
    comparison_reasons: list[str]


class OverviewOut(_Out):
    filters: dict[str, str | None]
    empty: bool
    message: str | None
    assessments: int
    assessments_without_project: int
    comparison_status: dict[str, int]
    current_states: dict[str, int]
    event_totals: dict[str, int]
    data_origins: dict[str, int]
    projects: list[str]
    latest: LatestAssessment | None


class FindingHistoryOut(_Out):
    project: str
    branch: str
    environment: str
    source: str | None
    tool: str
    data_origin: str
    finding_uid: str
    state: LifecycleState
    severity: str | None
    category: str | None
    rule: str | None
    resource: str | None
    package: str | None
    first_seen_deployment_id: int
    first_seen_at: datetime
    last_seen_deployment_id: int
    last_seen_at: datetime
    resolved_deployment_id: int | None
    resolved_at: datetime | None
    times_resolved: int
    recurrence_count: int


class LifecyclePage(_Out):
    items: list[FindingHistoryOut]
    total: int
    limit: int
    offset: int
    counts: dict[str, int]


class LifecycleEventOut(_Out):
    deployment_id: int
    timestamp: datetime
    project: str | None
    branch: str | None
    environment: str
    tool: str
    finding_uid: str
    state: LifecycleState
    data_origin: str | None
    severity: str | None
    category: str | None
    rule: str | None
    resource: str | None
    package: str | None
    baseline_deployment_id: int | None
    reason: str | None


class LifecycleEventPage(_Out):
    state: LifecycleState
    items: list[LifecycleEventOut]
    total: int
    limit: int
    offset: int
    by_tool: dict[str, int]


class ScoreChange(_Out):
    #: improved / worsened / unchanged, or null with ``reason`` when the change cannot be attributed.
    direction: Literal["improved", "worsened", "unchanged"] | None
    risk_score_delta: float | None
    base_score_delta: float | None
    baseline_deployment_id: int | None
    reason: str | None


class TrendPoint(AssessmentBrief):
    base_score: float | None
    uplift: float | None
    score_decision: str | None
    finding_count: int | None
    comparison_status: ComparisonStatus | None
    lifecycle_counts: dict[str, int] | None
    change: ScoreChange


class RiskTrendPage(_Out):
    points: list[TrendPoint]
    total: int
    limit: int
    offset: int
    order: str


class ScannerOut(_Out):
    tool: str
    #: NO_DATA: never selected in the assessments considered (not the same as zero findings).
    data: Literal["AVAILABLE", "NO_DATA"]
    assessments_selected: int
    message: str | None
    status_counts: dict[str, int] | None
    data_origins: dict[str, int] | None
    lifecycle_events: dict[str, int] | None
    open_by_severity: dict[str, int] | None
    breakdown_by: str
    breakdown: list[dict[str, Any]] | None
    coverage_history: list[dict[str, Any]]


class ScannersOut(_Out):
    scanners: list[ScannerOut]
    assessments_considered: int
    assessments_matching: int
    truncated: bool
    limit: int


class ComparisonGroup(_Out):
    total: int
    items: list[dict[str, Any]]


class ComparisonOut(_Out):
    deployment: AssessmentBrief
    baseline: AssessmentBrief | None
    #: stored: the lifecycle result recorded for this assessment; requested: ``?against=`` computed on read.
    mode: Literal["stored", "requested"]
    status: str | None
    compatible: bool
    reasons: list[str]
    groups: dict[str, ComparisonGroup] | None
    limit: int
    offset: int
    note: str
