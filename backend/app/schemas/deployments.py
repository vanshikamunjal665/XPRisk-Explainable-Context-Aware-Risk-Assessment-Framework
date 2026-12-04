"""Schemas for the deployment read endpoints (Sprint 4).

``GET /deployments``, ``GET /deployments/{id}``,
``GET /deployments/{id}/findings`` and ``GET /findings``. Responses are built from stored rows only;
nothing here re-scores or re-explains.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

from backend.app.schemas.common import PageInfo

DecisionName = Literal["SAFE", "WARNING", "BLOCK"]
ToolName = Literal["GITLEAKS", "TRIVY", "CHECKOV", "SONARQUBE"]
SeverityName = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
CategoryName = Literal["SOURCE_CODE", "SECRET", "CONTAINER", "IAC"]
SourceName = Literal["scan", "evaluate"]

#: Pagination bounds. A page larger than this must be fetched in pieces.
MAX_DEPLOYMENT_PAGE = 200
MAX_FINDING_PAGE = 1000


class DeploymentSummary(BaseModel):
    """One row of ``GET /deployments``."""

    id: int
    timestamp: datetime
    commit_id: str | None
    #: ``null`` when no branch was recorded. Never invented.
    branch: str | None
    #: Repository/project (Phase 17); ``null`` when not recorded.
    project: str | None = None
    environment: str
    #: ``null`` on rows stored before complete records (``complete_record: false``).
    exposure: str | None
    change_status: str | None
    internet_exposed: bool
    risk_score: float | None
    #: Final decision (score band raised by the coverage floor when applicable).
    decision: str | None
    #: The band the score alone maps to.
    score_decision: str | None
    finding_count: int | None
    #: ``FULL`` / ``PARTIAL`` / ``NONE``, or ``null`` when coverage was not recorded.
    coverage_level: str | None
    #: Selected scanners that did not complete.
    incomplete_scanners: list[str]
    #: ``scan`` / ``evaluate``, or ``null`` when not recorded.
    source: str | None
    #: True when the full assessment (and its explanation) can be rebuilt.
    complete_record: bool


class DeploymentPage(PageInfo):
    items: list[DeploymentSummary]


class DeploymentDetail(DeploymentSummary):
    """``GET /deployments/{id}``: everything stored about one assessment."""

    risk_score_unrounded: float | None
    base_score: float | None
    total_raw: float | None
    context: dict[str, Any]
    coverage: dict[str, Any] | None
    scanner_statuses: dict[str, str] | None
    scanner_errors: list[dict[str, Any]] | None
    #: scanner -> ``REAL`` | ``FIXTURE``. ``null`` when not recorded.
    data_origins: dict[str, str] | None
    #: ``RiskSettings.to_dict()`` for the policy that produced the score.
    risk_settings: dict[str, Any] | None
    #: Context uplift, thresholds and breakdowns the score was computed with.
    score_snapshot: dict[str, Any] | None
    finding_id_scheme: str | None
    record_version: int | None
    #: Where the rest of this assessment can be read.
    links: dict[str, str]


class FindingOut(BaseModel):
    """One stored finding."""

    id: int = Field(description="Database row id")
    finding_uid: str | None = Field(description="Stable, reproducible finding id (null on pre-Sprint 3 rows)")
    tool: str
    category: str
    severity: str
    finding_id: str | None = Field(description="The scanner's rule or vulnerability id")
    resource: str | None
    file: str | None
    line: int | None
    description: str | None
    commit_id: str | None
    detected_at: str | None
    metadata: dict[str, Any]


class FindingPage(PageInfo):
    deployment_id: int
    items: list[FindingOut]


class FindingSearchItem(FindingOut):
    """One row of ``GET /findings``: a stored finding and the deployment it belongs to."""

    deployment_id: int
    deployment_timestamp: datetime
    environment: str
    #: ``null`` when no branch was recorded. Never invented.
    branch: str | None
    #: The deployment's final decision.
    decision: str | None


class FindingSearchPage(PageInfo):
    items: list[FindingSearchItem]
