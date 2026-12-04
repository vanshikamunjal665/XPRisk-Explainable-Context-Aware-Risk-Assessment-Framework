"""Schemas for ``GET /risk/{id}`` and ``POST /risk/evaluate`` (Sprint 4).

``POST /risk/evaluate`` scores scanner reports the caller already has (for
example, a CI job that ran Trivy itself) without the server executing anything
or reading any file. Each report is the scanner's own JSON output, unchanged,
and must declare where it came from:

* ``REAL``    - output of an actual scanner run against the deployment.
* ``FIXTURE`` - recorded or sample data (a demo, a test).

There is deliberately no default. Labelling sample data as a real scan is the
mistake this field exists to prevent, so the caller has to say which it is. The
label is stored on the findings and on the deployment (``data_origins``).
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from backend.app.schemas.common import PageInfo
from backend.app.schemas.scan import ScanContext, ScannerName

DataOriginName = Literal["REAL", "FIXTURE"]
FailureStatus = Literal["UNAVAILABLE", "FAILED", "MALFORMED", "TIMEOUT"]

MAX_CONTRIBUTION_PAGE = 1000


class ScannerReportInput(BaseModel):
    """One scanner's native JSON report."""

    model_config = ConfigDict(extra="forbid")

    data_origin: DataOriginName = Field(description="REAL scanner output, or FIXTURE (recorded/sample) data")
    report: dict[str, Any] | list[Any] = Field(
        description=(
            "The scanner's JSON output exactly as it produced it: Gitleaks - an array of leaks; "
            "Trivy - an object with 'Results'; Checkov - an object or array of check reports; "
            "SonarQube - an api/issues/search response with 'issues'"
        )
    )
    target: str = Field("", max_length=512, description="What was scanned, for display only")


class ScannerFailureInput(BaseModel):
    """A scanner the caller ran that did not complete. It counts against coverage."""

    model_config = ConfigDict(extra="forbid")

    status: FailureStatus
    error: str | None = Field(None, max_length=2000)


class EvaluateRiskRequest(BaseModel):
    """Body of ``POST /risk/evaluate``."""

    model_config = ConfigDict(extra="forbid")

    context: ScanContext = Field(default_factory=ScanContext)
    branch: str = Field("", max_length=255)
    commit_id: str | None = Field(None, max_length=255)
    #: Phase 17: the repository or project (e.g. ``owner/repo``). History is only
    #: compared within one project; omitted means "not recorded" and never compared.
    project: str | None = Field(None, min_length=1, max_length=255, pattern=r"^\S(.*\S)?$")
    reports: dict[ScannerName, ScannerReportInput] = Field(default_factory=dict)
    failed_scanners: dict[ScannerName, ScannerFailureInput] = Field(
        default_factory=dict,
        description="Scanners that were run but did not complete; they make coverage PARTIAL or NONE",
    )

    @model_validator(mode="after")
    def _something_to_evaluate(self) -> "EvaluateRiskRequest":
        if not self.reports and not self.failed_scanners:
            raise ValueError("supply at least one report or failed scanner")
        both = set(self.reports) & set(self.failed_scanners)
        if both:
            raise ValueError(f"a scanner cannot be both reported and failed: {sorted(both)}")
        return self

    def to_service_request(self) -> Any:
        from backend.app.services.scan_service import EvaluateRequest, ScannerFailure, ScannerReport

        return EvaluateRequest(
            reports=tuple(
                ScannerReport(scanner=name, data_origin=r.data_origin, report=r.report, target=r.target)
                for name, r in self.reports.items()
            ),
            failures=tuple(
                ScannerFailure(scanner=name, status=f.status, error=f.error)
                for name, f in self.failed_scanners.items()
            ),
            commit_id=self.commit_id,
            branch=self.branch,
            project=self.project,
            environment=self.context.environment,
            exposure=self.context.exposure,
            change_status=self.context.change_status,
        )


class Contribution(BaseModel):
    """One finding's stored contribution, ranked by raw risk (1 = largest)."""

    rank: int
    finding_id: str = Field(description="The finding's stable id (findings.finding_uid)")
    tool: str
    category: str
    severity: str
    severity_weight: float
    category_multiplier: float
    raw_risk: float
    share_of_total: float
    label: str
    location: str | None


class ContributionPage(PageInfo):
    items: list[Contribution]


class RiskResponse(BaseModel):
    """``GET /risk/{id}``: the stored score and how it was made."""

    deployment_id: int
    risk_score: float
    risk_score_unrounded: float
    base_score: float
    total_raw: float
    score_decision: str
    decision: str
    context: dict[str, Any]
    uplift: dict[str, Any]
    thresholds: dict[str, float]
    distance_to_edges: dict[str, float]
    severity_breakdown: dict[str, int]
    category_breakdown: dict[str, int]
    finding_count: int
    coverage: dict[str, Any]
    settings_snapshot: dict[str, Any]
    contributions: ContributionPage
