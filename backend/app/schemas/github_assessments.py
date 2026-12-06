"""Schemas for dashboard-triggered GitHub Actions assessments."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


Scenario = Literal["clean", "insecure", "app"]
AssessmentEnvironment = Literal["production", "staging", "development"]
AssessmentExposure = Literal["internet-facing", "internal"]
ChangeStatus = Literal["new", "existing"]


class GitHubAssessmentRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scenario: Scenario = "app"
    environment: AssessmentEnvironment = "production"
    exposure: AssessmentExposure = "internet-facing"
    change_status: ChangeStatus = "new"
    branch: str = Field("", max_length=255)
    commit_id: str | None = Field(None, max_length=255)
    request_id: str | None = Field(None, min_length=16, max_length=64, pattern=r"^[A-Za-z0-9_-]+$")


class GitHubAssessmentResponse(BaseModel):
    id: int
    request_id: str
    status: str
    repository: str
    workflow: str
    ref: str
    branch: str = ""
    scenario: str
    repository_scan: bool = False
    scan_ref: str | None = None
    requested_scanners: list[str] = Field(default_factory=list)
    environment: str
    exposure: str = ""
    change_status: str = ""
    github_run_id: str | None = None
    head_sha: str | None = None
    scanner_statuses: dict[str, Any] = Field(default_factory=dict)
    scanner_finding_counts: dict[str, int] = Field(default_factory=dict)
    deployment_id: int | None = None
    error: str | None = None
    result: dict[str, Any] | None = None
