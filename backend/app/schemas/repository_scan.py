"""Request and response schemas for the GitHub Actions repository scan."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from backend.app.schemas.scan import ScanContext
from backend.app.schemas.github_assessments import GitHubAssessmentResponse


class RepositoryScanRequest(BaseModel):
    """Dispatch a scan of the configured repository through GitHub Actions."""

    model_config = ConfigDict(extra="forbid")

    repository_url: str = Field(..., min_length=1, max_length=300,
                                description="https://github.com/<owner>/<repo> (public repositories only)")
    #: Branch, tag or commit to scan; omitted means the default branch.
    ref: str | None = Field(None, max_length=255)
    context: ScanContext = Field(default_factory=ScanContext)
    gitleaks: bool = True
    trivy: bool = True
    checkov: bool = True
    sonarqube: bool = False
    request_id: str | None = Field(None, min_length=16, max_length=64, pattern=r"^[A-Za-z0-9_-]+$")

    @model_validator(mode="after")
    def _at_least_one_scanner(self) -> RepositoryScanRequest:
        if not (self.gitleaks or self.trivy or self.checkov):
            raise ValueError("select at least one scanner")
        return self

    def selected_scanners(self) -> tuple[str, ...]:
        return tuple(
            name for name, selected in (
                ("gitleaks", self.gitleaks),
                ("trivy", self.trivy),
                ("checkov", self.checkov),
                ("sonarqube", self.sonarqube),
            ) if selected
        )


class RepositoryScanResponse(GitHubAssessmentResponse):
    """The durable GitHub Actions job returned by repository scanning."""
