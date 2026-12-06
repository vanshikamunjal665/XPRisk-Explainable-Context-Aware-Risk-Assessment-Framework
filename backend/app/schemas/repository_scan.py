"""Request and response schemas for ``POST /scan/repository``.

The response is the ordinary :class:`ScanResponse` (the same assessment every
other route returns) plus a ``repository`` block describing exactly which
commit was downloaded and scanned.
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field, model_validator

from backend.app.schemas.scan import ScanContext, ScanResponse


class RepositoryScanRequest(BaseModel):
    """Body of ``POST /scan/repository``. All three scanners default to on."""

    model_config = ConfigDict(extra="forbid")

    repository_url: str = Field(..., min_length=1, max_length=300,
                                description="https://github.com/<owner>/<repo> (public repositories only)")
    #: Branch, tag or commit to scan; omitted means the default branch.
    ref: str | None = Field(None, max_length=255)
    context: ScanContext = Field(default_factory=ScanContext)
    gitleaks: bool = True
    trivy: bool = True
    checkov: bool = True

    @model_validator(mode="after")
    def _at_least_one_scanner(self) -> RepositoryScanRequest:
        if not (self.gitleaks or self.trivy or self.checkov):
            raise ValueError("select at least one scanner")
        return self

    def to_service_request(self) -> Any:
        from backend.app.services.repository_scan_service import RepositoryScanRequest as ServiceRequest

        return ServiceRequest(
            repository_url=self.repository_url,
            ref=self.ref,
            environment=self.context.environment,
            exposure=self.context.exposure,
            change_status=self.context.change_status,
            gitleaks=self.gitleaks,
            trivy=self.trivy,
            checkov=self.checkov,
        )


class RepositoryScanResponse(ScanResponse):
    """One complete assessment, plus the repository commit it describes."""

    repository: dict[str, Any] = Field(default_factory=dict)
