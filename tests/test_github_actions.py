"""Unit tests for the mocked GitHub Actions assessment integration."""

from __future__ import annotations

import io
import zipfile
from pathlib import Path

import httpx
import pytest
from pydantic import SecretStr

from backend.app.config import AppSettings
from backend.app.models.models import GitHubAssessmentJob
from backend.app.services.github_actions_service import (
    GitHubActionsClient,
    GitHubActionsError,
    GitHubActionsService,
)


def settings(tmp_path: Path) -> AppSettings:
    return AppSettings(
        app_env="test",
        database_url=f"sqlite:///{tmp_path / 'jobs.db'}",
        github_actions_token=SecretStr("test-token"),
        github_repository="example/xprisk",
        github_workflow="xprisk.yml",
        github_ref="main",
    )


@pytest.mark.unit
def test_dispatch_uses_fixed_repository_workflow_and_correlation_input(tmp_path):
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(204)

    client = GitHubActionsClient(
        settings(tmp_path),
        http=httpx.Client(
            base_url="https://api.github.com",
            transport=httpx.MockTransport(handler),
        ),
    )
    client.dispatch(ref="main", inputs={"scenario": "app", "environment": "production", "request_id": "abc123"})

    assert requests[0].url.path == "/repos/example/xprisk/actions/workflows/xprisk.yml/dispatches"
    assert requests[0].headers["Authorization"] == "Bearer test-token"
    assert requests[0].read().decode() == (
        '{"ref":"main","inputs":{"scenario":"app","environment":"production","request_id":"abc123"}}'
    )
    client.close()


@pytest.mark.unit
def test_run_correlation_requires_display_id_and_branch(tmp_path):
    service = GitHubActionsService(settings(tmp_path), scan_service=object())
    job = GitHubAssessmentJob(
        request_id="abc123",
        repository="example/xprisk",
        workflow="xprisk.yml",
        ref="main",
        scenario="app",
        environment="production",
        exposure="internet-facing",
        change_status="new",
        branch="",
        status="QUEUED",
    )

    class Runs:
        def list_runs(self):
            return [
                {"display_title": "XPRisk unrelated", "head_branch": "main"},
                {"display_title": "XPRisk abc123", "head_branch": "feature"},
                {"display_title": "XPRisk abc123", "head_branch": "main", "id": 42},
            ]

    assert service._find_run(job, Runs())["id"] == 42


@pytest.mark.unit
def test_artifact_extraction_rejects_zip_path_traversal(tmp_path):
    payload = io.BytesIO()
    with zipfile.ZipFile(payload, "w") as archive:
        archive.writestr("../status.json", "{}")

    with pytest.raises(GitHubActionsError, match="unsafe path"):
        GitHubActionsService._extract_zip(payload.getvalue(), tmp_path)


@pytest.mark.unit
def test_artifact_extraction_accepts_report_files(tmp_path):
    payload = io.BytesIO()
    with zipfile.ZipFile(payload, "w") as archive:
        archive.writestr("status.json", '{"schema":"xprisk-scan-status-v1"}')
        archive.writestr("report.json", "[]")

    GitHubActionsService._extract_zip(payload.getvalue(), tmp_path)
    assert (tmp_path / "status.json").read_text() == '{"schema":"xprisk-scan-status-v1"}'


@pytest.mark.unit
def test_client_rejects_artifact_url_outside_configured_github(tmp_path):
    client = GitHubActionsClient(
        settings(tmp_path),
        http=httpx.Client(base_url="https://api.github.com", transport=httpx.MockTransport(lambda _: httpx.Response(200))),
    )
    with pytest.raises(GitHubActionsError, match="outside"):
        client.download_artifact("https://attacker.invalid/artifact.zip")
    client.close()


@pytest.mark.unit
def test_job_response_preserves_run_metadata_and_finding_counts(tmp_path):
    service = GitHubActionsService(settings(tmp_path), scan_service=object())
    job = GitHubAssessmentJob(
        id=7,
        request_id="abc123",
        repository="example/xprisk",
        workflow="xprisk.yml",
        ref="main",
        scenario="app",
        environment="production",
        exposure="internet-facing",
        change_status="new",
        branch="main",
        status="COMPLETED",
        github_run_id="42",
        head_sha="a" * 40,
        scanner_statuses={
            "gitleaks": "SUCCESS",
            "trivy": "SUCCESS",
            "checkov": "FAILED",
            "sonarqube": "NOT_CONFIGURED",
        },
        result={
            "deployment_id": 9,
            "finding_count": 3,
            "scanner_finding_counts": {"gitleaks": 2, "trivy": 1, "checkov": 0, "sonarqube": 0},
        },
    )

    response = service._job_dict(job)

    assert response["repository"] == "example/xprisk"
    assert response["workflow"] == "xprisk.yml"
    assert response["branch"] == "main"
    assert response["github_run_id"] == "42"
    assert response["head_sha"] == "a" * 40
    assert response["scanner_finding_counts"] == {
        "gitleaks": 2,
        "trivy": 1,
        "checkov": 0,
        "sonarqube": 0,
    }
