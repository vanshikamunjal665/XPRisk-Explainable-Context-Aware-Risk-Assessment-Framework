"""Tests for ``POST /scan/repository`` (dispatch to GitHub Actions for configured repository).

What is protected
-----------------
* **Repository URL validation.** Only the configured GITHUB_REPOSITORY is accepted.
* **Scanner selection.** Requested scanners are passed to the workflow.
* **Dispatch and tracking.** A job is created and returned immediately (202 Accepted).
* **Status polling.** The job can be polled for completion.
* **Artifact import.** On completion, scanner artifacts are validated and imported.

No real network call is made: GitHub is mocked via ``httpx.MockTransport``.
"""

from __future__ import annotations

import hashlib
import httpx
import pytest
from fastapi.testclient import TestClient

from backend.app.config import AppSettings
from backend.app.database.database import Base, make_engine, make_session_factory
from backend.app.main import create_app
from backend.app.models import Deployment, Finding
from backend.app.services.github_actions_service import (
    GitHubActionsClient,
    GitHubActionsService,
)
from backend.app.services.scan_service import ScanService
from backend.app.services.storage_service import StorageService
from backend.app.services.repository_scan_service import (
    GitHubRepository,
    parse_github_url,
    validate_ref,
)

SHA = "0123456789abcdef0123456789abcdef01234567"


def _settings(**overrides) -> AppSettings:
    base = {
        "_env_file": None,
        "app_name": "XPRisk",
        "app_env": "test",
        "database_url": "sqlite:///",
        "github_actions_token": "test-token",
        "github_repository": "octocat/demo",
        "github_workflow": "xprisk.yml",
        "github_ref": "main",
    }
    base.update(overrides)
    return AppSettings(**base)


# -- URL and ref validation ----------------------------------------------------------


@pytest.mark.unit
@pytest.mark.parametrize("url, expected", [
    ("https://github.com/octocat/Hello-World", "octocat/Hello-World"),
    ("https://github.com/octocat/Hello-World/", "octocat/Hello-World"),
    ("https://github.com/octocat/Hello-World.git", "octocat/Hello-World"),
    ("  https://www.github.com/a-b/c.d_e  ", "a-b/c.d_e"),
])
def test_valid_github_urls_are_accepted(url, expected):
    assert parse_github_url(url).full_name == expected


@pytest.mark.unit
@pytest.mark.parametrize("url", [
    "",
    "http://github.com/a/b",
    "git@github.com:a/b.git",
    "ssh://github.com/a/b",
    "file:///etc/passwd",
    "https://gitlab.com/a/b",
    "https://github.com.evil.example/a/b",
    "https://github.com@evil.example/a/b",
    "https://user:pass@github.com/a/b",
    "https://github.com:8443/a/b",
    "https://github.com/a",
    "https://github.com/a/b/tree/main",
    "https://github.com/a/b?x=1",
    "https://github.com/a/b#readme",
    "https://github.com/-a/b",
    "https://github.com/a/..",
    "https://github.com/a/b c",
    "https://github.com/a%2F..%2Fb/c",
    "https://github.com/a\\b/c",
    "https://169.254.169.254/a/b",
])
def test_unsafe_or_unsupported_urls_are_rejected(url):
    from backend.app.services.repository_scan_service import RepositoryScanError
    with pytest.raises(RepositoryScanError):
        parse_github_url(url)


@pytest.mark.unit
def test_refs_are_validated():
    assert validate_ref("main") == "main"
    assert validate_ref("v1.0.0") == "v1.0.0"
    assert validate_ref("feature/test") == "feature/test"
    from backend.app.services.repository_scan_service import RepositoryScanError
    with pytest.raises(RepositoryScanError):
        validate_ref("../../etc/passwd")
    # Empty/None returns None (default branch), not an error
    assert validate_ref("") is None
    assert validate_ref(None) is None
    # HEAD is a valid ref name in Git
    assert validate_ref("HEAD") == "HEAD"


# -- Mock GitHub Actions client for integration tests ---------------------------------


def _sha256(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


class MockGitHubClient:
    """Mock GitHub Actions client that simulates successful dispatch and completion."""

    def __init__(self, scanners: tuple[str, ...] = ("gitleaks", "trivy", "checkov")):
        self.dispatched = False
        self.run_id = "42"
        self.head_sha = SHA
        self.status = "QUEUED"
        self.conclusion = "success"
        self.artifacts = {}
        self._scanners = scanners
        self.last_inputs = {}
        self._build_artifacts()

    def _build_artifacts(self, request_id=None):
        """Build mock artifacts for all requested scanners."""
        import io
        import zipfile
        import json
        self.artifacts = {self.run_id: []}
        request_id = request_id or self.last_inputs.get("request_id", "")
        for scanner in self._scanners:
            if scanner == "gitleaks":
                report_content = json.dumps([{"RuleID": "test", "File": "config.py", "StartLine": 1, "Description": "test"}]).encode()
            elif scanner == "trivy":
                report_content = json.dumps({"Results": [{"Target": "test", "Vulnerabilities": []}]}).encode()
            elif scanner == "checkov":
                report_content = json.dumps([{"results": {"failed_checks": []}}]).encode()
            elif scanner == "sonarqube":
                report_content = json.dumps({"issues": []}).encode()
            else:
                report_content = b"[]"
            report_sha256 = _sha256(report_content)

            payload = io.BytesIO()
            with zipfile.ZipFile(payload, "w") as archive:
                for name, content in [
                    ("status.json", json.dumps({"schema": "xprisk.scan-status/v1", "scanner": scanner, "status": "SUCCESS", "commit": SHA, "report": "report.json", "report_sha256": report_sha256, "request_id": request_id, "run_id": self.run_id}).encode()),
                    ("report.json", report_content),
                ]:
                    archive.writestr(name, content)
            self.artifacts[self.run_id].append({
                "name": f"xprisk-scan-{scanner}",
                "archive_download_url": f"https://api.github.com/repos/octocat/demo/actions/artifacts/{scanner}/zip",
            })

    def dispatch(self, ref: str, inputs: dict) -> None:
        self.dispatched = True
        self.last_ref = ref
        self.last_inputs = inputs
        # Update scanners from inputs
        if "scanners" in inputs:
            self._scanners = tuple(inputs["scanners"].split(","))
            self._build_artifacts()

    def list_runs(self):
        return [{"display_title": f"XPRisk {self.last_inputs.get('request_id', '')}", "head_branch": "main", "id": self.run_id, "head_sha": self.head_sha}]

    def get_run(self, run_id: str):
        return {
            "id": self.run_id,
            "status": self.status,
            "conclusion": self.conclusion,
            "head_sha": self.head_sha,
            "head_branch": "main",
            "path": ".github/workflows/xprisk.yml",
            "repository": {"full_name": "octocat/demo"},
        }

    def list_artifacts(self, run_id: str):
        return self.artifacts.get(run_id, [])

    def download_artifact(self, archive_url: str):
        # Rebuild artifacts from last dispatch context if needed
        for artifact in self.artifacts.get(self.run_id, []):
            if artifact["archive_download_url"] == archive_url:
                # Store and return cached bytes by rebuilding consistently
                pass
        # Simpler: rebuild all artifacts with current request_id
        self._build_artifacts(request_id=self.last_inputs.get("request_id", ""))
        for artifact in self.artifacts.get(self.run_id, []):
            if artifact["archive_download_url"] == archive_url:
                pass
        # Build the zip on-the-fly with the correct request_id
        import io
        import zipfile
        import json
        request_id = self.last_inputs.get("request_id", "")
        scanner = None
        for artifact in self.artifacts.get(self.run_id, []):
            if artifact["archive_download_url"] == archive_url:
                scanner = artifact["name"].replace("xprisk-scan-", "")
                break
        if scanner is None:
            scanner = "gitleaks"
        if scanner == "gitleaks":
            report_content = json.dumps([{"RuleID": "test", "File": "config.py", "StartLine": 1, "Description": "test"}]).encode()
        elif scanner == "trivy":
            report_content = json.dumps({"Results": [{"Target": "test", "Vulnerabilities": []}]}).encode()
        elif scanner == "checkov":
            report_content = json.dumps([{"results": {"failed_checks": []}}]).encode()
        elif scanner == "sonarqube":
            report_content = json.dumps({"issues": []}).encode()
        else:
            report_content = b"[]"
        report_sha256 = _sha256(report_content)
        payload = io.BytesIO()
        with zipfile.ZipFile(payload, "w") as archive:
            for name, content in [
                ("status.json", json.dumps({"schema": "xprisk.scan-status/v1", "scanner": scanner, "status": "SUCCESS", "commit": SHA, "report": "report.json", "report_sha256": report_sha256, "request_id": request_id, "run_id": self.run_id}).encode()),
                ("report.json", report_content),
            ]:
                archive.writestr(name, content)
        return payload.getvalue()

    def close(self):
        pass


# -- Integration tests using mocked GitHub Actions -----------------------------------


@pytest.fixture()
def storage(tmp_path) -> StorageService:
    engine = make_engine(f"sqlite:///{(tmp_path / 'test.db').as_posix()}")
    Base.metadata.create_all(engine)
    return StorageService(make_session_factory(engine))


def _client(storage, github_client: MockGitHubClient) -> TestClient:
    settings = _settings()
    scan_service = ScanService(storage=storage)
    app = create_app(settings, scan_service=scan_service)

    # Create a GitHubActionsService with our mock client and store it on app state
    gh_service = GitHubActionsService(settings, scan_service)
    gh_service._client = github_client
    app.state.github_actions_service = gh_service

    return TestClient(app)


BODY = {
    "repository_url": "https://github.com/octocat/demo",
    "context": {"environment": "production", "exposure": "internet-facing", "change_status": "new"},
    "gitleaks": True,
    "trivy": True,
    "checkov": True,
    "sonarqube": False,
}


@pytest.mark.integration
def test_repository_scan_dispatches_to_github_actions_and_returns_job(storage):
    github_client = MockGitHubClient()
    client = _client(storage, github_client)

    response = client.post("/scan/repository", json=BODY)
    assert response.status_code == 202, response.text
    body = response.json()

    # Job was created
    assert body["status"] == "QUEUED"
    assert body["repository"] == "octocat/demo"
    assert body["workflow"] == "xprisk.yml"
    assert body["scenario"] == "repository"
    assert body["repository_scan"] is True
    assert set(body["requested_scanners"]) == {"gitleaks", "trivy", "checkov"}
    assert body["environment"] == "production"
    assert body["exposure"] == "internet-facing"
    assert body["change_status"] == "new"
    assert "id" in body
    assert "request_id" in body

    # GitHub dispatch was called with correct inputs
    assert github_client.dispatched
    assert github_client.last_inputs["scenario"] == "app"
    assert github_client.last_inputs["environment"] == "production"
    assert github_client.last_inputs["exposure"] == "internet-facing"
    assert github_client.last_inputs["change_status"] == "new"
    assert github_client.last_inputs["repository_scan"] == "true"
    assert "gitleaks,trivy,checkov" in github_client.last_inputs["scanners"]


@pytest.mark.integration
def test_repository_scan_rejects_non_configured_repository(storage):
    github_client = MockGitHubClient()
    client = _client(storage, github_client)

    response = client.post("/scan/repository", json={**BODY, "repository_url": "https://github.com/other/repo"})
    assert response.status_code == 422, response.text
    assert "match the configured" in response.json()["detail"]


@pytest.mark.integration
def test_repository_scan_rejects_without_github_repository_configured(storage):
    github_client = MockGitHubClient()
    settings = _settings(github_repository="")
    scan_service = ScanService(storage=storage)
    from backend.app.main import create_app
    app = create_app(settings, scan_service=scan_service)
    gh_service = GitHubActionsService(settings, scan_service)
    gh_service._client = github_client
    app.state.github_actions_service = gh_service
    client = TestClient(app)

    response = client.post("/scan/repository", json=BODY)
    assert response.status_code == 503, response.text
    assert "GITHUB_REPOSITORY is not configured" in response.json()["detail"]


@pytest.mark.integration
def test_repository_scan_rejects_unknown_scanners(storage):
    github_client = MockGitHubClient()
    client = _client(storage, github_client)

    response = client.post("/scan/repository", json={**BODY, "unknown_scanner": True})
    assert response.status_code == 422, response.text
    # Extra fields are forbidden by the schema


@pytest.mark.integration
def test_repository_scan_requires_at_least_one_scanner(storage):
    github_client = MockGitHubClient()
    client = _client(storage, github_client)

    response = client.post("/scan/repository", json={**BODY, "gitleaks": False, "trivy": False, "checkov": False, "sonarqube": False})
    assert response.status_code == 422, response.text
    # Pydantic validation error format
    detail = response.json()["detail"]
    if isinstance(detail, list):
        assert any("select at least one scanner" in str(e.get("msg", "")) for e in detail)
    else:
        assert "select at least one scanner" in str(detail)


@pytest.mark.integration
def test_repository_scan_polls_status_until_complete(storage):
    github_client = MockGitHubClient()
    client = _client(storage, github_client)

    # Dispatch
    response = client.post("/scan/repository", json=BODY)
    assert response.status_code == 202
    job = response.json()
    job_id = job["id"]

    # First poll - still running (status=in_progress)
    github_client.status = "in_progress"
    github_client.conclusion = None
    response = client.get(f"/github-assessments/{job_id}")
    assert response.status_code == 200
    assert response.json()["status"] == "IN_PROGRESS"

    # Second poll - completed
    github_client.status = "completed"
    github_client.conclusion = "success"
    response = client.get(f"/github-assessments/{job_id}")
    assert response.status_code == 200
    assert response.json()["status"] == "COMPLETED"
    assert "deployment_id" in response.json()


@pytest.mark.integration
def test_repository_scan_only_runs_selected_scanners(storage):
    github_client = MockGitHubClient(scanners=("gitleaks",))
    client = _client(storage, github_client)

    response = client.post("/scan/repository", json={**BODY, "trivy": False, "checkov": False})
    assert response.status_code == 202
    body = response.json()
    assert set(body["requested_scanners"]) == {"gitleaks"}


# -- Unit tests for validation --------------------------------------------------------


@pytest.mark.unit
def test_the_schema_carries_the_context():
    from backend.app.schemas.repository_scan import RepositoryScanRequest as Schema

    request = Schema(**BODY)
    assert (request.context.environment, request.context.exposure, request.gitleaks) == ("production", "internet-facing", True)
    assert request.selected_scanners() == ("gitleaks", "trivy", "checkov")


@pytest.mark.unit
def test_selected_scanners_includes_sonarqube_when_requested():
    from backend.app.schemas.repository_scan import RepositoryScanRequest as Schema
    request = Schema(**{**BODY, "sonarqube": True})
    assert "sonarqube" in request.selected_scanners()


# -- Original local-download tests removed --------------------------------------------
# The local-download implementation was replaced by GitHub Actions dispatch.
# The URL/ref/extraction logic is still tested above. The full pipeline
# tests (local scanning) are no longer applicable.