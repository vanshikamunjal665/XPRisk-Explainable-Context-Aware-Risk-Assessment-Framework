"""Secure GitHub Actions dispatch, tracking and artifact import service."""

from __future__ import annotations

import io
import json
import logging
import posixpath
import re
import tempfile
import uuid
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx
from sqlalchemy import func, select, update

from backend.app.cli import inputs_from_scan_dir, read_manifest
from backend.app.config import AppSettings
from backend.app.database.database import session_scope
from backend.app.models.models import GitHubAssessmentJob
from backend.app.services.scan_service import (
    EvaluateRequest,
    ScanService,
    ScannerFailure,
    ScannerReport,
)
from backend.app.schemas.common import outcome_payload

logger = logging.getLogger(__name__)

SCANNERS = ("gitleaks", "trivy", "checkov", "sonarqube")
ACTIVE_STATUSES = ("QUEUED", "IN_PROGRESS", "IMPORTING")
FINAL_STATUSES = ("COMPLETED", "FAILED")
SAFE_NAME = re.compile(r"^[A-Za-z0-9._/-]+$")


class GitHubActionsError(RuntimeError):
    """A safe, client-facing GitHub integration failure."""


class GitHubConfigurationError(GitHubActionsError):
    """The backend lacks the fixed repository or credential configuration."""


class GitHubActionsClient:
    """Small GitHub REST client; credentials never appear in exceptions."""

    def __init__(self, settings: AppSettings, *, http: httpx.Client | None = None) -> None:
        token = settings.github_actions_token.get_secret_value() if settings.github_actions_token else ""
        if not token:
            raise GitHubConfigurationError("GITHUB_ACTIONS_TOKEN is not configured")
        if not settings.github_repository:
            raise GitHubConfigurationError("GITHUB_REPOSITORY is not configured")
        self.repository = settings.github_repository
        self.workflow = settings.github_workflow
        self.api_url = settings.github_api_url.rstrip("/")
        headers = {
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "xprisk-backend",
        }
        self._http = http or httpx.Client(
            base_url=self.api_url,
            timeout=20.0,
            headers=headers,
        )
        if http is not None:
            http.headers.update(headers)
        self._owns_http = http is None

    def close(self) -> None:
        if self._owns_http:
            self._http.close()

    def _request(self, method: str, path: str, **kwargs: Any) -> httpx.Response:
        try:
            response = self._http.request(method, path, **kwargs)
            if response.status_code >= 400:
                raise GitHubActionsError(f"GitHub API returned HTTP {response.status_code}")
            return response
        except GitHubActionsError:
            raise
        except httpx.HTTPError as exc:
            raise GitHubActionsError(f"GitHub API request failed ({exc.__class__.__name__})") from exc

    def dispatch(self, *, ref: str, inputs: dict[str, str]) -> None:
        response = self._request(
            "POST",
            f"/repos/{self.repository}/actions/workflows/{self.workflow}/dispatches",
            json={"ref": ref, "inputs": inputs},
        )
        if response.status_code != 204:
            raise GitHubActionsError(f"GitHub workflow dispatch returned HTTP {response.status_code}")

    def list_runs(self) -> list[dict[str, Any]]:
        payload = self._request(
            "GET",
            f"/repos/{self.repository}/actions/workflows/{self.workflow}/runs",
            params={"event": "workflow_dispatch", "per_page": 50},
        ).json()
        runs = payload.get("workflow_runs") if isinstance(payload, dict) else None
        if not isinstance(runs, list):
            raise GitHubActionsError("GitHub returned an invalid workflow-run response")
        return [run for run in runs if isinstance(run, dict)]

    def get_run(self, run_id: str) -> dict[str, Any]:
        payload = self._request(
            "GET",
            f"/repos/{self.repository}/actions/runs/{run_id}",
        ).json()
        if not isinstance(payload, dict):
            raise GitHubActionsError("GitHub returned an invalid workflow-run response")
        return payload

    def list_artifacts(self, run_id: str) -> list[dict[str, Any]]:
        payload = self._request(
            "GET",
            f"/repos/{self.repository}/actions/runs/{run_id}/artifacts",
            params={"per_page": 100},
        ).json()
        artifacts = payload.get("artifacts") if isinstance(payload, dict) else None
        if not isinstance(artifacts, list):
            raise GitHubActionsError("GitHub returned an invalid artifact response")
        return [artifact for artifact in artifacts if isinstance(artifact, dict)]

    def download_artifact(self, archive_url: str) -> bytes:
        if not archive_url.startswith(self.api_url + "/"):
            raise GitHubActionsError("artifact URL is outside the configured GitHub API")
        response = self._request("GET", archive_url.removeprefix(self.api_url), follow_redirects=True)
        if len(response.content) > 100 * 1024 * 1024:
            raise GitHubActionsError("scanner artifact is larger than the 100 MB safety limit")
        return response.content


class GitHubActionsService:
    """Persist jobs and import verified scanner artifacts through ScanService."""

    def __init__(
        self,
        settings: AppSettings,
        scan_service: ScanService,
        *,
        client: GitHubActionsClient | Any | None = None,
    ) -> None:
        self.settings = settings
        self.scan_service = scan_service
        self._client = client

    def _client_or_create(self) -> GitHubActionsClient | Any:
        if self._client is not None:
            return self._client
        return GitHubActionsClient(self.settings)

    def _repository(self) -> str:
        repository = (self.settings.github_repository or "").strip()
        if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository):
            raise GitHubConfigurationError("GITHUB_REPOSITORY must be an owner/name value")
        return repository

    def _job_dict(self, job: GitHubAssessmentJob) -> dict[str, Any]:
        return {
            "id": job.id,
            "request_id": job.request_id,
            "status": job.status,
            "repository": job.repository,
            "workflow": job.workflow,
            "ref": job.ref,
            "branch": job.branch,
            "scenario": job.scenario,
            "environment": job.environment,
            "exposure": job.exposure,
            "change_status": job.change_status,
            "github_run_id": job.github_run_id,
            "head_sha": job.head_sha,
            "scanner_statuses": job.scanner_statuses or {},
            "scanner_finding_counts": (job.result or {}).get("scanner_finding_counts", {}),
            "deployment_id": job.deployment_id,
            "error": job.error,
            "result": job.result,
            "repository_scan": bool(job.repository_scan),
            "scan_ref": job.scan_ref,
            "requested_scanners": list(job.requested_scanners or []),
        }

    def _get(self, job_id: int) -> GitHubAssessmentJob | None:
        with session_scope(self.scan_service.storage.session_factory) as session:
            return session.get(GitHubAssessmentJob, job_id)

    def status(self, job_id: int) -> dict[str, Any]:
        """Poll GitHub for latest run status and import artifacts when complete."""
        job = self._get(job_id)
        if job is None:
            raise GitHubActionsError("assessment job was not found")
        if job.status in FINAL_STATUSES:
            return self._job_dict(job)
        client = self._client_or_create()
        try:
            if not job.github_run_id:
                run = self._find_run(job, client)
                if run is None:
                    return self._job_dict(self._get(job_id) or job)
                self._validate_run(job, run)
                self._update_run(job_id, run)
                # Fetch full run details
                run_id = str(run.get("id"))
                run = client.get_run(run_id)
            else:
                run = client.get_run(str(job.github_run_id))
            run_status = str(run.get("status") or "").upper()
            conclusion = str(run.get("conclusion") or "").upper()
            if run_status == "COMPLETED":
                if conclusion == "SUCCESS":
                    return self._import_completed(job_id, client)
                self._fail(job_id, f"GitHub Actions run concluded with {conclusion or 'unknown status'}")
                return self._job_dict(self._get(job_id) or job)
            if run_status == "QUEUED":
                self._set_status(job_id, "QUEUED")
            else:
                self._set_status(job_id, "IN_PROGRESS")
            return self._job_dict(self._get(job_id) or job)
        except GitHubActionsError:
            raise
        except Exception as exc:
            raise GitHubActionsError(self._safe_error(exc)) from exc
        finally:
            if isinstance(client, GitHubActionsClient):
                client.close()

    def start(
        self,
        *,
        scenario: str,
        environment: str,
        exposure: str,
        change_status: str,
        branch: str,
        commit_id: str | None,
    ) -> dict[str, Any]:
        repository = self._repository()
        client = self._client_or_create()
        request_id = uuid.uuid4().hex
        now = datetime.now(timezone.utc)
        with session_scope(self.scan_service.storage.session_factory) as session:
            active = session.scalar(
                select(func.count(GitHubAssessmentJob.id)).where(
                    GitHubAssessmentJob.status.in_(ACTIVE_STATUSES)
                )
            )
            if active >= self.settings.github_max_active_assessments:
                raise GitHubActionsError("too many GitHub assessments are already running")
            job = GitHubAssessmentJob(
                request_id=request_id,
                repository=repository,
                workflow=self.settings.github_workflow,
                ref=self.settings.github_ref,
                scenario=scenario,
                environment=environment,
                exposure=exposure,
                change_status=change_status,
                branch=(branch or "").strip(),
                status="QUEUED",
                created_at=now,
                updated_at=now,
            )
            session.add(job)
            session.flush()
            job_id = job.id

        try:
            client.dispatch(
                ref=self.settings.github_ref,
                inputs={
                    "scenario": scenario,
                    "environment": environment,
                    "request_id": request_id,
                },
            )
        except Exception as exc:
            with session_scope(self.scan_service.storage.session_factory) as session:
                job = session.get(GitHubAssessmentJob, job_id)
                if job:
                    job.status = "FAILED"
                    job.error = self._safe_error(exc)
                    job.updated_at = datetime.now(timezone.utc)
            raise GitHubActionsError(self._safe_error(exc)) from exc
        finally:
            if isinstance(client, GitHubActionsClient):
                client.close()
        job = self._get(job_id)
        assert job is not None
        return self._job_dict(job)


    def start_repository(
        self,
        *,
        ref: str | None,
        scanners: tuple[str, ...],
        environment: str,
        exposure: str,
        change_status: str,
        request_id: str | None = None,
    ) -> dict[str, Any]:
        """Dispatch a scan of only the configured repository.

        The workflow checks out the requested ref and runs the selected tools.
        The backend never downloads or executes repository contents.
        """

        repository = self._repository()
        selected = tuple(dict.fromkeys(scanners))
        unknown = sorted(set(selected) - set(SCANNERS))
        if unknown:
            raise GitHubActionsError(f"unknown scanner(s): {', '.join(unknown)}")
        if not selected:
            raise GitHubActionsError("select at least one scanner")
        scan_ref = (ref or self.settings.github_ref or "main").strip()
        from backend.app.services.repository_scan_service import validate_ref
        scan_ref = validate_ref(scan_ref) or self.settings.github_ref
        request_id = request_id or uuid.uuid4().hex
        now = datetime.now(timezone.utc)
        dispatch_ref = scan_ref
        with session_scope(self.scan_service.storage.session_factory) as session:
            existing = session.scalar(
                select(GitHubAssessmentJob).where(
                    GitHubAssessmentJob.request_id == request_id
                )
            )
            if existing is not None:
                return self._job_dict(existing)
            active = session.scalar(
                select(func.count(GitHubAssessmentJob.id)).where(
                    GitHubAssessmentJob.status.in_(ACTIVE_STATUSES)
                )
            )
            if active >= self.settings.github_max_active_assessments:
                raise GitHubActionsError("too many GitHub assessments are already running")
            job = GitHubAssessmentJob(
                request_id=request_id,
                repository=repository,
                workflow=self.settings.github_workflow,
                ref=dispatch_ref,
                scenario="repository",
                repository_scan=True,
                scan_ref=scan_ref,
                requested_scanners=list(selected),
                environment=environment,
                exposure=exposure,
                change_status=change_status,
                branch=scan_ref,
                status="QUEUED",
                created_at=now,
                updated_at=now,
            )
            session.add(job)
            session.flush()
            job_id = job.id
        client = self._client_or_create()
        try:
            client.dispatch(
                ref=dispatch_ref,
                inputs={
                    "scenario": "app",
                    "environment": environment,
                    "exposure": exposure,
                    "change_status": change_status,
                    "request_id": request_id,
                    "repository_scan": "true",
                    "scanners": ",".join(selected),
                },
            )
        except Exception as exc:
            self._fail(job_id, self._safe_error(exc))
            raise GitHubActionsError(self._safe_error(exc)) from exc
        finally:
            if isinstance(client, GitHubActionsClient):
                client.close()
        job = self._get(job_id)
        assert job is not None
        return self._job_dict(job)

    @staticmethod
    def _safe_error(exc: Exception) -> str:
        if isinstance(exc, GitHubActionsError):
            return str(exc)[:500]
        return f"GitHub integration error ({exc.__class__.__name__})"

    @staticmethod
    def _branch_for_ref(ref: str) -> str:
        return ref.removeprefix("refs/heads/").removeprefix("refs/tags/")

    def _find_run(self, job: GitHubAssessmentJob, client: Any) -> dict[str, Any] | None:
        for run in client.list_runs():
            title = str(run.get("display_title") or run.get("name") or "")
            if job.request_id not in title:
                continue
            expected_branch = self._branch_for_ref(job.ref)
            actual_branch = str(run.get("head_branch") or "")
            if not job.repository_scan and expected_branch != actual_branch:
                continue
            if job.repository_scan and actual_branch and expected_branch != actual_branch:
                continue
            repository = (run.get("repository") or {}).get("full_name")
            if repository and repository != job.repository:
                raise GitHubActionsError("workflow run repository did not match the configured repository")
            return run
        return None

    def _validate_run(self, job: GitHubAssessmentJob, run: dict[str, Any]) -> None:
        repository = (run.get("repository") or {}).get("full_name")
        if repository and repository != job.repository:
            raise GitHubActionsError("workflow run repository did not match the configured repository")
        path = str(run.get("path") or "")
        if path and path.split("/")[-1] != job.workflow:
            raise GitHubActionsError("workflow run did not match the configured workflow")
        expected_branch = self._branch_for_ref(job.ref)
        actual_branch = str(run.get("head_branch") or "")
        if not job.repository_scan and expected_branch != actual_branch:
            raise GitHubActionsError("workflow run branch did not match the requested ref")
        sha = str(run.get("head_sha") or "")
        if not sha:
            raise GitHubActionsError("workflow run did not provide a commit SHA")

    def _update_run(self, job_id: int, run: dict[str, Any]) -> None:
        with session_scope(self.scan_service.storage.session_factory) as session:
            job = session.get(GitHubAssessmentJob, job_id)
            if job:
                job.github_run_id = str(run.get("id"))
                job.head_sha = str(run.get("head_sha") or "") or None
                job.updated_at = datetime.now(timezone.utc)

    def _set_status(self, job_id: int, status: str) -> None:
        with session_scope(self.scan_service.storage.session_factory) as session:
            job = session.get(GitHubAssessmentJob, job_id)
            if job:
                job.status = status
                job.updated_at = datetime.now(timezone.utc)

    def _set_error(self, job_id: int, error: str) -> None:
        with session_scope(self.scan_service.storage.session_factory) as session:
            job = session.get(GitHubAssessmentJob, job_id)
            if job:
                job.error = error[:500]
                job.updated_at = datetime.now(timezone.utc)

    def _fail(self, job_id: int, error: str) -> None:
        with session_scope(self.scan_service.storage.session_factory) as session:
            job = session.get(GitHubAssessmentJob, job_id)
            if job:
                job.status = "FAILED"
                job.error = error[:500]
                job.updated_at = datetime.now(timezone.utc)

    def _claim_import(self, job_id: int) -> GitHubAssessmentJob | None:
        with session_scope(self.scan_service.storage.session_factory) as session:
            job = session.get(GitHubAssessmentJob, job_id)
            if job is None or job.result is not None or job.status == "IMPORTING":
                return None
            changed = session.execute(
                update(GitHubAssessmentJob)
                .where(
                    GitHubAssessmentJob.id == job_id,
                    GitHubAssessmentJob.result.is_(None),
                    GitHubAssessmentJob.status != "IMPORTING",
                )
                .values(status="IMPORTING", updated_at=datetime.now(timezone.utc))
            ).rowcount
            return job if changed else None

    def _import_completed(self, job_id: int, client: Any) -> dict[str, Any]:
        claimed = self._claim_import(job_id)
        if claimed is None:
            job = self._get(job_id)
            return self._job_dict(job) if job else {}
        try:
            artifacts = {
                str(item.get("name")): item
                for item in client.list_artifacts(str(claimed.github_run_id))
                if not item.get("expired")
            }
            with tempfile.TemporaryDirectory(prefix="xprisk-gh-") as temp:
                root = Path(temp)
                requested = tuple(claimed.requested_scanners or SCANNERS)
                may_skip = [scanner for scanner in SCANNERS if scanner not in requested]
                # SonarQube may be selected but intentionally not configured;
                # the existing workflow records NOT_CONFIGURED for that case.
                if "sonarqube" in requested:
                    may_skip.append("sonarqube")
                # Download and validate artifacts for requested scanners.
                for scanner in requested:
                    artifact = artifacts.get(f"xprisk-scan-{scanner}")
                    if not artifact or not artifact.get("archive_download_url"):
                        raise GitHubActionsError(f"{scanner}: required workflow artifact is missing")
                    scanner_dir = root / f"xprisk-scan-{scanner}"
                    scanner_dir.mkdir()
                    self._extract_zip(
                        client.download_artifact(str(artifact["archive_download_url"])),
                        scanner_dir,
                    )
                    self._validate_manifest(scanner_dir, scanner, claimed)
                # If workflow produced additional scanner artifacts (e.g., always runs all),
                # validate and include them.
                for scanner in SCANNERS:
                    if scanner in requested:
                        continue
                    artifact = artifacts.get(f"xprisk-scan-{scanner}")
                    if artifact and artifact.get("archive_download_url"):
                        scanner_dir = root / f"xprisk-scan-{scanner}"
                        scanner_dir.mkdir()
                        self._extract_zip(
                            client.download_artifact(str(artifact["archive_download_url"])),
                            scanner_dir,
                        )
                        self._validate_manifest(scanner_dir, scanner, claimed)
                        requested = requested + (scanner,)
                        if scanner not in may_skip:
                            may_skip.append(scanner)

                inputs = inputs_from_scan_dir(
                    root,
                    expect=requested,
                    may_skip=may_skip,
                    commit=claimed.head_sha,
                )
                reports: list[ScannerReport] = []
                failures: list[ScannerFailure] = []
                statuses: dict[str, str] = {}
                for scanner in requested:
                    item = inputs.scanners.get(scanner)
                    if item is None:
                        if scanner in inputs.not_configured:
                            statuses[scanner] = "FAILED"
                            failures.append(ScannerFailure(scanner, "FAILED", "scanner was not configured in GitHub Actions"))
                            continue
                        raise GitHubActionsError(f"{scanner}: workflow artifact was not imported")
                    statuses[scanner] = item.status
                    if item.report is not None:
                        reports.append(ScannerReport(scanner, "REAL", item.report, item.target))
                    else:
                        failures.append(ScannerFailure(scanner, item.status, item.error))
                for scanner in inputs.not_configured:
                    if scanner not in requested:
                        continue
                    statuses[scanner] = "FAILED"
                    failures.append(ScannerFailure(scanner, "FAILED", "scanner was not configured in GitHub Actions"))
                if not reports and not failures:
                    raise GitHubActionsError("workflow produced no scanner reports or failure statuses")

                outcome = self.scan_service.evaluate(
                    EvaluateRequest(
                        reports=tuple(reports),
                        failures=tuple(failures),
                        commit_id=claimed.head_sha,
                        branch=claimed.branch or self._branch_for_ref(claimed.ref),
                        project=claimed.repository,
                        environment=claimed.environment,
                        exposure=claimed.exposure,
                        change_status=claimed.change_status,
                    )
                )
                result = outcome_payload(outcome)
                result["scanner_finding_counts"] = {
                    scanner: int(item.finding_count or 0)
                    for scanner, item in inputs.scanners.items()
                }
                result["scanner_finding_counts"].update(
                    {scanner: 0 for scanner in inputs.not_configured}
                )
                with session_scope(self.scan_service.storage.session_factory) as session:
                    job = session.get(GitHubAssessmentJob, job_id)
                    if job:
                        job.status = "COMPLETED"
                        job.scanner_statuses = statuses
                        job.result = result
                        job.deployment_id = outcome.deployment_id
                        job.updated_at = datetime.now(timezone.utc)
                return self._job_dict(self._get(job_id) or claimed)
        except Exception as exc:
            self._fail(job_id, self._safe_error(exc))
            job = self._get(job_id)
            return self._job_dict(job) if job else {}
    @staticmethod
    def _validate_manifest(directory: Path, scanner: str, job: GitHubAssessmentJob) -> None:
        path = directory / "status.json"
        try:
            manifest = json.loads(path.read_text(encoding="utf-8-sig"))
        except (OSError, ValueError) as exc:
            raise GitHubActionsError(f"{scanner}: invalid status manifest") from exc
        if manifest.get("request_id") != job.request_id:
            raise GitHubActionsError(f"{scanner}: artifact correlation ID did not match the assessment")
        if str(manifest.get("run_id") or "") != str(job.github_run_id):
            raise GitHubActionsError(f"{scanner}: artifact workflow run ID did not match the assessment")
        try:
            read_manifest(directory, scanner, commit=job.head_sha)
        except Exception as exc:
            raise GitHubActionsError(f"{scanner}: artifact manifest validation failed") from exc

    @staticmethod
    def _extract_zip(payload: bytes, destination: Path) -> None:
        total = 0
        with zipfile.ZipFile(io.BytesIO(payload)) as archive:
            for member in archive.infolist():
                name = member.filename.replace("\\", "/")
                normalized = posixpath.normpath(name)
                if (
                    not name
                    or name.startswith("/")
                    or normalized in (".", "..")
                    or normalized.startswith("../")
                    or ":" in normalized.split("/")[0]
                    or not SAFE_NAME.fullmatch(name)
                    or member.is_dir()
                ):
                    raise GitHubActionsError("artifact contained an unsafe path")
                if member.external_attr >> 16 & 0o170000 == 0o120000:
                    raise GitHubActionsError("artifact contained a symbolic link")
                total += member.file_size
                if total > 100 * 1024 * 1024:
                    raise GitHubActionsError("expanded scanner artifact is larger than the 100 MB safety limit")
                target = (destination / normalized).resolve()
                if destination.resolve() not in target.parents:
                    raise GitHubActionsError("artifact path escaped its extraction directory")
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(archive.read(member))
