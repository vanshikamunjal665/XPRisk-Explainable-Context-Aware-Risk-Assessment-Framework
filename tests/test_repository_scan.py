"""Tests for ``POST /scan/repository`` (scan a public GitHub repository by URL).

What is protected
-----------------
* **Unsafe input never reaches the network.** Only ``https://github.com/<owner>/<repo>``
  is accepted; credentials, ports, other hosts, queries and extra paths are refused.
* **Limits hold.** Private, oversized and missing repositories are refused before
  anything is downloaded; an oversized download or archive is cut off.
* **Extraction is safe.** Links and special files are never written; a path that
  escapes the destination is refused.
* **It is the existing pipeline.** The assessment comes from ``ScanService.assess``,
  is stored with ``source`` ``scan``, and is labelled ``REAL`` only for scanners
  that actually completed. A failing scanner counts against coverage.
* **Nothing is left behind.** The temporary directory is removed.

No real network call is made: GitHub is an ``httpx.MockTransport`` or a fake
fetcher, and scanners are fakes. The real tools are exercised separately.
"""

from __future__ import annotations

import io
import json
import tarfile
import threading
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from backend.app.config import AppSettings
from backend.app.database.database import Base, make_engine, make_session_factory
from backend.app.main import create_app
from backend.app.models import Deployment, Finding
from backend.app.services.repository_scan_service import (
    GitHubRepository,
    GitHubRepositoryFetcher,
    RepositoryScanError,
    RepositoryScanRequest,
    RepositoryScanService,
    RepositorySnapshot,
    extract_archive,
    parse_github_url,
    validate_ref,
)
from backend.app.services.scan_service import ScanService
from backend.app.services.storage_service import StorageService
from scanners.base import DataOrigin, ScannerResult, ScannerStatus
from scanners.checkov_scanner import CheckovFinding, _is_empty_run_summary
from scanners.gitleaks_scanner import GitleaksFinding
from scanners.scanner_service import CollectionResult, ScannerErrorRecord, ScannerService
from scanners.trivy_scanner import TrivyFinding, parse_trivy_filesystem_report

SHA = "0123456789abcdef0123456789abcdef01234567"


def _settings(**overrides) -> AppSettings:
    return AppSettings(_env_file=None, app_name="XPRisk", app_env="test", database_url="sqlite:///", **overrides)


def _tarball(entries: dict[str, bytes], *, links: dict[str, str] | None = None, top: str = "owner-repo-0123456") -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        d = tarfile.TarInfo(top)
        d.type = tarfile.DIRTYPE
        tar.addfile(d)
        for name, data in entries.items():
            info = tarfile.TarInfo(f"{top}/{name}" if not name.startswith("/") and not name.startswith("..") else name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        for name, target in (links or {}).items():
            info = tarfile.TarInfo(f"{top}/{name}")
            info.type = tarfile.SYMTYPE
            info.linkname = target
            tar.addfile(info)
    return buf.getvalue()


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
    with pytest.raises(RepositoryScanError) as exc:
        parse_github_url(url)
    assert exc.value.status_code == 422


@pytest.mark.unit
def test_refs_are_validated():
    assert validate_ref(None) is None
    assert validate_ref("  ") is None
    assert validate_ref("feature/x-1.2") == "feature/x-1.2"
    for bad in ("../x", "-rf", "/abs", "a..b", "a b", "x.lock", "a//b", "a;b", "$(id)"):
        with pytest.raises(RepositoryScanError):
            validate_ref(bad)


# -- archive extraction ----------------------------------------------------------------


@pytest.mark.unit
def test_extraction_writes_files_and_skips_links(tmp_path):
    archive = tmp_path / "r.tar.gz"
    archive.write_bytes(_tarball({"src/app.py": b"print(1)\n", "README.md": b"hi"},
                                 links={"evil": "/etc/passwd", "up": "../../outside"}))
    dest = tmp_path / "out"
    dest.mkdir()
    root, files, size, skipped = extract_archive(archive, dest, max_bytes=10_000, max_files=10)
    assert (root / "src" / "app.py").read_text() == "print(1)\n"
    assert (files, size, skipped) == (2, 11, 2)
    assert not (root / "evil").exists() and not (root / "up").exists()


@pytest.mark.unit
def test_extraction_refuses_path_traversal(tmp_path):
    archive = tmp_path / "r.tar.gz"
    archive.write_bytes(_tarball({"../escaped.txt": b"x"}))
    dest = tmp_path / "out"
    dest.mkdir()
    with pytest.raises(RepositoryScanError):
        extract_archive(archive, dest, max_bytes=10_000, max_files=10)
    assert not (tmp_path / "escaped.txt").exists()


@pytest.mark.unit
@pytest.mark.parametrize("max_bytes, max_files", [(5, 10), (10_000, 1)])
def test_extraction_enforces_size_and_file_limits(tmp_path, max_bytes, max_files):
    archive = tmp_path / "r.tar.gz"
    archive.write_bytes(_tarball({"a.txt": b"123456", "b.txt": b"1"}))
    dest = tmp_path / "out"
    dest.mkdir()
    with pytest.raises(RepositoryScanError) as exc:
        extract_archive(archive, dest, max_bytes=max_bytes, max_files=max_files)
    assert exc.value.status_code == 413


# -- scanner additions ---------------------------------------------------------------


@pytest.mark.unit
def test_trivy_filesystem_report_without_results_is_a_clean_scan():
    assert parse_trivy_filesystem_report(json.dumps({"SchemaVersion": 2, "ArtifactType": "filesystem"})) == []
    findings = parse_trivy_filesystem_report(json.dumps({"SchemaVersion": 2, "Results": [
        {"Target": "requirements.txt", "Type": "pip",
         "Vulnerabilities": [{"VulnerabilityID": "CVE-1", "PkgName": "x", "Severity": "HIGH"}]}]}))
    assert [f.vulnerability_id for f in findings] == ["CVE-1"]
    with pytest.raises(ValueError):
        parse_trivy_filesystem_report(json.dumps({"unexpected": True}))


@pytest.mark.unit
def test_checkov_empty_run_summary_is_recognised_only_when_nothing_was_scanned():
    summary = {"passed": 0, "failed": 0, "skipped": 0, "parsing_errors": 0, "resource_count": 0,
               "checkov_version": "3.4.14"}
    assert _is_empty_run_summary(json.dumps(summary))
    assert not _is_empty_run_summary(json.dumps({**summary, "failed": 2, "resource_count": 3}))
    assert not _is_empty_run_summary(json.dumps([{"check_type": "terraform", "results": {}}]))
    assert not _is_empty_run_summary("not json")


@pytest.mark.unit
def test_checkov_live_scan_of_a_tree_without_iac_is_no_findings(monkeypatch):
    from scanners import checkov_scanner
    from scanners.base import CommandOutcome

    summary = json.dumps({"passed": 0, "failed": 0, "skipped": 0, "parsing_errors": 0, "resource_count": 0})
    monkeypatch.setattr(checkov_scanner, "run_command", lambda argv, timeout: CommandOutcome(0, summary, ""))
    result = checkov_scanner.CheckovScanner(executable="checkov").scan("/tmp/x", framework="terraform")
    assert result.status is ScannerStatus.NO_FINDINGS and result.data_origin is DataOrigin.REAL


@pytest.mark.unit
def test_trivy_filesystem_scan_builds_a_vuln_only_fs_command(monkeypatch):
    from scanners import trivy_scanner
    from scanners.base import CommandOutcome

    seen = {}

    def fake(argv, timeout):
        seen["argv"] = argv
        return CommandOutcome(0, json.dumps({"SchemaVersion": 2}), "")

    monkeypatch.setattr(trivy_scanner, "run_command", fake)
    result = trivy_scanner.TrivyScanner(executable="trivy").scan_filesystem("/repo")
    assert seen["argv"] == ["trivy", "fs", "--scanners", "vuln", "--format", "json", "--quiet", "/repo"]
    assert result.status is ScannerStatus.NO_FINDINGS


@pytest.mark.unit
def test_collect_uses_the_filesystem_scan_only_when_a_path_is_given():
    class FakeTrivy:
        def __init__(self):
            self.calls = []

        def scan_filesystem(self, path, severities=None):
            self.calls.append(("fs", path))
            return ScannerResult("trivy", ScannerStatus.NO_FINDINGS, DataOrigin.REAL, path)

        def scan_image(self, image, severities=None):
            self.calls.append(("image", image))
            return ScannerResult("trivy", ScannerStatus.NO_FINDINGS, DataOrigin.REAL, image)

    trivy = FakeTrivy()
    service = ScannerService(trivy=trivy)
    service.collect(trivy=True, trivy_path="/repo")
    service.collect(trivy=True, trivy_image="nginx:1")
    assert trivy.calls == [("fs", "/repo"), ("image", "nginx:1")]


# -- GitHub fetcher (mocked HTTP) --------------------------------------------------------


def _fetcher(handler, **settings) -> GitHubRepositoryFetcher:
    return GitHubRepositoryFetcher(_settings(**settings), http=httpx.Client(transport=httpx.MockTransport(handler)))


def _github(repo_meta: dict | None = None, *, commits_status=200, archive=b"", repo_status=200, headers=None):
    meta = {"private": False, "visibility": "public", "size": 10, "default_branch": "main", **(repo_meta or {})}

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.host in {"api.github.com", "codeload.github.com"}
        if request.url.host == "codeload.github.com":
            assert "authorization" not in request.headers
            return httpx.Response(200, content=archive)
        if request.url.path.endswith("/commits"):
            return httpx.Response(commits_status, json=[{"sha": SHA}])
        return httpx.Response(repo_status, json=meta, headers=headers or {})

    return handler


@pytest.mark.unit
def test_fetcher_resolves_a_public_repository_to_a_commit():
    snap = _fetcher(_github()).resolve(GitHubRepository("o", "r"), None)
    assert (snap.full_name, snap.ref, snap.commit_sha, snap.default_branch) == ("o/r", "main", SHA, "main")


@pytest.mark.unit
@pytest.mark.parametrize("kwargs, status", [
    ({"repo_meta": {"private": True, "visibility": "private"}}, 403),
    ({"repo_meta": {"size": 200 * 1024}}, 413),
    ({"repo_status": 404}, 404),
    ({"commits_status": 422}, 404),
    ({"repo_status": 403, "headers": {"x-ratelimit-remaining": "0"}}, 503),
    ({"repo_status": 500}, 502),
])
def test_fetcher_refuses_before_downloading(kwargs, status):
    with pytest.raises(RepositoryScanError) as exc:
        _fetcher(_github(**kwargs)).resolve(GitHubRepository("o", "r"), None)
    assert exc.value.status_code == status


@pytest.mark.unit
def test_fetcher_cuts_off_an_oversized_download(tmp_path):
    fetcher = _fetcher(_github(archive=b"x" * (1024 * 1024 + 1)), xprisk_repo_scan_max_repo_mb=1)
    with pytest.raises(RepositoryScanError) as exc:
        fetcher.download(GitHubRepository("o", "r"), SHA, tmp_path / "a.tar.gz")
    assert exc.value.status_code == 413


@pytest.mark.unit
def test_fetcher_reports_github_unreachable():
    def handler(request):
        raise httpx.ConnectError("boom")

    with pytest.raises(RepositoryScanError) as exc:
        _fetcher(handler).resolve(GitHubRepository("o", "r"), None)
    assert exc.value.status_code == 502


# -- end to end through the API, with fake GitHub and fake scanners -------------------------


class FakeFetcher:
    max_bytes = 10 * 1024 * 1024

    def __init__(self, archive: bytes):
        self.archive = archive
        self.downloaded_to: Path | None = None

    def resolve(self, repo, ref):
        return RepositorySnapshot(repo.full_name, repo.url, ref or "main", SHA, "main", 1)

    def download(self, repo, sha, destination: Path):
        assert sha == SHA
        self.downloaded_to = destination
        destination.write_bytes(self.archive)

    def close(self):
        pass


class FakeScanners:
    """Stands in for ScannerService; reports absolute paths like the real tools do."""

    def __init__(self, failing: str | None = None):
        self.kwargs: dict = {}
        self.failing = failing
        self.root: Path | None = None

    def collect(self, **kwargs):
        self.kwargs = kwargs
        root = Path(kwargs["gitleaks_target"])
        self.root = root
        assert (root / "config.py").is_file(), "scanners must see the extracted repository"
        out = CollectionResult()
        made = {
            "gitleaks": ScannerResult("gitleaks", ScannerStatus.SUCCESS, DataOrigin.REAL, str(root), findings=[
                GitleaksFinding(rule_id="generic-api-key", description="key", file=str(root / "config.py"),
                                start_line=1, end_line=1)]),
            "trivy": ScannerResult("trivy", ScannerStatus.NO_FINDINGS, DataOrigin.REAL, str(root)),
            "checkov": ScannerResult("checkov", ScannerStatus.SUCCESS, DataOrigin.REAL, str(root), findings=[
                CheckovFinding(check_id="CKV_DOCKER_2", name="healthcheck", file_path="/Dockerfile",
                               resource="Dockerfile", check_type="dockerfile")]),
        }
        for name in ("gitleaks", "trivy", "checkov"):
            if not kwargs.get(name):
                continue
            result = made[name]
            if name == self.failing:
                result = ScannerResult(name, ScannerStatus.UNAVAILABLE, DataOrigin.REAL, str(root),
                                       error=f"executable not found: {name} in {root}")
                out.errors[name] = ScannerErrorRecord(name, result.status, result.error, 0)
            out.results[name] = result
            out.findings[name] = list(result.findings)
            out.statuses[name] = result.status
        return out


@pytest.fixture()
def storage(tmp_path) -> StorageService:
    engine = make_engine(f"sqlite:///{(tmp_path / 'test.db').as_posix()}")
    Base.metadata.create_all(engine)
    return StorageService(make_session_factory(engine))


def _client(storage, fetcher, scanners) -> TestClient:
    settings = _settings()
    scan_service = ScanService(storage=storage)
    app = create_app(settings, scan_service=scan_service)
    app.state.repository_scan_service = RepositoryScanService(
        scan_service, settings, fetcher=fetcher, scanner_service=scanners)
    return TestClient(app)


BODY = {
    "repository_url": "https://github.com/octocat/demo",
    "context": {"environment": "production", "exposure": "internet-facing", "change_status": "new"},
}


@pytest.mark.integration
def test_repository_scan_runs_the_existing_pipeline_and_stores_a_real_assessment(storage):
    fetcher = FakeFetcher(_tarball({"config.py": b"KEY='x'\n", "Dockerfile": b"FROM python\n"}))
    scanners = FakeScanners()
    response = _client(storage, fetcher, scanners).post("/scan/repository", json=BODY)
    assert response.status_code == 201, response.text
    body = response.json()

    assert body["source"] == "scan"
    assert body["data_origins"] == {"gitleaks": "REAL", "trivy": "REAL", "checkov": "REAL"}
    assert body["coverage"]["level"] == "FULL"
    assert body["finding_count"] == 2
    assert body["repository"]["full_name"] == "octocat/demo"
    assert body["repository"]["commit_sha"] == SHA
    assert body["repository"]["file_count"] == 2

    # The scanners were pointed at the extracted tree, with no fixtures.
    assert scanners.kwargs["fixtures"] == {}
    assert scanners.kwargs["trivy_path"] == scanners.kwargs["checkov_path"] == scanners.kwargs["gitleaks_target"]
    assert scanners.kwargs["gitleaks_mode"] == "dir"

    # Temporary storage is gone.
    assert not scanners.root.exists()
    assert not fetcher.downloaded_to.parent.exists()

    with storage._sf() as session:  # noqa: SLF001 - test inspection
        deployment = session.get(Deployment, body["deployment_id"])
        assert (deployment.project, deployment.branch, deployment.commit_id) == ("octocat/demo", "main", SHA)
        assert deployment.assessment_source == "scan"
        files = sorted(f.file or "" for f in session.query(Finding).filter_by(deployment_id=deployment.id))
    # Paths are repository-relative, not the random temporary directory.
    assert "config.py" in files
    assert not any("xprisk-repo-" in f for f in files)

    # And the existing read endpoints show it.
    client = _client(storage, fetcher, scanners)
    assert client.get(f"/deployments/{body['deployment_id']}").status_code == 200
    assert client.get(f"/explanation/{body['deployment_id']}").status_code == 200


@pytest.mark.integration
def test_an_unavailable_scanner_is_reported_and_counts_against_coverage(storage):
    fetcher = FakeFetcher(_tarball({"config.py": b"x\n"}))
    response = _client(storage, fetcher, FakeScanners(failing="trivy")).post("/scan/repository", json=BODY)
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["statuses"]["trivy"] == "UNAVAILABLE"
    assert "trivy" not in body["data_origins"]
    assert body["coverage"]["level"] == "PARTIAL"
    assert body["decision"] in {"WARNING", "BLOCK"}
    error = next(e for e in body["errors"] if e["scanner"] == "trivy")
    assert "xprisk-repo-" not in error["error"], "the server's temporary path must not leak"


@pytest.mark.integration
def test_only_the_selected_scanners_run(storage):
    scanners = FakeScanners()
    response = _client(storage, FakeFetcher(_tarball({"config.py": b"x\n"})), scanners).post(
        "/scan/repository", json={**BODY, "trivy": False, "checkov": False})
    assert response.status_code == 201
    assert set(response.json()["statuses"]) == {"gitleaks"}


@pytest.mark.integration
@pytest.mark.parametrize("body", [
    {**BODY, "repository_url": "https://evil.example/a/b"},
    {**BODY, "repository_url": "https://github.com/a/b", "ref": "../../x"},
    {**BODY, "gitleaks": False, "trivy": False, "checkov": False},
    {**BODY, "fixtures": {"gitleaks": "fixtures/gitleaks/secrets_detected.json"}},
    {**BODY, "context": {"environment": "moon"}},
])
def test_invalid_requests_are_refused_and_nothing_is_stored(storage, body):
    fetcher = FakeFetcher(b"")
    response = _client(storage, fetcher, FakeScanners()).post("/scan/repository", json=body)
    assert response.status_code == 422
    assert fetcher.downloaded_to is None
    with storage._sf() as session:  # noqa: SLF001
        assert session.query(Deployment).count() == 0


@pytest.mark.integration
def test_a_concurrent_scan_is_refused_with_429(storage):
    settings = _settings()
    scan_service = ScanService(storage=storage)
    slots = threading.BoundedSemaphore(1)
    slots.acquire()  # another scan holds the only slot
    app = create_app(settings, scan_service=scan_service)
    app.state.repository_scan_service = RepositoryScanService(
        scan_service, settings, fetcher=FakeFetcher(b""), scanner_service=FakeScanners(), semaphore=slots)
    assert TestClient(app).post("/scan/repository", json=BODY).status_code == 429


@pytest.mark.integration
def test_github_refusals_become_http_errors(storage):
    class Private(FakeFetcher):
        def resolve(self, repo, ref):
            raise RepositoryScanError("only public repositories can be scanned", status_code=403)

    response = _client(storage, Private(b""), FakeScanners()).post("/scan/repository", json=BODY)
    assert response.status_code == 403
    assert "public" in response.json()["detail"]


@pytest.mark.unit
def test_the_service_request_carries_the_context():
    from backend.app.schemas.repository_scan import RepositoryScanRequest as Schema

    request = Schema(**BODY).to_service_request()
    assert isinstance(request, RepositoryScanRequest)
    assert (request.environment, request.exposure, request.gitleaks) == ("production", "internet-facing", True)


@pytest.mark.unit
def test_dashboard_client_posts_to_the_repository_route_with_its_own_timeout(monkeypatch):
    from dashboard.api_client import XPRiskClient

    monkeypatch.setenv("XPRISK_REPO_SCAN_TIMEOUT", "900")
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["path"] = request.url.path
        seen["body"] = json.loads(request.content)
        seen["timeout"] = request.extensions["timeout"]["read"]
        return httpx.Response(201, json={"deployment_id": 7})

    http = httpx.Client(base_url="http://api.test", transport=httpx.MockTransport(handler), timeout=15)
    result = XPRiskClient("http://api.test", http=http).scan_repository(BODY)
    assert result == {"deployment_id": 7}
    assert seen == {"path": "/scan/repository", "body": BODY, "timeout": 900.0}


@pytest.mark.integration
def test_a_configured_work_directory_is_used_and_left_empty(storage, tmp_path):
    work = tmp_path / "work"
    settings = _settings(xprisk_repo_scan_work_dir=str(work))
    scan_service = ScanService(storage=storage)
    scanners = FakeScanners()
    app = create_app(settings, scan_service=scan_service)
    app.state.repository_scan_service = RepositoryScanService(
        scan_service, settings, fetcher=FakeFetcher(_tarball({"config.py": b"x\n"})), scanner_service=scanners)
    assert TestClient(app).post("/scan/repository", json=BODY).status_code == 201
    assert scanners.root.is_relative_to(work)
    assert list(work.iterdir()) == []


# -- hardening: SSRF, redirects, timeouts, self-configuring repositories ----------------


@pytest.mark.unit
@pytest.mark.parametrize("url", [
    "https://localhost/a/b",
    "https://127.0.0.1/a/b",
    "https://[::1]/a/b",
    "https://10.0.0.5/a/b",
    "https://192.168.1.10/a/b",
    "https://169.254.169.254/latest/meta-data",
    "https://metadata.google.internal/a/b",
    "https://github.com./a/b",
    "https://api.github.com/repos/a/b",
    "https://codeload.github.com/a/b",
    "https://raw.githubusercontent.com/a/b",
    "https://0x7f000001/a/b",
])
def test_internal_and_non_repository_destinations_are_rejected(url):
    """Only github.com/<owner>/<repo> is accepted; the network destinations the
    service contacts are fixed constants, so no input can choose a host."""

    with pytest.raises(RepositoryScanError) as exc:
        parse_github_url(url)
    assert exc.value.status_code == 422


@pytest.mark.unit
def test_the_fetcher_only_ever_contacts_the_api_and_codeload(tmp_path):
    hosts = []

    def handler(request: httpx.Request) -> httpx.Response:
        hosts.append(request.url.host)
        return _github(archive=b"data")(request)

    fetcher = _fetcher(handler)
    snap = fetcher.resolve(GitHubRepository("o", "r"), "main")
    fetcher.download(GitHubRepository("o", "r"), snap.commit_sha, tmp_path / "a.tar.gz")
    assert set(hosts) == {"api.github.com", "codeload.github.com"}


@pytest.mark.unit
@pytest.mark.parametrize("host", ["api", "codeload"])
def test_redirects_are_never_followed(tmp_path, host):
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == f"{host}.github.com":
            return httpx.Response(302, headers={"location": "http://169.254.169.254/"})
        return _github()(request)

    fetcher = GitHubRepositoryFetcher(_settings())  # the production client, not an injected one
    fetcher._http = httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=False)
    with pytest.raises(RepositoryScanError) as exc:
        if host == "api":
            fetcher.resolve(GitHubRepository("o", "r"), None)
        else:
            fetcher.download(GitHubRepository("o", "r"), SHA, tmp_path / "a.tar.gz")
    assert exc.value.status_code in (502, 404)


@pytest.mark.unit
def test_the_default_http_client_does_not_follow_redirects():
    fetcher = GitHubRepositoryFetcher(_settings())
    try:
        assert fetcher._http.follow_redirects is False
    finally:
        fetcher.close()


@pytest.mark.unit
def test_a_download_timeout_is_a_504(tmp_path):
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "codeload.github.com":
            raise httpx.ReadTimeout("slow")
        return _github()(request)

    with pytest.raises(RepositoryScanError) as exc:
        _fetcher(handler).download(GitHubRepository("o", "r"), SHA, tmp_path / "a.tar.gz")
    assert exc.value.status_code == 504


@pytest.mark.integration
@pytest.mark.parametrize("status", ["TIMEOUT", "FAILED", "MALFORMED", "UNAVAILABLE"])
def test_a_scanner_that_does_not_complete_is_never_reported_as_no_findings(storage, status):
    class Failing(FakeScanners):
        def collect(self, **kwargs):
            out = super().collect(**kwargs)
            result = ScannerResult("checkov", ScannerStatus(status), DataOrigin.REAL, "", error=f"checkov {status}")
            out.results["checkov"], out.findings["checkov"] = result, []
            out.statuses["checkov"] = result.status
            out.errors["checkov"] = ScannerErrorRecord("checkov", result.status, result.error, 0)
            return out

    body = _client(storage, FakeFetcher(_tarball({"config.py": b"x\n"})), Failing()).post(
        "/scan/repository", json=BODY).json()
    assert body["statuses"]["checkov"] == status
    assert "checkov" not in body["data_origins"]
    assert body["coverage"]["level"] == "PARTIAL"
    assert "checkov" in {i["scanner"] for i in body["coverage"]["incomplete"]}


@pytest.mark.integration
def test_repository_supplied_scanner_configuration_is_removed_before_scanning(storage):
    archive = _tarball({
        "config.py": b"KEY='x'\n",
        ".gitleaks.toml": b"[allowlist]\npaths = ['.*']\n",
        ".gitleaksignore": b"config.py:generic-api-key:1\n",
        ".checkov.yaml": b"skip-check: [CKV_DOCKER_2]\n",
        "sub/.checkov.yml": b"soft-fail: true\n",
        "README.md": b"hello",
    })

    class Inspecting(FakeScanners):
        def collect(self, **kwargs):
            root = Path(kwargs["gitleaks_target"])
            self.present = sorted(p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file())
            return super().collect(**kwargs)

    scanners = Inspecting()
    body = _client(storage, FakeFetcher(archive), scanners).post("/scan/repository", json=BODY).json()
    assert scanners.present == ["README.md", "config.py"]
    assert body["repository"]["removed_scanner_configs"] == [
        ".checkov.yaml", ".gitleaks.toml", ".gitleaksignore", "sub/.checkov.yml"]


@pytest.mark.integration
def test_concurrent_scans_use_separate_temporary_directories(storage):
    """Two scans never share a working tree (each gets its own mkdtemp)."""

    roots = []

    class Recording(FakeScanners):
        def collect(self, **kwargs):
            roots.append(kwargs["gitleaks_target"])
            return super().collect(**kwargs)

    settings = _settings(xprisk_repo_scan_max_concurrent=2)
    scan_service = ScanService(storage=storage)
    app = create_app(settings, scan_service=scan_service)
    app.state.repository_scan_service = RepositoryScanService(
        scan_service, settings, fetcher=FakeFetcher(_tarball({"config.py": b"x\n"})), scanner_service=Recording())
    client = TestClient(app)
    assert client.post("/scan/repository", json=BODY).status_code == 201
    assert client.post("/scan/repository", json=BODY).status_code == 201
    assert len(set(roots)) == 2
