"""Scan a public GitHub repository by URL (``POST /scan/repository``).

This is an additional way to *produce* scanner output. It is not a second
pipeline: once the repository is on disk, the assessment is exactly
:meth:`ScanService.assess` (scanners → normalize → score → coverage → explain →
persist) with the scanners pointed at the downloaded tree.

The sequence:

1. **Validate the URL.** Only ``https://github.com/<owner>/<repo>`` is accepted:
   no other host, no credentials, port, query or fragment, and owner and
   repository names restricted to the characters GitHub allows. The values that
   reach a URL path have therefore already been checked.
2. **Ask GitHub about it.** ``GET /repos/{owner}/{repo}`` must report a
   *public* repository no larger than the configured limit; the requested ref
   (default: the default branch) is resolved to a commit SHA, which is what is
   downloaded and recorded as the assessment's ``commit_id``.
3. **Download the commit's tarball** from ``codeload.github.com`` into a new
   temporary directory, with a byte cap enforced while streaming. No ``git``
   process runs, so no hook, submodule, filter or LFS command from the
   repository can execute.
4. **Extract it defensively.** Only regular files and directories are extracted
   (symbolic links, hard links and devices are skipped), with the ``data``
   extraction filter, a file-count cap and a total-size cap.
5. **Assess it** with the existing scanners: ``gitleaks dir``, ``trivy fs`` and
   ``checkov -d``, after removing any scanner configuration the repository
   ships for itself (``.gitleaks.toml``, ``.gitleaksignore``, ``.checkov.yaml``),
   so it cannot suppress its own findings. None of them executes code from the
   scanned tree. File paths in findings are rewritten relative to the
   repository root, so the same file has the same finding identity in every
   scan.
6. **Delete the temporary directory**, whatever happened.

Provenance follows the existing rules unchanged: no fixture is ever passed, so
a scanner's output is labelled ``REAL`` only when the adapter actually ran the
tool and it completed; a scanner that is missing, fails or times out has no
data origin and counts against coverage.
"""

from __future__ import annotations

import logging
import os
import re
import shutil
import tarfile
import tempfile
import threading
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx

from backend.app.config import AppSettings
from backend.app.services.scan_service import REPO_ROOT, ScanOutcome, ScanRequest, ScanService

logger = logging.getLogger(__name__)

GITHUB_HOSTS = frozenset({"github.com", "www.github.com"})
CODELOAD_URL = "https://codeload.github.com"
_OWNER_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$")
_REPO_RE = re.compile(r"^[A-Za-z0-9._-]{1,100}$")
_REF_RE = re.compile(r"^[A-Za-z0-9._/-]{1,255}$")
_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
_CHUNK = 64 * 1024


class RepositoryScanError(Exception):
    """The repository could not be scanned. ``status_code`` is the HTTP status to use."""

    def __init__(self, message: str, status_code: int = 422) -> None:
        super().__init__(message)
        self.status_code = status_code


# -- validation -----------------------------------------------------------------


@dataclass(frozen=True)
class GitHubRepository:
    owner: str
    name: str

    @property
    def full_name(self) -> str:
        return f"{self.owner}/{self.name}"

    @property
    def url(self) -> str:
        return f"https://github.com/{self.full_name}"


def parse_github_url(raw: str) -> GitHubRepository:
    """Accept ``https://github.com/<owner>/<repo>`` (optionally ``.git`` or a trailing ``/``)."""

    if not isinstance(raw, str) or not raw.strip() or len(raw) > 300:
        raise RepositoryScanError("enter a GitHub repository URL such as https://github.com/owner/repo")
    text = raw.strip()
    if any(ch.isspace() or ord(ch) < 32 for ch in text) or "\\" in text:
        raise RepositoryScanError("the repository URL contains invalid characters")
    try:
        parts = urlsplit(text)
        port = parts.port
    except ValueError:
        raise RepositoryScanError("the repository URL is not a valid URL") from None
    if parts.scheme != "https":
        raise RepositoryScanError("only https:// GitHub URLs are accepted")
    if parts.username or parts.password or port is not None:
        raise RepositoryScanError("the repository URL must not contain credentials or a port")
    if (parts.hostname or "").lower() not in GITHUB_HOSTS:
        raise RepositoryScanError("only repositories on github.com are supported")
    if parts.query or parts.fragment:
        raise RepositoryScanError("the repository URL must not contain a query or fragment")
    segments = [s for s in parts.path.split("/") if s]
    if len(segments) != 2 or parts.path.count("//"):
        raise RepositoryScanError("the URL must name a repository: https://github.com/<owner>/<repo>")
    owner, name = segments
    if name.endswith(".git"):
        name = name[:-4]
    if not _OWNER_RE.match(owner) or not _REPO_RE.match(name) or name in {".", ".."}:
        raise RepositoryScanError("the owner or repository name is not a valid GitHub name")
    return GitHubRepository(owner, name)


def validate_ref(ref: str | None) -> str | None:
    """A branch, tag or commit name, or ``None`` for the default branch."""

    if ref is None or not ref.strip():
        return None
    ref = ref.strip()
    if (
        not _REF_RE.match(ref)
        or ".." in ref
        or ref.startswith(("-", "/", "."))
        or ref.endswith(("/", ".lock"))
        or "//" in ref
    ):
        raise RepositoryScanError("the branch, tag or commit name contains characters that are not allowed")
    return ref


# -- the request and what was fetched -------------------------------------------


@dataclass(frozen=True)
class RepositoryScanRequest:
    repository_url: str
    ref: str | None = None
    environment: str = "development"
    exposure: str = "internal"
    change_status: str = "new"
    gitleaks: bool = True
    trivy: bool = True
    checkov: bool = True


@dataclass(frozen=True)
class RepositorySnapshot:
    """What was downloaded and scanned."""

    full_name: str
    url: str
    ref: str
    commit_sha: str
    default_branch: str
    size_kb: int
    file_count: int = 0
    extracted_bytes: int = 0
    skipped_entries: int = 0
    #: Scanner configuration files found in the repository and removed before
    #: scanning (see :data:`SCANNER_CONFIG_FILES`).
    removed_scanner_configs: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "full_name": self.full_name,
            "url": self.url,
            "ref": self.ref,
            "commit_sha": self.commit_sha,
            "default_branch": self.default_branch,
            "size_kb": self.size_kb,
            "file_count": self.file_count,
            "extracted_bytes": self.extracted_bytes,
            "skipped_entries": self.skipped_entries,
            "removed_scanner_configs": list(self.removed_scanner_configs),
        }


# -- fetching ---------------------------------------------------------------------


class GitHubRepositoryFetcher:
    """Resolve a public repository on GitHub and download one commit of it.

    ``http`` is injectable so tests use ``httpx.MockTransport``; no git binary
    is involved.
    """

    def __init__(self, settings: AppSettings, *, http: httpx.Client | None = None) -> None:
        self._settings = settings
        self._api = settings.github_api_url.rstrip("/")
        headers = {"Accept": "application/vnd.github+json", "User-Agent": "xprisk-repository-scan",
                   "X-GitHub-Api-Version": "2022-11-28"}
        self._http = http or httpx.Client(
            timeout=settings.xprisk_repo_scan_download_timeout, headers=headers, follow_redirects=False
        )
        token = settings.github_actions_token.get_secret_value() if settings.github_actions_token else ""
        # Only to raise the API rate limit. Sent to the API host, never to codeload;
        # a repository the token can see but the public cannot is still refused.
        self._api_headers = {"Authorization": f"Bearer {token}"} if token else {}

    @property
    def max_bytes(self) -> int:
        return self._settings.xprisk_repo_scan_max_repo_mb * 1024 * 1024

    def _api_get(self, path: str, **params: Any) -> httpx.Response:
        try:
            return self._http.get(f"{self._api}{path}", params=params or None, headers=self._api_headers)
        except httpx.TimeoutException:
            raise RepositoryScanError("GitHub did not answer in time", status_code=504) from None
        except httpx.HTTPError as exc:
            raise RepositoryScanError(f"cannot reach GitHub ({exc.__class__.__name__})", status_code=502) from None

    @staticmethod
    def _rate_limited(response: httpx.Response) -> bool:
        return response.status_code in (403, 429) and (
            response.headers.get("x-ratelimit-remaining") == "0" or response.status_code == 429
        )

    def resolve(self, repo: GitHubRepository, ref: str | None) -> RepositorySnapshot:
        response = self._api_get(f"/repos/{repo.owner}/{repo.name}")
        if self._rate_limited(response):
            raise RepositoryScanError("GitHub API rate limit reached; try again later", status_code=503)
        if response.status_code in (401, 403, 404):
            raise RepositoryScanError(
                f"repository {repo.full_name} was not found or is not public", status_code=404
            )
        if response.status_code != 200:
            raise RepositoryScanError(f"GitHub answered {response.status_code} for the repository", status_code=502)
        meta = response.json()
        if not isinstance(meta, dict):
            raise RepositoryScanError("GitHub returned an unexpected repository description", status_code=502)
        if meta.get("private") is not False or meta.get("visibility", "public") != "public":
            raise RepositoryScanError("only public repositories can be scanned", status_code=403)
        size_kb = int(meta.get("size") or 0)
        limit_mb = self._settings.xprisk_repo_scan_max_repo_mb
        if size_kb > limit_mb * 1024:
            raise RepositoryScanError(
                f"repository is {size_kb / 1024:.1f} MB; the limit is {limit_mb} MB", status_code=413
            )
        default_branch = str(meta.get("default_branch") or "")
        wanted = ref or default_branch
        if not wanted:
            raise RepositoryScanError("the repository has no default branch (is it empty?)", status_code=422)

        commits = self._api_get(f"/repos/{repo.owner}/{repo.name}/commits", sha=wanted, per_page=1)
        if self._rate_limited(commits):
            raise RepositoryScanError("GitHub API rate limit reached; try again later", status_code=503)
        if commits.status_code in (404, 409, 422):
            raise RepositoryScanError(f"branch, tag or commit {wanted!r} was not found", status_code=404)
        if commits.status_code != 200:
            raise RepositoryScanError(f"GitHub answered {commits.status_code} for the commit", status_code=502)
        listing = commits.json()
        sha = listing[0].get("sha") if isinstance(listing, list) and listing and isinstance(listing[0], dict) else None
        if not isinstance(sha, str) or not _SHA_RE.match(sha):
            raise RepositoryScanError(f"branch, tag or commit {wanted!r} was not found", status_code=404)
        return RepositorySnapshot(repo.full_name, repo.url, wanted, sha, default_branch, size_kb)

    def download(self, repo: GitHubRepository, sha: str, destination: Path) -> None:
        """Stream the commit's ``.tar.gz`` to ``destination``, refusing anything over the cap."""

        url = f"{CODELOAD_URL}/{repo.owner}/{repo.name}/tar.gz/{sha}"
        written = 0
        try:
            with self._http.stream("GET", url) as response:
                if response.status_code != 200:
                    raise RepositoryScanError(
                        f"downloading the repository failed (HTTP {response.status_code})", status_code=502
                    )
                declared = response.headers.get("content-length")
                if declared and declared.isdigit() and int(declared) > self.max_bytes:
                    raise RepositoryScanError("repository archive exceeds the size limit", status_code=413)
                with destination.open("wb") as out:
                    for chunk in response.iter_bytes(_CHUNK):
                        written += len(chunk)
                        if written > self.max_bytes:
                            raise RepositoryScanError("repository archive exceeds the size limit", status_code=413)
                        out.write(chunk)
        except httpx.TimeoutException:
            raise RepositoryScanError("downloading the repository timed out", status_code=504) from None
        except httpx.HTTPError as exc:
            raise RepositoryScanError(
                f"downloading the repository failed ({exc.__class__.__name__})", status_code=502
            ) from None

    def close(self) -> None:
        self._http.close()


def extract_archive(archive: Path, destination: Path, *, max_bytes: int, max_files: int) -> tuple[Path, int, int, int]:
    """Extract a GitHub tarball safely. Returns ``(root, files, bytes, skipped_entries)``.

    Only regular files and directories are written; links, special files and
    names the local filesystem cannot represent are skipped and counted. The
    ``data`` filter additionally refuses absolute paths and anything resolving
    outside ``destination``.
    """

    files = total = skipped = 0
    try:
        with tarfile.open(archive, mode="r:gz") as tar:
            for member in tar:
                if member.isdir():
                    pass
                elif member.isfile():
                    files += 1
                    total += member.size
                    if files > max_files:
                        raise RepositoryScanError(
                            f"repository has more than {max_files} files; the limit was reached", status_code=413
                        )
                    if total > max_bytes:
                        raise RepositoryScanError("extracted repository exceeds the size limit", status_code=413)
                else:
                    skipped += 1
                    continue
                try:
                    tar.extract(member, destination, filter="data")
                except tarfile.FilterError:
                    raise
                except OSError:
                    # A name this filesystem cannot hold (e.g. ``aux`` or ``a:b``
                    # on Windows). Skipped and counted, never fatal.
                    skipped += 1
    except tarfile.TarError as exc:
        raise RepositoryScanError(f"the repository archive could not be extracted ({exc.__class__.__name__})",
                                  status_code=502) from None
    roots = [p for p in destination.iterdir() if p.is_dir()]
    if len(roots) != 1:
        raise RepositoryScanError("the repository archive has an unexpected layout", status_code=502)
    return roots[0], files, total, skipped


# -- scanner configuration shipped by the scanned repository ----------------------

#: Files a scanner reads *from the directory it scans*, which would let the
#: repository being assessed configure its own assessment: ``.gitleaks.toml``
#: can replace the rule set or allow-list every path, ``.gitleaksignore`` can
#: ignore any finding by fingerprint, and ``.checkov.yaml``/``.checkov.yml``
#: can skip checks or change frameworks (Checkov looks in the ``-d`` directory
#: first). A third-party assessment must use XPRisk's configuration, so these
#: are removed from the temporary copy before any scanner runs. Trivy reads its
#: ``trivy.yaml``/``.trivyignore`` from the working directory, not the target,
#: so the repository cannot reach it. Inline suppressions (e.g.
#: ``#checkov:skip=``) are not removed; see docs/api.md.
SCANNER_CONFIG_FILES = (".gitleaks.toml", ".gitleaksignore", ".checkov.yaml", ".checkov.yml")


def remove_scanner_configs(root: Path) -> tuple[str, ...]:
    """Delete repository-supplied scanner configuration anywhere in the tree."""

    removed = []
    for name in SCANNER_CONFIG_FILES:
        for path in sorted(root.rglob(name)):
            if path.is_file() and not path.is_symlink():
                removed.append(path.relative_to(root).as_posix())
                path.unlink()
    return tuple(sorted(removed))


# -- path rewriting ----------------------------------------------------------------


def _relative(value: Any, root: str) -> Any:
    """``<root>/src/app.py`` -> ``src/app.py``; anything else unchanged."""

    if not isinstance(value, str) or not value:
        return value
    text = value.replace("\\", "/")
    prefix = root.replace("\\", "/").rstrip("/")
    if text.lower().startswith(prefix.lower() + "/"):
        return text[len(prefix) + 1:]
    if text.lower() == prefix.lower():
        return "."
    return value


class _RepositoryScannerService:
    """Delegates to the real :class:`ScannerService`, then makes paths repository-relative.

    The temporary directory name is random, so absolute paths would give the
    same file a different finding identity in every scan and leak a server path
    into stored findings. Like ``TrivyScanner._retarget_tarball``, the paths are
    rewritten after the run; findings are otherwise untouched.
    """

    _PATH_FIELDS = ("file", "file_path", "target")

    def __init__(self, inner: Any, root: Path) -> None:
        self._inner = inner
        self._root = str(root)

    def collect(self, **kwargs: Any) -> Any:
        collection = self._inner.collect(**kwargs)
        label = "<repository>"
        for name, result in list(collection.results.items()):
            for finding in result.findings:
                for attr in self._PATH_FIELDS:
                    if hasattr(finding, attr):
                        setattr(finding, attr, _relative(getattr(finding, attr), self._root))
            result.target = _relative(result.target, self._root)
            if result.error:
                result.error = result.error.replace(self._root, label).replace(
                    self._root.replace("\\", "/"), label)
            collection.findings[name] = list(result.findings)
        for record in collection.errors.values():
            if record.error:
                record.error = record.error.replace(self._root, label).replace(
                    self._root.replace("\\", "/"), label)
        return collection


# -- the use case --------------------------------------------------------------------


class RepositoryScanBusy(RepositoryScanError):
    def __init__(self) -> None:
        super().__init__("another repository scan is running; try again shortly", status_code=429)


class RepositoryScanService:
    """Fetch a public GitHub repository and assess it through :class:`ScanService`."""

    def __init__(
        self,
        scan_service: ScanService,
        settings: AppSettings,
        *,
        fetcher: GitHubRepositoryFetcher | None = None,
        scanner_service: Any | None = None,
        semaphore: threading.BoundedSemaphore | None = None,
    ) -> None:
        self._scan_service = scan_service
        self._settings = settings
        self._fetcher = fetcher
        self._scanner_service = scanner_service
        self._slots = semaphore or threading.BoundedSemaphore(settings.xprisk_repo_scan_max_concurrent)

    def _default_scanners(self) -> Any:
        from scanners.checkov_scanner import CheckovScanner
        from scanners.gitleaks_scanner import GitleaksScanner
        from scanners.scanner_service import ScannerService
        from scanners.trivy_scanner import TrivyScanner

        timeout = self._settings.xprisk_repo_scan_scanner_timeout
        return ScannerService(
            gitleaks=GitleaksScanner(timeout=timeout),
            trivy=TrivyScanner(timeout=timeout),
            checkov=CheckovScanner(timeout=timeout),
        )

    def _work_parent(self) -> Path | None:
        """Where the per-scan temporary directory is created.

        Checkov 3.x on Windows calls ``os.path.relpath`` on every scanned file
        relative to the working directory, which raises ``path is on mount 'C:',
        start on mount 'D:'`` when the system temp directory is on another drive
        (verified with Checkov 3.4.14), and the scanner is then reported FAILED.
        So on Windows, when the drives differ, the gitignored
        ``reports/repo-scans`` is used instead. Linux hosts use the system temp.
        """

        configured = self._settings.xprisk_repo_scan_work_dir
        if configured and configured.strip():
            parent = Path(configured.strip())
        elif os.name == "nt" and Path(tempfile.gettempdir()).drive.lower() != Path.cwd().drive.lower():
            parent = REPO_ROOT / "reports" / "repo-scans"
            if parent.drive.lower() != Path.cwd().drive.lower():
                return None
        else:
            return None
        parent.mkdir(parents=True, exist_ok=True)
        return parent

    def scan(self, request: RepositoryScanRequest) -> tuple[ScanOutcome, RepositorySnapshot]:
        repo = parse_github_url(request.repository_url)
        ref = validate_ref(request.ref)
        if not (request.gitleaks or request.trivy or request.checkov):
            raise RepositoryScanError("select at least one scanner")
        if not self._slots.acquire(blocking=False):
            raise RepositoryScanBusy()
        fetcher = self._fetcher or GitHubRepositoryFetcher(self._settings)
        try:
            snapshot = fetcher.resolve(repo, ref)
            with tempfile.TemporaryDirectory(prefix="xprisk-repo-", dir=self._work_parent(),
                                             ignore_cleanup_errors=True) as tmp:
                work = Path(tmp)
                archive = work / "repository.tar.gz"
                fetcher.download(repo, snapshot.commit_sha, archive)
                extracted = work / "src"
                extracted.mkdir()
                root, files, size, skipped = extract_archive(
                    archive, extracted,
                    max_bytes=3 * fetcher.max_bytes,
                    max_files=self._settings.xprisk_repo_scan_max_files,
                )
                archive.unlink()
                removed = remove_scanner_configs(root)
                snapshot = replace(snapshot, file_count=files, extracted_bytes=size, skipped_entries=skipped,
                                   removed_scanner_configs=removed)
                logger.info("scanning %s@%s (%d files)", snapshot.full_name, snapshot.commit_sha, files)

                scanners = _RepositoryScannerService(self._scanner_service or self._default_scanners(), root)
                outcome = self._scan_service.with_scanner_service(scanners).assess(
                    ScanRequest(
                        commit_id=snapshot.commit_sha,
                        branch=snapshot.ref,
                        project=snapshot.full_name,
                        environment=request.environment,
                        exposure=request.exposure,
                        change_status=request.change_status,
                        gitleaks=request.gitleaks,
                        trivy=request.trivy,
                        checkov=request.checkov,
                        gitleaks_target=str(root),
                        gitleaks_mode="dir",
                        trivy_path=str(root),
                        checkov_path=str(root),
                        checkov_framework=self._settings.xprisk_repo_scan_checkov_frameworks,
                        fixtures={},  # never: repository scans are live scans only
                    )
                )
                # On Windows a scanner child can briefly hold a file open; make the
                # cleanup below as likely as possible to succeed.
                shutil.rmtree(root, ignore_errors=True)
            return outcome, snapshot
        finally:
            if self._fetcher is None:
                fetcher.close()
            self._slots.release()
