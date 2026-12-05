"""XPRisk command-line interface (Sprint 6, Phases 15-16).

Run as ``python -m backend.app.cli <command>``. It connects the CI pipeline to
the existing ``POST /risk/evaluate`` endpoint: scanner reports go in, a JSON
assessment report and an exit code come out. Nothing here scores, normalizes or
explains anything itself.

Commands
--------
``evaluate``
    Validate scanner reports, submit them to ``POST /risk/evaluate`` and write
    the assessment report. With ``--api-url`` the request goes to a running
    API over HTTP. Without it the same endpoint runs in-process: the FastAPI
    application is built in this process and called directly, so the request
    goes through the same validation, scoring and persistence, and no network
    port is opened.
``record-scan``
    Run by each CI scan job after its scanner exits. It records the scanner's
    status (``status.json``) and keeps the report only if it parses. A scanner
    that failed, timed out or produced garbage is recorded as such, so it
    counts against coverage instead of disappearing.
``gate``
    Re-read an assessment report in a separate job, check it and enforce the
    decision.
``verdict``
    Combine the gate result with the WARNING approval job's result.
``sonarqube-issues``
    After a SonarQube analysis, wait for the server to process it, then write
    the open issues as a report.
``verify-environment``
    Check that a GitHub Environment really requires a reviewer.

Exit codes
----------
==== =====================================================================
0    SAFE. For ``verdict``: the deployment may proceed.
2    Usage error: invalid command-line arguments (argparse).
3    Operational error: missing or malformed report or artifact, the API
     refused or could not be reached, an inconsistent or FIXTURE report in
     the gate. Never a decision.
10   WARNING: the deployment needs manual approval.
11   ``verdict`` only: WARNING was not approved.
20   BLOCK: the deployment must not proceed.
==== =====================================================================

Only 0 means SAFE. A Python crash exits 1, which is not 0 either, so no failure
mode can be mistaken for a SAFE result.

The gate decision
-----------------
The report carries XPRisk's own ``decision`` (the more restrictive of the score
band and the scanner-coverage floor), unchanged. ``gate_decision`` equals it
except in one case: if the configured coverage policy lets SAFE through with
incomplete coverage (``XPRISK_COVERAGE_PARTIAL_DECISION=SAFE``), the gate asks
for approval instead (WARNING). With the default policy (PARTIAL -> WARNING,
NONE -> BLOCK) this never triggers. The risk-scoring formula is not touched.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any, Callable, Sequence

CLI_VERSION = "0.6.0"
REPORT_SCHEMA = "xprisk.assessment/v1"
MANIFEST_SCHEMA = "xprisk.scan-status/v1"

EXIT_SAFE = 0
EXIT_USAGE = 2
EXIT_ERROR = 3
EXIT_WARNING = 10
EXIT_NOT_APPROVED = 11
EXIT_BLOCK = 20

DECISION_EXIT = {"SAFE": EXIT_SAFE, "WARNING": EXIT_WARNING, "BLOCK": EXIT_BLOCK}
DECISIONS = tuple(DECISION_EXIT)
COVERAGE_LEVELS = ("FULL", "PARTIAL", "NONE")

SCANNERS = ("gitleaks", "trivy", "checkov", "sonarqube")
COMPLETED_STATUSES = ("SUCCESS", "NO_FINDINGS")
FAILURE_STATUSES = ("FAILED", "TIMEOUT", "UNAVAILABLE", "MALFORMED")
NOT_CONFIGURED = "NOT_CONFIGURED"
MANIFEST_STATUSES = (*COMPLETED_STATUSES, *FAILURE_STATUSES, NOT_CONFIGURED)
DATA_ORIGINS = ("REAL", "FIXTURE")
ENVIRONMENTS = ("development", "staging", "production")
EXPOSURES = ("internal", "internet-facing")
CHANGE_STATUSES = ("new", "existing")

#: Report files larger than this are refused (a full Trivy image scan is a few MB).
MAX_REPORT_BYTES = 100 * 1024 * 1024
#: ``timeout(1)`` exits 124 when the limit is hit and 137 when it had to SIGKILL.
TIMEOUT_EXIT_CODES = (124, 137)
#: The shell exits 126/127 when the command cannot be executed or is not found.
UNAVAILABLE_EXIT_CODES = (126, 127)

REPO_ROOT = Path(__file__).resolve().parents[2]
FIXTURES_DIR = REPO_ROOT / "fixtures"

#: Stated in every report and summary. These are properties of the current
#: model, not of this CLI; see docs/risk-model.md and docs/ci-cd.md.
MODEL_LIMITATIONS = (
    "A single CRITICAL secret with full scanner coverage can score SAFE: one finding does not "
    "reach the WARNING threshold under the current aggregation.",
    "Large Trivy scans saturate the score at 100, so very different images can all read BLOCK 100.",
    "The comparative study does not establish better predictive accuracy than simpler baselines; "
    "the thresholds are not calibrated against incident data.",
)

#: Environment variables whose values must never appear in output.
SECRET_ENV_VARS = ("SONAR_TOKEN", "SONARQUBE_TOKEN", "XPRISK_API_TOKEN", "GITHUB_TOKEN", "GH_TOKEN")


class OperationalError(Exception):
    """Something other than a risk decision went wrong. Always exit 3."""


# -- small helpers ------------------------------------------------------------------------------


def scrub(text: str) -> str:
    """Remove known secret values and bearer/basic credentials from text that may be printed."""

    out = str(text)
    for name in SECRET_ENV_VARS:
        value = os.environ.get(name)
        if value and len(value) >= 4:
            out = out.replace(value, "***")
    out = re.sub(r"(?i)(authorization:\s*)(bearer|basic|token)\s+\S+", r"\1\2 ***", out)
    out = re.sub(r"(?i)(https?://)[^/\s:@]+:[^/\s@]+@", r"\1***@", out)
    return out


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def _canonical_digest(obj: Any) -> str:
    canonical = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@lru_cache(maxsize=1)
def fixture_digests() -> dict[str, str]:
    """Canonical-JSON digest -> repository path, for every ``fixtures/**/*.json``.

    The dashboard has the same check (``dashboard/service.py``); it is repeated
    here rather than imported because the backend must not depend on the
    dashboard.
    """

    out: dict[str, str] = {}
    if not FIXTURES_DIR.is_dir():
        return out
    for path in sorted(FIXTURES_DIR.rglob("*.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        out.setdefault(_canonical_digest(data), path.relative_to(REPO_ROOT).as_posix())
    return out


def matching_fixture(report: Any) -> str | None:
    """The repository fixture this report is identical to, if any.

    An empty report is never matched: a genuine clean Gitleaks run prints ``[]``,
    which is also what ``fixtures/gitleaks/secrets_clean.json`` holds.
    """

    if report in ([], {}):
        return None
    return fixture_digests().get(_canonical_digest(report))


def _parser_for(scanner: str) -> Callable[[Any], Any]:
    """The scanner adapter's own parser, so a report is judged exactly as the API will judge it."""

    if scanner == "gitleaks":
        from scanners.gitleaks_scanner import parse_gitleaks_report

        return lambda data: parse_gitleaks_report(json.dumps(data))
    if scanner == "trivy":
        from scanners.trivy_scanner import parse_trivy_report

        return lambda data: parse_trivy_report(json.dumps(data))
    if scanner == "checkov":
        from scanners.checkov_scanner import parse_checkov_report

        return lambda data: parse_checkov_report(json.dumps(data))
    if scanner == "sonarqube":
        from scanners.sonarqube_scanner import parse_issues_payload

        return parse_issues_payload
    raise OperationalError(f"unknown scanner {scanner!r}; expected one of {', '.join(SCANNERS)}")


def load_report(path: str | Path, scanner: str) -> tuple[Any, int]:
    """Read and validate one scanner report. Returns ``(data, finding_count)``.

    Raises :class:`OperationalError` when the file is missing, too large, not
    JSON, or not in the scanner's format.
    """

    path = Path(path)
    if not path.is_file():
        raise OperationalError(f"{scanner}: report not found: {path}")
    size = path.stat().st_size
    if size > MAX_REPORT_BYTES:
        raise OperationalError(f"{scanner}: report is {size / 1_048_576:.1f} MB, over the {MAX_REPORT_BYTES // 1_048_576} MB limit")
    try:
        data = json.loads(path.read_bytes().decode("utf-8-sig"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise OperationalError(f"{scanner}: {path.name} is not valid UTF-8 JSON ({exc.__class__.__name__})") from exc
    if not isinstance(data, (dict, list)):
        raise OperationalError(f"{scanner}: {path.name} must hold a JSON object or array")
    try:
        findings = _parser_for(scanner)(data)
    except OperationalError:
        raise
    except (ValueError, TypeError, KeyError, AttributeError) as exc:
        raise OperationalError(f"{scanner}: {path.name} is not a {scanner} report ({scrub(str(exc))[:200]})") from exc
    return data, len(findings)


def _csv(value: str | None) -> list[str]:
    items = [part.strip().lower() for part in (value or "").split(",") if part.strip()]
    unknown = sorted(set(items) - set(SCANNERS))
    if unknown:
        raise OperationalError(f"unknown scanner(s): {', '.join(unknown)}; expected {', '.join(SCANNERS)}")
    return list(dict.fromkeys(items))


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(payload, indent=2, sort_keys=False) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def write_github_output(path: str | None, values: dict[str, Any]) -> None:
    """Append ``key=value`` lines to ``$GITHUB_OUTPUT``. Values are enums and numbers only."""

    if not path:
        return
    with open(path, "a", encoding="utf-8") as handle:
        for key, value in values.items():
            text = "" if value is None else str(value)
            if "\n" in text or "\r" in text:
                raise OperationalError(f"refusing to write a multi-line value for output {key!r}")
            handle.write(f"{key}={text}\n")


def incomplete_names(coverage: dict[str, Any]) -> list[str]:
    """``["trivy=TIMEOUT", ...]`` from the API's coverage block (entries are objects)."""

    out = []
    for item in coverage.get("incomplete") or []:
        if isinstance(item, dict):
            out.append(f"{item.get('scanner')}={item.get('status')}")
        else:
            out.append(str(item))
    return out


def _err(message: str) -> None:
    print(f"xprisk: error: {scrub(message)}", file=sys.stderr)


# -- evaluation inputs --------------------------------------------------------------------------


@dataclass
class ScannerInput:
    """What the CLI knows about one scanner before submission."""

    scanner: str
    status: str
    report_path: str | None = None
    report: Any = None
    finding_count: int | None = None
    sha256: str | None = None
    target: str = ""
    error: str | None = None
    tool_version: str | None = None

    def summary(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "report_path": self.report_path,
            "report_sha256": self.sha256,
            "parsed_findings": self.finding_count,
            "target": self.target,
            "tool_version": self.tool_version,
            "error": self.error,
        }


@dataclass
class EvaluationInputs:
    scanners: dict[str, ScannerInput] = field(default_factory=dict)
    not_configured: list[str] = field(default_factory=list)


def _split_assignment(raw: str, option: str) -> tuple[str, str]:
    if "=" not in raw:
        raise OperationalError(f"{option} expects SCANNER=VALUE, got {raw!r}")
    name, value = raw.split("=", 1)
    name = name.strip().lower()
    if name not in SCANNERS:
        raise OperationalError(f"{option}: unknown scanner {name!r}; expected {', '.join(SCANNERS)}")
    return name, value.strip()


def inputs_from_arguments(reports: Sequence[str], failed: Sequence[str]) -> EvaluationInputs:
    """``--report trivy=path`` and ``--failed trivy=TIMEOUT[:message]``."""

    out = EvaluationInputs()
    for raw in reports:
        scanner, path = _split_assignment(raw, "--report")
        if scanner in out.scanners:
            raise OperationalError(f"{scanner} given more than once")
        data, count = load_report(path, scanner)
        out.scanners[scanner] = ScannerInput(
            scanner, "SUCCESS" if count else "NO_FINDINGS", report_path=path, report=data,
            finding_count=count, sha256=_sha256_file(Path(path)), target=path,
        )
    for raw in failed:
        scanner, value = _split_assignment(raw, "--failed")
        if scanner in out.scanners:
            raise OperationalError(f"{scanner} cannot be both reported and failed")
        status, _, message = value.partition(":")
        status = status.strip().upper()
        if status not in FAILURE_STATUSES:
            raise OperationalError(f"--failed {scanner}: status must be one of {', '.join(FAILURE_STATUSES)}")
        out.scanners[scanner] = ScannerInput(scanner, status, error=message.strip()[:2000] or None)
    return out


def _manifest_dir(scan_dir: Path, scanner: str) -> Path | None:
    for name in (f"xprisk-scan-{scanner}", scanner):
        candidate = scan_dir / name
        if (candidate / "status.json").is_file():
            return candidate
    return None


def read_manifest(directory: Path, scanner: str, *, commit: str | None = None) -> ScannerInput | str:
    """Read one ``status.json`` written by ``record-scan``.

    Returns a :class:`ScannerInput`, or ``NOT_CONFIGURED``. Anything missing,
    inconsistent or tampered with is an :class:`OperationalError`.
    """

    path = directory / "status.json"
    try:
        manifest = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        raise OperationalError(f"{scanner}: {path} is unreadable ({exc.__class__.__name__})") from exc
    if not isinstance(manifest, dict) or manifest.get("schema") != MANIFEST_SCHEMA:
        raise OperationalError(f"{scanner}: {path} is not an XPRisk scan-status manifest ({MANIFEST_SCHEMA})")
    if manifest.get("scanner") != scanner:
        raise OperationalError(f"{scanner}: {path} describes scanner {manifest.get('scanner')!r}")
    status = manifest.get("status")
    if status not in MANIFEST_STATUSES:
        raise OperationalError(f"{scanner}: unknown status {status!r} in {path}")
    recorded_commit = manifest.get("commit")
    if commit and recorded_commit and recorded_commit != commit:
        raise OperationalError(
            f"{scanner}: the scan was recorded for commit {recorded_commit}, not {commit}; refusing a stale artifact"
        )
    if status == NOT_CONFIGURED:
        return NOT_CONFIGURED

    common = {
        "target": str(manifest.get("target") or "")[:512],
        "tool_version": manifest.get("tool_version"),
        "error": (str(manifest["error"])[:2000] if manifest.get("error") else None),
    }
    if status in FAILURE_STATUSES:
        return ScannerInput(scanner, status, **common)

    name = manifest.get("report")
    if not isinstance(name, str) or not name or Path(name).name != name or name in (".", ".."):
        raise OperationalError(f"{scanner}: manifest says {status} but names no report file (or a path, not a file name)")
    report_path = directory / name
    if not report_path.is_file():
        raise OperationalError(f"{scanner}: manifest says {status} but {report_path} is missing")
    actual = _sha256_file(report_path)
    if manifest.get("report_sha256") != actual:
        raise OperationalError(f"{scanner}: {report_path} does not match the digest recorded by the scan job")
    data, count = load_report(report_path, scanner)
    return ScannerInput(
        scanner, "SUCCESS" if count else "NO_FINDINGS", report_path=str(report_path), report=data,
        finding_count=count, sha256=actual, **common,
    )


def inputs_from_scan_dir(
    scan_dir: str | Path, *, expect: Sequence[str], may_skip: Sequence[str], commit: str | None = None
) -> EvaluationInputs:
    """Collect every manifest under ``scan_dir`` (one artifact directory per scanner)."""

    root = Path(scan_dir)
    if not root.is_dir():
        raise OperationalError(f"scan directory not found: {root}")
    out = EvaluationInputs()
    for scanner in SCANNERS:
        directory = _manifest_dir(root, scanner)
        if directory is None:
            if scanner in expect:
                raise OperationalError(
                    f"{scanner}: no scan-status artifact under {root} (expected xprisk-scan-{scanner}/status.json); "
                    "a scanner whose result is missing is never treated as a clean scan"
                )
            continue
        result = read_manifest(directory, scanner, commit=commit)
        if result == NOT_CONFIGURED:
            if scanner not in may_skip:
                raise OperationalError(f"{scanner}: reported NOT_CONFIGURED, but this scanner is required")
            out.not_configured.append(scanner)
            continue
        out.scanners[scanner] = result  # type: ignore[assignment]
    return out


def check_expected(inputs: EvaluationInputs, expect: Sequence[str]) -> None:
    missing = [s for s in expect if s not in inputs.scanners and s not in inputs.not_configured]
    if missing:
        raise OperationalError(
            f"no report or failure recorded for: {', '.join(missing)}. A scanner that was expected but "
            "left no result is an operational error, not a clean scan"
        )
    if not inputs.scanners:
        raise OperationalError("nothing to evaluate: no scanner report and no failed scanner")


def build_request(
    inputs: EvaluationInputs,
    *,
    data_origin: str,
    environment: str,
    exposure: str,
    change_status: str,
    branch: str = "",
    commit_id: str | None = None,
    project: str | None = None,
) -> dict[str, Any]:
    """The ``POST /risk/evaluate`` body. Enforces the REAL/FIXTURE rules first."""

    if data_origin not in DATA_ORIGINS:
        raise OperationalError("--data-origin must be REAL or FIXTURE")
    if data_origin == "FIXTURE" and environment == "production":
        raise OperationalError(
            "FIXTURE reports cannot be evaluated for a production deployment; a production gate takes REAL "
            "scanner output only"
        )
    reports: dict[str, Any] = {}
    failed: dict[str, Any] = {}
    for scanner, item in inputs.scanners.items():
        if item.status in FAILURE_STATUSES:
            entry: dict[str, Any] = {"status": item.status}
            if item.error:
                entry["error"] = scrub(item.error)[:2000]
            failed[scanner] = entry
            continue
        if data_origin == "REAL":
            fixture = matching_fixture(item.report)
            if fixture:
                raise OperationalError(
                    f"{scanner}: the report is identical to the repository fixture {fixture}; it cannot be "
                    "submitted as REAL scanner output"
                )
        report_entry: dict[str, Any] = {"data_origin": data_origin, "report": item.report}
        if item.target:
            report_entry["target"] = item.target[:512]
        reports[scanner] = report_entry
    body: dict[str, Any] = {
        "context": {"environment": environment, "exposure": exposure, "change_status": change_status},
        "branch": (branch or "")[:255],
        "reports": reports,
        "failed_scanners": failed,
    }
    if commit_id:
        body["commit_id"] = commit_id[:255]
    if project and project.strip():
        body["project"] = project.strip()[:255]
    return body


# -- transport ----------------------------------------------------------------------------------


def _flatten_detail(payload: Any) -> str:
    detail = payload.get("detail", payload) if isinstance(payload, dict) else payload
    if isinstance(detail, list):
        parts = []
        for item in detail:
            if isinstance(item, dict):
                loc = ".".join(str(p) for p in item.get("loc", ()) if p != "body")
                parts.append(f"{loc}: {item.get('msg', '')}" if loc else str(item.get("msg", "")))
            else:
                parts.append(str(item))
        return "; ".join(parts)
    return str(detail)


def _call(client: Any, method: str, path: str, *, expect: int, **kwargs: Any) -> Any:
    import httpx

    try:
        response = client.request(method, path, **kwargs)
    except httpx.TimeoutException as exc:
        raise OperationalError(f"{method} {path}: the XPRisk API did not answer in time") from exc
    except httpx.HTTPError as exc:
        raise OperationalError(f"{method} {path}: cannot reach the XPRisk API ({exc.__class__.__name__})") from exc
    try:
        payload = response.json()
    except ValueError:
        payload = None
    if response.status_code != expect:
        detail = _flatten_detail(payload) if payload is not None else response.text[:300]
        raise OperationalError(f"{method} {path} returned {response.status_code}: {scrub(detail)[:1000]}")
    if not isinstance(payload, dict):
        raise OperationalError(f"{method} {path} returned a non-JSON or non-object response")
    return payload


def submit(client: Any, body: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    """``POST /risk/evaluate``, then ``GET /risk/{id}`` for thresholds and the settings snapshot."""

    result = _call(client, "POST", "/risk/evaluate", expect=201, json=body)
    deployment_id = result.get("deployment_id")
    if not isinstance(deployment_id, int):
        raise OperationalError("POST /risk/evaluate returned no deployment_id")
    risk = _call(client, "GET", f"/risk/{deployment_id}", expect=200, params={"limit": 10})
    return result, risk


def http_client(api_url: str, timeout: float) -> Any:
    import httpx
    from urllib.parse import urlparse

    parsed = urlparse(api_url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise OperationalError("--api-url must be an http(s) URL with a host")
    headers = {"Accept": "application/json", "User-Agent": f"xprisk-cli/{CLI_VERSION}"}
    token = (os.environ.get("XPRISK_API_TOKEN") or "").strip()
    if token:
        # An API started with XPRISK_API_TOKEN requires this header (docs/api.md,
        # "Security"). The value is read from the environment only, never printed.
        headers["Authorization"] = f"Bearer {token}"
    return httpx.Client(base_url=api_url.rstrip("/"), timeout=timeout, headers=headers)


def in_process_client(database_url: str | None) -> Any:
    """The real application, in this process, with a migrated database. No port is opened."""

    import logging
    import warnings

    # Ensure server-side exception tracebacks are visible in CI logs.
    # The server uses logger.exception() which outputs the full traceback at ERROR level.
    # Configure a handler that writes to stderr so it appears in the job log.
    _configure_in_process_logging()

    with warnings.catch_warnings():
        # Starlette warns that its test client will move to another HTTP library; irrelevant here.
        warnings.simplefilter("ignore")
        from fastapi.testclient import TestClient

    from backend.app.config import AppSettings, get_app_settings
    from backend.app.database.migrations import upgrade_database
    from backend.app.main import create_app

    settings = get_app_settings()
    if database_url:
        settings = settings.model_copy(update={"database_url": database_url})
    try:
        upgrade_database(settings.database_url)
    except Exception as exc:  # noqa: BLE001 - any migration failure is operational
        raise OperationalError(f"database initialization failed ({exc.__class__.__name__})") from exc
    assert isinstance(settings, AppSettings)
    from backend.app.security import ApiAuthConfigError

    try:
        application = create_app(settings)
    except ApiAuthConfigError as exc:  # no credential outside development/test, or a bad token file
        raise OperationalError(str(exc)) from exc
    # Use raise_server_exceptions=True so unhandled exceptions propagate with full traceback.
    # The CLI's _call() will catch and report them as operational errors.
    client = TestClient(application, raise_server_exceptions=True)
    if settings.xprisk_api_token is not None:
        # The in-process app enforces the token like a served one; present it.
        client.headers["Authorization"] = f"Bearer {settings.xprisk_api_token.get_secret_value()}"
    return client


def _configure_in_process_logging() -> None:
    """Configure logging for in-process test client so server tracebacks are visible.

    The FastAPI app logs unhandled exceptions via logger.exception() at ERROR level.
    By default, Python's logging only outputs WARNING and above to stderr with no
    formatting. This adds a handler with a concise format that includes the
    traceback, so CI job logs show the root cause of HTTP 500 errors.
    """
    import logging

    root_logger = logging.getLogger()
    # Only add handler if none exists (avoid duplicate handlers in test runs)
    if not root_logger.handlers:
        handler = logging.StreamHandler()
        handler.setLevel(logging.ERROR)
        # Include level, logger name, message, and exception traceback
        formatter = logging.Formatter(
            "%(levelname)s %(name)s: %(message)s",
            datefmt="%H:%M:%S",
        )
        handler.setFormatter(formatter)
        root_logger.addHandler(handler)
        root_logger.setLevel(logging.ERROR)


# -- the assessment report ----------------------------------------------------------------------


def gate_decision(decision: Any, coverage_level: Any) -> tuple[str, list[str]]:
    """XPRisk's decision, plus the one fail-closed rule the gate adds (see module docstring)."""

    if decision not in DECISIONS:
        raise OperationalError(f"unknown decision {decision!r}")
    if coverage_level not in COVERAGE_LEVELS:
        raise OperationalError(f"unknown coverage level {coverage_level!r}")
    if decision == "SAFE" and coverage_level != "FULL":
        return "WARNING", [
            f"coverage is {coverage_level} but the configured policy returned SAFE; the gate requires "
            "approval because an incomplete scan has not shown the deployment to be safe"
        ]
    return decision, []


def build_report(
    *,
    inputs: EvaluationInputs,
    request: dict[str, Any],
    result: dict[str, Any],
    risk: dict[str, Any],
    transport: str,
    api_url: str | None,
) -> dict[str, Any]:
    coverage = result.get("coverage") or {}
    final, reasons = gate_decision(result.get("decision"), coverage.get("level"))
    scanners = {name: item.summary() for name, item in inputs.scanners.items()}
    for name, status in (result.get("statuses") or {}).items():
        scanners.setdefault(name, {})["api_status"] = status
    for name in inputs.not_configured:
        scanners[name] = {"status": NOT_CONFIGURED}
    explanation = result.get("explanation") or {}
    # The explainability layer names the ranked findings ``finding_contributors``
    # (``Explanation.to_dict``). This used to read ``top_contributors``, a key the
    # API never sends, so every report carried an empty list and a BLOCK could not
    # say which findings caused it. ``top_contributors`` stays the report's key.
    contributors = explanation.get("finding_contributors")
    if contributors is None:
        contributors = explanation.get("top_contributors")
    return {
        "schema": REPORT_SCHEMA,
        "status": "ok",
        "generated_at": _now(),
        "cli_version": CLI_VERSION,
        "transport": transport,
        "api_url": scrub(api_url) if api_url else None,
        "exit_code": DECISION_EXIT[final],
        "gate_decision": final,
        "gate_reasons": reasons,
        "decision": result.get("decision"),
        "score_decision": result.get("score_decision"),
        "risk_score": result.get("risk_score"),
        "base_score": result.get("base_score"),
        "finding_count": result.get("finding_count"),
        "deployment_id": result.get("deployment_id"),
        "branch": request.get("branch"),
        "commit_id": request.get("commit_id"),
        "context": result.get("context") or request.get("context"),
        "coverage": coverage,
        "scanners": scanners,
        "data_origins": result.get("data_origins") or {},
        "source": result.get("source"),
        "thresholds": risk.get("thresholds"),
        "distance_to_edges": risk.get("distance_to_edges"),
        "uplift": risk.get("uplift"),
        "settings_snapshot": risk.get("settings_snapshot"),
        "severity_breakdown": result.get("severity_breakdown") or {},
        "category_breakdown": result.get("category_breakdown") or {},
        "errors": result.get("errors") or [],
        "explanation": {
            "headline": explanation.get("headline"),
            "summary": explanation.get("summary"),
            "derivation": explanation.get("derivation"),
            "top_contributors": list(contributors or [])[:10],
            "context_contributors": list(explanation.get("context_contributors") or []),
            "total_raw": explanation.get("total_raw"),
            "category_raw_risk": dict(explanation.get("category_raw_risk") or {}),
            "dominant_category": explanation.get("dominant_category"),
        },
        "recommendation": result.get("recommendation") or {},
        "model_limitations": list(MODEL_LIMITATIONS),
    }


def error_report(message: str, *, partial: dict[str, Any] | None = None) -> dict[str, Any]:
    return {
        "schema": REPORT_SCHEMA,
        "status": "error",
        "generated_at": _now(),
        "cli_version": CLI_VERSION,
        "exit_code": EXIT_ERROR,
        "gate_decision": None,
        "decision": None,
        "error": scrub(message),
        **(partial or {}),
        "model_limitations": list(MODEL_LIMITATIONS),
    }


def human_summary(report: dict[str, Any]) -> str:
    if report.get("status") != "ok":
        return f"XPRisk assessment: OPERATIONAL ERROR (exit {EXIT_ERROR})\n  {report.get('error')}\n"
    coverage = report.get("coverage") or {}
    ctx = report.get("context") or {}
    lines = [
        f"XPRisk assessment #{report.get('deployment_id')}: {report.get('gate_decision')} (exit {report.get('exit_code')})",
        f"  risk score      {report.get('risk_score')} / 100  (score band {report.get('score_decision')}, "
        f"XPRisk decision {report.get('decision')})",
        f"  context         {ctx.get('environment')} / {ctx.get('exposure')} / {ctx.get('change_status')}",
        f"  coverage        {coverage.get('level')}  completed: {', '.join(coverage.get('completed') or []) or '-'}"
        f"  incomplete: {', '.join(incomplete_names(coverage)) or '-'}",
        f"  findings        {report.get('finding_count')}",
        "  scanners:",
    ]
    for name, info in sorted((report.get("scanners") or {}).items()):
        origin = (report.get("data_origins") or {}).get(name, "-")
        extra = f"  ({_clean(info.get('error'), 200)})" if info.get("error") else ""
        lines.append(f"    {name:<10} {info.get('api_status') or info.get('status'):<14} {origin}{extra}")
    headline = (report.get("explanation") or {}).get("headline")
    if headline:
        lines.append(f"  why             {headline}")
    for c in _contributors(report, 3):
        lines.append(f"    top #{_clean(c.get('rank'), 4):<10} {_clean(c.get('label'), 60)} ({_clean(c.get('severity'), 10)}, "
                     f"{_clean(c.get('tool'), 12)}, raw {_fmt(c.get('raw_risk'))})")
    action = (report.get("recommendation") or {}).get("action")
    if action:
        lines.append(f"  action          {action}")
    for reason in report.get("gate_reasons") or []:
        lines.append(f"  gate            {reason}")
    lines.append("  model limitations (not hidden):")
    lines.extend(f"    - {item}" for item in report.get("model_limitations") or [])
    return "\n".join(scrub(line) for line in lines) + "\n"


def _md_contributors(report: dict[str, Any]) -> str:
    items = _contributors(report, 5)
    if not items:
        return ""
    return "**Most influential findings:** " + "; ".join(
        f"{_md_cell(c.get('label'), 60)} ({_md_cell(c.get('severity'), 10)}, {_md_cell(c.get('tool'), 12)})"
        for c in items) + "\n\n"


def markdown_summary(report: dict[str, Any]) -> str:
    if report.get("status") != "ok":
        return f"## XPRisk assessment: operational error\n\n`{report.get('error')}`\n\nThe gate fails closed.\n"
    icon = {"SAFE": "SAFE", "WARNING": "WARNING - manual approval required", "BLOCK": "BLOCK - deployment stopped"}
    coverage = report.get("coverage") or {}
    rows = "\n".join(
        f"| {name} | {info.get('api_status') or info.get('status')} | {(report.get('data_origins') or {}).get(name, '-')} "
        f"| {info.get('parsed_findings') if info.get('parsed_findings') is not None else '-'} |"
        for name, info in sorted((report.get("scanners") or {}).items())
    )
    limits = "\n".join(f"- {item}" for item in report.get("model_limitations") or [])
    return scrub(
        f"## XPRisk assessment #{report.get('deployment_id')}: {icon.get(report.get('gate_decision'), report.get('gate_decision'))}\n\n"
        f"| Risk score | Score band | XPRisk decision | Gate decision | Coverage |\n|---|---|---|---|---|\n"
        f"| {report.get('risk_score')} | {report.get('score_decision')} | {report.get('decision')} | "
        f"{report.get('gate_decision')} | {coverage.get('level')} |\n\n"
        f"| Scanner | Status | Origin | Findings |\n|---|---|---|---|\n{rows}\n\n"
        f"**Why:** {(report.get('explanation') or {}).get('headline') or '-'}\n\n"
        f"{_md_contributors(report)}"
        f"**Action:** {(report.get('recommendation') or {}).get('action') or '-'}\n\n"
        f"<details><summary>Model limitations</summary>\n\n{limits}\n\n</details>\n"
    )


# -- decision diagnostics (gate and verdict) ----------------------------------------------------
#
# A BLOCK used to print one line: decision, score, coverage. Nothing said which
# scanners or findings put the score there, so a red check could not be told
# apart from a pipeline fault without downloading the artifact. These helpers
# only *describe* the report; they never influence the decision or exit code.

SEVERITY_ORDER = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]+")


def _clean(value: Any, limit: int = 120) -> str:
    """One printable line from untrusted text (finding labels, file paths, errors).

    Scanner output is partly controlled by whoever wrote the scanned code: a file
    name containing a newline would otherwise start a new log line, and a line
    beginning with ``::`` is a GitHub Actions workflow command.
    """

    text = _CONTROL_CHARS.sub(" ", "" if value is None else str(value)).strip()
    return text if len(text) <= limit else text[: limit - 3] + "..."


def _number(value: Any) -> float | None:
    return float(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else None


def _fmt(value: Any, digits: int = 2) -> str:
    number = _number(value)
    return "-" if number is None else f"{round(number, digits):g}"


def _annotation(level: str, title: str, message: str) -> str:
    """A GitHub Actions annotation line, with the runner's escaping applied."""

    def escape(text: str, *, prop: bool = False) -> str:
        text = text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
        return text.replace(":", "%3A").replace(",", "%2C") if prop else text

    return f"::{level} title={escape(title, prop=True)}::{escape(message)}"


def _in_github_actions() -> bool:
    return os.environ.get("GITHUB_ACTIONS") == "true"


def _severity_text(breakdown: Any) -> str:
    if not isinstance(breakdown, dict) or not breakdown:
        return "-"
    known = [s for s in SEVERITY_ORDER if breakdown.get(s)]
    other = sorted(k for k in breakdown if k not in SEVERITY_ORDER and breakdown.get(k))
    return ", ".join(f"{_clean(s, 20)} {breakdown[s]}" for s in (*known, *other))


def _category_shares(report: dict[str, Any]) -> list[tuple[str, float, float]]:
    """``[(category, raw_risk, share), ...]``, largest first."""

    raw = (report.get("explanation") or {}).get("category_raw_risk") or {}
    values = {str(k): _number(v) for k, v in raw.items() if _number(v) is not None} if isinstance(raw, dict) else {}
    total = sum(values.values())
    return sorted(((k, v, v / total if total else 0.0) for k, v in values.items()), key=lambda t: -t[1])


def _contributors(report: dict[str, Any], limit: int = 5) -> list[dict[str, Any]]:
    items = (report.get("explanation") or {}).get("top_contributors") or []
    return [c for c in items if isinstance(c, dict)][:limit]


def decision_reasons(report: dict[str, Any]) -> list[str]:
    """Why the assessment reached its decision, as indented log lines."""

    coverage = report.get("coverage") or {}
    thresholds = report.get("thresholds") or {}
    ctx = report.get("context") or {}
    lines = [
        f"  XPRisk decision   {_clean(report.get('decision'), 20)} (score band {_clean(report.get('score_decision'), 20)}, "
        f"gate decision {_clean(report.get('gate_decision'), 20)})",
        f"  risk score        {_fmt(report.get('risk_score'))} / 100  (SAFE below {_fmt(thresholds.get('safe'))}, "
        f"BLOCK at {_fmt(thresholds.get('warning'))} or above)",
        f"  context           {_clean(ctx.get('environment'), 30)} / {_clean(ctx.get('exposure'), 30)} / "
        f"{_clean(ctx.get('change_status'), 30)}",
        f"  coverage          {_clean(coverage.get('level'), 20)}  completed: "
        f"{', '.join(_clean(s, 30) for s in coverage.get('completed') or []) or '-'}  "
        f"incomplete: {', '.join(_clean(s, 60) for s in incomplete_names(coverage)) or '-'}",
    ]
    derivation = (report.get("explanation") or {}).get("derivation") or []
    if derivation:
        lines.append("  score derivation:")
        for step_ in derivation:
            if isinstance(step_, dict):
                lines.append(f"    {_clean(step_.get('step'), 20):<17} {_clean(step_.get('expression'), 110)}"
                             f"  = {_fmt(step_.get('value'), 4)}")
    origins = report.get("data_origins") or {}
    lines.append("  scanners:")
    for name, info in sorted((report.get("scanners") or {}).items()):
        info = info if isinstance(info, dict) else {}
        status = info.get("api_status") or info.get("status")
        found = info.get("parsed_findings")
        extra = f"  ({_clean(info.get('error'), 100)})" if info.get("error") else ""
        lines.append(f"    {_clean(name, 12):<10} {_clean(status, 16):<14} {_clean(origins.get(name, '-'), 10):<8} "
                     f"{'-' if found is None else _clean(found, 10)} findings{extra}")
    lines.append(f"  findings          {_clean(report.get('finding_count'), 10)}  "
                 f"({_severity_text(report.get('severity_breakdown'))})")
    shares = _category_shares(report)
    if shares:
        lines.append("  raw risk by category  " + ", ".join(
            f"{_clean(k, 20)} {_fmt(v, 1)} ({p:.1%})" for k, v, p in shares))
    contributors = _contributors(report)
    if contributors:
        lines.append("  most influential findings:")
        for c in contributors:
            share = _number(c.get("share_of_total"))
            lines.append(
                f"    {_clean(c.get('rank'), 4):>2}. {_clean(c.get('label'), 60)}  {_clean(c.get('severity'), 10)} "
                f"{_clean(c.get('category'), 12)} {_clean(c.get('tool'), 12)}  raw {_fmt(c.get('raw_risk'))}"
                f"{'' if share is None else f' ({share:.1%} of total)'}  at {_clean(c.get('location'), 80) or '-'}")
    recommendation = report.get("recommendation") or {}
    if recommendation.get("action"):
        lines.append(f"  action            {_clean(recommendation.get('action'), 200)}")
    for reason in report.get("gate_reasons") or []:
        lines.append(f"  gate rule         {_clean(reason, 200)}")
    if _number(report.get("risk_score")) is not None and _number(report.get("risk_score")) >= 100:
        lines.append("  note              the score is saturated at 100 (documented model limitation): "
                     "the findings exceed what the scale can rank, so fixing a few will not move it")
    return [scrub(line) for line in lines]


def decision_headline(report: dict[str, Any], decision: str) -> str:
    """One line for an annotation: decision, score, coverage and the main driver."""

    coverage = report.get("coverage") or {}
    parts = [f"XPRisk {decision}: assessment #{_clean(report.get('deployment_id'), 12)}, "
             f"risk score {_fmt(report.get('risk_score'))}/100, coverage {_clean(coverage.get('level'), 10)}, "
             f"{_clean(report.get('finding_count'), 10)} findings ({_severity_text(report.get('severity_breakdown'))})"]
    shares = _category_shares(report)
    if shares:
        parts.append(f"dominant category {_clean(shares[0][0], 20)} ({shares[0][2]:.0%} of raw risk)")
    contributors = _contributors(report, 1)
    if contributors:
        top = contributors[0]
        parts.append(f"top finding {_clean(top.get('label'), 60)} ({_clean(top.get('severity'), 10)}, "
                     f"{_clean(top.get('tool'), 12)})")
    return scrub("; ".join(parts))


def _md_cell(value: Any, limit: int = 80) -> str:
    return _clean(value, limit).replace("|", "\\|").replace("`", "'") or "-"


def gate_markdown(report: dict[str, Any], decision: str, code: int) -> str:
    """The gate's step summary: the decision and the reasons behind it."""

    rows = "\n".join(
        f"| {_md_cell(c.get('rank'), 4)} | {_md_cell(c.get('label'), 60)} | {_md_cell(c.get('severity'), 10)} "
        f"| {_md_cell(c.get('category'), 12)} | {_md_cell(c.get('tool'), 12)} | {_fmt(c.get('raw_risk'))} "
        f"| {_md_cell(c.get('location'), 60)} |"
        for c in _contributors(report, 10)
    )
    table = (f"| # | Finding | Severity | Category | Tool | Raw risk | Location |\n"
             f"|---|---|---|---|---|---|---|\n{rows}\n\n") if rows else ""
    reasons = "\n".join(line[2:] for line in decision_reasons(report)).replace("```", "'''")
    return scrub(
        f"## XPRisk deployment gate: {decision} (exit {code})\n\n"
        f"{_md_cell(decision_headline(report, decision), 400)}\n\n"
        f"{table}<details><summary>Full reasoning</summary>\n\n```text\n{reasons}\n```\n\n</details>\n"
    )


# -- commands -----------------------------------------------------------------------------------


def cmd_evaluate(args: argparse.Namespace) -> int:
    output = Path(args.output)
    report: dict[str, Any]
    try:
        expect = _csv(args.expect)
        may_skip = _csv(args.may_skip)
        if args.scan_dir and (args.report or args.failed):
            raise OperationalError("use either --scan-dir or --report/--failed, not both")
        if args.scan_dir:
            inputs = inputs_from_scan_dir(args.scan_dir, expect=expect, may_skip=may_skip, commit=args.commit)
        else:
            inputs = inputs_from_arguments(args.report or [], args.failed or [])
        check_expected(inputs, expect)
        body = build_request(
            inputs, data_origin=args.data_origin, environment=args.environment, exposure=args.exposure,
            change_status=args.change_status, branch=args.branch, commit_id=args.commit, project=args.project,
        )
        if args.api_url:
            client, transport = http_client(args.api_url, args.timeout), "http"
        else:
            client, transport = in_process_client(args.database_url), "in-process"
        try:
            result, risk = submit(client, body)
        finally:
            client.close()
        report = build_report(inputs=inputs, request=body, result=result, risk=risk, transport=transport, api_url=args.api_url)
        if report["data_origins"] and any(o != args.data_origin for o in report["data_origins"].values()):
            raise OperationalError(f"the API recorded origins {report['data_origins']}, not {args.data_origin}")
    except OperationalError as exc:
        report = error_report(str(exc))

    try:
        _write_json(output, report)
        if args.summary_markdown:
            with open(args.summary_markdown, "a", encoding="utf-8") as handle:
                handle.write(markdown_summary(report))
        write_github_output(args.github_output, {
            "status": report["status"],
            "exit_code": report["exit_code"],
            "decision": report.get("decision") or "",
            "gate_decision": report.get("gate_decision") or "",
            "risk_score": report.get("risk_score") if report.get("risk_score") is not None else "",
            "coverage": (report.get("coverage") or {}).get("level", ""),
            "deployment_id": report.get("deployment_id") or "",
            "report": str(output),
        })
    except (OSError, OperationalError) as exc:
        _err(f"could not write the assessment report: {exc}")
        return EXIT_ERROR

    sys.stdout.write(human_summary(report))
    if report["status"] != "ok":
        _err(report["error"])
    sys.stdout.write(f"report: {output}\n")
    return int(report["exit_code"])


def classify_scan(
    *, exit_code: int, ok_codes: Sequence[int], report_path: Path | None, scanner: str, not_configured: bool = False
) -> tuple[str, str | None, Any, int | None]:
    """``(status, error, report, finding_count)`` for one scanner run."""

    if not_configured:
        return NOT_CONFIGURED, None, None, None
    if exit_code in TIMEOUT_EXIT_CODES:
        return "TIMEOUT", f"{scanner} exceeded its time limit (exit {exit_code})", None, None
    if exit_code in UNAVAILABLE_EXIT_CODES:
        return "UNAVAILABLE", f"{scanner} could not be executed (exit {exit_code})", None, None
    if exit_code not in ok_codes:
        return "FAILED", f"{scanner} exited {exit_code}", None, None
    if report_path is None or not report_path.is_file():
        return "MALFORMED", f"{scanner} exited {exit_code} but wrote no report", None, None
    try:
        data, count = load_report(report_path, scanner)
    except OperationalError as exc:
        return "MALFORMED", str(exc), None, None
    return ("SUCCESS" if count else "NO_FINDINGS"), None, data, count


def cmd_record_scan(args: argparse.Namespace) -> int:
    try:
        scanner = args.scanner
        ok_codes = [int(c) for c in args.ok_codes.split(",") if c.strip()]
        report_path = Path(args.report) if args.report else None
        status, error, _data, count = classify_scan(
            exit_code=args.exit_code, ok_codes=ok_codes, report_path=report_path, scanner=scanner,
            not_configured=args.not_configured,
        )
        if error and args.stderr and Path(args.stderr).is_file():
            tail = Path(args.stderr).read_text(encoding="utf-8", errors="replace").strip()[-600:]
            if tail:
                error = f"{error}: {tail}"
        out_dir = Path(args.out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        manifest: dict[str, Any] = {
            "schema": MANIFEST_SCHEMA,
            "scanner": scanner,
            "status": status,
            "data_origin": "REAL",
            "exit_code": args.exit_code,
            "target": (args.target or "")[:512],
            "tool_version": args.tool_version,
            "commit": args.commit or os.environ.get("GITHUB_SHA"),
            "run_id": os.environ.get("GITHUB_RUN_ID"),
            "request_id": os.environ.get("XPRISK_REQUEST_ID"),
            "recorded_at": _now(),
            "error": scrub(error)[:2000] if error else None,
        }
        if status in COMPLETED_STATUSES and report_path is not None:
            destination = out_dir / "report.json"
            if report_path.resolve() != destination.resolve():
                shutil.copyfile(report_path, destination)
            manifest.update(report="report.json", report_sha256=_sha256_file(destination), parsed_findings=count)
        _write_json(out_dir / "status.json", manifest)
    except (OSError, ValueError, OperationalError) as exc:
        _err(f"could not record the scan: {exc}")
        return EXIT_ERROR
    print(f"{scanner}: {status}" + (f" ({count} findings)" if count is not None else "") + (f" - {scrub(error)}" if error else ""))
    return EXIT_SAFE


def load_assessment(path: str | Path) -> dict[str, Any]:
    path = Path(path)
    if not path.is_file():
        raise OperationalError(f"assessment report not found: {path}")
    try:
        report = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        raise OperationalError(f"assessment report {path} is not valid JSON ({exc.__class__.__name__})") from exc
    if not isinstance(report, dict) or report.get("schema") != REPORT_SCHEMA:
        raise OperationalError(f"{path} is not an XPRisk assessment report ({REPORT_SCHEMA})")
    return report


def check_assessment(
    report: dict[str, Any], *, expect_commit: str | None = None, allow_fixture: bool = False
) -> tuple[str, list[str]]:
    """Validate an assessment report for the gate. Returns ``(gate_decision, notes)``."""

    if report.get("status") != "ok":
        raise OperationalError(f"the assessment did not complete: {report.get('error') or 'status ' + str(report.get('status'))}")
    coverage = report.get("coverage")
    if not isinstance(coverage, dict) or coverage.get("level") not in COVERAGE_LEVELS:
        raise OperationalError("the report has no scanner coverage; refusing to gate on it")
    expected, _ = gate_decision(report.get("decision"), coverage.get("level"))
    if report.get("gate_decision") != expected:
        raise OperationalError(
            f"inconsistent report: gate_decision {report.get('gate_decision')!r} does not follow from decision "
            f"{report.get('decision')!r} with coverage {coverage.get('level')}"
        )
    if report.get("exit_code") != DECISION_EXIT[expected]:
        raise OperationalError("inconsistent report: exit_code does not match the decision")
    if expect_commit and report.get("commit_id") != expect_commit:
        raise OperationalError(f"the report is for commit {report.get('commit_id')!r}, not {expect_commit}")
    origins = report.get("data_origins")
    if not isinstance(origins, dict):
        raise OperationalError("the report does not record data origins")
    fixture = sorted(s for s, o in origins.items() if o != "REAL")
    environment = (report.get("context") or {}).get("environment")
    if fixture:
        if not allow_fixture:
            raise OperationalError(
                f"FIXTURE data ({', '.join(fixture)}) cannot pass a deployment gate; only REAL scanner output is accepted"
            )
        if environment == "production":
            raise OperationalError("FIXTURE data is never accepted for a production deployment gate")
    if not origins and coverage.get("level") != "NONE":
        raise OperationalError("the report has coverage but no evaluated scanner output")
    notes = []
    if coverage.get("level") != "FULL":
        notes.append(f"coverage {coverage.get('level')}: incomplete {', '.join(incomplete_names(coverage))}")
    return expected, notes


def cmd_gate(args: argparse.Namespace) -> int:
    try:
        report = load_assessment(args.report)
        decision, notes = check_assessment(report, expect_commit=args.expect_commit, allow_fixture=args.allow_fixture)
    except OperationalError as exc:
        _err(f"gate: {exc}")
        print(f"XPRisk gate: OPERATIONAL ERROR - fails closed (exit {EXIT_ERROR})")
        print(f"  reason: {_clean(scrub(str(exc)), 300)}")
        if _in_github_actions():
            print(_annotation("error", "XPRisk gate: operational error",
                              f"fails closed (exit {EXIT_ERROR}): {_clean(scrub(str(exc)), 300)}"))
        try:
            write_github_output(args.github_output, {"decision": "ERROR", "exit_code": EXIT_ERROR})
            _append_summary(args.summary_markdown,
                            f"## XPRisk deployment gate: OPERATIONAL ERROR (exit {EXIT_ERROR})\n\n"
                            f"{_md_cell(scrub(str(exc)), 300)}\n\nThe gate fails closed.\n")
        except (OSError, OperationalError):
            pass
        return EXIT_ERROR

    code = DECISION_EXIT[decision]
    message = {
        "SAFE": "SAFE - the pipeline may continue",
        "WARNING": "WARNING - a required reviewer must approve before the pipeline continues",
        "BLOCK": "BLOCK - the deployment is stopped",
    }[decision]
    print(f"XPRisk gate: {message} (assessment #{report.get('deployment_id')}, score {report.get('risk_score')}, "
          f"coverage {(report.get('coverage') or {}).get('level')})")
    for note in notes:
        print(f"  {note}")
    if decision == "WARNING" and args.warning_ok:
        # Approval is enforced by the protected Environment on the next job,
        # not by this exit code; the decision travels as an output.
        code = EXIT_SAFE
    # Diagnostics describe the decision; they must never change it. A report
    # that passed validation but has an odd optional field still gates normally.
    try:
        for line in decision_reasons(report):
            print(line)
        if _in_github_actions():
            level = {"SAFE": "notice", "WARNING": "warning", "BLOCK": "error"}[decision]
            print(_annotation(level, f"XPRisk gate: {decision}", decision_headline(report, decision)))
        _append_summary(args.summary_markdown, gate_markdown(report, decision, code))
    except Exception as exc:  # noqa: BLE001 - diagnostics are best effort by design
        _err(f"gate: diagnostics unavailable ({exc.__class__.__name__}); the decision above stands")
    try:
        write_github_output(args.github_output, {
            "decision": decision,
            "exit_code": DECISION_EXIT[decision],
            "risk_score": _fmt(report.get("risk_score")) if _number(report.get("risk_score")) is not None else "",
            "deployment_id": report["deployment_id"] if isinstance(report.get("deployment_id"), int) else "",
            "coverage": (report.get("coverage") or {}).get("level", ""),
        })
    except (OSError, OperationalError) as exc:
        _err(f"gate: could not write outputs: {exc}")
        return EXIT_ERROR
    return code


def _append_summary(path: str | None, text: str) -> None:
    if path:
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(text)


def decide_verdict(gate_result: str, decision: str, approval_result: str) -> tuple[int, str]:
    """Whether the deployment may proceed, from the results of the gate and approval jobs."""

    if gate_result != "success":
        if decision == "BLOCK":
            return EXIT_BLOCK, "BLOCK: the gate stopped the deployment"
        if gate_result == "skipped":
            return EXIT_ERROR, ("the gate did not run (the tests or the XPRisk evaluation did not succeed); "
                                "failing closed")
        return EXIT_ERROR, f"the gate job did not succeed (result {gate_result or 'unknown'}); failing closed"
    if decision == "SAFE":
        return EXIT_SAFE, "SAFE: no approval needed"
    if decision == "WARNING":
        if approval_result == "success":
            return EXIT_SAFE, "WARNING approved by a required reviewer of the protected environment"
        return EXIT_NOT_APPROVED, f"WARNING not approved (approval job result: {approval_result or 'unknown'})"
    if decision == "BLOCK":
        return EXIT_BLOCK, "BLOCK: the deployment must not proceed"
    return EXIT_ERROR, f"unknown decision {decision!r}; failing closed"


def cmd_verdict(args: argparse.Namespace) -> int:
    code, message = decide_verdict(args.gate_result, args.decision, args.approval_result)
    print(f"XPRisk verdict: {message} (exit {code})")
    # Inputs arrive from job outputs; print them as plain single-line values only.
    decision = _clean(args.decision, 20) or "none (the gate recorded no decision)"
    detail = []
    if _clean(args.assessment_id, 20):
        detail.append(f"assessment #{_clean(args.assessment_id, 20)}")
    if _clean(args.risk_score, 20):
        detail.append(f"risk score {_clean(args.risk_score, 20)}/100")
    if _clean(args.coverage, 20):
        detail.append(f"coverage {_clean(args.coverage, 20)}")
    approval = _clean(args.approval_result, 20) or "unknown"
    if args.decision != "WARNING" and approval == "skipped":
        approval += " (no approval needed)"
    allowed = code == EXIT_SAFE
    lines = [
        f"  policy result     {decision}" + (f"  ({', '.join(detail)})" if detail else ""),
        f"  gate job          {_clean(args.gate_result, 20) or 'unknown'}",
        f"  approval job      {approval}",
        f"  deployment        {'allowed' if allowed else 'NOT allowed'}",
    ]
    for line in lines:
        print(line)
    if _in_github_actions():
        print(_annotation("notice" if allowed else "error", f"XPRisk verdict: exit {code}",
                          f"{message}; policy result {decision}" + (f" ({', '.join(detail)})" if detail else "")))
    try:
        _append_summary(args.summary_markdown,
                        f"## XPRisk verdict: {'deployment allowed' if allowed else 'deployment NOT allowed'} "
                        f"(exit {code})\n\n{_md_cell(message, 300)}\n\n```text\n"
                        + "\n".join(line[2:] for line in lines) + "\n```\n")
    except OSError as exc:
        _err(f"verdict: could not write the summary ({exc}); the verdict above stands")
    return code


def cmd_sonarqube_issues(args: argparse.Namespace) -> int:
    """Wait for the SonarQube analysis to be processed, then save its open issues.

    Exit 0 when the report is written, 124 when the server did not finish in
    time (``record-scan`` records TIMEOUT), 3 otherwise. The token comes from
    ``SONAR_TOKEN`` and is never printed.
    """

    import httpx
    from scanners.sonarqube_scanner import filter_issues_for_scope

    token = os.environ.get("SONAR_TOKEN") or ""
    host = (args.host_url or os.environ.get("SONAR_HOST_URL") or "").rstrip("/")
    if not token or not host or not args.project_key:
        _err("sonarqube-issues needs SONAR_TOKEN, SONAR_HOST_URL and --project-key")
        return EXIT_ERROR
    deadline = time.monotonic() + args.timeout
    try:
        with httpx.Client(base_url=host, auth=(token, ""), timeout=30.0,
                          headers={"User-Agent": f"xprisk-cli/{CLI_VERSION}"},
                          transport=getattr(args, "transport", None)) as client:
            task_id = None
            if args.report_task and Path(args.report_task).is_file():
                for line in Path(args.report_task).read_text(encoding="utf-8").splitlines():
                    if line.startswith("ceTaskId="):
                        task_id = line.split("=", 1)[1].strip()
            if task_id:
                while True:
                    task = client.get("/api/ce/task", params={"id": task_id})
                    task.raise_for_status()
                    status = (task.json().get("task") or {}).get("status")
                    if status == "SUCCESS":
                        break
                    if status in ("FAILED", "CANCELED"):
                        _err(f"SonarQube analysis task ended {status}")
                        return EXIT_ERROR
                    if time.monotonic() > deadline:
                        _err("SonarQube did not finish processing the analysis in time")
                        return 124
                    time.sleep(args.poll_interval)
            issues: list[Any] = []
            page = 1
            while True:
                response = client.get("/api/issues/search", params={
                    "componentKeys": args.project_key, "resolved": "false", "ps": 500, "p": page,
                })
                response.raise_for_status()
                payload = response.json()
                batch = payload.get("issues") or []
                issues.extend(batch)
                total = (payload.get("paging") or {}).get("total", payload.get("total", len(issues)))
                if not batch or len(issues) >= total or len(issues) >= 10_000:
                    break
                page += 1
    except httpx.HTTPStatusError as exc:
        _err(f"SonarQube API returned {exc.response.status_code} for {exc.request.url.path}")
        return EXIT_ERROR
    except (httpx.HTTPError, ValueError) as exc:
        _err(f"SonarQube API request failed ({exc.__class__.__name__})")
        return EXIT_ERROR
    payload = {"total": len(issues), "issues": issues}
    scopes = [part.strip() for part in getattr(args, "scope", "").split(",") if part.strip()]
    if not scopes:
        _err("sonarqube-issues requires --scope; refusing to assess project-wide issues")
        return EXIT_ERROR
    try:
        payload = filter_issues_for_scope(payload, scopes)
    except ValueError as exc:
        _err(f"sonarqube issue scope validation failed: {exc}")
        return EXIT_ERROR
    _write_json(Path(args.output), payload)
    print(f"sonarqube: {len(payload['issues'])} in-scope open issues for {args.project_key}")
    return EXIT_SAFE


def check_environment_protection(payload: dict[str, Any]) -> tuple[bool, list[str]]:
    """Whether a GitHub environment (REST ``GET .../environments/{name}``) requires a reviewer."""

    notes: list[str] = []
    reviewers = 0
    for rule in payload.get("protection_rules") or []:
        if rule.get("type") == "required_reviewers":
            reviewers += len(rule.get("reviewers") or [])
            if rule.get("prevent_self_review"):
                notes.append("self-review is prevented")
            else:
                notes.append("self-review is allowed: the person who triggered the run can approve it")
    if payload.get("can_admins_bypass", True):
        notes.append("administrators can bypass the protection rules (disable 'Allow administrators to bypass')")
    return reviewers > 0, notes


def cmd_verify_environment(args: argparse.Namespace) -> int:
    import httpx

    repo = args.repository or os.environ.get("GITHUB_REPOSITORY")
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    api = (args.api_url or os.environ.get("GITHUB_API_URL") or "https://api.github.com").rstrip("/")
    if not repo:
        _err("verify-environment needs --repository or GITHUB_REPOSITORY")
        return EXIT_ERROR
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28",
               "User-Agent": f"xprisk-cli/{CLI_VERSION}"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    try:
        with httpx.Client(base_url=api, headers=headers, timeout=20.0, transport=getattr(args, "transport", None)) as client:
            response = client.get(f"/repos/{repo}/environments/{args.environment}")
    except httpx.HTTPError as exc:
        _err(f"cannot reach the GitHub API ({exc.__class__.__name__}); cannot verify the approval rule")
        return EXIT_ERROR
    if response.status_code != 200:
        _err(f"GitHub API returned {response.status_code} for environment {args.environment!r}; cannot verify that "
             "it requires a reviewer, so the WARNING is not treated as approved")
        return EXIT_ERROR
    protected, notes = check_environment_protection(response.json())
    for note in notes:
        print(f"  note: {note}")
    if not protected:
        _err(f"environment {args.environment!r} has no required reviewers. This job ran without anyone approving "
             "it; configure required reviewers (docs/ci-cd.md) and re-run")
        return EXIT_ERROR
    print(f"environment {args.environment!r} requires a reviewer; this job ran only after approval")
    return EXIT_SAFE


# -- argument parsing ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m backend.app.cli",
        description="XPRisk CLI: evaluate scanner reports and enforce the deployment gate.",
        epilog="Exit codes: 0 SAFE, 10 WARNING, 20 BLOCK, 3 operational error, 2 usage error "
               "(verdict: 11 WARNING not approved).",
    )
    parser.add_argument("--version", action="version", version=f"xprisk-cli {CLI_VERSION}")
    sub = parser.add_subparsers(dest="command", required=True)

    ev = sub.add_parser("evaluate", help="submit scanner reports to POST /risk/evaluate")
    src = ev.add_argument_group("reports (use --scan-dir, or --report/--failed)")
    src.add_argument("--report", action="append", metavar="SCANNER=PATH", help="a scanner's native JSON report")
    src.add_argument("--failed", action="append", metavar="SCANNER=STATUS[:MSG]",
                     help=f"a scanner that ran but did not complete ({', '.join(FAILURE_STATUSES)})")
    src.add_argument("--scan-dir", help="directory of record-scan outputs (CI artifacts)")
    src.add_argument("--expect", default="", help="comma-separated scanners that must have a result")
    src.add_argument("--may-skip", default="", help="expected scanners allowed to be NOT_CONFIGURED")
    ev.add_argument("--data-origin", required=True, choices=DATA_ORIGINS,
                    help="REAL scanner output or FIXTURE sample data; there is no default")
    ev.add_argument("--environment", required=True, choices=ENVIRONMENTS)
    ev.add_argument("--exposure", required=True, choices=EXPOSURES)
    ev.add_argument("--change-status", default="new", choices=CHANGE_STATUSES)
    ev.add_argument("--branch", default="")
    ev.add_argument("--commit", default=None)
    ev.add_argument("--project", default=os.environ.get("GITHUB_REPOSITORY") or None,
                    help="repository/project for historical analytics; default: GITHUB_REPOSITORY")
    ev.add_argument("--api-url", default=None, help="send to a running API; default: run the endpoint in-process")
    ev.add_argument("--database-url", default=None, help="in-process only; default: DATABASE_URL")
    ev.add_argument("--timeout", type=float, default=120.0, help="HTTP timeout in seconds")
    ev.add_argument("--output", default="xprisk-assessment.json", help="JSON assessment report path")
    ev.add_argument("--summary-markdown", default=None, help="append a Markdown summary (e.g. $GITHUB_STEP_SUMMARY)")
    ev.add_argument("--github-output", default=None, help="append outputs (e.g. $GITHUB_OUTPUT)")
    ev.set_defaults(func=cmd_evaluate)

    rs = sub.add_parser("record-scan", help="record one CI scanner run as status.json (+ report.json)")
    rs.add_argument("--scanner", required=True, choices=SCANNERS)
    rs.add_argument("--exit-code", type=int, default=0)
    rs.add_argument("--ok-codes", default="0", help="exit codes meaning the scan completed (gitleaks: 0,1)")
    rs.add_argument("--report", default=None)
    rs.add_argument("--stderr", default=None, help="file holding the scanner's stderr, for the error message")
    rs.add_argument("--target", default="")
    rs.add_argument("--tool-version", default=None)
    rs.add_argument("--commit", default=None)
    rs.add_argument("--not-configured", action="store_true", help="the scanner is not configured for this repository")
    rs.add_argument("--out-dir", required=True)
    rs.set_defaults(func=cmd_record_scan)

    gt = sub.add_parser("gate", help="validate an assessment report and enforce its decision")
    gt.add_argument("--report", required=True)
    gt.add_argument("--expect-commit", default=None, help="refuse a report made for a different commit")
    gt.add_argument("--warning-ok", action="store_true",
                    help="exit 0 on WARNING (approval is enforced by a protected Environment job)")
    gt.add_argument("--allow-fixture", action="store_true", help="accept FIXTURE data outside production (demos)")
    gt.add_argument("--github-output", default=None)
    gt.add_argument("--summary-markdown", default=None,
                    help="append the decision and its reasons (e.g. $GITHUB_STEP_SUMMARY)")
    gt.set_defaults(func=cmd_gate)

    vd = sub.add_parser("verdict", help="combine the gate and approval job results")
    vd.add_argument("--gate-result", required=True)
    vd.add_argument("--decision", default="")
    vd.add_argument("--approval-result", default="")
    vd.add_argument("--risk-score", default="", help="reported only; never affects the verdict")
    vd.add_argument("--assessment-id", default="", help="reported only; never affects the verdict")
    vd.add_argument("--coverage", default="", help="reported only; never affects the verdict")
    vd.add_argument("--summary-markdown", default=None, help="append the verdict (e.g. $GITHUB_STEP_SUMMARY)")
    vd.set_defaults(func=cmd_verdict)

    sq = sub.add_parser("sonarqube-issues", help="save a SonarQube project's open issues (token from SONAR_TOKEN)")
    sq.add_argument("--project-key", required=True)
    sq.add_argument("--scope", required=True,
                    help="comma-separated repository-relative source scope(s) for the selected scenario")
    sq.add_argument("--host-url", default=None, help="default: SONAR_HOST_URL")
    sq.add_argument("--report-task", default=".scannerwork/report-task.txt")
    sq.add_argument("--timeout", type=float, default=300.0)
    sq.add_argument("--poll-interval", type=float, default=5.0)
    sq.add_argument("--output", required=True)
    sq.set_defaults(func=cmd_sonarqube_issues)

    ve = sub.add_parser("verify-environment", help="check that a GitHub Environment requires a reviewer")
    ve.add_argument("--environment", required=True)
    ve.add_argument("--repository", default=None, help="owner/name; default: GITHUB_REPOSITORY")
    ve.add_argument("--api-url", default=None, help="default: GITHUB_API_URL or https://api.github.com")
    ve.set_defaults(func=cmd_verify_environment)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return int(args.func(args))
    except OperationalError as exc:
        _err(str(exc))
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
