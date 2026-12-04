"""Assessment-submission helpers for the dashboard (Sprint 5).

Builds ``POST /risk/evaluate`` bodies and labels provenance. Nothing here
scores, normalizes or explains: the dashboard sends scanner reports to the API
and renders what comes back.

REAL vs FIXTURE
---------------
The API requires every report to declare ``data_origin``. The dashboard keeps
that declaration honest in three ways:

1. A *preset* replays files from ``fixtures/`` and is always sent as
   ``FIXTURE``. The UI offers no way to change that.
2. An *uploaded* report has no default origin: the user must choose REAL or
   FIXTURE before the form submits.
3. An upload whose JSON is identical to a file in ``fixtures/`` is refused as
   REAL (:func:`matching_fixture`), so the repository's sample data cannot be
   resubmitted as a live scan.

What is shown after an assessment comes from the API's ``data_origins``, not
from what the form intended (:func:`provenance`).
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURES_DIR = REPO_ROOT / "fixtures"

SCANNERS = ("gitleaks", "trivy", "checkov", "sonarqube")
FAILURE_STATUSES = ("FAILED", "TIMEOUT", "UNAVAILABLE", "MALFORMED")
DATA_ORIGINS = ("REAL", "FIXTURE")
#: Uploads larger than this are refused before anything is sent.
MAX_REPORT_BYTES = 25 * 1024 * 1024


@dataclass(frozen=True)
class FixturePreset:
    """One selectable recorded scenario, with its provenance attached.

    ``note`` is shown next to the result: a reader should not have to open the
    repository to learn where the numbers come from, nor that the hardened
    image is not vulnerability-free.
    """

    label: str
    fixtures: dict[str, str]
    note: str


FIXTURE_PRESETS: dict[str, FixturePreset] = {
    preset.label: preset
    for preset in (
        FixturePreset(
            label="Vulnerable demo image - all scanners (recorded)",
            fixtures={
                "gitleaks": "fixtures/gitleaks/secrets_detected.json",
                "checkov": "fixtures/checkov/terraform_insecure.json",
                "trivy": "fixtures/trivy/sample_image_scan.json",
            },
            note=(
                "Recorded output of a real run against the demo project: 2 Gitleaks 8.30.1 "
                "secrets, 24 Checkov 3.3.22 Terraform checks, 651 Trivy 0.75.0 advisories in "
                "xprisk-vulnerable:demo (677 findings). Replayed as FIXTURE data - it is not a "
                "scan of your deployment."
            ),
        ),
        FixturePreset(
            label="Hardened demo image - all scanners (recorded)",
            fixtures={
                "gitleaks": "fixtures/gitleaks/secrets_clean.json",
                "checkov": "fixtures/checkov/terraform_clean.json",
                "trivy": "fixtures/trivy/sample_image_scan_clean.json",
            },
            note=(
                "Recorded output of the hardened scenarios: 291 findings. Note what this is not: "
                "a zero-finding result. The hardened image still carries 283 Trivy advisories and "
                "the hardened Terraform still fails 8 Checkov checks. Replayed as FIXTURE data."
            ),
        ),
        FixturePreset(
            label="Secrets only - shows context sensitivity (recorded)",
            fixtures={"gitleaks": "fixtures/gitleaks/secrets_detected.json"},
            note=(
                "2 recorded Gitleaks findings, the only scenario whose score is not saturated, so "
                "switching context moves the number: 36.9 in development/internal, 51.4 in "
                "production/internet-facing. Same findings, different risk - the contribution of "
                "the context model. Replayed as FIXTURE data."
            ),
        ),
    )
}


class ReportError(ValueError):
    """An upload the dashboard will not send (bad JSON, too large, mislabelled)."""


# -- fixture identification -----------------------------------------------------------


def _digest(obj: Any) -> str:
    canonical = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@lru_cache(maxsize=1)
def fixture_digests() -> dict[str, str]:
    """Canonical-JSON digest -> repository path, for every ``fixtures/**/*.json``.

    Empty when the dashboard is deployed without the repository's fixtures.
    """

    out: dict[str, str] = {}
    if not FIXTURES_DIR.is_dir():
        return out
    for path in sorted(FIXTURES_DIR.rglob("*.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        out.setdefault(_digest(data), path.relative_to(REPO_ROOT).as_posix())
    return out


def matching_fixture(report: Any) -> str | None:
    """The repository fixture this report is identical to, if any.

    An empty report (``[]`` or ``{}``) is never matched: a genuine clean Gitleaks
    run prints exactly ``[]``, which is also what ``secrets_clean.json`` holds,
    and refusing it as REAL would reject every real clean scan.
    """

    if report in ([], {}):
        return None
    return fixture_digests().get(_digest(report))


def parse_report(raw: bytes, *, filename: str = "report") -> Any:
    """Decode one uploaded scanner report. Shape checks are left to the API."""

    if len(raw) > MAX_REPORT_BYTES:
        raise ReportError(f"{filename}: {len(raw) / 1_048_576:.1f} MB exceeds the {MAX_REPORT_BYTES // 1_048_576} MB limit")
    try:
        data = json.loads(raw.decode("utf-8-sig"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ReportError(f"{filename}: not valid UTF-8 JSON ({exc.__class__.__name__})") from exc
    if not isinstance(data, (dict, list)):
        raise ReportError(f"{filename}: a scanner report must be a JSON object or array")
    return data


# -- request bodies ----------------------------------------------------------------------


def _context(environment: str, exposure: str, change_status: str) -> dict[str, str]:
    return {"environment": environment, "exposure": exposure, "change_status": change_status}


def _identity(branch: str | None, commit_id: str | None) -> dict[str, Any]:
    body: dict[str, Any] = {"branch": (branch or "").strip()}
    if commit_id and commit_id.strip():
        body["commit_id"] = commit_id.strip()
    return body


def build_preset_request(
    preset_label: str,
    *,
    environment: str,
    exposure: str,
    change_status: str,
    branch: str = "",
    commit_id: str | None = None,
) -> dict[str, Any]:
    """A ``POST /risk/evaluate`` body replaying a preset, always as FIXTURE.

    A fixture file that is missing or unreadable is sent as a failed scanner,
    so coverage stays honest and the result cannot read SAFE on evidence that
    was never loaded.
    """

    preset = FIXTURE_PRESETS.get(preset_label)
    if preset is None:
        raise ReportError(f"unknown preset: {preset_label}")

    reports: dict[str, Any] = {}
    failed: dict[str, Any] = {}
    for scanner, relative in preset.fixtures.items():
        try:
            data = json.loads((REPO_ROOT / relative).read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            failed[scanner] = {"status": "FAILED", "error": f"fixture {relative} could not be read ({exc.__class__.__name__})"}
            continue
        reports[scanner] = {"data_origin": "FIXTURE", "report": data, "target": relative}

    return {
        "context": _context(environment, exposure, change_status),
        **_identity(branch, commit_id),
        "reports": reports,
        "failed_scanners": failed,
    }


def build_upload_request(
    uploads: dict[str, Any],
    *,
    data_origin: str | None,
    environment: str,
    exposure: str,
    change_status: str,
    failed: dict[str, str] | None = None,
    branch: str = "",
    commit_id: str | None = None,
    targets: dict[str, str] | None = None,
) -> dict[str, Any]:
    """A ``POST /risk/evaluate`` body from parsed uploads.

    ``data_origin`` must be chosen explicitly. A report identical to a
    repository fixture cannot be labelled REAL.
    """

    if uploads and data_origin not in DATA_ORIGINS:
        raise ReportError("choose whether the uploaded reports are REAL scanner output or FIXTURE data")
    failed = dict(failed or {})
    if not uploads and not failed:
        raise ReportError("upload at least one report or mark at least one scanner as failed")
    both = sorted(set(uploads) & set(failed))
    if both:
        raise ReportError(f"a scanner cannot be both uploaded and failed: {', '.join(both)}")
    unknown = sorted((set(uploads) | set(failed)) - set(SCANNERS))
    if unknown:
        raise ReportError(f"unknown scanner: {', '.join(unknown)}")

    reports: dict[str, Any] = {}
    for scanner, report in uploads.items():
        if data_origin == "REAL":
            fixture = matching_fixture(report)
            if fixture:
                raise ReportError(
                    f"{scanner}: this report is identical to the repository fixture {fixture}; "
                    "it cannot be submitted as REAL scanner output"
                )
        entry: dict[str, Any] = {"data_origin": data_origin, "report": report}
        if targets and targets.get(scanner):
            entry["target"] = targets[scanner][:512]
        reports[scanner] = entry

    for scanner, status in failed.items():
        if status not in FAILURE_STATUSES:
            raise ReportError(f"{scanner}: unknown failure status {status!r}")

    return {
        "context": _context(environment, exposure, change_status),
        **_identity(branch, commit_id),
        "reports": reports,
        "failed_scanners": {s: {"status": st} for s, st in failed.items()},
    }


# -- provenance --------------------------------------------------------------------------


@dataclass(frozen=True)
class Provenance:
    kind: str  # REAL | FIXTURE | MIXED | NONE | UNKNOWN
    title: str
    message: str
    real: tuple[str, ...] = ()
    fixture: tuple[str, ...] = ()


def provenance(data_origins: dict[str, str] | None, *, source: str | None = None) -> Provenance:
    """Describe where an assessment's evidence came from, from the API's own record.

    A REAL label is the submitter's declaration (``POST /risk/evaluate``) or a
    live scanner run (``POST /scan``); the dashboard says which.
    """

    if data_origins is None:
        return Provenance("UNKNOWN", "Provenance not recorded",
                          "This assessment was stored before data origins were recorded.")
    real = tuple(sorted(s for s, o in data_origins.items() if o == "REAL"))
    fixture = tuple(sorted(s for s, o in data_origins.items() if o != "REAL"))
    declared = "declared REAL by the submitter" if source == "evaluate" else "from a live scanner run"

    if not real and not fixture:
        return Provenance("NONE", "No scanner output evaluated",
                          "Every selected scanner failed; the decision rests on coverage alone.")
    if fixture and not real:
        return Provenance(
            "FIXTURE", "FIXTURE DATA - not a live scan",
            f"Recorded or sample scanner output ({', '.join(fixture)}). This result does not describe "
            "a scan of a real deployment.", real, fixture,
        )
    if real and not fixture:
        return Provenance("REAL", "REAL scanner output",
                          f"{', '.join(real)}: {declared}.", real, fixture)
    return Provenance(
        "MIXED", "MIXED - real and fixture data",
        f"Real ({declared}): {', '.join(real)}. Fixture (recorded/sample): {', '.join(fixture)}. "
        "Treat the result as partly synthetic.", real, fixture,
    )
