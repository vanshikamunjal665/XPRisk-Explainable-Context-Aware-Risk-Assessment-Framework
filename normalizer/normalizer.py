"""Finding normalization (Phase 6).

Converts scanner-specific findings collected by the Phase 5 Scanner
Service into the canonical :class:`XPRiskFinding` schema.

This module never executes scanners: no subprocess, no HTTP, no adapter
invocation. It only transforms already-produced ``ScannerResult`` /
``CollectionResult`` objects. Raw ``ScannerResult`` objects are not
mutated.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any

from normalizer.models import Category, Severity, XPRiskFinding
from scanners.base import ScannerResult, ScannerStatus
from scanners.checkov_scanner import CheckovFinding
from scanners.gitleaks_scanner import GitleaksFinding
from scanners.scanner_service import CollectionResult
from scanners.sonarqube_scanner import SonarQubeFinding
from scanners.trivy_scanner import TrivyFinding

# Severity mapping tables -------------------------------------------------

_TRIVY_SEVERITY = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
    "UNKNOWN": Severity.INFO,
}

_CHECKOV_SEVERITY = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
    "INFO": Severity.INFO,
    "UNKNOWN": Severity.INFO,
}

_SONARQUBE_SEVERITY = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MAJOR": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "MINOR": Severity.MEDIUM,
    "LOW": Severity.LOW,
    "INFO": Severity.LOW,
    "BLOCKER": Severity.CRITICAL,
}

# Documented XPRisk normalization policies (not scanner-provided).
#
# Gitleaks reports no native severity, so XPRisk assigns one per rule id.
# The table below mirrors XPRISK_GITLEAKS_SEVERITY_RULES in .env.example
# value for value. It is a module constant rather than an env lookup so the
# normalizer stays a pure domain package with no config dependency; Phase 9
# makes the same table runtime-configurable.
#
# Verified against a real `gitleaks dir` run (Gitleaks 8.30.1) on the Phase 3
# fixture: the `xprisk-test-secret` and `private-key` rules both fire, so
# this table exercises two different severities on real scanner output.
GITLEAKS_RULE_SEVERITY: dict[str, Severity] = {
    "private-key": Severity.CRITICAL,
    "aws-access-key": Severity.CRITICAL,
    "aws-secret-key": Severity.CRITICAL,
    "slack-token": Severity.CRITICAL,
    "stripe": Severity.CRITICAL,
    "github-pat": Severity.CRITICAL,
    "generic-api-key": Severity.MEDIUM,
    "xprisk-test-secret": Severity.HIGH,
}

#: Applied to any rule id absent from the table above.
GITLEAKS_DEFAULT_SEVERITY = Severity.HIGH

GITLEAKS_SEVERITY_POLICY = (
    "xprisk_policy: rule-based severity per XPRISK_GITLEAKS_SEVERITY_RULES; "
    f"unmapped rules default to {GITLEAKS_DEFAULT_SEVERITY.value}"
)

CHECKOV_MISSING_SEVERITY_POLICY = "xprisk_policy: missing severity -> MEDIUM"


def _now_iso(now: datetime | None) -> str:
    if now is None:
        now = datetime.now(timezone.utc)
    elif now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    return now.astimezone(timezone.utc).isoformat()


#: Version of the finding identity scheme below. Persisted with every stored
#: assessment so an id can always be traced back to the rule that produced it.
#: Bump it whenever the identity fields of any scanner change.
FINDING_ID_SCHEME = "v2"

#: The fields that identify a finding, per scanner (Sprint 3, A2).
#:
#: The rule for what goes in: everything needed to tell two genuinely different
#: findings apart, and nothing that changes between two scans of the same thing.
#: Timestamps, commit dates, authors, descriptions, fix versions and severities
#: are therefore excluded. A severity re-rating or a newly published fix version
#: is the same finding with updated attributes, not a new finding.
#:
#: v1 keyed every scanner on ``tool|rule|file|line``. Trivy has no file or line,
#: so every package affected by the same CVE in the same image shared one id: on
#: the 651-finding Trivy fixture that gave 368 distinct ids for 651 findings.
FINDING_IDENTITY_FIELDS: dict[str, tuple[str, ...]] = {
    "GITLEAKS": ("rule", "file", "start_line", "end_line", "start_column", "end_column", "commit"),
    "TRIVY": ("vulnerability", "target", "package_type", "package", "installed_version", "package_path"),
    "CHECKOV": ("check", "check_type", "file", "resource", "start_line", "end_line"),
    "SONARQUBE": ("rule", "component", "line", "message"),
}


def _make_id(tool: str, **identity: Any) -> str:
    """Deterministic, reproducible finding id (identity scheme v2).

    The identity is serialised as a JSON array in the fixed field order declared
    in :data:`FINDING_IDENTITY_FIELDS`, so no value can be confused with a
    delimiter (``"a|b", "c"`` and ``"a", "b|c"`` hash differently) and a missing
    value (``null``) is distinct from an empty string. Same inputs, same id, on
    every machine and every run.
    """

    fields = FINDING_IDENTITY_FIELDS[tool]
    unknown = set(identity) - set(fields)
    if unknown:
        raise ValueError(f"unknown identity fields for {tool}: {sorted(unknown)}")
    key = json.dumps(
        [FINDING_ID_SCHEME, tool, *(identity.get(name) for name in fields)],
        ensure_ascii=False,
        separators=(",", ":"),
    )
    return "xprisk-" + hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]


def _sev(mapping: dict[str, Severity], raw: Any, default: Severity) -> Severity:
    if isinstance(raw, str) and raw.strip():
        return mapping.get(raw.strip().upper(), default)
    return default


# Gitleaks -------------------------------------------------------------------

def normalize_gitleaks(
    finding: GitleaksFinding,
    *,
    data_origin: str | None = None,
    now: datetime | None = None,
) -> XPRiskFinding:
    # Gitleaks has no native severity, so it is derived from the rule id via
    # the documented XPRisk policy table rather than hardcoded per finding.
    rule = (finding.rule_id or "").strip()
    severity = GITLEAKS_RULE_SEVERITY.get(rule.lower(), GITLEAKS_DEFAULT_SEVERITY)

    return XPRiskFinding(
        id=_make_id(
            "GITLEAKS",
            rule=finding.rule_id,
            file=finding.file,
            start_line=finding.start_line,
            end_line=finding.end_line,
            start_column=finding.start_column,
            end_column=finding.end_column,
            commit=finding.commit or None,
        ),
        tool="GITLEAKS",
        category=Category.SECRET,
        severity=severity,
        finding_id=finding.rule_id,
        resource=finding.file,
        file=finding.file,
        line=finding.start_line,
        description=finding.description,
        commit_id=finding.commit or None,
        timestamp=finding.date or _now_iso(now),
        metadata={
            "gitleaks": {
                "tags": list(finding.tags),
                "author": finding.author,
                "date": finding.date,
                "commit": finding.commit,
                "start_line": finding.start_line,
                "end_line": finding.end_line,
                "start_column": finding.start_column,
                "end_column": finding.end_column,
                "severity_policy": GITLEAKS_SEVERITY_POLICY,
                # Which policy entry produced `severity`. Kept so the
                # explainability layer can justify the mapping later.
                "severity_rule": rule or None,
            },
            **({"data_origin": data_origin} if data_origin else {}),
        },
    )


# Trivy ----------------------------------------------------------------------

def normalize_trivy(
    finding: TrivyFinding,
    *,
    data_origin: str | None = None,
    now: datetime | None = None,
) -> XPRiskFinding:
    return XPRiskFinding(
        id=_make_id(
            "TRIVY",
            vulnerability=finding.vulnerability_id,
            target=finding.target,
            package_type=finding.package_type,
            package=finding.package,
            installed_version=finding.installed_version,
            package_path=finding.package_path,
        ),
        tool="TRIVY",
        category=Category.CONTAINER,
        severity=_sev(_TRIVY_SEVERITY, finding.severity, Severity.INFO),
        finding_id=finding.vulnerability_id,
        resource=finding.target,
        file=None,  # Trivy image scans have no source file
        line=None,  # Trivy does not provide a meaningful source line
        description=finding.description or finding.title,
        commit_id=None,
        timestamp=_now_iso(now),
        metadata={
            "trivy": {
                "installed_version": finding.installed_version,
                "fixed_version": finding.fixed_version,
                "title": finding.title,
                "target": finding.target,
                "package_type": finding.package_type,
                "primary_url": finding.primary_url,
                "package": finding.package,
                "package_path": finding.package_path,
                "severity_raw": finding.severity,
            },
            **({"data_origin": data_origin} if data_origin else {}),
        },
    )


# Checkov --------------------------------------------------------------------

def normalize_checkov(
    finding: CheckovFinding,
    *,
    data_origin: str | None = None,
    now: datetime | None = None,
) -> XPRiskFinding:
    missing = not (isinstance(finding.severity, str) and finding.severity.strip())
    severity = _sev(_CHECKOV_SEVERITY, finding.severity, Severity.MEDIUM)
    return XPRiskFinding(
        id=_make_id(
            "CHECKOV",
            check=finding.check_id,
            check_type=finding.check_type,
            file=finding.file_path,
            resource=finding.resource,
            start_line=finding.start_line,
            end_line=finding.end_line,
        ),
        tool="CHECKOV",
        category=Category.IAC,
        severity=severity,
        finding_id=finding.check_id,
        resource=finding.resource,
        file=finding.file_path,
        line=finding.start_line,
        description=finding.name,
        commit_id=None,
        timestamp=_now_iso(now),
        metadata={
            "checkov": {
                "name": finding.name,
                "check_type": finding.check_type,
                "evaluation_details": finding.evaluation_details,
                "start_line": finding.start_line,
                "end_line": finding.end_line,
                "severity_raw": finding.severity,
                **({"severity_policy": CHECKOV_MISSING_SEVERITY_POLICY} if missing else {}),
            },
            **({"data_origin": data_origin} if data_origin else {}),
        },
    )


# SonarQube ------------------------------------------------------------------

def normalize_sonarqube(
    finding: SonarQubeFinding,
    *,
    data_origin: str | None = None,
    now: datetime | None = None,
) -> XPRiskFinding:
    # SonarQubeFinding.severity was already mapped by the Phase 4 adapter;
    # fall back to mapping the raw SonarQube vocabulary, then LOW.
    severity = _sev(_SONARQUBE_SEVERITY, finding.severity_raw, Severity.LOW)
    if isinstance(finding.severity, str) and finding.severity.strip():
        severity = _sev({s.value: s for s in Severity}, finding.severity, severity)
    return XPRiskFinding(
        id=_make_id(
            "SONARQUBE",
            rule=finding.rule,
            component=finding.component,
            line=finding.line,
            message=finding.message,
        ),
        tool="SONARQUBE",
        category=Category.SOURCE_CODE,
        severity=severity,
        finding_id=finding.rule,
        resource=finding.component,
        file=finding.component,
        line=finding.line,
        description=finding.message,
        commit_id=None,
        timestamp=_now_iso(now),
        metadata={
            "sonarqube": {
                "severity_raw": finding.severity_raw,
                "issue_type": finding.issue_type,
                "status": finding.status,
                "component": finding.component,
            },
            **({"data_origin": data_origin} if data_origin else {}),
        },
    )


# ScannerResult / CollectionResult -------------------------------------------

_NORMALIZERS = {
    "gitleaks": normalize_gitleaks,
    "trivy": normalize_trivy,
    "checkov": normalize_checkov,
    "sonarqube": normalize_sonarqube,
}

# Statuses that produced real findings worth normalizing.
_FINDING_STATUSES = {ScannerStatus.SUCCESS}


def normalize_result(result: ScannerResult, *, now: datetime | None = None) -> list[XPRiskFinding]:
    """Normalize one scanner result. Never raises on missing optional fields.

    Only findings that actually exist are normalized. NO_FINDINGS,
    UNAVAILABLE, FAILED, MALFORMED and TIMEOUT results yield ``[]``;
    scanner errors never become security findings. The input result is
    not mutated.
    """
    if result.status not in _FINDING_STATUSES or not result.findings:
        return []
    fn = _NORMALIZERS.get(result.scanner.lower())
    if fn is None:
        return []
    origin = result.data_origin.value if result.data_origin else None
    out: list[XPRiskFinding] = []
    for finding in result.findings:
        try:
            out.append(fn(finding, data_origin=origin, now=now))
        except (AttributeError, TypeError, ValueError):
            # Skip un-normalizable entries rather than crashing the batch.
            continue
    return out


def normalize_collection(
    collection: CollectionResult, *, now: datetime | None = None
) -> list[XPRiskFinding]:
    """Normalize every scanner result in a Phase 5 CollectionResult."""
    normalized: list[XPRiskFinding] = []
    for scanner_name in ("gitleaks", "trivy", "checkov", "sonarqube"):
        result = collection.results.get(scanner_name)
        if result is not None:
            normalized.extend(normalize_result(result, now=now))
    return normalized
