"""Stable finding identity (Sprint 3, A2).

``XPRiskFinding.id`` must be

* **unique**: two genuinely different findings never share an id. Under the v1
  scheme (``tool|rule|file|line``) every package hit by the same CVE in the same
  image shared one id, so the 651-finding Trivy fixture had only 368 distinct
  ids. Anything keyed on the id (the engine's ordering, risk factor rows, a
  future new-vs-resolved comparison) silently merged them.
* **reproducible**: the same finding scanned twice gets the same id, so no
  timestamp, author, description, severity or fix version may feed it.

Uniqueness is checked against every committed fixture, including the combined
677-finding real-run set the dashboard demo uses.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path

import pytest

from normalizer.normalizer import (
    FINDING_ID_SCHEME,
    FINDING_IDENTITY_FIELDS,
    _make_id,
    normalize_checkov,
    normalize_collection,
    normalize_gitleaks,
    normalize_sonarqube,
    normalize_trivy,
)
from risk_engine.context import DeploymentContext
from risk_engine.engine import RiskEngine
from scanners.checkov_scanner import CheckovFinding
from scanners.gitleaks_scanner import GitleaksFinding
from scanners.scanner_service import ScannerService
from scanners.sonarqube_scanner import SonarQubeFinding
from scanners.trivy_scanner import TrivyFinding

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURES = REPO_ROOT / "fixtures"

#: Every committed scanner fixture, and how many findings each must yield.
ALL_FIXTURES = {
    ("gitleaks", "gitleaks/secrets_detected.json"): 2,
    ("gitleaks", "gitleaks/secrets_clean.json"): 0,
    ("trivy", "trivy/sample_image_scan.json"): 651,
    ("trivy", "trivy/sample_image_scan_clean.json"): None,  # count not pinned
    ("checkov", "checkov/terraform_insecure.json"): 24,
    ("checkov", "checkov/terraform_clean.json"): None,
    ("sonarqube", "sonarqube/issues_sample.json"): 2,
    ("sonarqube", "sonarqube/issues_clean.json"): 0,
}

#: The real-run set behind the dashboard's "677 findings" demo preset.
REAL_RUN = {
    "gitleaks": "gitleaks/secrets_detected.json",
    "trivy": "trivy/sample_image_scan.json",
    "checkov": "checkov/terraform_insecure.json",
}


def _normalize(fixtures: dict[str, str], now: datetime | None = None):
    selected = {name: True for name in fixtures}
    collection = ScannerService().collect(
        **selected, fixtures={name: str(FIXTURES / path) for name, path in fixtures.items()}
    )
    return normalize_collection(collection, now=now)


def _duplicates(findings) -> dict[str, int]:
    return {fid: n for fid, n in Counter(f.id for f in findings).items() if n > 1}


# -- uniqueness against every fixture -----------------------------------------


@pytest.mark.unit
@pytest.mark.fixture
@pytest.mark.contract
@pytest.mark.parametrize(("scanner", "path"), list(ALL_FIXTURES), ids=[p for _, p in ALL_FIXTURES])
def test_every_fixture_yields_unique_ids(scanner, path):
    findings = _normalize({scanner: path})
    expected = ALL_FIXTURES[(scanner, path)]
    if expected is not None:
        assert len(findings) == expected
    assert not _duplicates(findings), f"{path}: colliding ids {_duplicates(findings)}"


@pytest.mark.unit
@pytest.mark.fixture
@pytest.mark.contract
def test_the_677_finding_real_run_set_has_677_distinct_ids():
    findings = _normalize(REAL_RUN)

    assert len(findings) == 677
    assert len({f.id for f in findings}) == 677
    assert Counter(f.tool for f in findings) == {"GITLEAKS": 2, "TRIVY": 651, "CHECKOV": 24}


@pytest.mark.unit
@pytest.mark.fixture
def test_all_fixtures_together_have_unique_ids():
    """No id collides across scanners either."""

    findings = _normalize({**REAL_RUN, "sonarqube": "sonarqube/issues_sample.json"})
    assert len(findings) == 679
    assert not _duplicates(findings)


@pytest.mark.unit
@pytest.mark.fixture
@pytest.mark.contract
def test_the_v1_trivy_collision_is_gone():
    """The concrete case: one CVE, one image, many packages."""

    trivy = _normalize({"trivy": "trivy/sample_image_scan.json"})
    by_cve: dict[str, set[str]] = {}
    packages: dict[str, set[str]] = {}
    for f in trivy:
        by_cve.setdefault(f.finding_id, set()).add(f.id)
        packages.setdefault(f.finding_id, set()).add(f.metadata["trivy"]["package"])

    # CVE-2026-53613 hits seven util-linux binary packages in the fixture.
    assert len(packages["CVE-2026-53613"]) == 7
    assert len(by_cve["CVE-2026-53613"]) == 7
    assert sum(len(ids) for ids in by_cve.values()) == 651


@pytest.mark.unit
@pytest.mark.fixture
@pytest.mark.contract
def test_the_engine_keeps_one_contribution_per_finding():
    findings = _normalize(REAL_RUN)
    from risk_engine.context import ChangeStatus, Environment, Exposure

    assessment = RiskEngine().assess(
        findings, DeploymentContext(Environment.PRODUCTION, Exposure.INTERNAL, ChangeStatus.NEW)
    )
    assert len({c.finding_id for c in assessment.contributions}) == 677


# -- reproducibility ------------------------------------------------------------


@pytest.mark.unit
@pytest.mark.fixture
@pytest.mark.contract
def test_ids_are_identical_across_repeated_scans():
    first = _normalize(REAL_RUN, now=datetime(2026, 1, 1, tzinfo=timezone.utc))
    second = _normalize(REAL_RUN, now=datetime(2030, 6, 30, 12, tzinfo=timezone.utc))

    assert [f.id for f in first] == [f.id for f in second]
    assert {f.timestamp for f in first}.isdisjoint({f.timestamp for f in second})


@pytest.mark.unit
@pytest.mark.fixture
@pytest.mark.contract
def test_ids_do_not_depend_on_report_order():
    findings = _normalize(REAL_RUN)
    shuffled = list(reversed(findings))
    assert sorted(f.id for f in findings) == sorted(f.id for f in shuffled)


@pytest.mark.unit
def test_a_known_finding_keeps_a_pinned_id():
    """A change to the id scheme must be deliberate: bump FINDING_ID_SCHEME and this value."""

    finding = TrivyFinding(
        vulnerability_id="CVE-2011-3374",
        package="apt",
        installed_version="2.2.4",
        target="xprisk-vulnerable:demo (debian 11.2)",
        package_type="debian",
    )
    assert FINDING_ID_SCHEME == "v2"
    assert normalize_trivy(finding).id == PINNED_TRIVY_ID


PINNED_TRIVY_ID = "xprisk-62e08b1b491480b4"


# -- volatile fields never change the id ------------------------------------------


BASE_TRIVY = TrivyFinding(
    vulnerability_id="CVE-1", package="openssl", installed_version="1.1.1", fixed_version="1.1.2",
    severity="HIGH", title="t", description="d", target="img (debian 11)", package_type="debian",
    primary_url="https://example.invalid/CVE-1",
)
BASE_GITLEAKS = GitleaksFinding(
    rule_id="aws-access-key", description="AWS key", file="app/config.py", start_line=4, end_line=4,
    commit="abc", date="2026-01-01T00:00:00Z", author="someone", tags=["key"], start_column=10,
    end_column=30,
)
BASE_CHECKOV = CheckovFinding(
    check_id="CKV_AWS_20", name="S3 public", severity="HIGH", resource="aws_s3_bucket.logs",
    file_path="/main.tf", start_line=1, end_line=9, check_type="terraform",
)
BASE_SONAR = SonarQubeFinding(
    rule="python:S2068", component="proj:app.py", line=12, message="Hardcoded password",
    issue_type="VULNERABILITY", severity="HIGH", severity_raw="CRITICAL", status="OPEN",
)


@pytest.mark.unit
@pytest.mark.parametrize(
    ("normalize", "base", "changes"),
    [
        (normalize_trivy, BASE_TRIVY, {"severity": "CRITICAL", "fixed_version": "9.9", "title": "x",
                                       "description": "y", "primary_url": "z"}),
        (normalize_gitleaks, BASE_GITLEAKS, {"date": "2030-01-01T00:00:00Z", "author": "other",
                                             "description": "x", "tags": ["y"]}),
        (normalize_checkov, BASE_CHECKOV, {"severity": "LOW", "name": "renamed",
                                           "evaluation_details": "x"}),
        (normalize_sonarqube, BASE_SONAR, {"severity": "LOW", "severity_raw": "MINOR", "status": "CONFIRMED",
                                           "issue_type": "BUG"}),
    ],
    ids=["trivy", "gitleaks", "checkov", "sonarqube"],
)
def test_volatile_attributes_do_not_change_the_id(normalize, base, changes):
    original = normalize(base, now=datetime(2026, 1, 1, tzinfo=timezone.utc))
    for name, value in changes.items():
        changed = normalize(replace(base, **{name: value}), now=datetime(2031, 1, 1, tzinfo=timezone.utc))
        assert changed.id == original.id, f"{name} must not be part of the identity"


# -- genuinely different findings stay distinct -----------------------------------


@pytest.mark.unit
@pytest.mark.parametrize(
    ("normalize", "base", "field", "value"),
    [
        (normalize_trivy, BASE_TRIVY, "vulnerability_id", "CVE-2"),
        (normalize_trivy, BASE_TRIVY, "package", "libssl"),
        (normalize_trivy, BASE_TRIVY, "installed_version", "1.1.0"),
        (normalize_trivy, BASE_TRIVY, "target", "other-image (debian 11)"),
        (normalize_trivy, BASE_TRIVY, "package_type", "python-pkg"),
        (normalize_trivy, BASE_TRIVY, "package_path", "usr/lib/app/vendor.jar"),
        (normalize_gitleaks, BASE_GITLEAKS, "rule_id", "generic-api-key"),
        (normalize_gitleaks, BASE_GITLEAKS, "file", "app/other.py"),
        (normalize_gitleaks, BASE_GITLEAKS, "start_line", 5),
        (normalize_gitleaks, BASE_GITLEAKS, "start_column", 40),
        (normalize_gitleaks, BASE_GITLEAKS, "commit", "def"),
        (normalize_checkov, BASE_CHECKOV, "check_id", "CKV_AWS_21"),
        (normalize_checkov, BASE_CHECKOV, "resource", "aws_s3_bucket.data"),
        (normalize_checkov, BASE_CHECKOV, "file_path", "/other.tf"),
        (normalize_checkov, BASE_CHECKOV, "start_line", 20),
        (normalize_sonarqube, BASE_SONAR, "rule", "python:S1192"),
        (normalize_sonarqube, BASE_SONAR, "component", "proj:other.py"),
        (normalize_sonarqube, BASE_SONAR, "line", 13),
        (normalize_sonarqube, BASE_SONAR, "message", "Another hardcoded password"),
    ],
)
def test_identity_fields_distinguish_findings(normalize, base, field, value):
    assert normalize(replace(base, **{field: value})).id != normalize(base).id


@pytest.mark.unit
def test_tools_never_share_an_id_for_the_same_values():
    assert _make_id("SONARQUBE", rule="r", component="c", line=1, message=None) != _make_id(
        "CHECKOV", check="r", file="c", start_line=1
    )


@pytest.mark.unit
def test_delimiters_inside_values_cannot_cause_a_collision():
    """v1 joined fields with '|', so 'a|b' + 'c' equalled 'a' + 'b|c'."""

    a = _make_id("SONARQUBE", rule="a|b", component="c", line=None, message=None)
    b = _make_id("SONARQUBE", rule="a", component="b|c", line=None, message=None)
    assert a != b


@pytest.mark.unit
def test_missing_and_empty_values_are_distinct():
    assert _make_id("SONARQUBE", rule="r", component=None) != _make_id("SONARQUBE", rule="r", component="")


@pytest.mark.unit
def test_an_unknown_identity_field_is_rejected():
    with pytest.raises(ValueError, match="unknown identity fields"):
        _make_id("TRIVY", vulnerability="CVE-1", timestamp="now")


@pytest.mark.unit
def test_every_scanner_declares_its_identity_fields():
    assert set(FINDING_IDENTITY_FIELDS) == {"GITLEAKS", "TRIVY", "CHECKOV", "SONARQUBE"}
    volatile = {"timestamp", "date", "author", "description", "severity", "fixed_version", "title"}
    for tool, fields in FINDING_IDENTITY_FIELDS.items():
        assert not volatile.intersection(fields), tool


@pytest.mark.unit
def test_new_identity_inputs_are_preserved_in_metadata():
    trivy = normalize_trivy(replace(BASE_TRIVY, package_path="app/vendor.jar"))
    gitleaks = normalize_gitleaks(BASE_GITLEAKS)
    assert trivy.metadata["trivy"]["package_path"] == "app/vendor.jar"
    assert gitleaks.metadata["gitleaks"]["start_column"] == 10
    assert gitleaks.metadata["gitleaks"]["end_column"] == 30
