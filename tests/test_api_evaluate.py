"""``POST /risk/evaluate`` (Sprint 4).

Scores scanner reports the caller supplies, through the same parsers,
normalizer, engine, coverage policy and atomic persistence ``POST /scan`` uses.
No scanner runs and no file is read.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import event, func, select

from backend.app.models import Deployment, Finding, RiskFactor
from tests.test_api_deployments import CHECKOV, SECRETS, scan

#: Test categories (README section 15): see `pytest -m <marker>`.
pytestmark = [pytest.mark.integration]

REPO_ROOT = Path(__file__).resolve().parent.parent


def report(path: str):
    return json.loads((REPO_ROOT / path).read_text(encoding="utf-8"))


def evaluate(api, *, expect=201, context=None, **reports):
    body = {
        "reports": {name: {"data_origin": origin, "report": data} for name, (origin, data) in reports.items()},
        "context": context or {"environment": "development", "exposure": "internal", "change_status": "new"},
    }
    response = api.post("/risk/evaluate", json=body)
    assert response.status_code == expect, response.text
    return response.json()


def counts(storage):
    with storage._sf() as s:
        return tuple(s.scalar(select(func.count()).select_from(m)) for m in (Deployment, Finding, RiskFactor))


# -- the happy path ------------------------------------------------------------------


@pytest.mark.fixture
def test_a_real_report_is_scored_persisted_and_labelled(api, migrated_storage):
    body = evaluate(api, gitleaks=("REAL", report(SECRETS)))

    assert body["source"] == "evaluate"
    assert body["data_origins"] == {"gitleaks": "REAL"}
    assert body["statuses"] == {"gitleaks": "SUCCESS"}
    assert body["finding_count"] == 2
    assert body["coverage"]["level"] == "FULL"

    detail = api.get(f"/deployments/{body['deployment_id']}").json()
    assert detail["source"] == "evaluate" and detail["data_origins"] == {"gitleaks": "REAL"}
    findings = api.get(f"/deployments/{body['deployment_id']}/findings").json()["items"]
    assert {f["metadata"]["data_origin"] for f in findings} == {"REAL"}
    assert counts(migrated_storage) == (1, 2, 2)


@pytest.mark.fixture
def test_fixture_data_is_labelled_fixture(api):
    body = evaluate(api, checkov=("FIXTURE", report(CHECKOV)))
    assert body["data_origins"] == {"checkov": "FIXTURE"}
    findings = api.get(f"/deployments/{body['deployment_id']}/findings").json()["items"]
    assert {f["metadata"]["data_origin"] for f in findings} == {"FIXTURE"}


@pytest.mark.fixture
def test_evaluate_and_scan_agree_on_the_same_report(api):
    """Same parser, normalizer, engine and coverage: only the provenance differs."""

    context = {"environment": "production", "exposure": "internet-facing", "change_status": "new"}
    scanned = scan(api, **context, gitleaks=SECRETS, checkov=CHECKOV)
    evaluated = evaluate(api, context=context,
                         gitleaks=("FIXTURE", report(SECRETS)), checkov=("FIXTURE", report(CHECKOV)))

    for field in ("risk_score", "decision", "score_decision", "base_score", "total_raw", "finding_count",
                  "severity_breakdown", "category_breakdown", "explanation", "recommendation"):
        assert evaluated[field] == scanned[field], field
    assert (scanned["source"], evaluated["source"]) == ("scan", "evaluate")

    scanned_ids = {f["finding_uid"] for f in api.get(
        f"/deployments/{scanned['deployment_id']}/findings").json()["items"]}
    evaluated_ids = {f["finding_uid"] for f in api.get(
        f"/deployments/{evaluated['deployment_id']}/findings").json()["items"]}
    assert scanned_ids == evaluated_ids, "stable finding ids do not depend on how a report arrived"


@pytest.mark.fixture
def test_an_evaluated_assessment_is_reconstructible(api):
    body = evaluate(api, gitleaks=("REAL", report(SECRETS)))
    stored = api.get(f"/explanation/{body['deployment_id']}").json()
    assert stored["explanation"] == body["explanation"]
    assert stored["recommendation"] == body["recommendation"]
    assert api.get(f"/risk/{body['deployment_id']}").json()["risk_score"] == body["risk_score"]


def test_a_clean_report_is_no_findings_and_safe(api):
    body = evaluate(api, gitleaks=("REAL", []))
    assert body["statuses"] == {"gitleaks": "NO_FINDINGS"}
    assert body["finding_count"] == 0 and body["decision"] == "SAFE"


@pytest.mark.fixture
def test_no_scanner_is_executed_and_no_file_is_read(api, monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("evaluate must not run a scanner or read a file")

    import scanners.scanner_service

    monkeypatch.setattr(scanners.scanner_service.ScannerService, "collect", forbidden)
    monkeypatch.setattr(Path, "read_text", forbidden)
    body = evaluate(api, gitleaks=("REAL", report_cached := _cached_secrets()))
    assert body["finding_count"] == len(report_cached)


def _cached_secrets():
    return json.loads((REPO_ROOT / SECRETS).read_bytes().decode("utf-8"))


# -- coverage (Sprint 1 regression) ------------------------------------------------------


def test_a_reported_failure_makes_coverage_partial(api):
    response = api.post("/risk/evaluate", json={
        "reports": {"gitleaks": {"data_origin": "REAL", "report": []}},
        "failed_scanners": {"trivy": {"status": "TIMEOUT", "error": "trivy timed out after 600s"}},
    })
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["coverage"]["level"] == "PARTIAL"
    assert (body["score_decision"], body["decision"]) == ("SAFE", "WARNING")
    assert body["errors"][0]["scanner"] == "trivy" and body["errors"][0]["status"] == "TIMEOUT"
    assert body["data_origins"] == {"gitleaks": "REAL"}


def test_only_failures_is_no_coverage_and_never_safe(api):
    response = api.post("/risk/evaluate", json={"failed_scanners": {"trivy": {"status": "UNAVAILABLE"}}})
    body = response.json()
    assert response.status_code == 201
    assert body["coverage"]["level"] == "NONE"
    assert body["decision"] == "BLOCK" and body["score_decision"] == "SAFE"
    assert body["data_origins"] == {}


# -- validation --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("scanner", "bad_report", "reason"),
    [
        ("gitleaks", {"not": "an array"}, "expected a JSON array"),
        ("gitleaks", ["not an object"], "not an object"),
        ("trivy", {"no": "results"}, "Results"),
        ("trivy", {"Results": [{"Target": "x", "Vulnerabilities": ["nope"]}]}, "not an object"),
        ("checkov", ["nope"], "not an object"),
        ("sonarqube", {"no": "issues"}, "issues"),
        ("sonarqube", [], "issues"),
    ],
)
def test_a_malformed_report_is_rejected_and_nothing_is_stored(api, migrated_storage, scanner, bad_report, reason):
    body = {"reports": {scanner: {"data_origin": "REAL", "report": bad_report}}}
    response = api.post("/risk/evaluate", json=body)

    assert response.status_code == 422
    assert response.json()["detail"].startswith(f"{scanner}: malformed report")
    assert reason in response.json()["detail"]
    assert counts(migrated_storage) == (0, 0, 0)


@pytest.mark.fixture
def test_one_malformed_report_rejects_the_whole_request(api, migrated_storage):
    response = api.post("/risk/evaluate", json={"reports": {
        "gitleaks": {"data_origin": "REAL", "report": report(SECRETS)},
        "trivy": {"data_origin": "REAL", "report": {"Results": "nope"}},
    }})
    assert response.status_code == 422
    assert counts(migrated_storage) == (0, 0, 0)


@pytest.mark.parametrize(
    "body",
    [
        {},
        {"reports": {}},
        {"reports": {"gitleaks": {"report": []}}},                                # origin is required
        {"reports": {"gitleaks": {"data_origin": "real", "report": []}}},         # exact vocabulary
        {"reports": {"gitleaks": {"data_origin": "REAL", "report": "[]"}}},       # JSON, not a string
        {"reports": {"nmap": {"data_origin": "REAL", "report": []}}},
        {"reports": {"gitleaks": {"data_origin": "REAL", "report": [], "path": "/etc/passwd"}}},
        {"reports": {"gitleaks": {"data_origin": "REAL", "report": []}}, "fixtures": {"gitleaks": "x"}},
        {"reports": {"gitleaks": {"data_origin": "REAL", "report": []}},
         "failed_scanners": {"gitleaks": {"status": "FAILED"}}},
        {"failed_scanners": {"trivy": {"status": "SUCCESS"}}},
        {"reports": {"gitleaks": {"data_origin": "REAL", "report": []}}, "context": {"environment": "prod"}},
        {"reports": {"gitleaks": {"data_origin": "REAL", "report": []}}, "branch": "b" * 256},
    ],
)
def test_invalid_bodies_are_422(api, migrated_storage, body):
    assert api.post("/risk/evaluate", json=body).status_code == 422
    assert counts(migrated_storage) == (0, 0, 0)


def test_evaluate_is_allowed_in_production(migrated_storage, migrated_url):
    """It reads no file, so the production fixture ban does not apply to it."""

    from backend.app.config import AppSettings
    from backend.app.main import create_app

    client = TestClient(create_app(AppSettings(app_name="XPRisk", app_env="production", database_url=migrated_url,
                                               xprisk_api_token="prod-test-token")),
                        headers={"Authorization": "Bearer prod-test-token"})
    response = client.post("/risk/evaluate", json={"reports": {"gitleaks": {"data_origin": "REAL", "report": []}}})
    assert response.status_code == 201, response.text
    client.app.state.storage._sf.kw["bind"].dispose()


# -- atomicity (Sprint 3 regression) ---------------------------------------------------------


@pytest.mark.fixture
def test_a_failed_write_stores_nothing_and_is_a_sanitised_500(api_service, migrated_storage, migrated_url):
    from backend.app.config import AppSettings
    from backend.app.main import create_app

    client = TestClient(
        create_app(AppSettings(app_name="XPRisk", app_env="test", database_url=migrated_url), scan_service=api_service),
        raise_server_exceptions=False,
    )

    class InjectedFailure(RuntimeError):
        pass

    def boom(mapper, connection, target):
        raise InjectedFailure("disk full /secret/path")

    event.listen(RiskFactor, "before_insert", boom)
    try:
        response = client.post("/risk/evaluate", json={
            "reports": {"gitleaks": {"data_origin": "REAL", "report": report(SECRETS)}}})
    finally:
        event.remove(RiskFactor, "before_insert", boom)

    assert response.status_code == 500
    assert response.json() == {"detail": "internal error: InjectedFailure"}
    assert counts(migrated_storage) == (0, 0, 0)
