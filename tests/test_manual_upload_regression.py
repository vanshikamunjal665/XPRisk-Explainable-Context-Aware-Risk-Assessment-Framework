"""Manual report upload (``POST /risk/evaluate``) is untouched by repository scanning.

The manual upload path was already deployed and working when GitHub URL
scanning was added. These tests freeze what it promises, so a change made for
repository scanning cannot alter it unnoticed:

* the request is accepted exactly as before and answered 201;
* the response has exactly the fields it had (no ``repository`` block);
* ``source`` stays ``evaluate`` and the declared origin is kept per scanner;
* the score, decisions and coverage are what the existing engine produces for
  the same reports, stored once, and readable through the read endpoints;
* the repository-scan service is never consulted;
* a recorded fixture still cannot be passed off as a scan through ``POST /scan``
  in production (the real-versus-fixture protection).

Everything runs against a temporary SQLite file and the recorded fixtures.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.app.config import AppSettings
from backend.app.database.database import Base, make_engine, make_session_factory
from backend.app.main import create_app
from backend.app.models import Deployment
from backend.app.services.scan_service import (
    EvaluateRequest,
    FixturePolicy,
    ScannerFailure,
    ScannerReport,
    ScanService,
)
from backend.app.services.storage_service import StorageService

REPO_ROOT = Path(__file__).resolve().parent.parent
GITLEAKS = REPO_ROOT / "fixtures" / "gitleaks" / "secrets_detected.json"
CHECKOV = REPO_ROOT / "fixtures" / "checkov" / "terraform_insecure.json"

#: The response contract of POST /risk/evaluate before repository scanning existed.
EVALUATE_RESPONSE_FIELDS = {
    "deployment_id", "risk_score", "decision", "score_decision", "base_score", "total_raw",
    "finding_count", "context", "statuses", "errors", "severity_breakdown", "category_breakdown",
    "coverage", "explanation", "recommendation", "source", "data_origins",
}
CONTEXT = {"environment": "production", "exposure": "internet-facing", "change_status": "new"}


class NeverCalled:
    def scan(self, *args, **kwargs):  # pragma: no cover - failing is the point
        raise AssertionError("manual upload must not use the repository-scan service")


@pytest.fixture()
def storage(tmp_path) -> StorageService:
    engine = make_engine(f"sqlite:///{(tmp_path / 'test.db').as_posix()}")
    Base.metadata.create_all(engine)
    return StorageService(make_session_factory(engine))


def _client(storage: StorageService, app_env: str = "test") -> TestClient:
    app = create_app(AppSettings(_env_file=None, app_name="XPRisk", app_env=app_env, database_url="sqlite:///",
                                 xprisk_api_token="t0ken-for-production-start" if app_env == "production" else None),
                     scan_service=ScanService(storage=storage))
    app.state.repository_scan_service = NeverCalled()
    return TestClient(app)


def _report(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


@pytest.mark.integration
@pytest.mark.fixture
@pytest.mark.parametrize("origin", ["REAL", "FIXTURE"])
def test_manual_upload_contract_is_unchanged(storage, origin):
    body = {
        "reports": {
            "gitleaks": {"data_origin": origin, "report": _report(GITLEAKS)},
            "checkov": {"data_origin": origin, "report": _report(CHECKOV)},
        },
        "failed_scanners": {"trivy": {"status": "UNAVAILABLE", "error": "not run"}},
        "context": CONTEXT,
        "branch": "main",
        "commit_id": "abc123",
    }
    response = _client(storage).post("/risk/evaluate", json=body)
    assert response.status_code == 201, response.text
    result = response.json()

    assert set(result) == EVALUATE_RESPONSE_FIELDS
    assert result["source"] == "evaluate"
    assert result["data_origins"] == {"gitleaks": origin, "checkov": origin}
    assert result["statuses"]["trivy"] == "UNAVAILABLE"
    assert result["coverage"]["level"] == "PARTIAL"

    # Same reports through the service directly: the HTTP path adds nothing.
    expected = ScanService(storage=storage).evaluate(EvaluateRequest(
        reports=(ScannerReport("gitleaks", origin, _report(GITLEAKS)), ScannerReport("checkov", origin, _report(CHECKOV))),
        failures=(ScannerFailure("trivy", "UNAVAILABLE", "not run"),),
        environment="production", exposure="internet-facing", change_status="new",
    ))
    assert (result["risk_score"], result["decision"], result["score_decision"], result["finding_count"]) == (
        expected.risk_score, expected.decision, expected.score_decision, expected.finding_count)


@pytest.mark.integration
@pytest.mark.fixture
def test_a_manual_upload_is_stored_once_and_readable(storage):
    client = _client(storage)
    result = client.post("/risk/evaluate", json={
        "reports": {"gitleaks": {"data_origin": "REAL", "report": _report(GITLEAKS)}}, "context": CONTEXT,
    }).json()
    with storage._sf() as session:  # noqa: SLF001 - test inspection
        rows = session.query(Deployment).all()
        assert [(d.id, d.assessment_source) for d in rows] == [(result["deployment_id"], "evaluate")]
    for path in (f"/deployments/{result['deployment_id']}", f"/risk/{result['deployment_id']}",
                 f"/explanation/{result['deployment_id']}", f"/deployments/{result['deployment_id']}/findings"):
        assert client.get(path).status_code == 200, path


@pytest.mark.integration
def test_a_malformed_manual_report_is_still_refused_and_nothing_is_stored(storage):
    response = _client(storage).post("/risk/evaluate", json={
        "reports": {"gitleaks": {"data_origin": "REAL", "report": {"not": "a gitleaks report"}}}})
    assert response.status_code == 422
    with storage._sf() as session:  # noqa: SLF001
        assert session.query(Deployment).count() == 0


@pytest.mark.integration
def test_fixture_replay_through_scan_is_still_refused_in_production(storage):
    app = create_app(AppSettings(_env_file=None, app_name="XPRisk", app_env="production", database_url="sqlite:///",
                                 xprisk_api_token="t0ken-for-production-start"),
                     scan_service=ScanService(storage=storage, fixture_policy=FixturePolicy.for_environment("production")))
    response = TestClient(app).post(
        "/scan", headers={"Authorization": "Bearer t0ken-for-production-start"},
        json={"gitleaks": True, "fixtures": {"gitleaks": "fixtures/gitleaks/secrets_detected.json"}})
    assert response.status_code == 403
