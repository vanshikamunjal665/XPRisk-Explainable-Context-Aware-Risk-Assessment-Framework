"""Complete, atomic assessment persistence (Sprint 3, B1 + A7).

B1 - everything needed to reconstruct a historical assessment is stored: both
decisions, all scores, the full context, the settings snapshot, scanner coverage
and statuses, stable finding ids and every per-finding contribution. The test
of "everything" is behavioural: the explanation and recommendation rebuilt from
the database alone must equal the ones computed live, field for field, without
rerunning a scanner or re-scoring a finding.

A7 - the deployment, its findings and its risk factors are written in one
transaction. A failure injected at any insert leaves no partial deployment.

Every database test runs on SQLite and, when ``XPRISK_TEST_POSTGRES_URL`` is
set, on PostgreSQL, against a schema built by the Alembic migrations.
"""

from __future__ import annotations

import dataclasses
import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import event, func, select

from backend.app.config import AppSettings
from backend.app.database.database import make_engine, make_session_factory
from backend.app.main import create_app
from backend.app.models import Deployment, Finding, RiskFactor
from backend.app.models.models import ASSESSMENT_RECORD_VERSION
from backend.app.services.scan_service import ScanRequest, ScanService
from backend.app.services.storage_service import IncompleteAssessmentRecord, StorageService
from normalizer.models import Category, Severity, XPRiskFinding
from normalizer.normalizer import FINDING_ID_SCHEME
from risk_engine.coverage import CoveragePolicy, evaluate_coverage
from risk_engine.engine import RiskEngine
from risk_engine.settings import RiskSettings
from risk_engine.thresholds import Decision
from scanners.base import DataOrigin, ScannerResult, ScannerStatus
from scanners.scanner_service import ScannerService

REPO_ROOT = Path(__file__).resolve().parent.parent
FIX = REPO_ROOT / "fixtures"
FIXTURES = {
    "gitleaks": str(FIX / "gitleaks/secrets_detected.json"),
    "trivy": str(FIX / "trivy/sample_image_scan.json"),
    "checkov": str(FIX / "checkov/terraform_insecure.json"),
    "sonarqube": str(FIX / "sonarqube/issues_sample.json"),
}


class Unavailable:
    """A scanner adapter that is not installed. Never executes anything."""

    def __init__(self, name: str) -> None:
        self._result = ScannerResult(
            name, ScannerStatus.UNAVAILABLE, DataOrigin.REAL, "<fake>", error=f"{name} not installed"
        )

    def _get(self, *args, **kwargs) -> ScannerResult:
        return self._result

    scan = scan_image = fetch = scan_fixture = _get


def _service(storage: StorageService, *, settings: RiskSettings | None = None, scanners=None) -> ScanService:
    return ScanService(
        storage=storage,
        scanner_service=scanners or ScannerService(),
        engine=RiskEngine(settings),
        coverage_policy=CoveragePolicy(),
    )


def _request(selected=("gitleaks", "trivy", "checkov", "sonarqube"), **context) -> ScanRequest:
    return ScanRequest(
        commit_id="deadbeef",
        branch="main",
        environment=context.get("environment", "production"),
        exposure=context.get("exposure", "internet-facing"),
        change_status=context.get("change_status", "new"),
        fixtures={name: FIXTURES[name] for name in selected if name in FIXTURES},
        **{name: True for name in selected},
    )


def _counts(storage: StorageService) -> tuple[int, int, int]:
    with storage._sf() as s:
        return tuple(s.scalar(select(func.count()).select_from(m)) for m in (Deployment, Finding, RiskFactor))


# -- B1: the stored record is complete ---------------------------------------------


@pytest.mark.fixture
@pytest.mark.integration
def test_every_assessment_field_survives_the_round_trip(migrated_storage):
    outcome = _service(migrated_storage).assess(_request())
    live = outcome.assessment

    stored = migrated_storage.load_assessment(outcome.deployment_id)
    dep = stored.deployment

    assert dep.record_version == ASSESSMENT_RECORD_VERSION
    assert dep.finding_id_scheme == FINDING_ID_SCHEME
    # decisions
    assert dep.decision == outcome.decision
    assert dep.score_decision == outcome.score_decision == live.decision.value
    # scores, exactly
    assert dep.risk_score == live.risk_score
    assert dep.risk_score_unrounded == live.risk_score_unrounded
    assert dep.base_score == live.base_score
    assert dep.total_raw == live.total_raw
    assert dep.finding_count == live.finding_count == 679
    # context
    assert (dep.environment, dep.exposure, dep.change_status) == ("production", "internet-facing", "new")
    assert dep.internet_exposed is True
    assert (dep.commit_id, dep.branch) == ("deadbeef", "main")
    # settings snapshot
    assert dep.risk_settings == RiskEngine().settings.to_dict()
    # coverage and statuses
    assert dep.coverage == outcome.coverage
    assert dep.scanner_statuses == outcome.statuses == {
        "gitleaks": "SUCCESS", "trivy": "SUCCESS", "checkov": "SUCCESS", "sonarqube": "SUCCESS",
    }
    assert dep.scanner_errors == outcome.errors == []


@pytest.mark.fixture
@pytest.mark.integration
def test_findings_are_stored_with_their_stable_ids(migrated_storage):
    outcome = _service(migrated_storage).assess(_request())
    stored = migrated_storage.load_assessment(outcome.deployment_id)

    uids = [f.finding_uid for f in stored.findings]
    assert len(uids) == len(set(uids)) == 679
    assert set(uids) == {c.finding_id for c in outcome.assessment.contributions}
    assert all(uid.startswith("xprisk-") for uid in uids)


@pytest.mark.fixture
@pytest.mark.integration
def test_contributions_are_stored_per_finding_in_engine_order(migrated_storage):
    outcome = _service(migrated_storage).assess(_request())
    stored = migrated_storage.load_assessment(outcome.deployment_id)

    live = [c.to_dict() for c in outcome.assessment.contributions]
    rebuilt = [c.to_dict() for c in stored.assessment.contributions]
    assert rebuilt == live

    factors = migrated_storage.get_risk_factors(outcome.deployment_id)
    assert [f.position for f in factors] == list(range(679))
    assert {f.finding_uid for f in factors} == {f.finding_uid for f in stored.findings}


@pytest.mark.fixture
@pytest.mark.integration
def test_the_rebuilt_assessment_equals_the_live_one(migrated_storage):
    outcome = _service(migrated_storage).assess(_request())
    stored = migrated_storage.load_assessment(outcome.deployment_id)

    assert stored.assessment.to_dict() == outcome.assessment.to_dict()
    assert stored.assessment.settings_snapshot == outcome.assessment.settings_snapshot
    assert stored.coverage.to_dict() == outcome.coverage


# -- stored and live explanations agree -------------------------------------------------


def _cases():
    return {
        "full coverage, production": dict(request=_request()),
        "development, internal, existing": dict(
            request=_request(("gitleaks", "checkov"), environment="development", exposure="internal",
                             change_status="existing")),
        # A clean Gitleaks run scores SAFE; Trivy not completing must raise that.
        "partial coverage raises the decision": dict(
            request=ScanRequest(gitleaks=True, trivy=True, fixtures={
                "gitleaks": str(FIX / "gitleaks/secrets_clean.json")}),
            scanners=ScannerService(trivy=Unavailable("trivy"))),
        "no coverage": dict(
            request=_request(("trivy",), environment="staging", exposure="internal"),
            scanners=ScannerService(trivy=Unavailable("trivy"))),
        "nothing selected": dict(request=_request(())),
        "clean scan": dict(request=ScanRequest(gitleaks=True, fixtures={
            "gitleaks": str(FIX / "gitleaks/secrets_clean.json")})),
    }


@pytest.mark.integration
@pytest.mark.fixture
@pytest.mark.parametrize("case", list(_cases()))
def test_stored_and_live_explanations_agree(migrated_storage, case):
    spec = _cases()[case]
    outcome = _service(migrated_storage, scanners=spec.get("scanners")).assess(spec["request"])

    stored = migrated_storage.load_assessment(outcome.deployment_id)

    assert stored.decision == outcome.decision
    assert stored.score_decision == outcome.score_decision
    assert stored.statuses == outcome.statuses
    assert stored.errors == outcome.errors
    assert stored.explanation().to_dict() == outcome.explanation.to_dict()
    assert stored.recommendation().to_dict() == outcome.recommendation.to_dict()


@pytest.mark.integration
@pytest.mark.fixture
def test_the_partial_coverage_case_really_raised_the_decision(migrated_storage):
    spec = _cases()["partial coverage raises the decision"]
    outcome = _service(migrated_storage, scanners=spec["scanners"]).assess(spec["request"])
    stored = migrated_storage.load_assessment(outcome.deployment_id)

    assert stored.coverage.level.value == "PARTIAL"
    assert stored.score_decision == "SAFE"
    assert stored.decision == "WARNING"
    assert stored.errors and stored.errors[0]["scanner"] == "trivy"
    assert "raised by incomplete scanner coverage" in stored.explanation().headline


@pytest.mark.fixture
@pytest.mark.integration
def test_a_stored_explanation_is_immune_to_later_settings_changes(migrated_storage):
    """The settings snapshot, not today's configuration, explains a past score."""

    strict = RiskSettings(threshold_safe=5.0, threshold_warning=10.0)
    outcome = _service(migrated_storage, settings=strict).assess(_request(("gitleaks",)))
    stored = migrated_storage.load_assessment(outcome.deployment_id)

    assert stored.deployment.risk_settings["threshold_safe"] == 5.0
    assert stored.explanation().to_dict() == outcome.explanation.to_dict()
    # Re-scoring the same findings under the defaults would say something else.
    default_outcome = _service(migrated_storage).assess(_request(("gitleaks",)))
    assert default_outcome.score_decision != outcome.score_decision
    assert migrated_storage.load_assessment(outcome.deployment_id).score_decision == outcome.score_decision


@pytest.mark.fixture
@pytest.mark.integration
def test_the_api_response_matches_the_stored_explanation(migrated_storage):
    client = TestClient(create_app(
        AppSettings(app_name="XPRisk", app_env="test"), scan_service=_service(migrated_storage)))
    response = client.post("/scan", json={
        "gitleaks": True, "checkov": True,
        "fixtures": {"gitleaks": FIXTURES["gitleaks"], "checkov": FIXTURES["checkov"]},
        "context": {"environment": "staging", "exposure": "internet-facing", "change_status": "new"},
    })
    assert response.status_code == 201, response.text
    body = response.json()

    stored = migrated_storage.load_assessment(body["deployment_id"])
    as_json = json.loads(json.dumps(dataclasses.asdict(stored.explanation())))
    assert as_json == body["explanation"]
    assert stored.decision == body["decision"]
    assert stored.deployment.coverage == body["coverage"]


@pytest.mark.integration
def test_a_long_label_is_kept_whole(migrated_storage):
    """``factor_name`` is VARCHAR(128); PostgreSQL rejects longer values outright."""

    description = "x" * 300
    finding = XPRiskFinding(id="xprisk-long", tool="SONARQUBE", category=Category.SOURCE_CODE,
                            severity=Severity.HIGH, description=description)
    risk = RiskEngine()
    assessment = risk.assess([finding], risk.context_model.build(
        environment="development", exposure="internal", change_status="new"))
    deployment = migrated_storage.save_assessment(
        assessment=assessment, findings=[finding], coverage=evaluate_coverage({"sonarqube": "SUCCESS"}))

    stored = migrated_storage.load_assessment(deployment.id)
    assert stored.assessment.contributions[0].label == description
    assert len(migrated_storage.get_risk_factors(deployment.id)[0].factor_name) == 128


@pytest.mark.integration
def test_a_missing_deployment_loads_as_none(migrated_storage):
    assert migrated_storage.load_assessment(999_999) is None


@pytest.mark.integration
def test_a_pre_sprint_3_row_is_refused_not_invented(migrated_storage):
    legacy = migrated_storage.create_deployment(environment="production", risk_score=80.0, decision="BLOCK")
    with pytest.raises(IncompleteAssessmentRecord, match="record_version is NULL"):
        migrated_storage.load_assessment(legacy.id)


# -- A7: one transaction ------------------------------------------------------------------


class InjectedFailure(RuntimeError):
    pass


@pytest.fixture()
def fail_on_insert():
    """Make the Nth insert of a given model raise, then always remove the hook."""

    installed: list[tuple] = []

    def install(model, *, after: int = 0):
        seen = {"n": 0}

        def before_insert(mapper, connection, target):
            seen["n"] += 1
            if seen["n"] > after:
                raise InjectedFailure(f"injected failure inserting {model.__name__} #{seen['n']}")

        event.listen(model, "before_insert", before_insert)
        installed.append((model, before_insert))

    yield install
    for model, fn in installed:
        event.remove(model, "before_insert", fn)


@pytest.mark.fixture
@pytest.mark.integration
@pytest.mark.parametrize(
    ("model", "after"),
    [
        (Deployment, 0),     # the very first write
        (Finding, 0),        # deployment written, first finding fails
        (Finding, 300),      # 300 findings written, the 301st fails
        (RiskFactor, 0),     # every finding written, first contribution fails
        (RiskFactor, 678),   # all but the last contribution written
    ],
    ids=["deployment", "first-finding", "mid-findings", "first-factor", "last-factor"],
)
def test_a_failed_write_leaves_no_partial_deployment(migrated_storage, fail_on_insert, model, after):
    service = _service(migrated_storage)
    kept = service.assess(_request(("gitleaks",)))
    before = _counts(migrated_storage)

    fail_on_insert(model, after=after)
    with pytest.raises(InjectedFailure):
        service.assess(_request())

    assert _counts(migrated_storage) == before
    assert [d.id for d in migrated_storage.list_deployments()] == [kept.deployment_id]
    assert migrated_storage.load_assessment(kept.deployment_id).explanation().to_dict() == \
        kept.explanation.to_dict()


@pytest.mark.fixture
@pytest.mark.integration
def test_a_failure_at_commit_rolls_everything_back(migrated_storage, monkeypatch):
    from sqlalchemy.orm import Session

    def failing_commit(self):
        raise InjectedFailure("injected failure at commit")

    monkeypatch.setattr(Session, "commit", failing_commit)
    with pytest.raises(InjectedFailure):
        _service(migrated_storage).assess(_request())
    monkeypatch.undo()

    assert _counts(migrated_storage) == (0, 0, 0)


@pytest.mark.fixture
@pytest.mark.integration
def test_the_api_reports_a_failed_write_and_stores_nothing(migrated_storage, fail_on_insert):
    client = TestClient(create_app(
        AppSettings(app_name="XPRisk", app_env="test"), scan_service=_service(migrated_storage)))
    fail_on_insert(RiskFactor, after=1)

    response = client.post("/scan", json={"gitleaks": True, "fixtures": {"gitleaks": FIXTURES["gitleaks"]}})

    assert response.status_code == 500
    assert response.json()["detail"] == "assessment failed: InjectedFailure"
    assert _counts(migrated_storage) == (0, 0, 0)


@pytest.mark.fixture
@pytest.mark.integration
def test_successful_assessments_commit_all_rows_together(migrated_storage):
    outcome = _service(migrated_storage).assess(_request(("gitleaks", "checkov")))
    assert _counts(migrated_storage) == (1, 26, 26)
    assert outcome.finding_count == 26


@pytest.mark.integration
def test_save_assessment_stores_the_coverage_adjusted_decision(migrated_storage):
    risk = RiskEngine()
    assessment = risk.assess([], risk.context_model.build(
        environment="development", exposure="internal", change_status="new"))
    coverage = evaluate_coverage({"trivy": "UNAVAILABLE"})

    deployment = migrated_storage.save_assessment(assessment=assessment, findings=[], coverage=coverage)

    assert assessment.decision is Decision.SAFE
    assert deployment.decision == "BLOCK"
    assert deployment.score_decision == "SAFE"
