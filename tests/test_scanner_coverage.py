"""Scanner coverage and configuration wiring (Sprint 1: tasks A1 and A3).

A1 - fail-open coverage
-----------------------
Before Sprint 1, a deployment whose every scanner was missing, crashed or was
never selected scored 0.0 and was recommended SAFE. These tests lock down the
replacement behaviour:

* ``SUCCESS`` and ``NO_FINDINGS`` are completed scans; a clean result is never
  treated as a failure.
* ``UNAVAILABLE``, ``FAILED``, ``MALFORMED`` and ``TIMEOUT`` are not.
* No completed scanner (including none selected) is never SAFE.
* Partial coverage raises the decision to the configured minimum, never lowers it.
* The score is untouched; the coverage step is reported in the explanation.

Scanner outcomes are controlled by injecting fake adapters into the *real*
``ScannerService``, so ``collect``'s own status and error bookkeeping is
exercised rather than bypassed.

A3 - configuration reaches the application
------------------------------------------
* ``XPRISK_*`` overrides change the decision produced by ``ScanService``, the
  ``POST /scan`` endpoint and the dashboard, none of which inject settings.
* ``/health`` and storage resolve the same database URL, including when it is
  set only in ``.env``.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy.engine import make_url

from backend.app.config import (
    AppSettings,
    RiskModelSettings,
    get_app_settings,
    get_coverage_policy,
    reset_settings_cache,
)
from backend.app.database.database import (
    DEFAULT_SQLITE_URL,
    Base,
    get_database_url,
    make_engine,
    make_session_factory,
)
from backend.app.main import create_app
from backend.app.services.scan_service import ScanRequest, ScanService
from backend.app.services.storage_service import StorageService
from explainability.explanation import build_explanation
from explainability.recommendation import build_recommendation
from risk_engine.coverage import (
    COMPLETED_STATUSES,
    INCOMPLETE_STATUSES,
    CoverageLevel,
    CoveragePolicy,
    evaluate_coverage,
)
from risk_engine.engine import RiskEngine
from risk_engine.thresholds import Decision
from scanners.base import DataOrigin, ScannerResult, ScannerStatus
from scanners.checkov_scanner import CheckovScanner
from scanners.gitleaks_scanner import GitleaksScanner
from scanners.scanner_service import ScannerService

REPO_ROOT = Path(__file__).resolve().parent.parent
SECRETS = str(REPO_ROOT / "fixtures/gitleaks/secrets_detected.json")
SECRETS_CLEAN = str(REPO_ROOT / "fixtures/gitleaks/secrets_clean.json")
CHECKOV_INSECURE = str(REPO_ROOT / "fixtures/checkov/terraform_insecure.json")
ALL = ("gitleaks", "trivy", "checkov", "sonarqube")
PROD_EXPOSED = {"environment": "production", "exposure": "internet-facing", "change_status": "new"}


# -- fakes and fixtures ------------------------------------------------------


class FakeAdapter:
    """Stands in for any scanner adapter and returns a preset result.

    Implements every entry point ``ScannerService`` may call, so one class can
    impersonate Gitleaks, Trivy, Checkov or SonarQube.
    """

    def __init__(self, name: str, status: ScannerStatus = ScannerStatus.UNAVAILABLE, *, result=None):
        self._result = result or ScannerResult(
            name, status, DataOrigin.REAL, "<fake>", error=f"{name} {status.value.lower()}"
        )

    def _get(self, *args, **kwargs) -> ScannerResult:
        return self._result

    scan = scan_image = fetch = scan_fixture = _get


def _real(name: str, fixture: str) -> FakeAdapter:
    """An adapter that replays a real fixture through the real parser."""

    parser = {"gitleaks": GitleaksScanner, "checkov": CheckovScanner}[name]()
    return FakeAdapter(name, result=parser.scan_fixture(fixture))


def _scanners(**adapters: FakeAdapter) -> ScannerService:
    defaults = {name: FakeAdapter(name) for name in ALL}
    defaults.update(adapters)
    return ScannerService(**defaults)


@pytest.fixture()
def storage(tmp_path) -> StorageService:
    engine = make_engine(f"sqlite:///{(tmp_path / 'coverage.db').as_posix()}")
    Base.metadata.create_all(engine)
    return StorageService(make_session_factory(engine))


@pytest.fixture()
def clean_env(monkeypatch):
    """Strip XPRISK_* and DATABASE_URL so tests see only what they set."""

    import os

    for key in list(os.environ):
        if key.upper().startswith("XPRISK_") or key.upper() == "DATABASE_URL":
            monkeypatch.delenv(key, raising=False)
    reset_settings_cache()
    yield monkeypatch
    reset_settings_cache()


def _client(storage: StorageService, scanners: ScannerService | None = None) -> TestClient:
    service = ScanService(storage=storage, scanner_service=scanners)
    app = create_app(
        AppSettings(app_name="XPRisk", app_env="test", database_url="sqlite:///"),
        scan_service=service,
    )
    return TestClient(app)


def _scan(client: TestClient, selected=ALL, context=None, fixtures=None) -> dict:
    body = {name: True for name in selected}
    body["context"] = context or PROD_EXPOSED
    if fixtures:
        body["fixtures"] = fixtures
    response = client.post("/scan", json=body)
    assert response.status_code == 201, response.text
    return response.json()


# -- status classification ---------------------------------------------------


@pytest.mark.unit
def test_every_scanner_status_is_classified():
    """No ScannerStatus may be left unclassified, or it would silently pass."""

    assert {s.value for s in ScannerStatus} == COMPLETED_STATUSES | INCOMPLETE_STATUSES
    assert not COMPLETED_STATUSES & INCOMPLETE_STATUSES


@pytest.mark.unit
@pytest.mark.parametrize("status", ["SUCCESS", "NO_FINDINGS"])
def test_completed_statuses_give_full_coverage(status):
    coverage = evaluate_coverage({"gitleaks": status})
    assert coverage.level is CoverageLevel.FULL
    assert coverage.floor is Decision.SAFE


@pytest.mark.unit
@pytest.mark.parametrize("status", sorted(INCOMPLETE_STATUSES))
def test_incomplete_statuses_give_no_coverage(status):
    coverage = evaluate_coverage({"gitleaks": status})
    assert coverage.level is CoverageLevel.NONE
    assert coverage.floor is Decision.BLOCK


@pytest.mark.unit
def test_an_unknown_status_fails_closed():
    assert evaluate_coverage({"gitleaks": "SOMETHING_NEW"}).level is CoverageLevel.NONE


@pytest.mark.unit
def test_enum_statuses_are_accepted():
    coverage = evaluate_coverage({"a": ScannerStatus.SUCCESS, "b": ScannerStatus.TIMEOUT})
    assert coverage.level is CoverageLevel.PARTIAL
    assert coverage.completed == ("a",)


@pytest.mark.unit
@pytest.mark.parametrize("score_decision", list(Decision))
def test_coverage_never_lowers_a_decision(score_decision):
    for statuses in ({"a": "SUCCESS"}, {"a": "SUCCESS", "b": "FAILED"}, {"a": "FAILED"}, {}):
        final = evaluate_coverage(statuses).apply(score_decision)
        assert final.severity_rank >= score_decision.severity_rank


@pytest.mark.unit
def test_policy_refuses_safe_for_no_coverage():
    with pytest.raises(ValueError, match="cannot be SAFE"):
        CoveragePolicy(none_decision=Decision.SAFE)


# -- A1: the scenarios, end to end through POST /scan ------------------------


@pytest.mark.integration
def test_all_scanners_unavailable_is_never_safe(storage):
    """The audit's reproduction: four UNAVAILABLE tools in production scored 0.0 SAFE."""

    body = _scan(_client(storage, _scanners()))

    assert body["statuses"] == {name: "UNAVAILABLE" for name in ALL}
    assert body["risk_score"] == 0.0, "the score itself is not changed"
    assert body["score_decision"] == "SAFE"
    assert body["decision"] == "BLOCK"
    assert body["coverage"]["level"] == "NONE"
    assert body["coverage"]["completed"] == []
    assert len(body["coverage"]["incomplete"]) == 4
    assert storage.list_deployments()[0].decision == "BLOCK", "the gate reads the stored value"


@pytest.mark.integration
@pytest.mark.parametrize(
    "status", [ScannerStatus.FAILED, ScannerStatus.MALFORMED, ScannerStatus.TIMEOUT]
)
def test_all_scanners_failed_is_never_safe(storage, status):
    scanners = _scanners(**{name: FakeAdapter(name, status) for name in ALL})
    body = _scan(_client(storage, scanners))

    assert set(body["statuses"].values()) == {status.value}
    assert body["decision"] == "BLOCK"
    assert body["coverage"]["level"] == "NONE"


@pytest.mark.integration
def test_a_crashing_adapter_counts_as_failed(storage):
    """An adapter that raises is turned into FAILED by collect, and is not coverage."""

    class Exploding(FakeAdapter):
        def _get(self, *args, **kwargs):
            raise RuntimeError("boom")

        scan = scan_image = fetch = scan_fixture = _get

    body = _scan(_client(storage, _scanners(gitleaks=Exploding("gitleaks"))), selected=("gitleaks",))
    assert body["statuses"] == {"gitleaks": "FAILED"}
    assert body["decision"] == "BLOCK"


@pytest.mark.integration
def test_selecting_no_scanner_is_never_safe(storage):
    body = _scan(_client(storage), selected=())

    assert body["statuses"] == {}
    assert body["score_decision"] == "SAFE"
    assert body["decision"] == "BLOCK"
    assert body["coverage"]["level"] == "NONE"
    assert "no scanner was selected" in body["coverage"]["reason"]
    assert storage.list_deployments()[0].decision == "BLOCK"


@pytest.mark.integration
@pytest.mark.fixture
def test_partial_failure_raises_a_safe_score_to_warning(storage):
    """Gitleaks ran clean, Trivy did not: the clean score must not read as SAFE."""

    scanners = _scanners(gitleaks=_real("gitleaks", SECRETS_CLEAN))
    body = _scan(_client(storage, scanners), selected=("gitleaks", "trivy"))

    assert body["statuses"] == {"gitleaks": "NO_FINDINGS", "trivy": "UNAVAILABLE"}
    assert body["score_decision"] == "SAFE"
    assert body["decision"] == "WARNING"
    assert body["coverage"]["level"] == "PARTIAL"
    assert body["coverage"]["completed"] == ["gitleaks"]
    assert [s["scanner"] for s in body["coverage"]["incomplete"]] == ["trivy"]


@pytest.mark.integration
@pytest.mark.fixture
def test_partial_failure_never_lowers_a_block(storage):
    """24 real Checkov findings already BLOCK; a missing Trivy must not soften that."""

    scanners = _scanners(checkov=_real("checkov", CHECKOV_INSECURE))
    body = _scan(_client(storage, scanners), selected=("checkov", "trivy"))

    assert body["coverage"]["level"] == "PARTIAL"
    assert body["score_decision"] == "BLOCK"
    assert body["decision"] == "BLOCK"


@pytest.mark.integration
@pytest.mark.fixture
def test_a_successful_scan_with_zero_findings_is_safe(storage):
    """NO_FINDINGS is evidence, not a failure."""

    scanners = _scanners(gitleaks=_real("gitleaks", SECRETS_CLEAN))
    body = _scan(_client(storage, scanners), selected=("gitleaks",))

    assert body["statuses"] == {"gitleaks": "NO_FINDINGS"}
    assert body["errors"] == []
    assert body["coverage"]["level"] == "FULL"
    assert body["decision"] == body["score_decision"] == "SAFE"


@pytest.mark.integration
@pytest.mark.fixture
def test_a_successful_scan_with_findings_keeps_its_score_decision(storage):
    """Full coverage changes nothing: the documented 51.36 WARNING still holds."""

    scanners = _scanners(gitleaks=_real("gitleaks", SECRETS))
    body = _scan(_client(storage, scanners), selected=("gitleaks",))

    assert body["statuses"] == {"gitleaks": "SUCCESS"}
    assert body["risk_score"] == pytest.approx(51.36)
    assert body["coverage"]["level"] == "FULL"
    assert body["decision"] == body["score_decision"] == "WARNING"


# -- A1: the explanation and recommendation say why --------------------------


@pytest.mark.integration
def test_the_explanation_reports_the_coverage_override(storage):
    body = _scan(_client(storage, _scanners()))
    explanation = body["explanation"]

    assert explanation["decision"] == "BLOCK"
    assert explanation["score_decision"] == "SAFE"
    assert "raised by incomplete scanner coverage" in explanation["headline"]
    assert "no selected scanner completed" in explanation["summary"]
    assert "unknown, not absent" in explanation["summary"]
    steps = [d["step"] for d in explanation["derivation"]]
    assert steps == [
        "per_finding_risk",
        "normalise",
        "context_uplift",
        "final_score",
        "decision",
        "coverage",
        "final_decision",
    ]
    assert explanation["derivation"][-1]["value"] == 2.0  # BLOCK


@pytest.mark.integration
@pytest.mark.fixture
def test_the_recommendation_asks_for_coverage_first(storage):
    body = _scan(_client(storage, _scanners(gitleaks=_real("gitleaks", SECRETS_CLEAN))),
                 selected=("gitleaks", "trivy"))
    recommendation = body["recommendation"]

    assert recommendation["decision"] == "WARNING"
    assert recommendation["score_decision"] == "SAFE"
    assert recommendation["action"].startswith("Restore scanner coverage")
    assert len(recommendation["coverage_actions"]) == 1
    assert "trivy" in recommendation["coverage_actions"][0]


@pytest.mark.integration
@pytest.mark.fixture
def test_full_coverage_adds_no_coverage_actions(storage):
    body = _scan(_client(storage, _scanners(gitleaks=_real("gitleaks", SECRETS))),
                 selected=("gitleaks",))
    assert body["recommendation"]["coverage_actions"] == []
    assert not body["recommendation"]["action"].startswith("Restore")


@pytest.mark.unit
@pytest.mark.fixture
def test_the_score_can_still_be_rederived_with_coverage():
    """Coverage adds steps; it must not disturb the score arithmetic."""

    findings = ScannerService(gitleaks=GitleaksScanner()).collect(
        gitleaks=True, fixtures={"gitleaks": SECRETS}
    )
    from normalizer.normalizer import normalize_collection

    engine = RiskEngine()
    context = engine.context_model.build(**PROD_EXPOSED)
    assessment = engine.assess(normalize_collection(findings), context)
    coverage = evaluate_coverage({"gitleaks": "SUCCESS", "trivy": "UNAVAILABLE"})
    explanation = build_explanation(assessment, coverage=coverage)

    steps = {d.step: d.value for d in explanation.derivation}
    assert min(100.0, steps["normalise"] * steps["context_uplift"]) == pytest.approx(
        explanation.risk_score
    )
    assert explanation.risk_score == assessment.risk_score


@pytest.mark.unit
def test_without_coverage_the_explanation_is_unchanged():
    """Backward compatibility for every caller that does not pass coverage."""

    from normalizer.models import Category, Severity, XPRiskFinding

    engine = RiskEngine()
    context = engine.context_model.build(**PROD_EXPOSED)
    assessment = engine.assess(
        [XPRiskFinding(id="x1", tool="t", category=Category.IAC, severity=Severity.HIGH)], context
    )
    explanation = build_explanation(assessment)
    recommendation = build_recommendation(assessment)

    assert [d.step for d in explanation.derivation][-1] == "decision"
    assert explanation.coverage is None
    assert explanation.decision is assessment.decision
    assert explanation.to_dict()["score_decision"] == assessment.decision.value
    assert recommendation.coverage_actions == ()


# -- A1: the coverage policy is configurable --------------------------------


@pytest.mark.unit
def test_coverage_policy_defaults(clean_env):
    policy = get_coverage_policy()
    assert policy.none_decision is Decision.BLOCK
    assert policy.partial_decision is Decision.WARNING


@pytest.mark.integration
@pytest.mark.fixture
def test_coverage_policy_env_overrides_reach_the_decision(clean_env, storage):
    clean_env.setenv("XPRISK_COVERAGE_NONE_DECISION", "warning")
    clean_env.setenv("XPRISK_COVERAGE_PARTIAL_DECISION", "SAFE")
    reset_settings_cache()

    none = _scan(_client(storage), selected=())
    partial = _scan(
        _client(storage, _scanners(gitleaks=_real("gitleaks", SECRETS_CLEAN))),
        selected=("gitleaks", "trivy"),
    )

    assert none["decision"] == "WARNING"
    assert none["coverage"]["policy"] == {"none_decision": "WARNING", "partial_decision": "SAFE"}
    assert partial["decision"] == "SAFE"


@pytest.mark.unit
def test_a_safe_no_coverage_policy_is_rejected_at_startup(clean_env):
    clean_env.setenv("XPRISK_COVERAGE_NONE_DECISION", "SAFE")
    with pytest.raises(ValidationError, match="COVERAGE_NONE_DECISION"):
        RiskModelSettings(_env_file=None)


@pytest.mark.unit
def test_an_unknown_coverage_decision_is_rejected():
    with pytest.raises(ValidationError):
        RiskModelSettings(_env_file=None, coverage_partial_decision="MAYBE")


# -- A3: XPRISK_* settings reach the real application -----------------------

# Two real Gitleaks findings score 36.915 in development/internal: WARNING by
# default (30 <= 36.915 < 70). Moving a threshold must move the decision.
DEV_INTERNAL = {"environment": "development", "exposure": "internal", "change_status": "new"}


def _service_decision(storage: StorageService) -> str:
    outcome = ScanService(storage=storage).assess(
        ScanRequest(gitleaks=True, fixtures={"gitleaks": SECRETS}, **DEV_INTERNAL)
    )
    assert outcome.risk_score == pytest.approx(36.915)
    assert outcome.coverage["level"] == "FULL"
    return outcome.decision


@pytest.mark.integration
@pytest.mark.fixture
def test_default_thresholds_apply_when_no_variable_is_set(clean_env, storage):
    assert _service_decision(storage) == "WARNING"


@pytest.mark.integration
@pytest.mark.fixture
@pytest.mark.parametrize(
    "variable, value, expected",
    [
        ("XPRISK_THRESHOLD_SAFE", "40", "SAFE"),
        ("XPRISK_THRESHOLD_WARNING", "35", "BLOCK"),
    ],
)
def test_threshold_variables_change_the_scan_service_decision(clean_env, storage, variable, value, expected):
    clean_env.setenv(variable, value)
    reset_settings_cache()
    assert _service_decision(storage) == expected


@pytest.mark.integration
@pytest.mark.fixture
def test_threshold_variables_change_the_api_decision(clean_env, storage):
    clean_env.setenv("XPRISK_THRESHOLD_SAFE", "40")
    reset_settings_cache()

    body = _scan(
        _client(storage, _scanners(gitleaks=_real("gitleaks", SECRETS))),
        selected=("gitleaks",),
        context=DEV_INTERNAL,
    )
    assert body["risk_score"] == pytest.approx(36.915)
    assert body["decision"] == "SAFE"
    assert body["explanation"]["settings_snapshot"]["threshold_safe"] == 40.0


@pytest.mark.integration
@pytest.mark.fixture
def test_weight_variables_change_the_score(clean_env, storage):
    """Not just thresholds: every XPRISK_* scoring variable is injected."""

    clean_env.setenv("XPRISK_WEIGHT_CRITICAL", "20")
    reset_settings_cache()
    outcome = ScanService(storage=storage).assess(
        ScanRequest(gitleaks=True, fixtures={"gitleaks": SECRETS}, **DEV_INTERNAL)
    )
    assert outcome.risk_score > 36.915


@pytest.mark.integration
@pytest.mark.fixture
def test_the_dashboard_shows_the_result_of_the_apis_configuration(clean_env, storage):
    """Sprint 5: the dashboard has no scoring configuration of its own.

    It used to build its own engine from the same settings as the API, so this
    test asserted the two agreed. It now submits through ``POST /risk/evaluate``
    and displays the answer, so a threshold set for the API is the threshold the
    dashboard shows, by construction.
    """

    from dashboard.api_client import XPRiskClient
    from dashboard.service import FIXTURE_PRESETS, build_preset_request

    clean_env.setenv("XPRISK_THRESHOLD_SAFE", "40")
    reset_settings_cache()

    app = create_app(AppSettings(app_name="XPRisk", app_env="test", database_url="sqlite:///"),
                     scan_service=ScanService(storage=storage))
    preset = next(k for k in FIXTURE_PRESETS if k.startswith("Secrets"))
    shown = XPRiskClient("http://testserver", http=TestClient(app)).evaluate(build_preset_request(preset, **DEV_INTERNAL))
    direct = ScanService(storage=storage).assess(
        ScanRequest(gitleaks=True, fixtures={"gitleaks": SECRETS}, **DEV_INTERNAL)
    )

    assert shown["decision"] == direct.decision == "SAFE"  # 36.9 is SAFE only under the overridden threshold
    assert shown["risk_score"] == pytest.approx(direct.risk_score)
    assert shown["coverage"]["level"] == direct.coverage["level"] == "FULL"


@pytest.mark.integration
@pytest.mark.fixture
def test_the_dashboard_applies_coverage_to_an_unreadable_fixture(clean_env, storage, monkeypatch):
    """A preset whose file cannot be read must not render as SAFE.

    The dashboard sends the unreadable scanner as failed, and the API's coverage
    policy, not the dashboard, decides what that means.
    """

    from dashboard import service as dashboard_service
    from dashboard.api_client import XPRiskClient

    preset = next(k for k in dashboard_service.FIXTURE_PRESETS if k.startswith("Secrets"))
    broken = dashboard_service.FixturePreset(
        label=preset, fixtures={"gitleaks": "fixtures/does-not-exist.json"}, note=""
    )
    monkeypatch.setitem(dashboard_service.FIXTURE_PRESETS, preset, broken)

    body = dashboard_service.build_preset_request(preset, **DEV_INTERNAL)
    assert body["failed_scanners"]["gitleaks"]["status"] == "FAILED"

    app = create_app(AppSettings(app_name="XPRisk", app_env="test", database_url="sqlite:///"),
                     scan_service=ScanService(storage=storage))
    result = XPRiskClient("http://testserver", http=TestClient(app)).evaluate(body)

    assert result["statuses"] == {"gitleaks": "FAILED"}
    assert result["score_decision"] == "SAFE"
    assert result["decision"] == "BLOCK"


# -- A3: one database URL for /health and storage ---------------------------


@pytest.mark.unit
def test_database_url_defaults_to_the_single_declared_sqlite_url(clean_env, tmp_path):
    clean_env.chdir(tmp_path)  # no .env here
    reset_settings_cache()
    assert get_database_url() == DEFAULT_SQLITE_URL
    assert AppSettings(_env_file=None).database_url == DEFAULT_SQLITE_URL


@pytest.mark.integration
def test_database_url_from_the_environment_reaches_storage_and_health(clean_env, tmp_path):
    url = f"sqlite:///{(tmp_path / 'env.db').as_posix()}"
    clean_env.setenv("DATABASE_URL", url)
    reset_settings_cache()

    assert get_database_url() == get_app_settings().database_url == url
    assert StorageService()._sf.kw["bind"].url == make_url(url)


@pytest.mark.integration
def test_database_url_from_dot_env_reaches_storage(clean_env, tmp_path):
    """The audit's reproduction: DATABASE_URL only in .env used to be ignored by storage."""

    url = f"sqlite:///{(tmp_path / 'dotenv.db').as_posix()}"
    (tmp_path / ".env").write_text(f"DATABASE_URL={url}\n", encoding="utf-8")
    clean_env.chdir(tmp_path)
    reset_settings_cache()

    assert get_app_settings().database_url == url
    assert get_database_url() == url
    assert StorageService()._sf.kw["bind"].url == make_url(url), "storage must follow .env too"


@pytest.mark.integration
@pytest.mark.fixture
def test_the_api_writes_to_the_database_health_checks(clean_env, tmp_path):
    """No injected service: the app must build its storage from its own settings."""

    db = tmp_path / "app.db"
    url = f"sqlite:///{db.as_posix()}"
    Base.metadata.create_all(make_engine(url))
    client = TestClient(create_app(AppSettings(app_name="XPRisk", app_env="test", database_url=url)))

    assert client.get("/health").json()["database"] == "ok"
    response = client.post("/scan", json={"gitleaks": True, "fixtures": {"gitleaks": SECRETS}})
    assert response.status_code == 201, response.text

    storage = StorageService(make_session_factory(make_engine(url)))
    stored = storage.get_deployment(response.json()["deployment_id"])
    assert stored is not None
    assert stored.decision == response.json()["decision"]
    assert client.app.state.scan_service._storage._sf.kw["bind"].url == make_url(url)
