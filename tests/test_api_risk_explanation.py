"""``GET /risk/{id}`` and ``GET /explanation/{id}`` (Sprint 4).

The central claim: what these endpoints return is the stored assessment, not a
recomputation. Proven three ways:

1. The values equal what ``POST /scan`` returned and what the rows hold.
2. With the scanner, normalizer and scoring entry points booby-trapped to raise,
   both endpoints still answer: nothing was rerun or rescored.
3. After the process risk settings change, a stored explanation is unchanged,
   while a fresh scan under the new settings is different.
"""

from __future__ import annotations

import pytest

from tests.test_api_deployments import CHECKOV, SECRETS, SECRETS_CLEAN, TRIVY, scan

#: Test categories (README section 15): see `pytest -m <marker>`.
pytestmark = [pytest.mark.integration]


@pytest.mark.fixture
def test_risk_matches_the_scan_response_and_the_stored_rows(api, migrated_storage):
    body = scan(api, environment="production", exposure="internet-facing", gitleaks=SECRETS, checkov=CHECKOV)
    risk = api.get(f"/risk/{body['deployment_id']}").json()

    for field in ("risk_score", "decision", "score_decision", "base_score", "total_raw", "finding_count",
                  "severity_breakdown", "category_breakdown", "coverage"):
        assert risk[field] == body[field], field

    stored = migrated_storage.load_assessment(body["deployment_id"]).assessment
    assert risk["risk_score_unrounded"] == stored.risk_score_unrounded
    assert risk["uplift"] == stored.uplift.to_dict()
    assert risk["thresholds"] == {"safe": 30.0, "warning": 70.0}
    assert risk["settings_snapshot"] == stored.settings_snapshot

    factors = {f.finding_uid: f.contribution for f in migrated_storage.get_risk_factors(body["deployment_id"])}
    items = risk["contributions"]["items"]
    assert risk["contributions"]["total"] == 26 == len(factors)
    assert {c["finding_id"]: c["raw_risk"] for c in items} == factors
    assert [c["rank"] for c in items] == list(range(1, 27))
    raws = [c["raw_risk"] for c in items]
    assert raws == sorted(raws, reverse=True)
    assert sum(raws) == pytest.approx(body["total_raw"])


@pytest.mark.fixture
def test_risk_contributions_paginate(api):
    body = scan(api, trivy=TRIVY)
    url = f"/risk/{body['deployment_id']}"
    first = api.get(url, params={"limit": 10}).json()["contributions"]
    second = api.get(url, params={"limit": 10, "offset": 10}).json()["contributions"]

    assert first["total"] == second["total"] == 651
    assert [c["rank"] for c in second["items"]] == list(range(11, 21))
    assert not {c["finding_id"] for c in first["items"]} & {c["finding_id"] for c in second["items"]}
    assert api.get(url, params={"limit": 1001}).status_code == 422


@pytest.mark.fixture
def test_a_clean_scan_has_no_contributions(api):
    body = scan(api, gitleaks=SECRETS_CLEAN)
    risk = api.get(f"/risk/{body['deployment_id']}").json()
    assert risk["risk_score"] == 0.0 and risk["decision"] == "SAFE"
    assert risk["contributions"] == {"items": [], "total": 0, "limit": 50, "offset": 0}


@pytest.mark.fixture
def test_the_explanation_equals_the_one_scan_returned(api):
    body = scan(api, environment="staging", exposure="internet-facing", gitleaks=SECRETS, checkov=CHECKOV)
    stored = api.get(f"/explanation/{body['deployment_id']}").json()

    assert stored["explanation"] == body["explanation"]
    assert stored["recommendation"] == body["recommendation"]
    assert stored["decision"] == body["decision"]
    assert stored["score_decision"] == body["score_decision"]
    assert stored["reconstructed"] is True


@pytest.mark.fixture
def test_nothing_is_rerun_or_rescored(api, monkeypatch):
    """Both endpoints must answer with every scoring and scanning entry point disabled."""

    body = scan(api, gitleaks=SECRETS, checkov=CHECKOV)

    def forbidden(*args, **kwargs):
        raise AssertionError("a stored assessment was recomputed")

    import normalizer.normalizer
    import risk_engine.engine
    import scanners.scanner_service

    monkeypatch.setattr(scanners.scanner_service.ScannerService, "collect", forbidden)
    monkeypatch.setattr(normalizer.normalizer, "normalize_collection", forbidden)
    monkeypatch.setattr(risk_engine.engine.RiskEngine, "assess", forbidden)

    risk = api.get(f"/risk/{body['deployment_id']}")
    explanation = api.get(f"/explanation/{body['deployment_id']}")
    assert risk.status_code == explanation.status_code == 200
    assert explanation.json()["explanation"] == body["explanation"]


@pytest.mark.fixture
def test_a_stored_explanation_survives_a_settings_change(api, api_service):
    from risk_engine.engine import RiskEngine
    from risk_engine.settings import RiskSettings

    before = scan(api, gitleaks=SECRETS)
    api_service._engine = RiskEngine(RiskSettings(threshold_safe=5.0, threshold_warning=10.0))
    after = scan(api, gitleaks=SECRETS)

    assert after["score_decision"] != before["score_decision"]
    assert api.get(f"/explanation/{before['deployment_id']}").json()["explanation"] == before["explanation"]
    assert api.get(f"/risk/{before['deployment_id']}").json()["thresholds"] == {"safe": 30.0, "warning": 70.0}


@pytest.mark.fixture
def test_coverage_raised_decisions_are_explained_from_storage(api):
    from scanners.base import DataOrigin, ScannerResult, ScannerStatus

    class Missing:
        def scan(self, *a, **k):
            return ScannerResult("trivy", ScannerStatus.UNAVAILABLE, DataOrigin.REAL, "img", error="no trivy")
        scan_image = scan

    api.app.state.scan_service._scanners.trivy = Missing()
    body = api.post("/scan", json={"gitleaks": True, "trivy": True, "trivy_image": "img",
                                   "fixtures": {"gitleaks": SECRETS_CLEAN}}).json()

    explanation = api.get(f"/explanation/{body['deployment_id']}").json()
    risk = api.get(f"/risk/{body['deployment_id']}").json()
    assert (risk["score_decision"], risk["decision"]) == ("SAFE", "WARNING")
    assert explanation["explanation"] == body["explanation"]
    assert explanation["explanation"]["coverage"]["level"] == "PARTIAL"
    assert explanation["recommendation"]["coverage_actions"]


@pytest.mark.parametrize("path", ["/risk/424242", "/explanation/424242"])
def test_unknown_ids_are_404(api, path):
    response = api.get(path)
    assert response.status_code == 404
    assert response.json() == {"detail": "deployment 424242 not found"}


@pytest.mark.parametrize("prefix", ["/risk", "/explanation"])
def test_a_pre_sprint_3_row_is_409_not_invented(api, migrated_storage, prefix):
    legacy = migrated_storage.create_deployment(environment="production", risk_score=80.0, decision="BLOCK")
    response = api.get(f"{prefix}/{legacy.id}")
    assert response.status_code == 409
    assert "record_version is NULL" in response.json()["detail"]


def test_get_on_the_evaluate_route_is_405_not_a_bad_id(api):
    assert api.get("/risk/evaluate").status_code == 405
