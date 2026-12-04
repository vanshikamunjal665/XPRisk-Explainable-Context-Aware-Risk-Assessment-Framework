"""``GET /deployments``, ``GET /deployments/{id}``, ``GET /deployments/{id}/findings`` (Sprint 4).

Runs on SQLite and, with ``XPRISK_TEST_POSTGRES_URL``, PostgreSQL, against a
schema built by the Alembic migrations. Every value asserted is compared with
what was written, never with a hardcoded expectation about scanner output.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
FIX = REPO_ROOT / "fixtures"
SECRETS = "fixtures/gitleaks/secrets_detected.json"
SECRETS_CLEAN = "fixtures/gitleaks/secrets_clean.json"
CHECKOV = "fixtures/checkov/terraform_insecure.json"
TRIVY = "fixtures/trivy/sample_image_scan.json"


def scan(api, *, environment="development", exposure="internal", change_status="new", branch="",
         commit_id=None, **fixtures) -> dict:
    body = {
        **{name: True for name in fixtures},
        "fixtures": fixtures,
        "context": {"environment": environment, "exposure": exposure, "change_status": change_status},
        "branch": branch,
        "commit_id": commit_id,
    }
    response = api.post("/scan", json=body)
    assert response.status_code == 201, response.text
    return response.json()


def seed_at(storage, when: datetime, *, environment="development", branch="", decision_floor=None):
    """A stored assessment with a chosen timestamp (the API always stamps 'now')."""

    from risk_engine.coverage import evaluate_coverage
    from risk_engine.engine import RiskEngine

    risk = RiskEngine()
    assessment = risk.assess([], risk.context_model.build(
        environment=environment, exposure="internal", change_status="new"))
    status = "UNAVAILABLE" if decision_floor else "NO_FINDINGS"
    return storage.save_assessment(
        assessment=assessment, findings=[], coverage=evaluate_coverage({"gitleaks": status}),
        statuses={"gitleaks": status}, branch=branch, timestamp=when, assessment_source="scan",
    )


# -- GET /deployments ---------------------------------------------------------------


@pytest.mark.integration
def test_an_empty_database_lists_nothing(api):
    response = api.get("/deployments")
    assert response.status_code == 200
    assert response.json() == {"items": [], "total": 0, "limit": 50, "offset": 0}


@pytest.mark.integration
@pytest.mark.fixture
def test_listed_deployments_match_what_was_stored(api):
    first = scan(api, gitleaks=SECRETS, branch="main", commit_id="abc")
    second = scan(api, environment="production", exposure="internet-facing", checkov=CHECKOV)

    body = api.get("/deployments").json()
    assert body["total"] == 2
    newest, oldest = body["items"]
    assert [newest["id"], oldest["id"]] == [second["deployment_id"], first["deployment_id"]]

    assert oldest["risk_score"] == first["risk_score"]
    assert oldest["decision"] == first["decision"]
    assert oldest["score_decision"] == first["score_decision"]
    assert oldest["finding_count"] == first["finding_count"]
    assert oldest["coverage_level"] == first["coverage"]["level"] == "FULL"
    assert oldest["incomplete_scanners"] == []
    assert (oldest["branch"], oldest["commit_id"]) == ("main", "abc")
    assert oldest["source"] == "scan"
    assert oldest["complete_record"] is True
    assert newest["environment"] == "production" and newest["internet_exposed"] is True
    assert datetime.fromisoformat(newest["timestamp"]).tzinfo is not None


@pytest.mark.integration
@pytest.mark.fixture
def test_an_unrecorded_branch_is_null_not_invented(api):
    scan(api, gitleaks=SECRETS)
    assert api.get("/deployments").json()["items"][0]["branch"] is None


@pytest.mark.integration
def test_pagination_walks_every_row_exactly_once(api, migrated_storage):
    base = datetime(2026, 1, 1, tzinfo=timezone.utc)
    ids = [seed_at(migrated_storage, base + timedelta(hours=i)).id for i in range(7)]

    seen = []
    for offset in range(0, 7, 3):
        page = api.get("/deployments", params={"limit": 3, "offset": offset}).json()
        assert page["total"] == 7 and page["limit"] == 3 and page["offset"] == offset
        seen += [d["id"] for d in page["items"]]
    assert seen == list(reversed(ids))
    assert api.get("/deployments", params={"offset": 50}).json()["items"] == []


@pytest.mark.integration
@pytest.mark.parametrize("limit", [0, -1, 201])
def test_page_size_is_bounded(api, limit):
    assert api.get("/deployments", params={"limit": limit}).status_code == 422


@pytest.mark.integration
def test_negative_offset_is_rejected(api):
    assert api.get("/deployments", params={"offset": -1}).status_code == 422


@pytest.mark.integration
@pytest.mark.fixture
def test_filter_by_environment_and_decision(api):
    dev = scan(api, gitleaks=SECRETS_CLEAN)
    prod = scan(api, environment="production", exposure="internet-facing", gitleaks=SECRETS)

    by_env = api.get("/deployments", params={"environment": "production"}).json()
    assert [d["id"] for d in by_env["items"]] == [prod["deployment_id"]]

    by_decision = api.get("/deployments", params={"decision": dev["decision"]}).json()
    assert dev["deployment_id"] in [d["id"] for d in by_decision["items"]]
    assert all(d["decision"] == dev["decision"] for d in by_decision["items"])

    both = api.get("/deployments", params={"environment": "production", "decision": "SAFE"}).json()
    assert both["total"] == 0 and both["items"] == []


@pytest.mark.integration
@pytest.mark.fixture
def test_filter_by_branch_and_source(api):
    scan(api, gitleaks=SECRETS, branch="main")
    scan(api, gitleaks=SECRETS, branch="feature/x")
    assert api.get("/deployments", params={"branch": "feature/x"}).json()["total"] == 1
    assert api.get("/deployments", params={"source": "scan"}).json()["total"] == 2
    assert api.get("/deployments", params={"source": "evaluate"}).json()["total"] == 0


@pytest.mark.integration
def test_filter_by_date_range(api, migrated_storage):
    base = datetime(2026, 3, 1, 12, tzinfo=timezone.utc)
    rows = [seed_at(migrated_storage, base + timedelta(days=d)).id for d in range(5)]

    params = {"since": (base + timedelta(days=1)).isoformat(), "until": (base + timedelta(days=3)).isoformat()}
    body = api.get("/deployments", params=params).json()
    assert [d["id"] for d in body["items"]] == [rows[3], rows[2], rows[1]]

    # A bound in another timezone means the same instant.
    plus_two = (base + timedelta(days=1)).astimezone(timezone(timedelta(hours=2))).isoformat()
    assert api.get("/deployments", params={"since": plus_two}).json()["total"] == 4


@pytest.mark.integration
def test_an_inverted_date_range_is_rejected(api):
    response = api.get("/deployments", params={"since": "2026-02-01T00:00:00Z", "until": "2026-01-01T00:00:00Z"})
    assert response.status_code == 422
    assert "since" in response.json()["detail"]


@pytest.mark.integration
@pytest.mark.parametrize(
    "params",
    [{"environment": "prod"}, {"decision": "MAYBE"}, {"since": "yesterday"}, {"source": "cron"}],
)
def test_invalid_filters_are_rejected(api, params):
    assert api.get("/deployments", params=params).status_code == 422


@pytest.mark.integration
@pytest.mark.fixture
def test_coverage_information_is_listed(api):
    from scanners.base import DataOrigin, ScannerResult, ScannerStatus

    class Missing:
        def scan(self, *a, **k):
            return ScannerResult("trivy", ScannerStatus.UNAVAILABLE, DataOrigin.REAL, "img", error="no trivy")
        scan_image = scan

    api.app.state.scan_service._scanners.trivy = Missing()
    body = {"gitleaks": True, "trivy": True, "trivy_image": "img", "fixtures": {"gitleaks": SECRETS_CLEAN}}
    stored = api.post("/scan", json=body).json()

    listed = api.get("/deployments").json()["items"][0]
    assert listed["coverage_level"] == "PARTIAL"
    assert listed["incomplete_scanners"] == ["trivy"]
    assert listed["decision"] == stored["decision"] == "WARNING"
    assert listed["score_decision"] == "SAFE"


# -- GET /deployments/{id} ------------------------------------------------------------


@pytest.mark.integration
@pytest.mark.fixture
def test_the_detail_is_the_complete_stored_assessment(api, migrated_storage):
    body = scan(api, environment="staging", exposure="internet-facing", change_status="existing",
                gitleaks=SECRETS, checkov=CHECKOV, branch="main", commit_id="c0ffee")
    detail = api.get(f"/deployments/{body['deployment_id']}").json()
    stored = migrated_storage.load_assessment(body["deployment_id"])

    assert detail["id"] == body["deployment_id"]
    for field in ("risk_score", "decision", "score_decision", "base_score", "total_raw", "finding_count"):
        assert detail[field] == body[field], field
    assert detail["risk_score_unrounded"] == stored.assessment.risk_score_unrounded
    assert detail["context"] == {**body["context"], "internet_exposed": True}
    assert detail["coverage"] == body["coverage"]
    assert detail["scanner_statuses"] == body["statuses"]
    assert detail["scanner_errors"] == body["errors"] == []
    assert detail["data_origins"] == {"gitleaks": "FIXTURE", "checkov": "FIXTURE"}
    assert detail["risk_settings"] == stored.assessment.settings_snapshot
    assert detail["score_snapshot"]["uplift"] == stored.assessment.uplift.to_dict()
    assert detail["finding_id_scheme"] == "v2"
    assert detail["record_version"] == 1
    assert detail["links"] == {
        "self": f"/deployments/{body['deployment_id']}",
        "findings": f"/deployments/{body['deployment_id']}/findings",
        "risk": f"/risk/{body['deployment_id']}",
        "explanation": f"/explanation/{body['deployment_id']}",
    }


@pytest.mark.integration
@pytest.mark.parametrize("path", ["/deployments/999999", "/deployments/999999/findings"])
def test_an_unknown_id_is_404(api, path):
    response = api.get(path)
    assert response.status_code == 404
    assert response.json() == {"detail": "deployment 999999 not found"}


@pytest.mark.integration
@pytest.mark.parametrize("bad", ["0", "-3", "abc", "1.5", "99999999999999"])
def test_a_malformed_id_is_rejected(api, bad):
    assert api.get(f"/deployments/{bad}").status_code in {404, 422}


@pytest.mark.integration
def test_a_pre_sprint_3_row_is_served_but_flagged_incomplete(api, migrated_storage):
    legacy = migrated_storage.create_deployment(environment="production", risk_score=80.0, decision="BLOCK")
    detail = api.get(f"/deployments/{legacy.id}").json()
    assert detail["complete_record"] is False
    assert detail["risk_score"] == 80.0 and detail["decision"] == "BLOCK"
    assert detail["exposure"] is None and detail["coverage"] is None
    assert "risk" not in detail["links"] and "explanation" not in detail["links"]


# -- GET /deployments/{id}/findings -------------------------------------------------------


@pytest.mark.integration
@pytest.mark.fixture
def test_findings_are_the_stored_findings(api, migrated_storage):
    body = scan(api, gitleaks=SECRETS, checkov=CHECKOV)
    page = api.get(f"/deployments/{body['deployment_id']}/findings").json()

    stored = migrated_storage.get_findings_for_deployment(body["deployment_id"])
    assert page["deployment_id"] == body["deployment_id"]
    assert page["total"] == len(stored) == body["finding_count"] == 26
    assert [f["finding_uid"] for f in page["items"]] == [f.finding_uid for f in stored]
    assert all(f["metadata"]["data_origin"] == "FIXTURE" for f in page["items"])


@pytest.mark.integration
@pytest.mark.fixture
def test_findings_paginate_a_large_deployment(api):
    body = scan(api, trivy=TRIVY)
    uids = []
    for offset in range(0, 651, 250):
        page = api.get(f"/deployments/{body['deployment_id']}/findings",
                       params={"limit": 250, "offset": offset}).json()
        assert page["total"] == 651
        uids += [f["finding_uid"] for f in page["items"]]
    assert len(uids) == len(set(uids)) == 651


@pytest.mark.integration
@pytest.mark.fixture
def test_findings_filters(api):
    body = scan(api, gitleaks=SECRETS, checkov=CHECKOV)
    url = f"/deployments/{body['deployment_id']}/findings"

    secrets = api.get(url, params={"tool": "GITLEAKS"}).json()
    assert secrets["total"] == 2 and {f["category"] for f in secrets["items"]} == {"SECRET"}
    assert api.get(url, params={"category": "IAC"}).json()["total"] == 24
    critical = api.get(url, params={"severity": "CRITICAL"}).json()
    assert all(f["severity"] == "CRITICAL" for f in critical["items"])
    assert api.get(url, params={"tool": "TRIVY"}).json() == {
        "deployment_id": body["deployment_id"], "items": [], "total": 0, "limit": 100, "offset": 0,
    }


@pytest.mark.integration
@pytest.mark.fixture
@pytest.mark.parametrize("params", [{"tool": "nmap"}, {"severity": "SEVERE"}, {"limit": 1001}, {"limit": 0}])
def test_findings_reject_invalid_parameters(api, params):
    body = scan(api, gitleaks=SECRETS)
    assert api.get(f"/deployments/{body['deployment_id']}/findings", params=params).status_code == 422


@pytest.mark.integration
@pytest.mark.fixture
def test_a_clean_deployment_has_an_empty_findings_page(api):
    body = scan(api, gitleaks=SECRETS_CLEAN)
    page = api.get(f"/deployments/{body['deployment_id']}/findings").json()
    assert page["items"] == [] and page["total"] == 0
