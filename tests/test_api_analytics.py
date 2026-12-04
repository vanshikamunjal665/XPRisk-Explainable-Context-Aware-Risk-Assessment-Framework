"""``/analytics`` endpoints (Phase 17).

End-to-end cases go through ``POST /risk/evaluate``, so the save path's
lifecycle processing is exercised as deployed. Deeper histories are seeded
with :func:`tests.test_finding_lifecycle.seed`.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import event

from backend.app.config import AppSettings
from backend.app.main import create_app
from backend.app.security import token_digest
from tests.test_finding_lifecycle import seed

pytestmark = [pytest.mark.integration]

ENDPOINTS = [
    "/analytics/overview",
    "/analytics/findings/lifecycle",
    "/analytics/findings/new",
    "/analytics/findings/resolved",
    "/analytics/findings/recurring",
    "/analytics/risk-trends",
    "/analytics/scanners",
    "/analytics/assessments/1/comparison",
]
PROJECT = "acme/app"


def leak(line: int) -> dict:
    """A synthetic Gitleaks result; the line number gives it its own stable id."""

    return {"Description": "synthetic test secret", "StartLine": line, "EndLine": line, "StartColumn": 1,
            "EndColumn": 20, "Match": "REDACTED", "Secret": "REDACTED", "File": "app/settings.env",
            "RuleID": "generic-api-key", "Entropy": 4.0, "Commit": "", "Message": "", "Date": "", "Author": "",
            "Email": "", "Tags": []}


def evaluate(api, lines, *, project=PROJECT, origin="REAL", exposure="internal", failed=None, branch="main"):
    body = {
        "branch": branch,
        "reports": {"gitleaks": {"data_origin": origin, "report": [leak(n) for n in lines]}},
        "context": {"environment": "staging", "exposure": exposure, "change_status": "new"},
    }
    if project is not None:
        body["project"] = project
    if failed:
        body["failed_scanners"] = {name: {"status": "FAILED", "error": "boom"} for name in failed}
    response = api.post("/risk/evaluate", json=body)
    assert response.status_code == 201, response.text
    return response.json()["deployment_id"]


def get(api, path, **params):
    response = api.get(path, params=params)
    assert response.status_code == 200, response.text
    return response.json()


# -- empty history -----------------------------------------------------------------------


def test_every_endpoint_answers_an_empty_history_honestly(api):
    overview = get(api, "/analytics/overview")
    assert overview["empty"] is True and overview["assessments"] == 0 and overview["latest"] is None
    assert overview["message"]
    assert get(api, "/analytics/findings/lifecycle")["total"] == 0
    for state in ("new", "resolved", "recurring"):
        assert get(api, f"/analytics/findings/{state}")["items"] == []
    assert get(api, "/analytics/risk-trends")["points"] == []
    scanners = get(api, "/analytics/scanners")["scanners"]
    assert {s["tool"] for s in scanners} == {"GITLEAKS", "TRIVY", "CHECKOV", "SONARQUBE"}
    for s in scanners:  # no data is not zero findings
        assert s["data"] == "NO_DATA" and s["status_counts"] is None and s["open_by_severity"] is None
    assert api.get("/analytics/assessments/1/comparison").status_code == 404


# -- end to end --------------------------------------------------------------------------


def test_resolution_and_recurrence_through_the_api(api):
    first = evaluate(api, [10, 20])
    second = evaluate(api, [10])
    third = evaluate(api, [10, 20])

    assert get(api, f"/deployments/{first}")["project"] == PROJECT
    resolved = get(api, "/analytics/findings/resolved")
    assert resolved["total"] == 1 and resolved["items"][0]["deployment_id"] == second
    assert resolved["items"][0]["baseline_deployment_id"] == first
    recurring = get(api, "/analytics/findings/recurring")
    assert recurring["total"] == 1 and recurring["items"][0]["deployment_id"] == third
    assert get(api, "/analytics/findings/new")["total"] == 0  # the first assessment is UNKNOWN, not NEW

    lifecycle = get(api, "/analytics/findings/lifecycle")
    assert lifecycle["counts"]["RECURRING"] == 1 and lifecycle["counts"]["PERSISTENT"] == 1
    item = next(i for i in lifecycle["items"] if i["state"] == "RECURRING")
    assert (item["recurrence_count"], item["times_resolved"], item["first_seen_deployment_id"]) == (1, 1, first)

    overview = get(api, "/analytics/overview", project=PROJECT)
    assert overview["comparison_status"] == {"COMPARED": 2, "NO_BASELINE": 1, "NOT_COMPARABLE": 0}
    assert overview["latest"]["deployment_id"] == third and overview["projects"] == [PROJECT]

    points = {p["deployment_id"]: p for p in get(api, "/analytics/risk-trends")["points"]}
    assert points[first]["change"]["direction"] is None
    assert points[second]["change"]["direction"] == "improved"
    assert points[second]["change"]["risk_score_delta"] < 0
    assert points[third]["change"]["direction"] == "worsened"
    assert points[third]["lifecycle_counts"] == {"PERSISTENT": 1, "RECURRING": 1}


def test_without_a_project_nothing_is_compared(api):
    evaluate(api, [10, 20], project=None)
    second = evaluate(api, [10], project=None)
    assert get(api, "/analytics/findings/resolved")["total"] == 0
    point = next(p for p in get(api, "/analytics/risk-trends")["points"] if p["deployment_id"] == second)
    assert point["comparison_status"] == "NOT_COMPARABLE" and point["change"]["direction"] is None
    assert "no project recorded" in point["change"]["reason"]
    assert get(api, "/analytics/overview")["assessments_without_project"] == 2


def test_a_failed_scanner_never_resolves_and_a_lower_score_is_not_an_improvement(api):
    evaluate(api, [10, 20])
    partial = evaluate(api, [], failed=["trivy"])
    assert get(api, "/analytics/findings/resolved")["total"] == 0
    point = next(p for p in get(api, "/analytics/risk-trends")["points"] if p["deployment_id"] == partial)
    assert point["assessment_state"] == "INCOMPLETE" and point["coverage_level"] == "PARTIAL"
    assert point["change"]["direction"] is None and "PARTIAL" in point["change"]["reason"]


def test_real_is_never_compared_with_fixture_through_the_api(api):
    evaluate(api, [10, 20], origin="FIXTURE")
    real = evaluate(api, [10])
    comparison = get(api, f"/analytics/assessments/{real}/comparison")
    assert comparison["status"] == "NO_BASELINE" and comparison["compatible"] is False
    assert get(api, "/analytics/findings/resolved")["total"] == 0


def test_a_context_change_is_not_called_an_improvement(api):
    evaluate(api, [10], exposure="internet-facing")
    second = evaluate(api, [10], exposure="internal")
    point = next(p for p in get(api, "/analytics/risk-trends")["points"] if p["deployment_id"] == second)
    assert point["comparison_status"] == "COMPARED"
    assert point["change"]["direction"] is None and "exposure" in point["change"]["reason"]


def test_branches_are_separate_histories(api):
    evaluate(api, [10, 20], branch="main")
    evaluate(api, [10], branch="feature")
    assert get(api, "/analytics/findings/resolved")["total"] == 0
    assert get(api, "/analytics/findings/lifecycle", branch="feature")["total"] == 1


def test_the_assessment_survives_a_lifecycle_failure_and_analytics_catches_up(api, api_service, monkeypatch):
    from backend.app.services import history_service

    def boom(self, deployment_id):
        raise RuntimeError("lifecycle down")

    monkeypatch.setattr(history_service.HistoryService, "process", boom)
    first = evaluate(api, [10])
    monkeypatch.undo()
    assert get(api, f"/deployments/{first}")["id"] == first
    assert get(api, "/analytics/overview")["comparison_status"]["NO_BASELINE"] == 1


# -- comparison --------------------------------------------------------------------------


def test_comparison_stored_and_requested(api):
    first = evaluate(api, [10, 20])
    second = evaluate(api, [10, 30])
    stored = get(api, f"/analytics/assessments/{second}/comparison")
    assert (stored["mode"], stored["status"], stored["baseline"]["deployment_id"]) == ("stored", "COMPARED", first)
    assert {k: v["total"] for k, v in stored["groups"].items() if v["total"]} == \
        {"NEW": 1, "PERSISTENT": 1, "RESOLVED": 1}
    assert "does not prove" in stored["note"]

    requested = get(api, f"/analytics/assessments/{second}/comparison", against=first)
    assert requested["mode"] == "requested" and requested["compatible"] is True
    assert {k: v["total"] for k, v in requested["groups"].items()} == {"NEW": 1, "PERSISTENT": 1, "RESOLVED": 1}


def test_an_incompatible_comparison_is_explained_not_computed(api):
    other = evaluate(api, [10], project="acme/other")
    mine = evaluate(api, [10])
    body = get(api, f"/analytics/assessments/{mine}/comparison", against=other)
    assert body["compatible"] is False and body["groups"] is None
    assert any("different project" in r for r in body["reasons"])
    assert api.get(f"/analytics/assessments/{mine}/comparison", params={"against": 999999}).status_code == 404


# -- pagination, filters, validation -----------------------------------------------------


def test_lifecycle_pagination_is_complete_and_stable(api, migrated_storage):
    seed(migrated_storage, 0, [f"u{i}" for i in range(7)], project=PROJECT)
    pages = [get(api, "/analytics/findings/lifecycle", limit=3, offset=o) for o in (0, 3, 6)]
    uids = [i["finding_uid"] for p in pages for i in p["items"]]
    assert all(p["total"] == 7 for p in pages) and sorted(uids) == sorted(f"u{i}" for i in range(7))
    assert len(set(uids)) == 7


def test_event_pagination_and_filters(api, migrated_storage):
    seed(migrated_storage, 0, [f"u{i}" for i in range(5)])
    seed(migrated_storage, 1, [])
    seed(migrated_storage, 2, ["x"], project="acme/other")
    first = get(api, "/analytics/findings/resolved", limit=2)
    second = get(api, "/analytics/findings/resolved", limit=2, offset=2)
    assert first["total"] == 5 and len(first["items"]) == 2 and len(second["items"]) == 2
    assert not {i["finding_uid"] for i in first["items"]} & {i["finding_uid"] for i in second["items"]}
    assert first["by_tool"] == {"GITLEAKS": 5}
    assert get(api, "/analytics/findings/resolved", project="acme/other")["total"] == 0
    assert get(api, "/analytics/findings/lifecycle", state="RESOLVED", tool="GITLEAKS")["total"] == 5
    assert get(api, "/analytics/findings/lifecycle", state="RESOLVED", tool="TRIVY")["total"] == 0


def test_scanner_analytics_breakdowns_and_missing_data(api, migrated_storage):
    statuses = {"trivy": "SUCCESS", "checkov": "SUCCESS"}
    seed(migrated_storage, 0, [("TRIVY", "t1"), ("TRIVY", "t2"), ("CHECKOV", "c1")], statuses=statuses)
    seed(migrated_storage, 1, [("TRIVY", "t1")], statuses={"trivy": "SUCCESS", "checkov": "FAILED"})
    body = get(api, "/analytics/scanners")
    by_tool = {s["tool"]: s for s in body["scanners"]}
    assert by_tool["TRIVY"]["breakdown_by"] == "package"
    assert {b["package"] for b in by_tool["TRIVY"]["breakdown"]} == {"pkg-t1", "pkg-t2"}
    assert by_tool["CHECKOV"]["status_counts"] == {"SUCCESS": 1, "FAILED": 1}
    assert [h["status"] for h in by_tool["CHECKOV"]["coverage_history"]] == ["FAILED", "SUCCESS"]
    assert by_tool["GITLEAKS"]["data"] == "NO_DATA" and by_tool["GITLEAKS"]["lifecycle_events"] is None
    assert body["assessments_considered"] == 2 and body["truncated"] is False


@pytest.mark.parametrize("path", [
    "/analytics/findings/lifecycle?state=OPEN",
    "/analytics/findings/lifecycle?limit=0",
    "/analytics/findings/lifecycle?limit=1001",
    "/analytics/findings/lifecycle?offset=-1",
    "/analytics/findings/lifecycle?tool=NMAP",
    "/analytics/findings/lifecycle?data_origin=SYNTHETIC",
    "/analytics/findings/new?since=2026-02-01&until=2026-01-01",
    "/analytics/findings/resolved?deployment_id=0",
    "/analytics/findings/recurring?severity=URGENT",
    "/analytics/risk-trends?since=yesterday",
    "/analytics/risk-trends?environment=moon",
    "/analytics/overview?project=",
    "/analytics/overview?branch=" + "x" * 256,
    "/analytics/overview?source=manual",
    "/analytics/scanners?limit=5000",
    "/analytics/assessments/0/comparison",
    "/analytics/assessments/abc/comparison",
    "/analytics/assessments/1/comparison?against=-3",
])
def test_invalid_parameters_are_422(api, path):
    assert api.get(path).status_code == 422, path


def test_project_is_validated_on_write(api):
    for bad in ["", " padded ", "x" * 256]:
        response = api.post("/risk/evaluate", json={"project": bad, "reports": {
            "gitleaks": {"data_origin": "REAL", "report": []}}})
        assert response.status_code == 422, bad


# -- performance -------------------------------------------------------------------------


def _statements(storage, call) -> int:
    engine = storage.session_factory.kw["bind"]
    seen = []

    def count(*_args):
        seen.append(1)

    event.listen(engine, "before_cursor_execute", count)
    try:
        call()
    finally:
        event.remove(engine, "before_cursor_execute", count)
    return len(seen)


@pytest.mark.parametrize("path", ["/analytics/findings/lifecycle", "/analytics/findings/resolved",
                                  "/analytics/risk-trends", "/analytics/scanners", "/analytics/overview"])
def test_query_count_does_not_grow_with_the_result(api, migrated_storage, path):
    seed(migrated_storage, 0, ["a", "b"])
    seed(migrated_storage, 1, [])
    get(api, path)  # catch-up processing happens here, not in the measured calls
    small = _statements(migrated_storage, lambda: get(api, path))
    seed(migrated_storage, 2, [f"u{i}" for i in range(30)])
    seed(migrated_storage, 3, [])
    get(api, path)
    large = _statements(migrated_storage, lambda: get(api, path))
    assert large == small, f"{path}: {small} statements for a small history, {large} for a large one"


# -- authentication and authorisation ----------------------------------------------------

READER, WRITER = "reader-" + "r" * 40, "writer-" + "w" * 40


@pytest.fixture()
def protected(migrated_url, tmp_path):
    future = (datetime.now(timezone.utc) + timedelta(days=1)).isoformat()
    path = tmp_path / "tokens.json"
    path.write_text(json.dumps({"tokens": [
        {"name": "dashboard", "sha256": token_digest(READER).hex(), "scopes": ["read"], "expires_at": future},
        {"name": "submitter", "sha256": token_digest(WRITER).hex(), "scopes": ["write"]},
    ]}), encoding="utf-8")
    settings = AppSettings(_env_file=None, app_name="XPRisk", app_env="production", database_url=migrated_url,
                           xprisk_api_tokens_file=path, xprisk_auth_max_failures=1000)
    with TestClient(create_app(settings)) as client:
        yield client


@pytest.mark.parametrize("path", ENDPOINTS)
def test_analytics_requires_a_valid_read_token(protected, path):
    assert protected.get(path).status_code == 401
    assert protected.get(path, headers={"Authorization": "Bearer wrong-token"}).status_code == 401
    assert protected.get(path, headers={"Authorization": f"Bearer {WRITER}"}).status_code == 403
    expected = 404 if "/assessments/" in path else 200
    assert protected.get(path, headers={"Authorization": f"Bearer {READER}"}).status_code == expected
