"""``GET /findings``: stored findings searched across every deployment.

Runs on SQLite and, with ``XPRISK_TEST_POSTGRES_URL``, PostgreSQL. Every value
asserted is compared with what was written (the per-deployment findings
endpoint and the deployment rows), never with hardcoded scanner output.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from tests.test_api_deployments import CHECKOV, SECRETS, scan, seed_at

pytestmark = pytest.mark.integration


def all_pages(api, page_size: int, **params) -> list[dict]:
    items, offset = [], 0
    while True:
        body = api.get("/findings", params={**params, "limit": page_size, "offset": offset}).json()
        items += body["items"]
        offset += page_size
        if offset >= body["total"]:
            return items


def per_deployment(api, deployment_id: int) -> list[dict]:
    return api.get(f"/deployments/{deployment_id}/findings", params={"limit": 1000}).json()["items"]


def test_an_empty_database_has_no_findings(api):
    response = api.get("/findings")
    assert response.status_code == 200
    assert response.json() == {"items": [], "total": 0, "limit": 100, "offset": 0}


@pytest.mark.fixture
def test_findings_from_every_deployment_are_returned_with_their_deployment(api):
    first = scan(api, gitleaks=SECRETS, branch="main", commit_id="abc")
    second = scan(api, environment="production", exposure="internet-facing", checkov=CHECKOV)

    body = api.get("/findings", params={"limit": 1000}).json()
    assert body["total"] == first["finding_count"] + second["finding_count"] == len(body["items"])

    newest = [i for i in body["items"] if i["deployment_id"] == second["deployment_id"]]
    oldest = [i for i in body["items"] if i["deployment_id"] == first["deployment_id"]]
    # Newest deployment first; within a deployment, insertion order.
    assert body["items"] == newest + oldest

    deployments = {d["id"]: d for d in api.get("/deployments").json()["items"]}
    for dep_id, items in ((second["deployment_id"], newest), (first["deployment_id"], oldest)):
        stored = per_deployment(api, dep_id)
        extra = {"deployment_id", "deployment_timestamp", "environment", "branch", "decision"}
        assert [{k: v for k, v in i.items() if k not in extra} for i in items] == stored
        dep = deployments[dep_id]
        for item in items:
            assert item["environment"] == dep["environment"]
            assert item["branch"] == dep["branch"]
            assert item["decision"] == dep["decision"]
            assert datetime.fromisoformat(item["deployment_timestamp"].replace("Z", "+00:00")) == \
                datetime.fromisoformat(dep["timestamp"].replace("Z", "+00:00"))
    assert {i["branch"] for i in oldest} == {"main"} and {i["branch"] for i in newest} == {None}


@pytest.mark.fixture
def test_filters_match_the_stored_rows(api):
    first = scan(api, gitleaks=SECRETS)
    second = scan(api, environment="production", exposure="internet-facing", checkov=CHECKOV, gitleaks=SECRETS,
                  branch="release")
    everything = all_pages(api, 1000)

    def expect(**params):
        got = api.get("/findings", params={**params, "limit": 1000}).json()
        assert got["total"] == len(got["items"]), params
        return got["items"]

    for tool in ("GITLEAKS", "CHECKOV", "TRIVY"):
        assert expect(tool=tool) == [i for i in everything if i["tool"] == tool]
    for category in ("SECRET", "IAC"):
        assert expect(category=category) == [i for i in everything if i["category"] == category]
    for severity in {i["severity"] for i in everything}:
        assert expect(severity=severity) == [i for i in everything if i["severity"] == severity]
    assert [i["id"] for i in expect(deployment_id=first["deployment_id"])] == \
        [i["id"] for i in per_deployment(api, first["deployment_id"])]
    assert expect(environment="production") == [i for i in everything if i["deployment_id"] == second["deployment_id"]]
    assert expect(environment="staging") == []
    assert expect(branch="release") == [i for i in everything if i["deployment_id"] == second["deployment_id"]]
    assert expect(branch="main") == []

    rule = next(i["finding_id"] for i in everything if i["finding_id"])
    assert expect(rule=rule) == [i for i in everything if i["finding_id"] == rule]
    combined = expect(tool="GITLEAKS", environment="production")
    assert combined == [i for i in everything if i["tool"] == "GITLEAKS" and i["deployment_id"] == second["deployment_id"]]
    assert combined, "the combined filter must match something, or it proves nothing"


@pytest.mark.fixture
def test_a_finding_uid_finds_the_same_finding_in_every_deployment(api):
    """The stable id is the point of a cross-deployment search."""

    first = scan(api, gitleaks=SECRETS)
    second = scan(api, gitleaks=SECRETS, environment="production", exposure="internet-facing")
    uid = per_deployment(api, first["deployment_id"])[0]["finding_uid"]
    assert uid

    items = api.get("/findings", params={"finding_uid": uid}).json()["items"]
    assert [i["deployment_id"] for i in items] == [second["deployment_id"], first["deployment_id"]]
    assert {i["finding_uid"] for i in items} == {uid}


@pytest.mark.fixture
def test_pages_are_stable_and_complete(api):
    scan(api, gitleaks=SECRETS)
    scan(api, checkov=CHECKOV)
    scan(api, gitleaks=SECRETS, checkov=CHECKOV)
    whole = api.get("/findings", params={"limit": 1000}).json()["items"]
    for size in (1, 3, 7):
        paged = all_pages(api, size)
        assert paged == whole, f"page size {size}"
    assert len({i["id"] for i in whole}) == len(whole)


def test_the_date_range_bounds_the_deployment_time(api, migrated_storage):
    base = datetime(2026, 3, 1, 12, 0, tzinfo=timezone.utc)
    ids = [seed_at(migrated_storage, base + timedelta(days=d)).id for d in range(3)]
    for dep in ids:
        migrated_storage.save_findings(dep, [{"tool": "GITLEAKS", "category": "SECRET", "severity": "HIGH",
                                              "finding_id": f"rule-{dep}", "metadata": {}}])

    def deps(**params):
        return [i["deployment_id"] for i in api.get("/findings", params=params).json()["items"]]

    assert deps() == ids[::-1]
    assert deps(since=(base + timedelta(days=1)).isoformat()) == [ids[2], ids[1]]
    assert deps(until=(base + timedelta(days=1)).isoformat()) == [ids[1], ids[0]]
    assert deps(since="2026-03-02T12:00:00", until="2026-03-02T12:00:00") == [ids[1]], "naive = UTC, inclusive"


def test_an_unknown_deployment_is_an_empty_page_not_a_404(api):
    response = api.get("/findings", params={"deployment_id": 999})
    assert response.status_code == 200 and response.json()["total"] == 0


@pytest.mark.parametrize("params", [
    {"tool": "NMAP"},
    {"severity": "SEVERE"},
    {"category": "NETWORK"},
    {"environment": "qa"},
    {"branch": ""},
    {"branch": "b" * 256},
    {"deployment_id": 0},
    {"deployment_id": 2**31},
    {"limit": 0},
    {"limit": 1001},
    {"offset": -1},
    {"finding_uid": ""},
    {"finding_uid": "x" * 65},
    {"rule": "r" * 256},
    {"since": "not-a-date"},
    {"since": "2026-02-01T00:00:00Z", "until": "2026-01-01T00:00:00Z"},
])
def test_invalid_parameters_are_rejected(api, params):
    assert api.get("/findings", params=params).status_code == 422
