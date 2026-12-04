"""``GET /trends`` (Sprint 4): stored risk scores over time."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from tests.test_api_deployments import SECRETS, scan, seed_at

#: Test categories (README section 15): see `pytest -m <marker>`.
pytestmark = [pytest.mark.integration]

BASE = datetime(2026, 4, 1, 9, tzinfo=timezone.utc)


def test_no_history_is_an_empty_series(api):
    body = api.get("/trends").json()
    assert body["points"] == [] and body["count"] == 0 and body["total_matching"] == 0
    assert body["truncated"] is False
    assert body["summary"]["mean_score"] is None and body["summary"]["decisions"] == {}


@pytest.mark.fixture
def test_points_are_oldest_first_and_match_storage(api, migrated_storage):
    ids = [seed_at(migrated_storage, BASE + timedelta(days=d)).id for d in (2, 0, 1)]
    latest = scan(api, gitleaks=SECRETS, branch="main")

    body = api.get("/trends").json()
    assert [p["deployment_id"] for p in body["points"]] == [ids[1], ids[2], ids[0], latest["deployment_id"]]
    times = [datetime.fromisoformat(p["timestamp"]) for p in body["points"]]
    assert times == sorted(times)

    last = body["points"][-1]
    assert (last["risk_score"], last["decision"], last["score_decision"]) == (
        latest["risk_score"], latest["decision"], latest["score_decision"])
    assert body["summary"]["latest_score"] == latest["risk_score"]
    assert body["summary"]["max_score"] == latest["risk_score"]
    assert body["summary"]["min_score"] == 0.0
    expected = {"SAFE": 3}
    expected[latest["decision"]] = expected.get(latest["decision"], 0) + 1
    assert body["summary"]["decisions"] == expected


def test_environment_filter(api, migrated_storage):
    seed_at(migrated_storage, BASE, environment="production")
    seed_at(migrated_storage, BASE + timedelta(hours=1), environment="staging")
    body = api.get("/trends", params={"environment": "production"}).json()
    assert body["count"] == 1 and body["points"][0]["environment"] == "production"
    assert body["filters"]["environment"] == "production"


def test_branch_filter_matches_only_recorded_branches(api, migrated_storage):
    seed_at(migrated_storage, BASE, branch="main")
    seed_at(migrated_storage, BASE + timedelta(hours=1), branch="")
    seed_at(migrated_storage, BASE + timedelta(hours=2), branch="release")

    everything = api.get("/trends").json()
    assert [p["branch"] for p in everything["points"]] == ["main", None, "release"]
    assert everything["summary"]["points_without_branch"] == 1

    main = api.get("/trends", params={"branch": "main"}).json()
    assert [p["branch"] for p in main["points"]] == ["main"]
    assert api.get("/trends", params={"branch": "develop"}).json()["count"] == 0


def test_date_range_filter(api, migrated_storage):
    ids = [seed_at(migrated_storage, BASE + timedelta(days=d)).id for d in range(4)]
    body = api.get("/trends", params={
        "since": (BASE + timedelta(days=1)).isoformat(), "until": (BASE + timedelta(days=2)).isoformat(),
    }).json()
    assert [p["deployment_id"] for p in body["points"]] == ids[1:3]


def test_limit_keeps_the_most_recent_points(api, migrated_storage):
    ids = [seed_at(migrated_storage, BASE + timedelta(hours=h)).id for h in range(6)]
    body = api.get("/trends", params={"limit": 4}).json()
    assert [p["deployment_id"] for p in body["points"]] == ids[2:]
    assert body["truncated"] is True and body["total_matching"] == 6


@pytest.mark.parametrize(
    "params",
    [{"limit": 0}, {"limit": 5001}, {"environment": "qa"}, {"since": "not-a-date"},
     {"since": "2026-02-01T00:00:00Z", "until": "2026-01-01T00:00:00Z"}],
)
def test_invalid_trend_parameters_are_rejected(api, params):
    assert api.get("/trends", params=params).status_code == 422
