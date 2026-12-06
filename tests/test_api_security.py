"""Fixture-path confinement, database failures and the OpenAPI surface (Sprint 4).

Before Sprint 4, ``POST /scan`` passed a caller's fixture path straight to
``Path.read_text``: any file the server could read could be opened, and the
reply revealed whether it parsed. A fixture must now resolve inside the
repository's ``fixtures/`` directory to an existing ``.json`` file, and fixture
replay is refused entirely in production.
"""

from __future__ import annotations

import logging
import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.app.config import AppSettings
from backend.app.main import UNAUTHENTICATED_NOTICE, create_app
from backend.app.services.scan_service import FIXTURES_DIR, FixtureAccessError, FixturePolicy
from tests.test_api_evaluate import counts
from tests.test_api_deployments import SECRETS

REPO_ROOT = Path(__file__).resolve().parent.parent


def post_fixture(api, path: str):
    return api.post("/scan", json={"gitleaks": True, "fixtures": {"gitleaks": path}})


# -- fixture confinement ----------------------------------------------------------------


@pytest.mark.fixture
@pytest.mark.integration
@pytest.mark.parametrize(
    "path",
    [
        "fixtures/gitleaks/secrets_detected.json",
        "fixtures\\gitleaks\\secrets_detected.json",
        "./fixtures/gitleaks/../gitleaks/secrets_detected.json",
        str(REPO_ROOT / "fixtures" / "gitleaks" / "secrets_detected.json"),
    ],
)
def test_approved_fixtures_are_accepted(api, path):
    response = post_fixture(api, path)
    assert response.status_code == 201, response.text
    assert response.json()["data_origins"] == {"gitleaks": "FIXTURE"}


@pytest.mark.integration
@pytest.mark.parametrize(
    ("path", "reason"),
    [
        ("fixtures/../.env.example", "outside"),
        ("fixtures/../README.md", "outside"),
        # Backslash traversal must be refused on POSIX too, not merely "not found".
        ("fixtures\\..\\README.md", "outside"),
        ("fixtures\\gitleaks\\..\\..\\backend\\app\\config.py", "outside"),
        ("../../../../../../Windows/win.ini", "not found|outside"),
        ("/etc/passwd", "not found|outside"),
        ("C:/Windows/win.ini", "not found|outside"),
        (str(REPO_ROOT / "backend" / "app" / "config.py"), "outside"),
        ("fixtures/gitleaks/does_not_exist.json", "not found"),
        ("fixtures/gitleaks", "existing .json"),
        ("fixtures/gitleaks/gitleaks.toml", "existing .json"),
        ("fixtures/README.md", "existing .json"),
        ("", "empty"),
        ("fixtures/gitleaks/secrets_detected.json\x00.txt", "invalid"),
    ],
)
def test_paths_outside_the_fixture_directory_are_refused(api, migrated_storage, monkeypatch, path, reason):
    import re

    from scanners.gitleaks_scanner import GitleaksScanner

    def never(*args, **kwargs):
        raise AssertionError("a refused fixture path must never be opened")

    monkeypatch.setattr(GitleaksScanner, "scan_fixture", never)
    response = post_fixture(api, path)

    assert response.status_code == 422, response.text
    assert re.search(reason, response.json()["detail"])
    assert counts(migrated_storage) == (0, 0, 0)


@pytest.mark.fixture
@pytest.mark.integration
def test_a_parseable_json_file_outside_the_directory_is_still_refused(api, migrated_storage, tmp_path):
    outside = tmp_path / "leaks.json"
    outside.write_text((REPO_ROOT / SECRETS).read_text(encoding="utf-8"), encoding="utf-8")

    response = post_fixture(api, str(outside))
    assert response.status_code == 422
    assert str(tmp_path) not in response.json()["detail"], "the reply must not echo server paths"
    assert counts(migrated_storage) == (0, 0, 0)


@pytest.mark.integration
def test_a_symlink_out_of_the_directory_is_refused(api, tmp_path):
    target = tmp_path / "outside.json"
    target.write_text("[]", encoding="utf-8")
    link = FIXTURES_DIR / "gitleaks" / f"_tmp_link_{os.getpid()}.json"
    try:
        link.symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("this platform/user cannot create symlinks")
    try:
        assert post_fixture(api, str(link)).status_code == 422
    finally:
        link.unlink()


@pytest.mark.integration
@pytest.mark.parametrize("app_env", ["production", "prod", " Production "])
def test_fixtures_are_refused_in_production(migrated_url, migrated_storage, app_env):
    # Production refuses to start without a token (tests/test_api_auth.py), so one is configured.
    client = TestClient(create_app(AppSettings(app_name="XPRisk", app_env=app_env, database_url=migrated_url,
                                               xprisk_api_token="prod-test-token")),
                        headers={"Authorization": "Bearer prod-test-token"})
    response = post_fixture(client, "fixtures/gitleaks/secrets_detected.json")

    assert response.status_code == 403
    assert "disabled" in response.json()["detail"]
    assert counts(migrated_storage) == (0, 0, 0)
    client.app.state.storage._sf.kw["bind"].dispose()


@pytest.mark.unit
@pytest.mark.parametrize("app_env", ["development", "staging", "test"])
def test_fixtures_are_allowed_outside_production(app_env):
    assert FixturePolicy.for_environment(app_env).enabled
    assert FixturePolicy.for_environment(app_env).resolve("gitleaks", "fixtures/gitleaks/secrets_clean.json")


@pytest.mark.integration
def test_the_policy_is_enforced_below_the_http_layer():
    """Script callers of ScanService are protected too, not just the router."""

    from backend.app.services.scan_service import ScanRequest, ScanService

    service = ScanService(storage=object(), fixture_policy=FixturePolicy())
    with pytest.raises(FixtureAccessError):
        service.assess(ScanRequest(gitleaks=True, fixtures={"gitleaks": "fixtures/../.env.example"}))


# -- database failures ---------------------------------------------------------------------

READS = ["/deployments", "/deployments/1", "/deployments/1/findings", "/findings", "/risk/1", "/explanation/1", "/trends",
         "/analytics/overview", "/analytics/findings/lifecycle", "/analytics/findings/new", "/analytics/findings/resolved", "/analytics/findings/recurring", "/analytics/risk-trends", "/analytics/scanners", "/analytics/assessments/1/comparison"]


def _client_for(url: str) -> TestClient:
    return TestClient(create_app(AppSettings(app_name="XPRisk", app_env="test", database_url=url)))


@pytest.fixture(params=["unreachable", "unmigrated"])
def broken_url(request, tmp_path):
    if request.param == "unreachable":
        return f"sqlite:///{(tmp_path / 'no_such_dir' / 'x.db').as_posix()}"
    return f"sqlite:///{(tmp_path / 'empty.db').as_posix()}"


@pytest.mark.integration
@pytest.mark.parametrize("path", READS)
def test_reads_report_503_when_the_database_fails(broken_url, path):
    response = _client_for(broken_url).get(path)
    assert response.status_code == 503
    detail = response.json()["detail"]
    assert detail.startswith("database unavailable or not migrated")
    assert "sqlite" not in detail and "x.db" not in detail and "SELECT" not in detail


@pytest.mark.fixture
@pytest.mark.integration
def test_writes_report_503_when_the_database_fails(broken_url):
    client = _client_for(broken_url)
    scanned = client.post("/scan", json={"gitleaks": True, "fixtures": {"gitleaks": SECRETS}})
    evaluated = client.post("/risk/evaluate", json={"reports": {"gitleaks": {"data_origin": "REAL", "report": []}}})
    assert scanned.status_code == evaluated.status_code == 503


@pytest.mark.integration
def test_health_still_answers_when_the_database_fails(broken_url):
    response = _client_for(broken_url).get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "healthy"


# -- OpenAPI and documentation of the security posture ----------------------------------------

EXPECTED = {
    "/health": {"get"},
    "/scan": {"post"},
    "/scan/repository": {"post"},
    "/deployments": {"get"},
    "/deployments/{deployment_id}": {"get"},
    "/deployments/{deployment_id}/findings": {"get"},
    "/risk/{deployment_id}": {"get"},
    "/risk/evaluate": {"post"},
    "/explanation/{deployment_id}": {"get"},
    "/trends": {"get"},
    "/findings": {"get"},
    "/analytics/overview": {"get"},
    "/analytics/findings/lifecycle": {"get"},
    "/analytics/findings/new": {"get"},
    "/analytics/findings/resolved": {"get"},
    "/analytics/findings/recurring": {"get"},
    "/analytics/risk-trends": {"get"},
    "/analytics/scanners": {"get"},
    "/analytics/assessments/{deployment_id}/comparison": {"get"},
    "/github-assessments": {"post"},
    "/github-assessments/{job_id}": {"get"},
    "/github-assessments/{job_id}/result": {"get"},
}


@pytest.mark.integration
def test_openapi_lists_every_implemented_endpoint():
    client = _client_for("sqlite:///")
    schema = client.get("/openapi.json").json()

    assert {p: set(ops) for p, ops in schema["paths"].items()} == EXPECTED
    for path, ops in schema["paths"].items():
        for method, op in ops.items():
            assert op.get("summary"), f"{method.upper()} {path} has no summary"
            ok = op["responses"].get("200") or op["responses"].get("201") or op["responses"].get("202")
            assert ok and "content" in ok, f"{method.upper()} {path} has no typed success response"
    for path in ("/deployments/{deployment_id}", "/risk/{deployment_id}", "/explanation/{deployment_id}",
                 "/analytics/assessments/{deployment_id}/comparison"):
        assert "404" in schema["paths"][path]["get"]["responses"]
    assert schema["paths"]["/risk/evaluate"]["post"]["requestBody"]["required"] is True
    assert client.get("/docs").status_code == 200


@pytest.mark.integration
def test_openapi_states_that_the_api_is_unauthenticated():
    schema = _client_for("sqlite:///").get("/openapi.json").json()
    assert UNAUTHENTICATED_NOTICE in schema["info"]["description"]
    assert "securitySchemes" not in schema.get("components", {}), "no auth scheme exists; none may be advertised"


@pytest.mark.integration
def test_an_unauthenticated_startup_warns_that_there_is_no_authentication(caplog):
    # Only development and test may start without a credential (tests/test_api_auth.py),
    # and they must say so.
    with caplog.at_level(logging.WARNING, logger="backend.app.main"):
        create_app(AppSettings(app_name="XPRisk", app_env="development", database_url="sqlite:///"))
    assert any("no authentication" in r.getMessage() for r in caplog.records)
