"""API authentication and authorisation (``backend/app/security.py``).

* Only ``development`` and ``test`` may start without a credential (unauthenticated,
  with a warning); ``production``, ``staging`` and anything else refuse to start.
* With credentials, every endpoint but ``/health`` requires a bearer token.
* Named tokens from ``XPRISK_API_TOKENS_FILE`` carry scopes (``read``/``write``)
  and optional expiry, are reloaded when the file changes, and are audited by name.
* Repeated failures from one client are answered with 429.
"""

from __future__ import annotations

import hmac
import logging

import pytest
from fastapi.testclient import TestClient

from backend.app.config import AppSettings
from backend.app.main import create_app
from backend.app.security import (
    AUTHENTICATED_NOTICE,
    UNAUTHENTICATED_NOTICE,
    ApiTokenRequired,
    token_digest,
)

TOKEN = "xprisk-test-token-6f1c0a9e4b"
ENVIRONMENTS = ["production", "development", "test"]

#: One request per protected route. Ids that do not exist are fine: the check runs
#: before the handler, so an authorised request reaches a 404, never a 401.
PROTECTED_REQUESTS = [
    ("GET", "/deployments"),
    ("GET", "/deployments/1"),
    ("GET", "/deployments/1/findings"),
    ("GET", "/findings"),
    ("GET", "/risk/1"),
    ("GET", "/explanation/1"),
    ("GET", "/trends"),
    ("GET", "/analytics/overview"),
    ("GET", "/analytics/findings/lifecycle"),
    ("GET", "/analytics/findings/new"),
    ("GET", "/analytics/findings/resolved"),
    ("GET", "/analytics/findings/recurring"),
    ("GET", "/analytics/risk-trends"),
    ("GET", "/analytics/scanners"),
    ("GET", "/analytics/assessments/1/comparison"),
    ("POST", "/scan"),
    ("POST", "/scan/repository"),
    ("POST", "/risk/evaluate"),
    ("POST", "/github-assessments"),
    ("GET", "/github-assessments/1"),
    ("GET", "/github-assessments/1/result"),
]


def settings(app_env: str, url: str = "sqlite:///", token: str | None = None) -> AppSettings:
    return AppSettings(_env_file=None, app_name="XPRisk", app_env=app_env, database_url=url, xprisk_api_token=token)


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def send(client: TestClient, method: str, path: str, **kwargs):
    if method == "POST":
        kwargs.setdefault("json", {})
    return client.request(method, path, **kwargs)


# -- startup, per environment ----------------------------------------------------------


@pytest.mark.unit
@pytest.mark.parametrize("app_env", ["production", "prod", " Production ", "PROD", "staging", "stage", "qa", "prodution", ""])
def test_production_refuses_to_start_without_a_token(app_env):
    """Fail closed: everything but development and test, typos included, needs a credential."""

    with pytest.raises(ApiTokenRequired, match="XPRISK_API_TOKEN"):
        create_app(settings(app_env))


@pytest.mark.unit
@pytest.mark.parametrize("blank", ["", "   ", "\t\n"])
def test_a_blank_token_is_no_token(blank):
    """A blank value could otherwise authenticate an empty bearer credential."""

    assert settings("development", token=blank).xprisk_api_token is None
    with pytest.raises(ApiTokenRequired):
        create_app(settings("production", token=blank))


@pytest.mark.integration
def test_production_refuses_to_start_from_the_environment_variable_too(monkeypatch):
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.delenv("XPRISK_API_TOKEN", raising=False)
    with pytest.raises(ApiTokenRequired):
        create_app(AppSettings(_env_file=None, database_url="sqlite:///"))
    monkeypatch.setenv("XPRISK_API_TOKEN", TOKEN)
    app = create_app(AppSettings(_env_file=None, database_url="sqlite:///"))
    assert TestClient(app).get("/trends").status_code == 401


@pytest.mark.integration
@pytest.mark.parametrize("app_env", ["development", "test"])
def test_non_production_starts_without_a_token_and_warns(app_env, caplog):
    with caplog.at_level(logging.WARNING, logger="backend.app.main"):
        app = create_app(settings(app_env))
    assert any(UNAUTHENTICATED_NOTICE in r.getMessage() and app_env in r.getMessage() for r in caplog.records)
    assert UNAUTHENTICATED_NOTICE in app.openapi()["info"]["description"]
    assert "securitySchemes" not in app.openapi().get("components", {}), "no scheme is enforced; none may be advertised"


@pytest.mark.integration
@pytest.mark.parametrize("app_env", ENVIRONMENTS)
def test_a_configured_token_starts_quietly_and_is_advertised(app_env, caplog):
    with caplog.at_level(logging.WARNING, logger="backend.app.main"):
        app = create_app(settings(app_env, token=TOKEN))
    assert not any("no authentication" in r.getMessage() for r in caplog.records)
    schema = app.openapi()
    assert AUTHENTICATED_NOTICE in schema["info"]["description"]
    assert schema["components"]["securitySchemes"]["HTTPBearer"] == {
        "type": "http", "scheme": "bearer", "description": "An XPRisk API token"}


# -- enforcement, per environment ------------------------------------------------------


@pytest.mark.integration
@pytest.mark.parametrize("app_env", ENVIRONMENTS)
@pytest.mark.parametrize("method, path", PROTECTED_REQUESTS)
def test_every_protected_route_refuses_a_missing_or_wrong_token(app_env, method, path):
    client = TestClient(create_app(settings(app_env, token=TOKEN)), raise_server_exceptions=False)
    attempts = {
        "missing": {},
        "wrong": bearer("not-the-token"),
        "prefix of the token": bearer(TOKEN[:-1]),
        "token plus a suffix": bearer(TOKEN + "x"),
        "empty bearer": {"Authorization": "Bearer "},
        "wrong scheme": {"Authorization": f"Basic {TOKEN}"},
        "bare token": {"Authorization": TOKEN},
        "other header": {"X-API-Key": TOKEN},
    }
    for label, headers in attempts.items():
        response = send(client, method, path, headers=headers)
        assert response.status_code == 401, f"{label}: {method} {path} -> {response.status_code}"
        assert response.headers["www-authenticate"] == "Bearer"
        assert response.json() == {"detail": "missing or invalid API token"}, label
        assert TOKEN not in response.text


@pytest.mark.integration
@pytest.mark.parametrize("app_env", ENVIRONMENTS)
def test_the_right_token_is_accepted_on_every_protected_route(app_env, migrated_url):
    client = TestClient(create_app(settings(app_env, migrated_url, token=TOKEN)), headers=bearer(TOKEN))
    assert client.get("/deployments").json()["total"] == 0
    assert client.get("/findings").json()["total"] == 0
    for method, path in PROTECTED_REQUESTS:
        response = send(client, method, path)
        assert response.status_code not in (401, 403), f"{method} {path} -> {response.status_code}"
    # A lower-case scheme is still the bearer scheme (RFC 7235: schemes are case-insensitive).
    assert client.get("/trends", headers={"Authorization": f"bearer {TOKEN}"}).status_code == 200
    client.app.state.storage._sf.kw["bind"].dispose()


@pytest.mark.integration
@pytest.mark.parametrize("app_env", ENVIRONMENTS)
def test_health_and_the_docs_stay_open(app_env):
    client = TestClient(create_app(settings(app_env, token=TOKEN)))
    assert client.get("/health").status_code == 200
    assert client.get("/docs").status_code == 200
    assert client.get("/openapi.json").status_code == 200


@pytest.mark.integration
@pytest.mark.parametrize("app_env", ["development", "test"])
def test_without_a_token_non_production_is_open(app_env, migrated_url):
    client = TestClient(create_app(settings(app_env, migrated_url)))
    for path in ("/deployments", "/findings", "/trends"):
        assert client.get(path).status_code == 200, path
    client.app.state.storage._sf.kw["bind"].dispose()


@pytest.mark.integration
def test_a_rejected_write_stores_nothing(migrated_url, migrated_storage):
    from tests.test_api_evaluate import counts

    client = TestClient(create_app(settings("production", migrated_url, token=TOKEN)))
    body = {"reports": {"gitleaks": {"data_origin": "REAL", "report": []}}}
    assert client.post("/risk/evaluate", json=body).status_code == 401
    assert client.post("/scan", json={"gitleaks": True}).status_code == 401
    assert counts(migrated_storage) == (0, 0, 0)
    assert client.post("/risk/evaluate", json=body, headers=bearer(TOKEN)).status_code == 201
    assert counts(migrated_storage)[0] == 1
    client.app.state.storage._sf.kw["bind"].dispose()


@pytest.mark.integration
def test_legacy_records_are_behind_the_token_too(migrated_url, migrated_storage):
    """Rows stored before Sprint 3 (record_version NULL) get no special access path."""

    legacy = migrated_storage.create_deployment(environment="production", risk_score=80.0, decision="BLOCK")
    migrated_storage.save_findings(legacy.id, [{"tool": "GITLEAKS", "category": "SECRET", "severity": "HIGH",
                                                "finding_id": "legacy-rule", "metadata": {}}])
    client = TestClient(create_app(settings("production", migrated_url, token=TOKEN)))
    paths = ["/deployments", f"/deployments/{legacy.id}", f"/deployments/{legacy.id}/findings",
             f"/findings?deployment_id={legacy.id}", f"/risk/{legacy.id}", f"/explanation/{legacy.id}", "/trends"]
    for path in paths:
        response = client.get(path)
        assert response.status_code == 401, path
        assert "legacy-rule" not in response.text and "80.0" not in response.text, path
    authorised = {p: client.get(p, headers=bearer(TOKEN)) for p in paths}
    assert authorised[f"/deployments/{legacy.id}"].json()["complete_record"] is False
    assert authorised[f"/findings?deployment_id={legacy.id}"].json()["items"][0]["finding_id"] == "legacy-rule"
    # Still refused rather than invented, as before authentication existed.
    assert authorised[f"/risk/{legacy.id}"].status_code == 409
    client.app.state.storage._sf.kw["bind"].dispose()


# -- structure ---------------------------------------------------------------------------


@pytest.mark.integration
def test_no_route_escapes_the_check():
    """A router added later without the guard would be open.

    Driven by the application's own schema rather than a hand-kept list, so a new
    route is covered the moment it is mounted: each operation must declare the
    bearer scheme and must answer 401 without a token.
    """

    # More refusals than the default failure limit (10): raise it so each one is a real 401, not 429.
    app = create_app(settings("test", token=TOKEN).model_copy(update={"xprisk_auth_max_failures": 1000}))
    client = TestClient(app, raise_server_exceptions=False)
    schema = app.openapi()
    operations = {(m.upper(), path) for path, ops in schema["paths"].items() for m in ops}
    expected = set()
    for method, path in PROTECTED_REQUESTS:
        if path.startswith("/github-assessments/"):
            path = path.replace("/1", "/{job_id}")
        else:
            path = path.replace("/1", "/{deployment_id}")
        expected.add((method, path))
    assert operations - {("GET", "/health")} == expected
    for method, path in sorted(operations):
        op = schema["paths"][path][method.lower()]
        if path == "/health":
            assert "security" not in op
            continue
        assert op.get("security") == [{"HTTPBearer": []}], f"{method} {path} does not declare the bearer scheme"
        request_path = path.replace("{deployment_id}", "1").replace("{job_id}", "1")
        assert send(client, method, request_path).status_code == 401, f"{method} {path}"


@pytest.mark.integration
def test_the_comparison_is_constant_time(monkeypatch):
    seen = []
    real = hmac.compare_digest

    def spy(a, b):
        seen.append((type(a), len(a), len(b)))
        return real(a, b)

    monkeypatch.setattr("backend.app.security.hmac.compare_digest", spy)
    client = TestClient(create_app(settings("test", token=TOKEN)))
    assert client.get("/trends", headers=bearer("guess")).status_code == 401
    assert client.get("/trends").status_code == 401
    # Every check, even a missing header, goes through compare_digest, always on
    # two 32-byte SHA-256 digests, so neither the guess nor the token's length shows.
    assert seen == [(bytes, 32, 32), (bytes, 32, 32)]


@pytest.mark.integration
def test_the_token_is_never_exposed(caplog):
    s = settings("production", token=TOKEN)
    assert TOKEN not in repr(s) and TOKEN not in str(s.model_dump())
    with caplog.at_level(logging.DEBUG):
        app = create_app(s)
        TestClient(app).get("/trends", headers=bearer("wrong"))
    assert TOKEN not in caplog.text
    assert TOKEN not in str(app.openapi())
    assert app.state.authenticator.match(TOKEN).name == "env"


@pytest.mark.unit
def test_no_token_is_hardcoded():
    """The token's only source is XPRISK_API_TOKEN: no default and no fallback."""

    from pathlib import Path

    assert AppSettings.model_fields["xprisk_api_token"].default is None
    source = Path("backend/app/security.py").read_text(encoding="utf-8")
    assert "compare_digest" in source and "os.environ" not in source


# -- clients -----------------------------------------------------------------------------


@pytest.mark.integration
def test_the_cli_in_process_client_presents_the_configured_token(monkeypatch, tmp_path):
    from backend.app import cli
    from backend.app.config import reset_settings_cache

    url = f"sqlite:///{(tmp_path / 'cli.db').as_posix()}"
    monkeypatch.setenv("XPRISK_API_TOKEN", TOKEN)
    reset_settings_cache()
    try:
        client = cli.in_process_client(url)
        assert client.get("/trends").status_code == 200
        assert client.get("/trends", headers=bearer("wrong")).status_code == 401
        client.app.state.storage._sf.kw["bind"].dispose()
    finally:
        monkeypatch.delenv("XPRISK_API_TOKEN")
        reset_settings_cache()


@pytest.mark.integration
def test_the_cli_reports_a_tokenless_production_api_as_an_operational_error(monkeypatch, tmp_path):
    from backend.app import cli
    from backend.app.config import reset_settings_cache

    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.delenv("XPRISK_API_TOKEN", raising=False)
    reset_settings_cache()
    try:
        with pytest.raises(cli.OperationalError, match="XPRISK_API_TOKEN"):
            cli.in_process_client(f"sqlite:///{(tmp_path / 'cli.db').as_posix()}")
    finally:
        monkeypatch.delenv("APP_ENV")
        reset_settings_cache()


@pytest.mark.unit
def test_the_dashboard_sends_the_token_and_explains_a_401(monkeypatch):
    import httpx

    from dashboard import api_client

    monkeypatch.setenv("XPRISK_API_TOKEN", f"  {TOKEN} ")
    assert api_client.request_headers()["Authorization"] == f"Bearer {TOKEN}"
    monkeypatch.delenv("XPRISK_API_TOKEN")
    assert "Authorization" not in api_client.request_headers()

    transport = httpx.MockTransport(lambda r: httpx.Response(401, json={"detail": "missing or invalid API token"}))
    client = api_client.XPRiskClient("http://api", http=httpx.Client(base_url="http://api", transport=transport))
    with pytest.raises(api_client.ApiError) as err:
        client.list_deployments()
    assert err.value.status_code == 401 and "XPRISK_API_TOKEN" in err.value.detail


# -- named, scoped, expiring tokens (XPRISK_API_TOKENS_FILE) -----------------------------

import json  # noqa: E402
import os  # noqa: E402
from datetime import datetime, timedelta, timezone  # noqa: E402

from backend.app.security import (  # noqa: E402
    ApiAuthConfigError,
    FailureLimiter,
    load_token_file,
)

READER, WRITER, ADMIN, OLD = ("reader-" + "a" * 30, "writer-" + "b" * 30, "admin-" + "c" * 30, "expired-" + "d" * 30)


def entry(name, token, scopes, expires_at=None):
    item = {"name": name, "sha256": token_digest(token).hex(), "scopes": scopes}
    if expires_at is not None:
        item["expires_at"] = expires_at
    return item


def write_tokens(path, *entries):
    path.write_text(json.dumps({"tokens": list(entries)}), encoding="utf-8")
    # mtime resolution varies by filesystem; bump it so a rewrite is always seen.
    stamp = (os.stat(path).st_mtime_ns // 1_000_000_000 + len(entries) + 1) * 1_000_000_000
    os.utime(path, ns=(stamp, stamp + 7_000_000 * len(json.dumps(list(entries)))))
    return path


@pytest.fixture()
def token_file(tmp_path):
    past = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
    future = (datetime.now(timezone.utc) + timedelta(days=30)).isoformat().replace("+00:00", "Z")
    return write_tokens(
        tmp_path / "tokens.json",
        entry("dashboard", READER, ["read"], future),
        entry("submitter", WRITER, ["write"]),
        entry("ci", ADMIN, ["read", "write"]),
        entry("retired", OLD, ["read", "write"], past),
    )


def file_settings(app_env, token_file, url="sqlite:///", **extra):
    return AppSettings(_env_file=None, app_name="XPRisk", app_env=app_env, database_url=url,
                       xprisk_api_tokens_file=str(token_file), **extra)


@pytest.mark.integration
@pytest.mark.parametrize("app_env", ENVIRONMENTS + ["staging"])
def test_a_token_file_alone_satisfies_every_environment(app_env, token_file):
    client = TestClient(create_app(file_settings(app_env, token_file)))
    assert client.get("/trends").status_code == 401
    assert client.get("/health").status_code == 200


@pytest.mark.integration
def test_scopes_are_enforced_per_method(token_file, migrated_url):
    client = TestClient(create_app(file_settings("production", token_file, migrated_url)))
    body = {"reports": {"gitleaks": {"data_origin": "REAL", "report": []}}}
    # read-only: can read, cannot write
    assert client.get("/deployments", headers=bearer(READER)).status_code == 200
    denied = client.post("/risk/evaluate", json=body, headers=bearer(READER))
    assert denied.status_code == 403 and denied.json() == {"detail": "this token lacks the 'write' scope"}
    assert client.post("/scan", json={}, headers=bearer(READER)).status_code == 403
    # write-only: can write, cannot read
    assert client.post("/risk/evaluate", json=body, headers=bearer(WRITER)).status_code == 201
    assert client.get("/findings", headers=bearer(WRITER)).status_code == 403
    # both
    assert client.post("/risk/evaluate", json=body, headers=bearer(ADMIN)).status_code == 201
    assert client.get("/deployments", headers=bearer(ADMIN)).json()["total"] == 2
    client.app.state.storage._sf.kw["bind"].dispose()


@pytest.mark.integration
def test_an_expired_token_is_refused_like_an_unknown_one(token_file, caplog):
    client = TestClient(create_app(file_settings("production", token_file)))
    with caplog.at_level(logging.INFO, logger="xprisk.audit"):
        expired = client.get("/trends", headers=bearer(OLD))
        unknown = client.get("/trends", headers=bearer("never-issued"))
    assert expired.status_code == unknown.status_code == 401
    assert expired.json() == unknown.json(), "the response must not reveal that the token once existed"
    reasons = [r.getMessage() for r in caplog.records if r.name == "xprisk.audit"]
    assert any("reason=expired principal=retired" in m for m in reasons)
    assert any("reason=unknown principal=-" in m for m in reasons)


@pytest.mark.integration
def test_the_env_token_and_the_file_work_together(token_file):
    client = TestClient(create_app(file_settings("production", token_file, xprisk_api_token=TOKEN)))
    assert client.get("/trends", headers=bearer(TOKEN)).status_code in (200, 503)
    assert client.get("/trends", headers=bearer(READER)).status_code in (200, 503)


@pytest.mark.integration
def test_tokens_rotate_and_revoke_without_a_restart(token_file):
    client = TestClient(create_app(file_settings("production", token_file)), raise_server_exceptions=False)
    new = "rotated-" + "e" * 30
    assert client.get("/trends", headers=bearer(READER)).status_code != 401

    # Rotation: add the new token next to the old one; both work.
    write_tokens(token_file, entry("dashboard", READER, ["read"]), entry("dashboard-2", new, ["read"]))
    assert client.get("/trends", headers=bearer(READER)).status_code != 401
    assert client.get("/trends", headers=bearer(new)).status_code != 401

    # Revocation: remove the old one; it stops working at once.
    write_tokens(token_file, entry("dashboard-2", new, ["read"]))
    assert client.get("/trends", headers=bearer(READER)).status_code == 401
    assert client.get("/trends", headers=bearer(new)).status_code != 401


@pytest.mark.integration
def test_a_broken_file_after_startup_disables_its_tokens(token_file, caplog):
    client = TestClient(create_app(file_settings("production", token_file, xprisk_api_token=TOKEN)),
                        raise_server_exceptions=False)
    assert client.get("/trends", headers=bearer(READER)).status_code != 401
    token_file.write_text("{ not json", encoding="utf-8")
    os.utime(token_file, ns=(1, 1))
    with caplog.at_level(logging.ERROR):
        assert client.get("/trends", headers=bearer(READER)).status_code == 401, "fail closed, not keep the old set"
    assert any("disabled until it is fixed" in r.getMessage() for r in caplog.records)
    assert client.get("/trends", headers=bearer(TOKEN)).status_code != 401, "the env token is unaffected"


@pytest.mark.unit
@pytest.mark.parametrize("document, message", [
    ("not json", "not readable JSON"),
    ('{"tokens": {}}', "expected"),
    ('{"tokens": [], "extra": 1}', "expected"),
    ('{"tokens": [{"name": "x", "token": "plain", "scopes": ["read"]}]}', "plain-text tokens are refused"),
    ('{"tokens": [{"name": "bad name", "sha256": "' + "0" * 64 + '", "scopes": ["read"]}]}', "name must be"),
    ('{"tokens": [{"name": "env", "sha256": "' + "0" * 64 + '", "scopes": ["read"]}]}', "reserved"),
    ('{"tokens": [{"name": "x", "sha256": "abc", "scopes": ["read"]}]}', "64 lower-case hex"),
    ('{"tokens": [{"name": "x", "sha256": "' + "0" * 64 + '", "scopes": []}]}', "scopes must be"),
    ('{"tokens": [{"name": "x", "sha256": "' + "0" * 64 + '", "scopes": ["admin"]}]}', "scopes must be"),
    ('{"tokens": [{"name": "x", "sha256": "' + "0" * 64 + '", "scopes": ["read"], "role": "x"}]}', "unknown keys"),
    ('{"tokens": [{"name": "x", "sha256": "' + "0" * 64 + '", "scopes": ["read"], "expires_at": "soon"}]}', "not ISO 8601"),
    ('{"tokens": [{"name": "a", "sha256": "' + "0" * 64 + '", "scopes": ["read"]}, '
     '{"name": "a", "sha256": "' + "1" * 64 + '", "scopes": ["read"]}]}', "used twice"),
    ('{"tokens": [{"name": "a", "sha256": "' + "0" * 64 + '", "scopes": ["read"]}, '
     '{"name": "b", "sha256": "' + "0" * 64 + '", "scopes": ["read"]}]}', "listed twice"),
])
def test_an_invalid_token_file_is_refused(tmp_path, document, message):
    path = tmp_path / "tokens.json"
    path.write_text(document, encoding="utf-8")
    with pytest.raises(ApiAuthConfigError, match=message):
        load_token_file(path)


@pytest.mark.integration
def test_an_unusable_token_file_stops_startup_in_every_environment(tmp_path):
    for app_env in ENVIRONMENTS:
        with pytest.raises(ApiAuthConfigError, match="does not exist"):
            create_app(file_settings(app_env, tmp_path / "missing.json"))


@pytest.mark.unit
def test_the_token_tool_prints_a_working_entry(tmp_path, capsys):
    from backend.app import security

    assert security.main(["new-token", "--name", "dashboard", "--scope", "read",
                          "--expires", "2030-01-01T00:00:00Z"]) == 0
    out = capsys.readouterr()
    token = out.out.strip()
    entry_json = json.loads(out.err.strip().splitlines()[-1])
    assert len(token) >= 40 and token not in out.err
    path = tmp_path / "tokens.json"
    path.write_text(json.dumps({"tokens": [entry_json]}), encoding="utf-8")
    (credential,) = load_token_file(path)
    assert credential.name == "dashboard" and credential.scopes == {"read"}
    assert credential.digest == token_digest(token)
    assert credential.expires_at == datetime(2030, 1, 1, tzinfo=timezone.utc)
    assert token not in repr(credential) and credential.digest.hex() not in repr(credential)


# -- failed-authentication limit -------------------------------------------------------


@pytest.mark.unit
def test_the_limiter_blocks_after_the_limit_and_recovers_after_the_window():
    now = [1000.0]
    limiter = FailureLimiter(3, 60, clock=lambda: now[0])
    for _ in range(3):
        assert limiter.retry_after("1.2.3.4") is None
        limiter.record_failure("1.2.3.4")
    assert limiter.retry_after("1.2.3.4") == 60
    assert limiter.retry_after("5.6.7.8") is None, "per client"
    now[0] += 59.5
    assert limiter.retry_after("1.2.3.4") == 1
    now[0] += 0.5
    assert limiter.retry_after("1.2.3.4") is None
    limiter.record_failure("1.2.3.4")
    limiter.reset("1.2.3.4")
    assert limiter.retry_after("1.2.3.4") is None


@pytest.mark.unit
def test_the_limiter_memory_is_bounded():
    limiter = FailureLimiter(1, 60, max_clients=100)
    for i in range(1000):
        limiter.record_failure(f"10.0.{i // 256}.{i % 256}")
    assert len(limiter._failures) == 100


@pytest.mark.integration
def test_repeated_failures_are_answered_with_429_even_for_the_right_token(caplog):
    client = TestClient(create_app(settings("production", token=TOKEN).model_copy(
        update={"xprisk_auth_max_failures": 3})))
    for _ in range(3):
        assert client.get("/trends", headers=bearer("guess")).status_code == 401
    with caplog.at_level(logging.WARNING, logger="xprisk.audit"):
        blocked = client.get("/trends", headers=bearer(TOKEN))
    assert blocked.status_code == 429
    assert int(blocked.headers["retry-after"]) >= 1
    assert blocked.json() == {"detail": "too many failed authentication attempts; retry later"}
    assert any("reason=rate-limited" in r.getMessage() for r in caplog.records)
    assert client.get("/health").status_code == 200, "/health is never limited"


@pytest.mark.integration
def test_a_success_clears_the_failure_count():
    client = TestClient(create_app(settings("production", token=TOKEN).model_copy(
        update={"xprisk_auth_max_failures": 3})), raise_server_exceptions=False)
    for _ in range(5):
        assert client.get("/trends", headers=bearer("typo")).status_code == 401
        assert client.get("/trends", headers=bearer("typo")).status_code == 401
        assert client.get("/trends", headers=bearer(TOKEN)).status_code != 401


# -- audit -------------------------------------------------------------------------------


@pytest.mark.integration
def test_every_decision_is_audited_by_name_never_by_value(token_file, caplog):
    client = TestClient(create_app(file_settings("production", token_file)), raise_server_exceptions=False)
    with caplog.at_level(logging.INFO, logger="xprisk.audit"):
        client.get("/trends?secret=querystring", headers=bearer(READER))
        client.post("/scan", json={}, headers=bearer(READER))
        client.get("/trends")
    messages = [r.getMessage() for r in caplog.records if r.name == "xprisk.audit"]
    assert any(m.startswith("auth ok principal=dashboard") and "method=GET path=/trends" in m for m in messages)
    assert any("reason=scope principal=dashboard needed=write" in m for m in messages)
    assert any("reason=missing" in m for m in messages)
    text = "\n".join(messages)
    for secret in (READER, WRITER, ADMIN, token_digest(READER).hex(), "querystring"):
        assert secret not in text


# -- CORS (wired after Phase 17) ---------------------------------------------------------


def cors_app(origins: str, token: str | None = TOKEN) -> TestClient:
    return TestClient(create_app(settings("test", token=token).model_copy(update={"cors_origins": origins})))


@pytest.mark.integration
def test_cors_allows_only_explicitly_listed_origins_and_never_credentials():
    client = cors_app("http://dash.example:8501")
    allowed = client.options("/deployments", headers={"Origin": "http://dash.example:8501",
                                                      "Access-Control-Request-Method": "GET",
                                                      "Access-Control-Request-Headers": "authorization"})
    assert allowed.headers.get("access-control-allow-origin") == "http://dash.example:8501"
    assert "access-control-allow-credentials" not in allowed.headers
    other = client.get("/health", headers={"Origin": "https://evil.example"})
    assert "access-control-allow-origin" not in other.headers


@pytest.mark.integration
def test_a_wildcard_cors_origin_is_ignored():
    client = cors_app("*")
    response = client.get("/health", headers={"Origin": "https://evil.example"})
    assert "access-control-allow-origin" not in response.headers


@pytest.mark.integration
@pytest.mark.parametrize("path", ["/deployments", "/findings", "/analytics/overview"])
def test_cors_never_bypasses_the_token_check(path):
    client = cors_app("http://dash.example:8501")
    origin = {"Origin": "http://dash.example:8501"}
    assert client.get(path, headers=origin).status_code == 401
    assert client.get(path, headers={**origin, "Authorization": "Bearer wrong"}).status_code == 401
    assert client.get(path, headers={**origin, "Authorization": f"Bearer {TOKEN}"}).status_code != 401
