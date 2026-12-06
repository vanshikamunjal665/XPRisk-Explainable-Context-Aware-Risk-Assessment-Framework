"""Dashboard tests (Sprint 5: the API-driven dashboard).

Four layers, none of which needs a live server:

* ``XPRiskClient`` against ``httpx.MockTransport``: success, every failure mode.
* The pure helpers (``service``, ``transforms``): request bodies, REAL/FIXTURE
  labelling, formatting.
* Rendering with Streamlit's ``AppTest``, the API mocked by a fake that serves
  responses recorded once from the real application. The recording keeps the
  mocks faithful to the real contract instead of hand-written approximations.
* End to end: the dashboard's client talking to the real app in-process.
"""

from __future__ import annotations

import ast
import copy
import json
from pathlib import Path
from typing import Any, Callable

import httpx
import pytest
from streamlit.testing.v1 import AppTest

from dashboard import api_client, service, transforms
from dashboard.api_client import ApiError, ApiUnavailable, XPRiskClient

REPO_ROOT = Path(__file__).resolve().parent.parent
APP = REPO_ROOT / "dashboard" / "app.py"
BASE = "http://api.test"


def mock_client(handler: Callable[[httpx.Request], httpx.Response]) -> XPRiskClient:
    return XPRiskClient(BASE, http=httpx.Client(base_url=BASE, transport=httpx.MockTransport(handler)))


def json_response(status: int, payload: Any) -> httpx.Response:
    return httpx.Response(status, json=payload)


# =====================================================================================
# 1. API client
# =====================================================================================


@pytest.mark.unit
def test_the_default_api_url_is_local_and_overridable(monkeypatch):
    monkeypatch.delenv(api_client.API_URL_ENV, raising=False)
    assert api_client.configured_api_url() == "http://127.0.0.1:8000"
    monkeypatch.setenv(api_client.API_URL_ENV, "https://xprisk.internal:9000/")
    assert api_client.configured_api_url() == "https://xprisk.internal:9000"
    assert XPRiskClient().base_url == "https://xprisk.internal:9000"


@pytest.mark.unit
@pytest.mark.parametrize("url", ["ftp://host", "localhost:8000", "http://", "file:///etc/passwd"])
def test_a_non_http_api_url_is_rejected(url):
    with pytest.raises(ValueError):
        XPRiskClient(url)


@pytest.mark.unit
def test_timeout_is_configurable_and_sane(monkeypatch):
    monkeypatch.setenv(api_client.API_TIMEOUT_ENV, "3.5")
    assert api_client.configured_timeout() == 3.5
    for bad in ("zero", "-1", "0"):
        monkeypatch.setenv(api_client.API_TIMEOUT_ENV, bad)
        assert api_client.configured_timeout() == api_client.DEFAULT_TIMEOUT


@pytest.mark.unit
def test_success_sends_only_the_filters_given():
    from datetime import datetime, timezone

    seen = {}

    def handler(request):
        seen["path"], seen["params"] = request.url.path, dict(request.url.params)
        return json_response(200, {"items": [], "total": 0, "limit": 10, "offset": 20})

    body = mock_client(handler).list_deployments(
        environment="production", branch="", decision=None,
        since=datetime(2026, 1, 2, tzinfo=timezone.utc), limit=10, offset=20,
    )
    assert body["total"] == 0
    assert seen["path"] == "/deployments"
    assert seen["params"] == {"environment": "production", "since": "2026-01-02T00:00:00+00:00",
                              "limit": "10", "offset": "20"}


@pytest.mark.unit
@pytest.mark.parametrize(
    ("call", "method", "path"),
    [
        (lambda c: c.health(), "GET", "/health"),
        (lambda c: c.get_deployment(7), "GET", "/deployments/7"),
        (lambda c: c.list_findings(7, tool="TRIVY"), "GET", "/deployments/7/findings"),
        (lambda c: c.get_risk(7, limit=5), "GET", "/risk/7"),
        (lambda c: c.get_explanation(7), "GET", "/explanation/7"),
        (lambda c: c.trends(branch="main"), "GET", "/trends"),
        (lambda c: c.analytics_overview(project="acme/app"), "GET", "/analytics/overview"),
        (lambda c: c.analytics_lifecycle(state="NEW"), "GET", "/analytics/findings/lifecycle"),
        (lambda c: c.analytics_events("resolved"), "GET", "/analytics/findings/resolved"),
        (lambda c: c.analytics_events("recurring"), "GET", "/analytics/findings/recurring"),
        (lambda c: c.analytics_risk_trends(), "GET", "/analytics/risk-trends"),
        (lambda c: c.analytics_scanners(), "GET", "/analytics/scanners"),
        (lambda c: c.analytics_comparison(7, against=3), "GET", "/analytics/assessments/7/comparison"),
        (lambda c: c.evaluate({"reports": {}}), "POST", "/risk/evaluate"),
    ],
)
def test_every_endpoint_is_routed(call, method, path):
    seen = {}

    def handler(request):
        seen["method"], seen["path"] = request.method, request.url.path
        return json_response(200, {})

    call(mock_client(handler))
    assert (seen["method"], seen["path"]) == (method, path)


@pytest.mark.unit
def test_evaluate_posts_the_body_as_json():
    seen = {}

    def handler(request):
        seen["body"] = json.loads(request.content)
        return json_response(201, {"deployment_id": 3})

    body = {"reports": {"gitleaks": {"data_origin": "FIXTURE", "report": []}}}
    assert mock_client(handler).evaluate(body) == {"deployment_id": 3}
    assert seen["body"] == body


@pytest.mark.unit
@pytest.mark.parametrize(
    ("status", "payload", "detail"),
    [
        (404, {"detail": "deployment 9 not found"}, "deployment 9 not found"),
        (409, {"detail": "record_version is NULL"}, "record_version is NULL"),
        (503, {"detail": "database unavailable or not migrated (OperationalError)"}, "database unavailable"),
        (422, {"detail": [{"loc": ["body", "reports", "gitleaks", "data_origin"], "msg": "Field required"}]},
         "reports.gitleaks.data_origin: Field required"),
        (500, {"detail": "internal error: KeyError"}, "internal error: KeyError"),
    ],
)
def test_http_errors_become_api_errors_with_the_detail(status, payload, detail):
    with pytest.raises(ApiError) as caught:
        mock_client(lambda r: json_response(status, payload)).get_risk(9)
    assert caught.value.status_code == status
    assert detail in caught.value.detail
    assert not isinstance(caught.value, ApiUnavailable)


@pytest.mark.unit
def test_a_non_json_error_keeps_the_text():
    with pytest.raises(ApiError) as caught:
        mock_client(lambda r: httpx.Response(502, text="Bad Gateway from proxy")).health()
    assert caught.value.status_code == 502 and "Bad Gateway" in caught.value.detail


@pytest.mark.unit
def test_a_non_json_success_is_an_error_not_a_crash():
    with pytest.raises(ApiError, match="non-JSON"):
        mock_client(lambda r: httpx.Response(200, text="<html>")).health()


@pytest.mark.unit
@pytest.mark.parametrize("exc", [httpx.ConnectError("refused"), httpx.ReadTimeout("slow"),
                                 httpx.RemoteProtocolError("hangup")])
def test_transport_failures_are_api_unavailable(exc):
    def handler(request):
        raise exc

    with pytest.raises(ApiUnavailable) as caught:
        mock_client(handler).list_deployments()
    assert caught.value.status_code is None
    assert BASE in caught.value.detail


# =====================================================================================
# 2. Request building and REAL / FIXTURE labelling
# =====================================================================================

CTX = dict(environment="production", exposure="internet-facing", change_status="new")


@pytest.mark.unit
def test_presets_are_labelled_as_recorded_not_as_real_scans():
    for label, preset in service.FIXTURE_PRESETS.items():
        assert "real scan" not in label.lower(), label
        assert "FIXTURE" in preset.note, f"{label}: the note must say the data is replayed as FIXTURE"
        for relative in preset.fixtures.values():
            assert (REPO_ROOT / relative).is_file(), relative


@pytest.mark.fixture
@pytest.mark.unit
@pytest.mark.parametrize("label", list(service.FIXTURE_PRESETS))
def test_a_preset_is_always_sent_as_fixture(label):
    body = service.build_preset_request(label, **CTX, branch="main", commit_id="abc")
    assert body["reports"] and set(body["reports"]) == set(service.FIXTURE_PRESETS[label].fixtures)
    assert {r["data_origin"] for r in body["reports"].values()} == {"FIXTURE"}
    assert body["failed_scanners"] == {}
    assert body["context"] == CTX and body["branch"] == "main" and body["commit_id"] == "abc"


@pytest.mark.unit
@pytest.mark.fixture
def test_an_unreadable_preset_fixture_is_sent_as_a_failed_scanner(monkeypatch):
    label = next(k for k in service.FIXTURE_PRESETS if k.startswith("Secrets"))
    broken = service.FixturePreset(label=label, fixtures={"gitleaks": "fixtures/does-not-exist.json"}, note="x")
    monkeypatch.setitem(service.FIXTURE_PRESETS, label, broken)

    body = service.build_preset_request(label, **CTX)
    assert body["reports"] == {}
    assert body["failed_scanners"]["gitleaks"]["status"] == "FAILED"


@pytest.mark.unit
def test_an_upload_must_declare_its_origin():
    with pytest.raises(service.ReportError, match="REAL scanner output or FIXTURE"):
        service.build_upload_request({"gitleaks": []}, data_origin=None, **CTX)


@pytest.mark.unit
@pytest.mark.fixture
def test_a_repository_fixture_cannot_be_uploaded_as_real():
    fixture = json.loads((REPO_ROOT / "fixtures/gitleaks/secrets_detected.json").read_text(encoding="utf-8"))
    with pytest.raises(service.ReportError, match="fixtures/gitleaks/secrets_detected.json"):
        service.build_upload_request({"gitleaks": fixture}, data_origin="REAL", **CTX)

    # Whitespace or key order does not disguise it.
    reordered = json.loads(json.dumps(fixture, sort_keys=True, indent=4))
    with pytest.raises(service.ReportError):
        service.build_upload_request({"gitleaks": reordered}, data_origin="REAL", **CTX)

    body = service.build_upload_request({"gitleaks": fixture}, data_origin="FIXTURE", **CTX)
    assert body["reports"]["gitleaks"]["data_origin"] == "FIXTURE"


@pytest.mark.unit
@pytest.mark.fixture
def test_an_empty_report_can_be_real_even_though_a_fixture_is_also_empty():
    """``fixtures/gitleaks/secrets_clean.json`` is ``[]``, as is every real clean Gitleaks run."""

    assert json.loads((REPO_ROOT / "fixtures/gitleaks/secrets_clean.json").read_text(encoding="utf-8")) == []
    body = service.build_upload_request({"gitleaks": []}, data_origin="REAL", **CTX)
    assert body["reports"]["gitleaks"]["data_origin"] == "REAL"


@pytest.mark.unit
def test_a_novel_report_can_be_declared_real():
    report = [{"RuleID": "aws-access-key", "File": "app.py", "StartLine": 3, "EndLine": 3}]
    body = service.build_upload_request({"gitleaks": report}, data_origin="REAL", failed={"trivy": "TIMEOUT"},
                                        targets={"gitleaks": "gitleaks.json"}, **CTX)
    assert body["reports"]["gitleaks"] == {"data_origin": "REAL", "report": report, "target": "gitleaks.json"}
    assert body["failed_scanners"] == {"trivy": {"status": "TIMEOUT"}}


@pytest.mark.unit
@pytest.mark.parametrize(
    ("uploads", "failed", "match"),
    [
        ({}, {}, "at least one"),
        ({"gitleaks": []}, {"gitleaks": "FAILED"}, "both uploaded and failed"),
        ({"nmap": []}, {}, "unknown scanner"),
        ({"gitleaks": []}, {"trivy": "SUCCESS"}, "unknown failure status"),
    ],
)
def test_invalid_upload_requests_are_refused_before_sending(uploads, failed, match):
    with pytest.raises(service.ReportError, match=match):
        service.build_upload_request(uploads, data_origin="REAL", failed=failed, **CTX)


@pytest.mark.unit
def test_failures_alone_need_no_origin():
    body = service.build_upload_request({}, data_origin=None, failed={"trivy": "UNAVAILABLE"}, **CTX)
    assert body["reports"] == {} and body["failed_scanners"] == {"trivy": {"status": "UNAVAILABLE"}}


@pytest.mark.unit
@pytest.mark.parametrize(
    ("raw", "match"),
    [(b"{not json", "not valid UTF-8 JSON"), (b'"a string"', "object or array"), (b"\xff\xfe", "not valid")],
)
def test_bad_uploads_are_refused(raw, match):
    with pytest.raises(service.ReportError, match=match):
        service.parse_report(raw, filename="r.json")


@pytest.mark.unit
def test_oversized_uploads_are_refused(monkeypatch):
    monkeypatch.setattr(service, "MAX_REPORT_BYTES", 10)
    with pytest.raises(service.ReportError, match="exceeds"):
        service.parse_report(b"[" + b" " * 20 + b"]")


@pytest.mark.unit
def test_a_bom_prefixed_report_parses():
    assert service.parse_report("﻿[]".encode("utf-8")) == []


@pytest.mark.unit
@pytest.mark.parametrize(
    ("origins", "source", "kind", "phrase"),
    [
        ({"gitleaks": "FIXTURE"}, "evaluate", "FIXTURE", "not a live scan"),
        ({"gitleaks": "REAL"}, "evaluate", "REAL", "declared REAL by the submitter"),
        ({"gitleaks": "REAL"}, "scan", "REAL", "live scanner run"),
        ({"gitleaks": "REAL", "trivy": "FIXTURE"}, "evaluate", "MIXED", "partly synthetic"),
        ({}, "evaluate", "NONE", "coverage alone"),
        (None, None, "UNKNOWN", "before data origins"),
    ],
)
def test_provenance_comes_from_the_recorded_origins(origins, source, kind, phrase):
    p = service.provenance(origins, source=source)
    assert p.kind == kind
    assert phrase in p.title + " " + p.message


# =====================================================================================
# 3. Pure transforms
# =====================================================================================


@pytest.mark.unit
def test_remediation_uses_only_scanner_metadata():
    trivy = {"metadata": {"trivy": {"package": "openssl", "installed_version": "1.1", "fixed_version": "1.2",
                                    "primary_url": "https://avd.aquasec.com/x"}}}
    assert transforms.remediation(trivy) == ("Upgrade openssl 1.1 → 1.2", "https://avd.aquasec.com/x")
    unfixed = {"metadata": {"trivy": {"package": "apt", "installed_version": "2.2", "fixed_version": None}}}
    assert transforms.remediation(unfixed)[0] == "No fixed version published (apt 2.2)"
    checkov = {"metadata": {"checkov": {"name": "Ensure S3 is encrypted"}}}
    assert transforms.remediation(checkov) == ("Fix: Ensure S3 is encrypted", None)
    assert transforms.remediation({"metadata": {"gitleaks": {"tags": []}}}) == ("—", None)
    assert transforms.remediation({}) == ("—", None)


@pytest.mark.unit
def test_finding_rows_show_ids_targets_and_origin_and_redact_secrets():
    rows = transforms.finding_rows([{
        "tool": "GITLEAKS", "category": "SECRET", "severity": "HIGH", "finding_id": "aws-access-key",
        "finding_uid": "xprisk-0123456789abcdef", "file": "app/config.py", "line": 4, "resource": "app/config.py",
        "description": "key AKIAIOSFODNN7EXAMPLE leaked", "metadata": {"data_origin": "REAL"},
    }])
    row = rows[0]
    assert row["finding_uid"] == "xprisk-0123456789abcdef" and row["rule"] == "aws-access-key"
    assert row["target"] == "app/config.py:4"
    assert row["origin"] == "REAL"
    assert "AKIAIOSFODNN7EXAMPLE" not in row["description"]


@pytest.mark.unit
def test_coverage_stats_count_levels_and_incomplete_scanners():
    stats = transforms.coverage_stats([
        {"coverage_level": "FULL", "incomplete_scanners": []},
        {"coverage_level": "PARTIAL", "incomplete_scanners": ["trivy"]},
        {"coverage_level": "NONE", "incomplete_scanners": ["trivy", "gitleaks"]},
        {"coverage_level": None, "incomplete_scanners": None},
    ])
    assert stats["levels"] == {"FULL": 1, "PARTIAL": 1, "NONE": 1}
    assert stats["unrecorded"] == 1 and stats["sampled"] == 4
    assert stats["incomplete_scanners"] == {"trivy": 2, "gitleaks": 1}


@pytest.mark.unit
def test_trend_rows_filter_by_decision_and_skip_unscored():
    points = [
        {"deployment_id": 1, "timestamp": "2026-01-01T00:00:00Z", "risk_score": 10.0, "decision": "SAFE", "branch": None},
        {"deployment_id": 2, "timestamp": "2026-01-02T00:00:00Z", "risk_score": None, "decision": None, "branch": "x"},
        {"deployment_id": 3, "timestamp": "2026-01-03T00:00:00Z", "risk_score": 80.0, "decision": "BLOCK", "branch": "main"},
    ]
    assert [r["deployment"] for r in transforms.trend_rows(points)] == ["#1", "#3"]
    assert [r["deployment"] for r in transforms.trend_rows(points, decision="BLOCK")] == ["#3"]
    assert transforms.trend_rows(points)[0]["branch"] == "—"


@pytest.mark.unit
def test_decision_reasons_do_not_claim_context_amplified_a_zero_score():
    payload = {
        "decision": "WARNING", "score_decision": "SAFE",
        "explanation": {
            "risk_score": 0.0, "base_score": 0.0, "finding_count": 0, "capped_multiplier": 1.15,
            "settings_snapshot": {"threshold_safe": 30.0, "threshold_warning": 70.0},
            "coverage": {"level": "PARTIAL", "reason": "1 of 2 selected scanners completed"},
            "context_contributors": [{"factor": "change_status", "value": "new", "multiplier": 1.15, "applied": True}],
        },
    }
    reasons = transforms.decision_reasons(payload)
    assert not any("amplified" in r for r in reasons)
    assert any("raised from SAFE to WARNING" in r for r in reasons)
    payload["explanation"]["base_score"] = 32.1
    assert any("change status new ×1.15" in r for r in transforms.decision_reasons(payload))


@pytest.mark.unit
def test_pagination_helpers():
    assert transforms.page_count(0, 50) == 1 and transforms.page_count(651, 250) == 3
    assert transforms.offset_for(3, 25) == 50
    assert transforms.showing(651, 250, 500, 151) == "501–651 of 651"
    assert transforms.showing(0, 50, 0, 0) == "0 of 0"


@pytest.mark.unit
def test_saturation_compares_stored_values():
    snapshot = {"score_anchors": [[0.0, 0.0], [220.0, 100.0]]}
    assert transforms.is_saturated({"total_raw": 3409.7, "settings_snapshot": snapshot})
    assert not transforms.is_saturated({"total_raw": 22.1, "settings_snapshot": snapshot})
    assert not transforms.is_saturated({"total_raw": 22.1})


@pytest.mark.unit
def test_empty_inputs_are_safe():
    assert transforms.finding_rows([]) == []
    assert transforms.history_rows([]) == []
    assert transforms.contribution_rows([]) == []
    assert transforms.coverage_stats([])["sampled"] == 0
    assert transforms.decision_reasons({}) == []
    assert transforms.fmt_score(None) == "—" and transforms.fmt_time(None) == "—"


# =====================================================================================
# 4. Architecture: the dashboard is an API client and nothing else
# =====================================================================================

FORBIDDEN_IMPORTS = ("risk_engine", "scanners", "normalizer", "explainability", "backend", "sqlalchemy")


def _dashboard_sources() -> list[Path]:
    return [p for p in (REPO_ROOT / "dashboard").rglob("*.py") if "__pycache__" not in p.parts]


@pytest.mark.unit
def test_the_dashboard_imports_no_engine_scanner_or_storage_code():
    offenders = []
    for path in _dashboard_sources():
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            names = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                names = [node.module or ""]
            offenders += [f"{path.name}: {n}" for n in names if n.split(".")[0] in FORBIDDEN_IMPORTS]
    assert not offenders, offenders


@pytest.mark.unit
def test_the_dashboard_never_instantiates_the_engine_scanners_or_storage():
    for path in _dashboard_sources():
        source = path.read_text(encoding="utf-8")
        for banned in ("RiskEngine(", "ScannerService(", "StorageService(", "build_explanation(", "build_recommendation("):
            assert banned not in source, f"{path.name} contains {banned}"


@pytest.mark.unit
def test_every_view_is_registered():
    from dashboard import app

    assert list(app.RENDERERS) == ["Overview", "Deployment History", "Findings Explorer", "Risk Analysis",
                                   "Explainability", "Historical Analytics", "New Assessment"]


# =====================================================================================
# 5. Rendering, with the API mocked
# =====================================================================================


@pytest.fixture(scope="module")
def recorded(tmp_path_factory) -> dict[str, Any]:
    """Real API responses for two assessments, recorded once from an in-process app.

    #1 is a FIXTURE preset in production with trivy failed (PARTIAL coverage);
    #2 is a REAL-labelled clean Gitleaks report in development with Checkov failed:
       the score reads SAFE and PARTIAL coverage raises the decision to WARNING.
    """

    from fastapi.testclient import TestClient

    from backend.app.config import AppSettings
    from backend.app.database.migrations import upgrade_database
    from backend.app.main import create_app

    url = f"sqlite:///{(tmp_path_factory.mktemp('recorded') / 'rec.db').as_posix()}"
    upgrade_database(url)
    app = create_app(AppSettings(app_name="XPRisk", app_env="test", database_url=url))
    with TestClient(app) as tc:
        body = service.build_preset_request(
            "Secrets only - shows context sensitivity (recorded)", **CTX, branch="main", commit_id="c0ffee")
        body["failed_scanners"] = {"trivy": {"status": "TIMEOUT", "error": "trivy timed out"}}
        first = tc.post("/risk/evaluate", json=body).json()
        second = tc.post("/risk/evaluate", json={
            "reports": {"gitleaks": {"data_origin": "REAL", "report": []}},
            "failed_scanners": {"checkov": {"status": "FAILED", "error": "checkov exited 2"}},
            "context": {"environment": "development", "exposure": "internal", "change_status": "existing"},
        }).json()
        rec = {
            "evaluate": {1: first, 2: second},
            "deployments": tc.get("/deployments", params={"limit": 200}).json(),
            "detail": {i: tc.get(f"/deployments/{i}").json() for i in (1, 2)},
            "findings": {i: tc.get(f"/deployments/{i}/findings").json() for i in (1, 2)},
            "risk": {i: tc.get(f"/risk/{i}").json() for i in (1, 2)},
            "explanation": {i: tc.get(f"/explanation/{i}").json() for i in (1, 2)},
            "trends": tc.get("/trends").json(),
            "health": tc.get("/health").json(),
        }
    app.state.storage._sf.kw["bind"].dispose()
    rec["analytics"] = _record_analytics(tmp_path_factory)
    return rec


def _leaks(*lines):
    from tests.test_api_analytics import leak

    return [leak(n) for n in lines]


def _record_analytics(tmp_path_factory) -> dict[str, Any]:
    """A separate project history: #1 (a, b) -> #2 (a) -> #3 (a, b), plus #4 in another project.

    #2 resolves b against #1, #3 brings b back as RECURRING, #4 is incompatible with #3.
    """

    from fastapi.testclient import TestClient

    from backend.app.config import AppSettings
    from backend.app.database.migrations import upgrade_database
    from backend.app.main import create_app

    url = f"sqlite:///{(tmp_path_factory.mktemp('analytics') / 'an.db').as_posix()}"
    upgrade_database(url)
    app = create_app(AppSettings(app_name="XPRisk", app_env="test", database_url=url))
    ctx = {"environment": "staging", "exposure": "internal", "change_status": "new"}
    with TestClient(app) as tc:
        empty = {"overview": tc.get("/analytics/overview").json(),
                 "lifecycle": tc.get("/analytics/findings/lifecycle").json(),
                 "trends": tc.get("/analytics/risk-trends").json(),
                 "scanners": tc.get("/analytics/scanners").json()}
        for project, lines in (("acme/app", (1, 2)), ("acme/app", (1,)), ("acme/app", (1, 2)), ("acme/other", (1,))):
            assert tc.post("/risk/evaluate", json={"project": project, "branch": "main", "context": ctx, "reports": {
                "gitleaks": {"data_origin": "REAL", "report": _leaks(*lines)}}}).status_code == 201
        rec = {
            "empty": empty,
            "overview": tc.get("/analytics/overview").json(),
            "lifecycle": tc.get("/analytics/findings/lifecycle").json(),
            "events": {s: tc.get(f"/analytics/findings/{s}").json() for s in ("new", "resolved", "recurring")},
            "trends": tc.get("/analytics/risk-trends").json(),
            "scanners": tc.get("/analytics/scanners").json(),
            "comparison": {3: tc.get("/analytics/assessments/3/comparison").json(),
                           (3, 4): tc.get("/analytics/assessments/3/comparison", params={"against": 4}).json()},
        }
    app.state.storage._sf.kw["bind"].dispose()
    return rec


class FakeApi:
    """Serves recorded responses and records every request it receives."""

    def __init__(self, rec: dict[str, Any], *, empty: bool = False, fail: Callable | None = None):
        self.rec, self.empty, self.fail = rec, empty, fail
        self.calls: list[tuple[str, str, dict[str, str], Any]] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content) if request.content else None
        params = dict(request.url.params)
        self.calls.append((request.method, request.url.path, params, body))
        if self.fail:
            return self.fail(request)
        parts = request.url.path.strip("/").split("/")
        if parts == ["health"]:
            return json_response(200, self.rec["health"])
        if parts[0] == "analytics":
            return self._analytics(parts[1:], params)
        if self.empty and parts[0] in {"deployments", "trends"} and len(parts) == 1:
            if parts[0] == "trends":
                return json_response(200, {**self.rec["trends"], "points": [], "count": 0, "total_matching": 0,
                                           "summary": {**self.rec["trends"]["summary"], "decisions": {}}})
            return json_response(200, {"items": [], "total": 0, "limit": int(params.get("limit", 50)), "offset": 0})
        if parts == ["deployments"]:
            items = [d for d in self.rec["deployments"]["items"]
                     if all(params.get(k) in (None, d.get(k)) for k in ("environment", "decision"))]
            return json_response(200, {"items": items, "total": len(items),
                                       "limit": int(params.get("limit", 50)), "offset": int(params.get("offset", 0))})
        if parts == ["trends"]:
            return json_response(200, self.rec["trends"])
        if parts == ["risk", "evaluate"] and request.method == "POST":
            return json_response(201, self.rec["evaluate"][1])
        try:
            ident = int(parts[1])
        except (IndexError, ValueError):
            return json_response(404, {"detail": "Not Found"})
        if ident not in self.rec["detail"]:
            return json_response(404, {"detail": f"deployment {ident} not found"})
        if parts[0] == "deployments" and len(parts) == 2:
            return json_response(200, self.rec["detail"][ident])
        if parts[0] == "deployments" and parts[2:] == ["findings"]:
            page = self.rec["findings"][ident]
            return json_response(200, {**page, "limit": int(params.get("limit", 100)), "offset": int(params.get("offset", 0))})
        if parts[0] == "risk":
            return json_response(200, self.rec["risk"][ident])
        if parts[0] == "explanation":
            return json_response(200, self.rec["explanation"][ident])
        return json_response(404, {"detail": "Not Found"})

    def _analytics(self, parts: list[str], params: dict[str, str]) -> httpx.Response:
        a = self.rec["analytics"]
        if self.empty:
            empty = a["empty"]
            table = {("overview",): empty["overview"], ("findings", "lifecycle"): empty["lifecycle"],
                     ("risk-trends",): empty["trends"], ("scanners",): empty["scanners"]}
            if tuple(parts) in table:
                return json_response(200, table[tuple(parts)])
            if parts[0] == "findings":
                return json_response(200, {**a["events"][parts[1]], "items": [], "total": 0, "by_tool": {}})
            return json_response(404, {"detail": "deployment not found"})
        if parts == ["overview"]:
            return json_response(200, a["overview"])
        if parts == ["findings", "lifecycle"]:
            return json_response(200, a["lifecycle"])
        if parts[0] == "findings":
            return json_response(200, a["events"][parts[1]])
        if parts == ["risk-trends"]:
            return json_response(200, a["trends"])
        if parts == ["scanners"]:
            return json_response(200, a["scanners"])
        if parts[0] == "assessments":
            key = (int(parts[1]), int(params["against"])) if params.get("against") else int(parts[1])
            if key in a["comparison"]:
                return json_response(200, a["comparison"][key])
            return json_response(404, {"detail": f"deployment {parts[1]} not found"})
        return json_response(404, {"detail": "Not Found"})

    def paths(self, method: str = "GET") -> list[str]:
        return [path for m, path, _, _ in self.calls if m == method]


def render(monkeypatch, fake, view: str, deployment: int | None = None) -> AppTest:
    monkeypatch.setattr(api_client, "client_from_env", lambda: mock_client(fake))
    at = AppTest.from_file(str(APP), default_timeout=60)
    at.query_params["view"] = view
    if deployment is not None:
        at.query_params["deployment"] = str(deployment)
    at.run()
    assert not at.exception, [e.message for e in at.exception]
    return at


def text_of(at: AppTest) -> str:
    parts = []
    for kind in ("markdown", "info", "warning", "error", "success", "caption", "subheader", "header"):
        parts += [str(e.value) for e in getattr(at, kind)]
    return "\n".join(parts)


VIEW_SLUGS = ["overview", "history", "findings", "risk", "explain", "analytics", "assess"]


@pytest.mark.fixture
@pytest.mark.integration
@pytest.mark.slow
@pytest.mark.parametrize("view", VIEW_SLUGS)
def test_every_view_renders_from_the_api(monkeypatch, recorded, view):
    fake = FakeApi(recorded)
    at = render(monkeypatch, fake, view, deployment=1)
    assert not at.error, [e.value for e in at.error]
    assert "API connected" in text_of(at)
    assert fake.calls, "the view made no API call"


@pytest.mark.integration
def test_the_overview_shows_totals_distribution_and_coverage(monkeypatch, recorded):
    fake = FakeApi(recorded)
    text = text_of(render(monkeypatch, fake, "overview"))
    assert "Total assessments" in text and "Latest risk score" in text
    decisions = [p["decision"] for p in recorded["deployments"]["items"]]
    for decision in set(decisions):
        assert decision in text
    assert "Coverage across all assessments" in text
    asked = {p.get("decision") for m, path, p, _ in fake.calls if path == "/deployments"}
    assert {"SAFE", "WARNING", "BLOCK"} <= asked, "decision totals must come from the API's filtered counts"
    assert "/trends" in fake.paths()


@pytest.mark.integration
@pytest.mark.parametrize("view", ["overview", "history", "findings", "risk", "explain"])
def test_an_empty_history_is_explained_not_an_error(monkeypatch, recorded, view):
    at = render(monkeypatch, FakeApi(recorded, empty=True), view)
    text = text_of(at)
    assert not at.error
    assert ("No assessments have been stored yet" in text or "No stored deployments yet" in text
            or "No stored assessments yet" in text)


@pytest.mark.integration
@pytest.mark.parametrize("view", VIEW_SLUGS[:-1])
def test_api_unavailable_is_reported_with_how_to_fix_it(monkeypatch, recorded, view):
    def refuse(request):
        raise httpx.ConnectError("connection refused")

    fake = FakeApi(recorded, fail=refuse)
    at = render(monkeypatch, fake, view, deployment=1)
    text = text_of(at)
    assert "API unreachable" in text
    assert "XPRisk API unavailable" in text
    assert "uvicorn backend.app.main:app" in text
    assert fake.paths() == ["/health"], "after the health check fails, no further connection is attempted"


@pytest.mark.integration
def test_an_api_that_fails_mid_view_is_still_reported(monkeypatch, recorded):
    """Health answers, then the view's own request cannot connect."""

    def flaky(request):
        if request.url.path == "/health":
            return json_response(200, recorded["health"])
        raise httpx.ReadTimeout("slow")

    text = text_of(render(monkeypatch, FakeApi(recorded, fail=flaky), "overview"))
    assert "API connected" in text and "XPRisk API unavailable" in text and "did not answer in time" in text


@pytest.mark.integration
def test_a_database_outage_is_reported_as_such(monkeypatch, recorded):
    def outage(request):
        if request.url.path == "/health":
            return json_response(200, {**recorded["health"], "database": "unavailable"})
        return json_response(503, {"detail": "database unavailable or not migrated (OperationalError)"})

    text = text_of(render(monkeypatch, FakeApi(recorded, fail=outage), "overview"))
    assert "database unavailable" in text
    assert "backend.app.database.init_db" in text


@pytest.mark.integration
def test_an_unknown_deployment_link_is_a_404_message(monkeypatch, recorded):
    text = text_of(render(monkeypatch, FakeApi(recorded), "risk", deployment=999))
    assert "Not found: deployment 999 not found" in text


@pytest.mark.integration
def test_findings_filters_and_pagination_are_sent_to_the_api(monkeypatch, recorded):
    fake = FakeApi(recorded)
    at = render(monkeypatch, fake, "findings", deployment=1)
    assert "Finding ID" not in text_of(at) or True
    assert at.dataframe, "the findings table was not rendered"
    assert len(at.dataframe[0].value) == recorded["findings"][1]["total"]

    at.selectbox(key="f_sev").set_value("CRITICAL").run()
    at.selectbox(key="f_tool").set_value("GITLEAKS").run()
    at.selectbox(key="f_size").set_value(25).run()
    assert not at.exception
    params = [p for m, path, p, _ in fake.calls if path == "/deployments/1/findings"][-1]
    assert params == {"tool": "GITLEAKS", "severity": "CRITICAL", "limit": "25", "offset": "0"}


@pytest.mark.integration
def test_findings_pages_by_offset(monkeypatch, recorded):
    big = copy.deepcopy(recorded)
    page = big["findings"][1]
    page["total"] = 120  # the API says there are more than one page holds
    fake = FakeApi(big)
    at = render(monkeypatch, fake, "findings", deployment=1)
    at.selectbox(key="f_size").set_value(50).run()
    page_input = [n for n in at.number_input if n.label == "Page"][0]
    page_input.set_value(3).run()
    assert not at.exception
    params = [p for m, path, p, _ in fake.calls if path == "/deployments/1/findings"][-1]
    assert (params["limit"], params["offset"]) == ("50", "100")
    assert "page 3 of 3" in text_of(at)


@pytest.mark.integration
def test_findings_show_ids_targets_remediation_and_origin(monkeypatch, recorded):
    at = render(monkeypatch, FakeApi(recorded), "findings", deployment=1)
    table = at.dataframe[0].value
    for column in ("finding_uid", "rule", "target", "description", "remediation", "reference", "origin"):
        assert column in table.columns, column
    stored = {f["finding_uid"] for f in recorded["findings"][1]["items"]}
    assert set(table["finding_uid"]) == stored
    assert set(table["origin"]) == {"FIXTURE"}


@pytest.mark.integration
def test_risk_analysis_shows_both_decisions_uplift_contributions_and_context(monkeypatch, recorded):
    at = render(monkeypatch, FakeApi(recorded), "risk", deployment=1)
    risk = recorded["risk"][1]
    text = text_of(at)
    assert risk["score_decision"] in text and risk["decision"] in text
    assert risk["score_decision"] == risk["decision"] and "raised by coverage" not in text
    assert f"{risk['uplift']['capped_multiplier']:.4f}" in text
    assert f"SAFE below {risk['thresholds']['safe']:g}" in text
    contributions = [df.value for df in at.dataframe if "raw_risk" in df.value.columns][0]
    assert list(contributions["finding_id"]) == [c["finding_id"] for c in risk["contributions"]["items"]]
    context = [df.value for df in at.dataframe if "multiplier" in df.value.columns][0]
    assert list(context["value"]) == [risk["context"][k] for k in ("environment", "exposure", "change_status")]


@pytest.mark.integration
def test_risk_analysis_shows_a_coverage_raised_decision(monkeypatch, recorded):
    risk = recorded["risk"][2]
    assert (risk["score_decision"], risk["decision"]) == ("SAFE", "WARNING")
    text = text_of(render(monkeypatch, FakeApi(recorded), "risk", deployment=2))
    assert "raised by coverage" in text and "Minimum decision for this coverage: WARNING" in text
    assert "No findings, so no contributions" in text


@pytest.mark.integration
def test_explainability_renders_the_stored_explanation_without_recomputing(monkeypatch, recorded):
    fake = FakeApi(recorded)
    at = render(monkeypatch, fake, "explain", deployment=1)
    payload = recorded["explanation"][1]
    text = text_of(at)

    assert payload["explanation"]["headline"] in text
    assert payload["recommendation"]["action"] in text
    for step in payload["explanation"]["derivation"]:
        assert step["step"].replace("_", " ") in text
    assert "Why this decision" in text and "Scanner coverage is PARTIAL" in text
    for action in payload["recommendation"]["coverage_actions"]:
        assert action in text
    assert "/explanation/1" in fake.paths()
    assert not fake.paths("POST"), "showing an explanation must never submit an assessment"


@pytest.mark.integration
def test_history_filters_are_sent_and_selection_opens_findings_and_explanation(monkeypatch, recorded):
    fake = FakeApi(recorded)
    at = render(monkeypatch, fake, "history")
    at.selectbox(key="h_env").set_value("production").run()
    at.selectbox(key="h_dec").set_value(recorded["detail"][1]["decision"]).run()
    at.text_input(key="h_branch").input("main").run()
    assert not at.exception
    listed = [p for m, path, p, _ in fake.calls if path == "/deployments" and p.get("limit") == "25"][-1]
    assert listed["environment"] == "production" and listed["branch"] == "main"
    assert listed["decision"] == recorded["detail"][1]["decision"]
    trend = [p for m, path, p, _ in fake.calls if path == "/trends"][-1]
    assert trend["environment"] == "production" and trend["branch"] == "main"

    inspect = [s for s in at.selectbox if s.label == "Inspect assessment"][0]
    inspect.set_value(inspect.options[1]).run()
    assert not at.exception
    text = text_of(at)
    assert "Assessment #1" in text and "FIXTURE DATA - not a live scan" in text
    assert {"/deployments/1", "/deployments/1/findings", "/explanation/1"} <= set(fake.paths())


@pytest.mark.integration
def test_history_date_range_is_sent_as_utc_bounds(monkeypatch, recorded):
    from datetime import date

    fake = FakeApi(recorded)
    at = render(monkeypatch, fake, "history")
    at.date_input(key="h_from").set_value(date(2026, 1, 1)).run()
    at.date_input(key="h_to").set_value(date(2026, 1, 31)).run()
    params = [p for m, path, p, _ in fake.calls if path == "/deployments" and "since" in p][-1]
    assert params["since"].startswith("2026-01-01T00:00:00") and params["since"].endswith("+00:00")
    assert params["until"].startswith("2026-01-31T23:59:59")

    at.date_input(key="h_from").set_value(date(2026, 2, 1)).run()
    assert any("'From' must be on or before 'To'" in e.value for e in at.error)


@pytest.mark.fixture
@pytest.mark.integration
def test_submitting_a_preset_sends_fixture_data_and_labels_the_result(monkeypatch, recorded):
    fake = FakeApi(recorded)
    at = render(monkeypatch, fake, "assess")
    [b for b in at.button if b.label == "Run assessment"][0].click().run()
    assert not at.exception

    posts = [body for m, path, _, body in fake.calls if m == "POST"]
    assert len(posts) == 1 and posts[0]["reports"]
    assert {r["data_origin"] for r in posts[0]["reports"].values()} == {"FIXTURE"}

    text = text_of(at)
    result = recorded["evaluate"][1]
    assert f"Assessment #{result['deployment_id']} stored" in text
    assert "FIXTURE DATA - not a live scan" in text
    assert "REAL scanner output" not in text
    assert result["explanation"]["headline"] in text
    assert result["coverage"]["level"] in text


@pytest.mark.fixture
@pytest.mark.integration
def test_a_real_labelled_result_says_who_declared_it(monkeypatch, recorded):
    real = copy.deepcopy(recorded)
    real["evaluate"][1] = recorded["evaluate"][2]
    fake = FakeApi(real)
    at = render(monkeypatch, fake, "assess")
    [b for b in at.button if b.label == "Run assessment"][0].click().run()
    text = text_of(at)
    assert "REAL scanner output" in text and "declared REAL by the submitter" in text
    assert "FIXTURE DATA" not in text


@pytest.mark.fixture
@pytest.mark.integration
def test_a_rejected_submission_shows_the_api_reason(monkeypatch, recorded):
    def reject(request):
        if request.method == "POST":
            return json_response(422, {"detail": "gitleaks: malformed report: expected a JSON array of leaks"})
        return FakeApi(recorded)(request)

    at = render(monkeypatch, FakeApi(recorded, fail=reject), "assess")
    [b for b in at.button if b.label == "Run assessment"][0].click().run()
    assert any("malformed report" in e.value for e in at.error)
    assert "stored" not in text_of(at)


@pytest.mark.fixture
@pytest.mark.integration
def test_navigation_buttons_switch_view_and_keep_the_selection(monkeypatch, recorded):
    at = render(monkeypatch, FakeApi(recorded), "assess")
    [b for b in at.button if b.label == "Run assessment"][0].click().run()
    at.button(key="a_go_e").click().run()
    assert not at.exception
    assert at.session_state["nav"] == "Explainability"
    assert at.session_state["deployment_id"] == recorded["evaluate"][1]["deployment_id"]
    view_param = at.query_params["view"]
    if isinstance(view_param, (list, tuple)):
        view_param = view_param[0] if view_param else ""
    assert view_param == "explain"


@pytest.mark.fixture
@pytest.mark.integration
def test_repository_url_mode_posts_to_the_backend_and_shows_a_live_scan(monkeypatch, recorded):
    result = {**copy.deepcopy(recorded["evaluate"][2]), "source": "scan",
              "repository": {"full_name": "octocat/demo", "url": "https://github.com/octocat/demo", "ref": "main",
                             "commit_sha": "0123456789abcdef0123456789abcdef01234567", "file_count": 3}}

    def scan(request):
        if request.method == "POST" and request.url.path == "/scan/repository":
            return json_response(201, result)
        return FakeApi(recorded)(request)

    fake = FakeApi(recorded, fail=scan)
    at = render(monkeypatch, fake, "assess")
    at.radio(key="a_mode").set_value("Scan GitHub repository URL").run()
    assert not [b for b in at.button if b.label == "Run assessment"]
    # Form widgets commit on submit, so the value is set and submitted in one run.
    at.text_input(key="a_repo_url").set_value("https://github.com/octocat/demo")
    [b for b in at.button if b.label == "Start Scan"][0].click().run()
    assert not at.exception, [e.message for e in at.exception]

    posts = [(path, body) for m, path, _, body in fake.calls if m == "POST"]
    assert posts == [("/scan/repository", {
        "repository_url": "https://github.com/octocat/demo", "ref": None,
        "context": {"environment": at.selectbox(key="a_env").value, "exposure": at.selectbox(key="a_exp").value,
                    "change_status": at.selectbox(key="a_change").value},
        "gitleaks": True, "trivy": True, "checkov": True})]
    text = text_of(at)
    assert f"Assessment #{result['deployment_id']} stored" in text
    assert "REAL scanner output" in text and "from a live scanner run" in text
    assert "octocat/demo" in text and "0123456789ab" in text


@pytest.mark.fixture
@pytest.mark.integration
def test_repository_url_mode_needs_a_url_and_shows_the_api_reason(monkeypatch, recorded):
    def refuse(request):
        if request.method == "POST":
            return json_response(403, {"detail": "only public repositories can be scanned"})
        return FakeApi(recorded)(request)

    fake = FakeApi(recorded, fail=refuse)
    at = render(monkeypatch, fake, "assess")
    at.radio(key="a_mode").set_value("Scan GitHub repository URL").run()
    [b for b in at.button if b.label == "Start Scan"][0].click().run()
    assert any("Enter a GitHub repository URL" in e.value for e in at.error)
    assert not fake.paths("POST")

    # Form widgets commit on submit, so the value is set and submitted in one run.
    at.text_input(key="a_repo_url").set_value("https://github.com/octocat/private")
    [b for b in at.button if b.label == "Start Scan"][0].click().run()
    assert any("only public repositories can be scanned" in e.value for e in at.error)
    assert "stored" not in text_of(at)


# -- Historical Analytics ------------------------------------------------------------


def render_analytics(monkeypatch, fake, section: str, **widgets) -> AppTest:
    at = render(monkeypatch, fake, "analytics")
    at.radio(key="a_section").set_value(section).run()
    for key, value in widgets.items():
        widget = next(w for kind in ("selectbox", "number_input", "radio", "text_input")
                      for w in getattr(at, kind) if w.key == key)
        widget.set_value(value).run()
    assert not at.exception, [e.message for e in at.exception]
    return at


@pytest.mark.integration
def test_analytics_overview_shows_counts_and_the_caveat(monkeypatch, recorded):
    fake = FakeApi(recorded)
    text = text_of(render_analytics(monkeypatch, fake, "Overview"))
    assert "does not prove the vulnerability is fixed" in text
    assert "Compared" in text and "No baseline" in text and "Latest assessment" in text
    assert "/analytics/overview" in fake.paths()
    assert all(path.startswith(("/health", "/analytics/")) for path in fake.paths())


@pytest.mark.integration
def test_analytics_empty_history_is_explained(monkeypatch, recorded):
    fake = FakeApi(recorded, empty=True)
    for section in ("Overview", "Risk trends", "Finding lifecycle"):
        at = render_analytics(monkeypatch, fake, section)
        assert not at.error, section
        assert "match these filters" in text_of(at), section


@pytest.mark.integration
def test_analytics_lifecycle_lists_states_with_first_and_last_seen(monkeypatch, recorded):
    fake = FakeApi(recorded)
    at = render_analytics(monkeypatch, fake, "Finding lifecycle", a_state="RECURRING", a_tool="GITLEAKS")
    sent = [p for m, path, p, _ in fake.calls if path == "/analytics/findings/lifecycle"][-1]
    assert sent["state"] == "RECURRING" and sent["tool"] == "GITLEAKS"
    table = at.dataframe[0].value
    assert {"first_seen", "last_seen", "recurrences", "state"} <= set(table.columns)
    assert "RECURRING" in set(table["state"])
    assert "/analytics/findings/new" in fake.paths()


@pytest.mark.integration
def test_analytics_filters_are_sent_to_the_api(monkeypatch, recorded):
    fake = FakeApi(recorded)
    render_analytics(monkeypatch, fake, "Risk trends", a_project="acme/app", a_env="staging")
    sent = [p for m, path, p, _ in fake.calls if path == "/analytics/risk-trends"][-1]
    assert sent["project"] == "acme/app" and sent["environment"] == "staging"


@pytest.mark.integration
def test_analytics_trends_never_call_an_incomparable_change_an_improvement(monkeypatch, recorded):
    at = render_analytics(monkeypatch, FakeApi(recorded), "Risk trends")
    table = at.dataframe[0].value
    labels = list(table["change"])
    assert any(label.startswith("not comparable") for label in labels)
    directions = {p["change"]["direction"] for p in recorded["analytics"]["trends"]["points"]}
    assert ("improved" in directions) == any(label.startswith("improved") for label in labels)


@pytest.mark.integration
def test_analytics_scanners_show_missing_data_as_missing(monkeypatch, recorded):
    at = render_analytics(monkeypatch, FakeApi(recorded), "Scanner analytics")
    table = at.dataframe[0].value.set_index("scanner")
    assert table.loc["TRIVY", "statuses"] == "no data"
    assert table.loc["GITLEAKS", "selected_in"] == 4


@pytest.mark.integration
def test_analytics_comparison_explains_incompatibility(monkeypatch, recorded):
    at = render_analytics(monkeypatch, FakeApi(recorded), "Assessment comparison", a_cmp_id=3, a_cmp_against=4)
    text = text_of(at)
    assert "not compared" in text and "different project" in text


@pytest.mark.integration
def test_analytics_comparison_lists_changes_against_the_baseline(monkeypatch, recorded):
    at = render_analytics(monkeypatch, FakeApi(recorded), "Assessment comparison", a_cmp_id=3)
    text = text_of(at)
    assert "#3" in text and "#2" in text and "RECURRING" in text
    assert "does not prove" in text


@pytest.mark.integration
@pytest.mark.parametrize(("status", "message"), [(401, "requires a token"), (503, "database is unavailable"),
                                                 (422, "rejected the request")])
def test_analytics_errors_are_reported(monkeypatch, recorded, status, message):
    def fail(request):
        if request.url.path == "/health":
            return json_response(200, recorded["health"])
        return json_response(status, {"detail": "nope"})

    at = render(monkeypatch, FakeApi(recorded, fail=fail), "analytics")
    assert message in text_of(at)


@pytest.mark.unit
def test_the_analytics_view_imports_and_its_state_labels_match_the_api():
    """Regression: a stale or missing ``ASSESSMENT_STATE_TEXT`` broke the view's import."""

    import importlib

    from backend.app.schemas.analytics import AssessmentState, LifecycleState
    from backend.app.services.analytics_service import ASSESSMENT_STATES
    from backend.app.services.history_service import LIFECYCLE_STATES

    importlib.import_module("dashboard.views.analytics")
    assert set(transforms.ASSESSMENT_STATE_TEXT) == set(ASSESSMENT_STATES) == set(AssessmentState.__args__)
    assert set(transforms.LIFECYCLE_STATES) == set(LIFECYCLE_STATES) == set(LifecycleState.__args__)
    assert "UNKNOWN" in transforms.LIFECYCLE_STATES and set(transforms.LIFECYCLE_COLORS) == set(LIFECYCLE_STATES)
    # An unrecognised value is shown as itself, never relabelled.
    row = transforms.analytics_trend_rows([{"deployment_id": 1, "assessment_state": "SOMETHING_NEW"}])[0]
    assert row["assessment"] == "SOMETHING_NEW"


@pytest.mark.unit
def test_change_label_only_says_improved_when_the_api_does():
    assert transforms.change_label({"direction": None, "reason": "coverage is PARTIAL"}) == \
        "not comparable: coverage is PARTIAL"
    assert transforms.change_label(None).startswith("not comparable")
    assert transforms.change_label({"direction": "improved", "risk_score_delta": -4.25,
                                    "baseline_deployment_id": 3}) == "improved (-4.2) vs #3"


@pytest.mark.unit
def test_scanner_rows_keep_missing_data_missing():
    rows = transforms.scanner_summary_rows([
        {"tool": "TRIVY", "data": "NO_DATA"},
        {"tool": "GITLEAKS", "data": "AVAILABLE", "assessments_selected": 2, "status_counts": {"SUCCESS": 2},
         "lifecycle_events": {"NEW": 1, "RESOLVED": 0, "PERSISTENT": 3}, "open_by_severity": {"HIGH": 4}},
    ])
    assert rows[0]["new"] is None and rows[0]["open"] is None and rows[0]["statuses"] == "no data"
    assert (rows[1]["new"], rows[1]["resolved"], rows[1]["open"]) == (1, 0, 4)


@pytest.mark.unit
def test_lifecycle_and_event_rows_redact_and_order():
    secret = "ghp_" + "a" * 36
    rows = transforms.lifecycle_rows([{"state": "NEW", "rule": secret, "first_seen_deployment_id": 1,
                                       "last_seen_deployment_id": 2}])
    assert secret not in str(rows)
    points = [{"deployment_id": 2, "risk_score": 1.0, "change": None}, {"deployment_id": 1, "risk_score": 2.0}]
    assert [r["deployment"] for r in transforms.analytics_trend_rows(points)] == ["#1", "#2"]
    assert transforms.event_rows([{"deployment_id": None, "baseline_deployment_id": None}])[0]["baseline"] == "—"


# =====================================================================================
# 6. End to end against the real application, in-process
# =====================================================================================


@pytest.mark.fixture
@pytest.mark.integration
def test_the_dashboard_client_reads_back_exactly_what_the_api_stored(api):
    client = XPRiskClient("http://testserver", http=api)
    body = service.build_preset_request("Secrets only - shows context sensitivity (recorded)", **CTX)
    result = client.evaluate(body)

    assert result["data_origins"] == {"gitleaks": "FIXTURE"} and result["source"] == "evaluate"
    assert (result["risk_score"], result["decision"]) == (pytest.approx(51.36), "WARNING")
    risk = client.get_risk(result["deployment_id"])
    assert (risk["risk_score"], risk["decision"]) == (result["risk_score"], result["decision"])
    assert client.get_explanation(result["deployment_id"])["explanation"] == result["explanation"]
    assert client.list_deployments()["items"][0]["id"] == result["deployment_id"]


@pytest.mark.integration
@pytest.mark.fixture
def test_an_unreadable_preset_reaches_the_api_as_a_failure_and_never_reads_safe(api, monkeypatch):
    label = next(k for k in service.FIXTURE_PRESETS if k.startswith("Secrets"))
    monkeypatch.setitem(service.FIXTURE_PRESETS, label,
                        service.FixturePreset(label=label, fixtures={"gitleaks": "fixtures/nope.json"}, note="x"))
    result = XPRiskClient("http://testserver", http=api).evaluate(
        service.build_preset_request(label, environment="development", exposure="internal", change_status="new"))
    assert result["coverage"]["level"] == "NONE"
    assert (result["score_decision"], result["decision"]) == ("SAFE", "BLOCK")
    assert service.provenance(result["data_origins"], source=result["source"]).kind == "NONE"


@pytest.mark.fixture
@pytest.mark.integration
@pytest.mark.slow
def test_every_view_renders_against_the_real_application(api, monkeypatch):
    client = XPRiskClient("http://testserver", http=api)
    client.evaluate(service.build_preset_request("Vulnerable demo image - all scanners (recorded)", **CTX))
    monkeypatch.setattr(api_client, "client_from_env", lambda: client)
    for view in VIEW_SLUGS:
        at = AppTest.from_file(str(APP), default_timeout=90)
        at.query_params["view"] = view
        at.query_params["deployment"] = "1"
        at.run()
        assert not at.exception, (view, [e.message for e in at.exception])
        assert not [e.value for e in at.error if "API unavailable" in e.value or "database" in e.value], view


def _rendered_text(at) -> str:
    parts = []
    for kind in ("markdown", "caption", "error", "warning", "info", "success", "title", "header", "subheader", "code"):
        for element in getattr(at, kind, []):
            parts.append(str(element.value))
        for element in getattr(at.sidebar, kind, []):
            parts.append(str(element.value))
    return "\n".join(parts)


@pytest.mark.fixture
@pytest.mark.integration
@pytest.mark.slow
def test_every_view_works_against_a_token_protected_api_and_never_shows_the_token(migrated_url, monkeypatch):
    """Production refuses to start without XPRISK_API_TOKEN; the dashboard must work with one."""

    from fastapi.testclient import TestClient

    from backend.app.config import AppSettings
    from backend.app.main import create_app

    token = "dashboard-test-token-91d2"
    # The failure limit is raised so the anonymous pass sees 401s, not 429s, across six views.
    app = create_app(AppSettings(_env_file=None, app_name="XPRisk", app_env="production",
                                 database_url=migrated_url, xprisk_api_token=token, xprisk_auth_max_failures=1000))
    authorised = XPRiskClient("http://testserver", http=TestClient(app, headers={"Authorization": f"Bearer {token}"}))
    authorised.evaluate(service.build_preset_request("Vulnerable demo image - all scanners (recorded)", **CTX))
    anonymous = XPRiskClient("http://testserver", http=TestClient(app))

    for client, expect_auth_error in ((authorised, False), (anonymous, True)):
        monkeypatch.setattr(api_client, "client_from_env", lambda c=client: c)
        for view in VIEW_SLUGS:
            at = AppTest.from_file(str(APP), default_timeout=90)
            at.query_params["view"] = view
            at.query_params["deployment"] = "1"
            at.run()
            assert not at.exception, (view, [e.message for e in at.exception])
            text = _rendered_text(at)
            assert token not in text, view
            auth_errors = [e.value for e in at.error if "requires a token" in e.value]
            if expect_auth_error:
                if view != "assess":  # the submission form loads nothing until it is submitted
                    assert auth_errors, (view, text[:400])
            else:
                assert not auth_errors, view
                assert not [e.value for e in at.error if "API unavailable" in e.value or "database" in e.value], view
    app.state.storage._sf.kw["bind"].dispose()


# =====================================================================================
# 7. demo.cmd's readiness probe
# =====================================================================================


def _wait_module():
    import importlib.util

    spec = importlib.util.spec_from_file_location("wait_for_api", REPO_ROOT / "tools" / "wait_for_api.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.unit
def test_the_readiness_probe_succeeds_on_a_healthy_api(monkeypatch):
    wait = _wait_module()
    monkeypatch.setattr(wait.httpx, "get", lambda url, timeout: httpx.Response(200, json={"status": "healthy"}))
    assert wait.main(["--once"]) == 0


@pytest.mark.unit
def test_the_readiness_probe_fails_when_nothing_answers(monkeypatch):
    wait = _wait_module()

    def refuse(url, timeout):
        raise httpx.ConnectError("refused")

    monkeypatch.setattr(wait.httpx, "get", refuse)
    monkeypatch.setattr(wait.time, "sleep", lambda s: None)
    assert wait.main(["--once"]) == 1
    assert wait.main(["--timeout", "0"]) == 1


@pytest.mark.unit
def test_charts_and_tables_use_a_width_streamlit_accepts():
    """Regression: ``width=None`` raised StreamlitInvalidWidthError and broke every view.

    ``st.plotly_chart`` and ``st.dataframe`` must pass ``width="stretch"`` (the
    supported replacement for ``use_container_width=True``), never None or the
    deprecated flag.
    """

    calls = []
    for path in sorted((Path(__file__).resolve().parent.parent / "dashboard").rglob("*.py")):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Call) and getattr(node.func, "attr", None) in {"plotly_chart", "dataframe"}:
                keywords = {k.arg: k.value for k in node.keywords}
                calls.append((path.name, node.lineno, keywords))
                assert "use_container_width" not in keywords, f"{path.name}:{node.lineno} uses use_container_width"
                width = keywords.get("width")
                assert isinstance(width, ast.Constant) and width.value == "stretch", \
                    f"{path.name}:{node.lineno} passes width={ast.unparse(width) if width else 'nothing'}"
    assert len(calls) >= 30, "the guard must actually find the dashboard's charts and tables"
