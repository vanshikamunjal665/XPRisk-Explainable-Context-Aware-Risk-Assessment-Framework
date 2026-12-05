"""The XPRisk CLI and deployment gate (Sprint 6, Phases 15-16).

Every evaluation goes through the real ``POST /risk/evaluate`` endpoint, either
in-process (the default) or over an injected HTTP client. No scanner, server or
network service is needed. The "REAL" reports here are representative scanner
output written for the test (not copies of repository fixtures, which the CLI
refuses to label REAL).
"""

from __future__ import annotations

import argparse
import copy
import json
from pathlib import Path

import httpx
import pytest

from backend.app import cli

REPO = Path(__file__).resolve().parent.parent
GITLEAKS_FIXTURE = json.loads((REPO / "fixtures/gitleaks/secrets_detected.json").read_text(encoding="utf-8"))
TRIVY_FIXTURE = json.loads((REPO / "fixtures/trivy/sample_image_scan.json").read_text(encoding="utf-8"))


# -- representative reports -------------------------------------------------------------------


def _relocated(findings: list[dict], prefix: str) -> list[dict]:
    """Gitleaks findings moved to another file, so the report is not a repository fixture."""

    return [dict(f, File=f"{prefix}/{Path(f['File']).name}") for f in findings]


GITLEAKS_CLEAN: list = []
GITLEAKS_TWO_SECRETS = _relocated(GITLEAKS_FIXTURE, "services/api")
GITLEAKS_ONE_CRITICAL = [dict(GITLEAKS_FIXTURE[1], File="services/payments/config.env", StartLine=7)]
TRIVY_CLEAN = {"SchemaVersion": 2, "ArtifactName": "registry.example/app:1.4.2", "Results": []}
TRIVY_VULNERABLE = dict(copy.deepcopy(TRIVY_FIXTURE), ArtifactName="registry.example/app:legacy")
CHECKOV_CLEAN = {"check_type": "terraform", "results": {"passed_checks": [], "failed_checks": []},
                 "summary": {"passed": 0, "failed": 0}}


@pytest.fixture()
def reports(tmp_path):
    """Write named reports to disk; returns ``write(name, data) -> path``."""

    counter = iter(range(1_000_000))

    def write(name: str, data) -> str:
        # Unique per call: several scenarios are often written before any is evaluated.
        path = tmp_path / "reports" / str(next(counter)) / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data), encoding="utf-8")
        return str(path)

    return write


@pytest.fixture()
def db(tmp_path) -> str:
    return f"sqlite:///{(tmp_path / 'cli.db').as_posix()}"


def evaluate(db: str, tmp_path: Path, *extra: str, environment="production", exposure="internet-facing",
             origin="REAL", output: str | None = None) -> tuple[int, dict]:
    out = output or str(tmp_path / "assessment.json")
    code = cli.main([
        "evaluate", *extra, "--data-origin", origin, "--environment", environment, "--exposure", exposure,
        "--database-url", db, "--output", out, "--commit", "c0ffee", "--branch", "main",
    ])
    return code, json.loads(Path(out).read_text(encoding="utf-8"))


def full_scan(reports, gitleaks=GITLEAKS_CLEAN, trivy=TRIVY_CLEAN, checkov=CHECKOV_CLEAN) -> list[str]:
    return [
        "--report", f"gitleaks={reports('gitleaks.json', gitleaks)}",
        "--report", f"trivy={reports('trivy.json', trivy)}",
        "--report", f"checkov={reports('checkov.json', checkov)}",
        "--expect", "gitleaks,trivy,checkov",
    ]


# -- exit codes ----------------------------------------------------------------------------------


@pytest.mark.unit
def test_exit_codes_are_distinct_and_only_zero_is_safe():
    codes = {cli.EXIT_SAFE, cli.EXIT_USAGE, cli.EXIT_ERROR, cli.EXIT_WARNING, cli.EXIT_NOT_APPROVED, cli.EXIT_BLOCK}
    assert len(codes) == 6
    assert cli.DECISION_EXIT == {"SAFE": 0, "WARNING": 10, "BLOCK": 20}
    assert cli.EXIT_ERROR not in cli.DECISION_EXIT.values()
    assert 1 not in codes, "1 is left to Python crashes, which must never read as a decision"


@pytest.mark.integration
def test_safe_exits_zero(db, tmp_path, reports, capsys):
    code, report = evaluate(db, tmp_path, *full_scan(reports))
    assert code == cli.EXIT_SAFE == report["exit_code"]
    assert report["decision"] == report["gate_decision"] == "SAFE"
    assert report["coverage"]["level"] == "FULL"
    assert "SAFE (exit 0)" in capsys.readouterr().out


@pytest.mark.integration
def test_warning_exits_ten(db, tmp_path, reports):
    code, report = evaluate(db, tmp_path, *full_scan(reports, gitleaks=GITLEAKS_TWO_SECRETS))
    assert code == cli.EXIT_WARNING
    assert (report["decision"], report["score_decision"], report["risk_score"]) == ("WARNING", "WARNING", 51.36)


@pytest.mark.integration
def test_block_exits_twenty(db, tmp_path, reports):
    code, report = evaluate(db, tmp_path, *full_scan(reports, trivy=TRIVY_VULNERABLE))
    assert code == cli.EXIT_BLOCK
    assert report["decision"] == "BLOCK" and report["risk_score"] == 100.0


@pytest.mark.integration
def test_context_changes_the_decision_for_the_same_findings(db, tmp_path, reports):
    """The gate follows XPRisk's context model: same secrets, development/internal."""

    code, report = evaluate(db, tmp_path, *full_scan(reports, gitleaks=GITLEAKS_TWO_SECRETS),
                            environment="development", exposure="internal")
    assert report["risk_score"] < 51.36
    assert code == cli.DECISION_EXIT[report["decision"]]


@pytest.mark.integration
def test_known_limitation_a_single_critical_secret_is_safe_and_the_gate_enforces_it(db, tmp_path, reports, capsys):
    """Documented, not hidden: the gate enforces the configured decision, even when it is weak."""

    code, report = evaluate(db, tmp_path, *full_scan(reports, gitleaks=GITLEAKS_ONE_CRITICAL))
    assert report["severity_breakdown"].get("CRITICAL") == 1
    assert (code, report["decision"], report["coverage"]["level"]) == (0, "SAFE", "FULL")
    assert any("single CRITICAL secret" in item for item in report["model_limitations"])
    assert "single CRITICAL secret" in capsys.readouterr().out


@pytest.mark.integration
def test_operational_errors_exit_three_and_still_write_a_report(db, tmp_path, capsys):
    code, report = evaluate(db, tmp_path, "--report", f"trivy={tmp_path / 'absent.json'}")
    assert code == cli.EXIT_ERROR == report["exit_code"]
    assert report["status"] == "error" and report["decision"] is None and report["gate_decision"] is None
    assert "report not found" in report["error"]
    assert "OPERATIONAL ERROR" in capsys.readouterr().out


@pytest.mark.unit
def test_usage_errors_exit_two():
    with pytest.raises(SystemExit) as raised:
        cli.main(["evaluate", "--report", "trivy=x.json", "--environment", "production", "--exposure", "internal"])
    assert raised.value.code == cli.EXIT_USAGE  # --data-origin has no default


# -- missing and malformed reports ----------------------------------------------------------------


@pytest.mark.integration
def test_missing_expected_scanner_is_an_operational_error(db, tmp_path, reports):
    code, report = evaluate(db, tmp_path, "--report", f"gitleaks={reports('g.json', GITLEAKS_CLEAN)}",
                            "--expect", "gitleaks,trivy")
    assert code == cli.EXIT_ERROR
    assert "no report or failure recorded for: trivy" in report["error"]


@pytest.mark.integration
@pytest.mark.parametrize("content, message", [
    (b"{not json", "not valid UTF-8 JSON"),
    (b"\xff\xfe\x00garbage", "not valid UTF-8 JSON"),
    (b"42", "must hold a JSON object or array"),
    (json.dumps({"Results": "nope"}).encode(), "is not a trivy report"),
])
def test_malformed_report_is_an_operational_error(db, tmp_path, content, message):
    bad = tmp_path / "bad.json"
    bad.write_bytes(content)
    code, report = evaluate(db, tmp_path, "--report", f"trivy={bad}")
    assert code == cli.EXIT_ERROR and message in report["error"]


@pytest.mark.integration
def test_a_report_for_the_wrong_scanner_is_refused(db, tmp_path, reports):
    code, report = evaluate(db, tmp_path, "--report", f"gitleaks={reports('t.json', TRIVY_CLEAN)}")
    assert code == cli.EXIT_ERROR and "is not a gitleaks report" in report["error"]


@pytest.mark.integration
def test_nothing_to_evaluate_is_an_operational_error(db, tmp_path):
    code, report = evaluate(db, tmp_path)
    assert code == cli.EXIT_ERROR and "nothing to evaluate" in report["error"]


@pytest.mark.integration
@pytest.mark.parametrize("argv, message", [
    (["--report", "nmap=x.json"], "unknown scanner"),
    (["--failed", "trivy=CRASHED"], "status must be one of"),
    (["--report", "trivy"], "expects SCANNER=VALUE"),
    (["--expect", "trivy,bogus"], "unknown scanner(s): bogus"),
])
def test_bad_arguments_are_operational_errors(db, tmp_path, argv, message):
    code, report = evaluate(db, tmp_path, *argv)
    assert code == cli.EXIT_ERROR and message in report["error"]


@pytest.mark.integration
def test_a_scanner_cannot_be_reported_and_failed(db, tmp_path, reports):
    code, report = evaluate(db, tmp_path, "--report", f"trivy={reports('t.json', TRIVY_CLEAN)}",
                            "--failed", "trivy=TIMEOUT")
    assert code == cli.EXIT_ERROR and "both reported and failed" in report["error"]


# -- incomplete coverage ---------------------------------------------------------------------------


@pytest.mark.integration
def test_incomplete_coverage_cannot_be_safe(db, tmp_path, reports):
    code, report = evaluate(db, tmp_path, "--report", f"gitleaks={reports('g.json', GITLEAKS_CLEAN)}",
                            "--failed", "trivy=TIMEOUT:exceeded 600s", "--failed", "checkov=UNAVAILABLE")
    assert report["score_decision"] == "SAFE"
    assert (code, report["decision"], report["coverage"]["level"]) == (cli.EXIT_WARNING, "WARNING", "PARTIAL")
    assert report["scanners"]["trivy"]["api_status"] == "TIMEOUT"
    assert report["scanners"]["trivy"]["error"] == "exceeded 600s"


@pytest.mark.integration
def test_no_completed_scanner_blocks(db, tmp_path):
    code, report = evaluate(db, tmp_path, "--failed", "trivy=FAILED", "--failed", "gitleaks=MALFORMED")
    assert (code, report["decision"], report["coverage"]["level"]) == (cli.EXIT_BLOCK, "BLOCK", "NONE")
    assert report["data_origins"] == {}


@pytest.mark.unit
def test_the_gate_escalates_safe_with_incomplete_coverage():
    """Only reachable if the coverage policy were configured to allow SAFE on PARTIAL."""

    assert cli.gate_decision("SAFE", "FULL") == ("SAFE", [])
    decision, reasons = cli.gate_decision("SAFE", "PARTIAL")
    assert decision == "WARNING" and "requires approval" in reasons[0]
    assert cli.gate_decision("BLOCK", "PARTIAL") == ("BLOCK", [])
    with pytest.raises(cli.OperationalError):
        cli.gate_decision("MAYBE", "FULL")
    with pytest.raises(cli.OperationalError):
        cli.gate_decision("SAFE", None)


# -- the JSON report and provenance -------------------------------------------------------------


@pytest.mark.integration
def test_the_json_report_is_complete(db, tmp_path, reports):
    code, report = evaluate(db, tmp_path, *full_scan(reports, gitleaks=GITLEAKS_TWO_SECRETS))
    assert report["schema"] == cli.REPORT_SCHEMA and report["status"] == "ok"
    assert report["transport"] == "in-process"
    assert isinstance(report["deployment_id"], int)
    assert (report["commit_id"], report["branch"]) == ("c0ffee", "main")
    assert report["context"] == {"environment": "production", "exposure": "internet-facing", "change_status": "new"}
    assert report["thresholds"] == {"safe": 30.0, "warning": 70.0}
    assert report["settings_snapshot"] and report["uplift"]
    assert set(report["scanners"]) == {"gitleaks", "trivy", "checkov"}
    gitleaks = report["scanners"]["gitleaks"]
    assert gitleaks["parsed_findings"] == 2 and gitleaks["api_status"] == "SUCCESS"
    assert gitleaks["report_sha256"] == cli._sha256_file(Path(gitleaks["report_path"]))
    assert report["explanation"]["headline"] and report["recommendation"]["action"]
    assert len(report["model_limitations"]) == 3


@pytest.mark.integration
def test_real_provenance_is_recorded_for_every_report(db, tmp_path, reports):
    _, report = evaluate(db, tmp_path, *full_scan(reports, gitleaks=GITLEAKS_TWO_SECRETS))
    assert report["data_origins"] == {"gitleaks": "REAL", "trivy": "REAL", "checkov": "REAL"}
    assert report["source"] == "evaluate"


@pytest.mark.integration
def test_the_stored_assessment_matches_the_report(db, tmp_path, reports):
    from fastapi.testclient import TestClient

    from backend.app.config import get_app_settings
    from backend.app.main import create_app

    _, report = evaluate(db, tmp_path, *full_scan(reports, gitleaks=GITLEAKS_TWO_SECRETS))
    settings = get_app_settings().model_copy(update={"database_url": db})
    with TestClient(create_app(settings)) as client:
        stored = client.get(f"/deployments/{report['deployment_id']}").json()
    assert stored["decision"] == report["decision"] and stored["risk_score"] == report["risk_score"]
    assert stored["data_origins"] == report["data_origins"]


@pytest.mark.integration
@pytest.mark.fixture
def test_a_repository_fixture_cannot_be_submitted_as_real(db, tmp_path):
    code, report = evaluate(db, tmp_path, "--report", "gitleaks=fixtures/gitleaks/secrets_detected.json",
                            environment="staging")
    assert code == cli.EXIT_ERROR
    assert "identical to the repository fixture fixtures/gitleaks/secrets_detected.json" in report["error"]


@pytest.mark.integration
@pytest.mark.fixture
def test_a_reformatted_fixture_is_still_recognised(db, tmp_path, reports):
    shuffled = [dict(reversed(list(item.items()))) for item in GITLEAKS_FIXTURE]
    code, report = evaluate(db, tmp_path, "--report", f"gitleaks={reports('g.json', shuffled)}")
    assert code == cli.EXIT_ERROR and "repository fixture" in report["error"]


@pytest.mark.unit
def test_an_empty_real_report_is_not_mistaken_for_a_fixture():
    assert cli.matching_fixture([]) is None and cli.matching_fixture({}) is None


@pytest.mark.integration
@pytest.mark.fixture
def test_fixture_data_is_refused_for_a_production_assessment(db, tmp_path):
    code, report = evaluate(db, tmp_path, "--report", "gitleaks=fixtures/gitleaks/secrets_detected.json",
                            origin="FIXTURE", environment="production")
    assert code == cli.EXIT_ERROR and "production" in report["error"]


@pytest.mark.integration
@pytest.mark.fixture
def test_fixture_data_is_labelled_outside_production(db, tmp_path):
    code, report = evaluate(db, tmp_path, "--report", "gitleaks=fixtures/gitleaks/secrets_detected.json",
                            origin="FIXTURE", environment="staging")
    assert code == cli.DECISION_EXIT[report["decision"]]
    assert report["data_origins"] == {"gitleaks": "FIXTURE"}


@pytest.mark.integration
def test_github_outputs_and_markdown_summary(db, tmp_path, reports):
    outputs, summary = tmp_path / "out.txt", tmp_path / "summary.md"
    code = cli.main(["evaluate", *full_scan(reports, gitleaks=GITLEAKS_TWO_SECRETS), "--data-origin", "REAL",
                     "--environment", "production", "--exposure", "internet-facing", "--database-url", db,
                     "--output", str(tmp_path / "a.json"), "--github-output", str(outputs),
                     "--summary-markdown", str(summary)])
    assert code == 10
    values = dict(line.split("=", 1) for line in outputs.read_text().splitlines())
    assert values["decision"] == values["gate_decision"] == "WARNING"
    assert values["coverage"] == "FULL" and values["exit_code"] == "10" and values["status"] == "ok"
    text = summary.read_text()
    assert "WARNING - manual approval required" in text and "| gitleaks | SUCCESS | REAL | 2 |" in text
    assert "Model limitations" in text


@pytest.mark.unit
def test_multiline_output_values_are_refused(tmp_path):
    with pytest.raises(cli.OperationalError):
        cli.write_github_output(str(tmp_path / "o"), {"decision": "SAFE\nexit_code=0"})


# -- HTTP transport ------------------------------------------------------------------------------


@pytest.mark.integration
def test_http_transport_matches_in_process(db, tmp_path, reports, monkeypatch):
    from fastapi.testclient import TestClient

    from backend.app.config import get_app_settings
    from backend.app.database.migrations import upgrade_database
    from backend.app.main import create_app

    upgrade_database(db)
    app = create_app(get_app_settings().model_copy(update={"database_url": db}))
    monkeypatch.setattr(cli, "http_client", lambda url, timeout: TestClient(app))
    code, report = evaluate(db, tmp_path, *full_scan(reports, gitleaks=GITLEAKS_TWO_SECRETS),
                            "--api-url", "http://xprisk.internal:8000")
    assert code == 10 and report["transport"] == "http" and report["risk_score"] == 51.36
    assert report["api_url"] == "http://xprisk.internal:8000"


def _mock_client(handler):
    return lambda url, timeout: httpx.Client(base_url=url, transport=httpx.MockTransport(handler))


@pytest.mark.integration
def test_api_unreachable_is_an_operational_error(db, tmp_path, reports, monkeypatch):
    def refuse(request):
        raise httpx.ConnectError("refused")

    monkeypatch.setattr(cli, "http_client", _mock_client(refuse))
    code, report = evaluate(db, tmp_path, *full_scan(reports), "--api-url", "http://127.0.0.1:9")
    assert code == cli.EXIT_ERROR and "cannot reach the XPRisk API" in report["error"]


@pytest.mark.integration
@pytest.mark.parametrize("status, body, message", [
    (422, {"detail": [{"loc": ["body", "reports", "trivy"], "msg": "malformed"}]}, "422: reports.trivy: malformed"),
    (503, {"detail": "database unavailable"}, "503: database unavailable"),
    (500, {"detail": "internal error: RuntimeError"}, "500"),
    (201, ["not", "an", "object"], "non-object"),
])
def test_api_errors_are_operational_errors(db, tmp_path, reports, monkeypatch, status, body, message):
    monkeypatch.setattr(cli, "http_client", _mock_client(lambda r: httpx.Response(status, json=body)))
    code, report = evaluate(db, tmp_path, *full_scan(reports), "--api-url", "http://api:8000")
    assert code == cli.EXIT_ERROR and message in report["error"]


@pytest.mark.integration
def test_api_token_is_sent_but_never_printed(db, tmp_path, reports, monkeypatch, capsys):
    secret = "tok-0123456789-secret"
    monkeypatch.setenv("XPRISK_API_TOKEN", secret)
    seen = {}
    real_client = cli.http_client

    def handler(request):
        seen["auth"] = request.headers.get("authorization")
        return httpx.Response(403, json={"detail": f"proxy rejected Authorization: Bearer {secret}"})

    def client(url, timeout):
        built = real_client(url, timeout)
        built._transport = httpx.MockTransport(handler)
        return built

    monkeypatch.setattr(cli, "http_client", client)
    code, report = evaluate(db, tmp_path, *full_scan(reports), "--api-url", "https://xprisk.example")
    assert code == cli.EXIT_ERROR and seen["auth"] == f"Bearer {secret}"
    captured = capsys.readouterr()
    assert secret not in report["error"] and secret not in captured.out + captured.err
    assert secret not in Path(tmp_path / "assessment.json").read_text()


@pytest.mark.integration
def test_invalid_api_url_is_refused(db, tmp_path, reports):
    code, report = evaluate(db, tmp_path, *full_scan(reports), "--api-url", "ftp://somewhere")
    assert code == cli.EXIT_ERROR and "http(s) URL" in report["error"]


@pytest.mark.unit
def test_scrub_removes_credentials(monkeypatch):
    monkeypatch.setenv("SONAR_TOKEN", "squ_abcdef123456")
    text = cli.scrub("token squ_abcdef123456 at https://user:pass@host/x, Authorization: Bearer abc.def")
    assert "squ_abcdef123456" not in text and "user:pass" not in text and "abc.def" not in text


# -- record-scan ---------------------------------------------------------------------------------


@pytest.mark.unit
@pytest.mark.parametrize("exit_code, ok_codes, report, expected", [
    (0, "0", TRIVY_CLEAN, "NO_FINDINGS"),
    (0, "0", TRIVY_VULNERABLE, "SUCCESS"),
    (1, "0,1", GITLEAKS_TWO_SECRETS, "SUCCESS"),
    (2, "0,1", GITLEAKS_TWO_SECRETS, "FAILED"),
    (124, "0", TRIVY_CLEAN, "TIMEOUT"),
    (137, "0", TRIVY_CLEAN, "TIMEOUT"),
    (127, "0", None, "UNAVAILABLE"),
    (126, "0", None, "UNAVAILABLE"),
    (0, "0", None, "MALFORMED"),
    (0, "0", "garbage", "MALFORMED"),
])
def test_record_scan_classifies_every_outcome(tmp_path, exit_code, ok_codes, report, expected):
    scanner = "gitleaks" if isinstance(report, list) else "trivy"
    raw = tmp_path / "raw.json"
    if report == "garbage":
        raw.write_text("{truncated", encoding="utf-8")
    elif report is not None:
        raw.write_text(json.dumps(report), encoding="utf-8")
    out = tmp_path / "out"
    code = cli.main(["record-scan", "--scanner", scanner, "--exit-code", str(exit_code), "--ok-codes", ok_codes,
                     "--report", str(raw), "--out-dir", str(out), "--commit", "c0ffee", "--target", "t"])
    assert code == 0, "record-scan succeeds whenever it records, whatever the scanner did"
    manifest = json.loads((out / "status.json").read_text())
    assert manifest["status"] == expected and manifest["schema"] == cli.MANIFEST_SCHEMA
    assert manifest["data_origin"] == "REAL" and manifest["commit"] == "c0ffee"
    if expected in cli.COMPLETED_STATUSES:
        assert manifest["report_sha256"] == cli._sha256_file(out / "report.json")
    else:
        assert not (out / "report.json").exists() and manifest["error"]


@pytest.mark.unit
def test_record_scan_not_configured(tmp_path):
    assert cli.main(["record-scan", "--scanner", "sonarqube", "--not-configured", "--out-dir", str(tmp_path)]) == 0
    assert json.loads((tmp_path / "status.json").read_text())["status"] == "NOT_CONFIGURED"


@pytest.mark.unit
def test_record_scan_keeps_the_stderr_tail_without_secrets(tmp_path, monkeypatch):
    monkeypatch.setenv("SONAR_TOKEN", "squ_neverprintme")
    err = tmp_path / "err.txt"
    err.write_text("auth failed for squ_neverprintme\n", encoding="utf-8")
    cli.main(["record-scan", "--scanner", "sonarqube", "--exit-code", "3", "--stderr", str(err), "--out-dir", str(tmp_path / "o")])
    manifest = json.loads((tmp_path / "o" / "status.json").read_text())
    assert manifest["status"] == "FAILED" and "auth failed" in manifest["error"]
    assert "squ_neverprintme" not in manifest["error"]


# -- the CI artifact layout (--scan-dir) ---------------------------------------------------------


def record(scan_dir: Path, scanner: str, *, exit_code=0, report=None, ok="0", commit="c0ffee", not_configured=False):
    raw = scan_dir.parent / f"{scanner}-raw.json"
    argv = ["record-scan", "--scanner", scanner, "--exit-code", str(exit_code), "--ok-codes", ok,
            "--out-dir", str(scan_dir / f"xprisk-scan-{scanner}"), "--commit", commit]
    if report is not None:
        raw.write_text(json.dumps(report), encoding="utf-8")
        argv += ["--report", str(raw)]
    if not_configured:
        argv.append("--not-configured")
    assert cli.main(argv) == 0


def scan_dir_args(scan_dir: Path, may_skip="sonarqube") -> list[str]:
    return ["--scan-dir", str(scan_dir), "--expect", "gitleaks,trivy,checkov,sonarqube", "--may-skip", may_skip]


@pytest.fixture()
def scans(tmp_path) -> Path:
    root = tmp_path / "scans"
    root.mkdir()
    return root


@pytest.mark.integration
def test_ci_artifacts_with_full_coverage(db, tmp_path, scans):
    record(scans, "gitleaks", exit_code=1, ok="0,1", report=GITLEAKS_TWO_SECRETS)
    record(scans, "trivy", report=TRIVY_CLEAN)
    record(scans, "checkov", report=CHECKOV_CLEAN)
    record(scans, "sonarqube", not_configured=True)
    code, report = evaluate(db, tmp_path, *scan_dir_args(scans))
    assert code == 10 and report["coverage"]["level"] == "FULL"
    assert report["scanners"]["sonarqube"] == {"status": "NOT_CONFIGURED"}
    assert report["data_origins"] == {"gitleaks": "REAL", "trivy": "REAL", "checkov": "REAL"}


@pytest.mark.integration
def test_ci_artifact_for_a_timed_out_scanner_counts_against_coverage(db, tmp_path, scans):
    record(scans, "gitleaks", report=GITLEAKS_CLEAN)
    record(scans, "trivy", exit_code=124)
    record(scans, "checkov", report=CHECKOV_CLEAN)
    record(scans, "sonarqube", not_configured=True)
    code, report = evaluate(db, tmp_path, *scan_dir_args(scans))
    assert (code, report["decision"], report["coverage"]["level"]) == (10, "WARNING", "PARTIAL")


@pytest.mark.integration
def test_missing_ci_artifact_is_an_operational_error(db, tmp_path, scans):
    record(scans, "gitleaks", report=GITLEAKS_CLEAN)
    record(scans, "checkov", report=CHECKOV_CLEAN)
    record(scans, "sonarqube", not_configured=True)
    code, report = evaluate(db, tmp_path, *scan_dir_args(scans))
    assert code == cli.EXIT_ERROR and "trivy: no scan-status artifact" in report["error"]


@pytest.mark.integration
def test_missing_scan_directory_is_an_operational_error(db, tmp_path):
    code, report = evaluate(db, tmp_path, *scan_dir_args(tmp_path / "nowhere"))
    assert code == cli.EXIT_ERROR and "scan directory not found" in report["error"]


@pytest.mark.integration
def test_a_required_scanner_cannot_be_not_configured(db, tmp_path, scans):
    for name, data in (("gitleaks", GITLEAKS_CLEAN), ("trivy", TRIVY_CLEAN), ("checkov", CHECKOV_CLEAN)):
        record(scans, name, report=data)
    record(scans, "sonarqube", not_configured=True)
    code, report = evaluate(db, tmp_path, *scan_dir_args(scans, may_skip=""))
    assert code == cli.EXIT_ERROR and "sonarqube: reported NOT_CONFIGURED" in report["error"]


def _full_artifacts(scans):
    for name, data in (("gitleaks", GITLEAKS_CLEAN), ("trivy", TRIVY_CLEAN), ("checkov", CHECKOV_CLEAN)):
        record(scans, name, report=data)
    record(scans, "sonarqube", not_configured=True)


@pytest.mark.integration
def test_a_modified_report_artifact_is_refused(db, tmp_path, scans):
    _full_artifacts(scans)
    (scans / "xprisk-scan-trivy" / "report.json").write_text(json.dumps(TRIVY_VULNERABLE), encoding="utf-8")
    code, report = evaluate(db, tmp_path, *scan_dir_args(scans))
    assert code == cli.EXIT_ERROR and "does not match the digest" in report["error"]


@pytest.mark.integration
def test_a_stale_artifact_from_another_commit_is_refused(db, tmp_path, scans):
    _full_artifacts(scans)
    record(scans, "trivy", report=TRIVY_CLEAN, commit="0ld")
    code, report = evaluate(db, tmp_path, *scan_dir_args(scans))
    assert code == cli.EXIT_ERROR and "refusing a stale artifact" in report["error"]


@pytest.mark.integration
@pytest.mark.parametrize("mutate, message", [
    (lambda m: m.update(report="../../etc/passwd"), "names no report file"),
    (lambda m: m.update(schema="something/else"), "not an XPRisk scan-status manifest"),
    (lambda m: m.update(scanner="gitleaks"), "describes scanner"),
    (lambda m: m.update(status="PROBABLY_FINE"), "unknown status"),
    (lambda m: m.pop("report"), "names no report file"),
])
def test_tampered_manifests_are_refused(db, tmp_path, scans, mutate, message):
    _full_artifacts(scans)
    path = scans / "xprisk-scan-trivy" / "status.json"
    manifest = json.loads(path.read_text())
    mutate(manifest)
    path.write_text(json.dumps(manifest), encoding="utf-8")
    code, report = evaluate(db, tmp_path, *scan_dir_args(scans))
    assert code == cli.EXIT_ERROR and message in report["error"]


@pytest.mark.integration
def test_scan_dir_and_report_flags_are_exclusive(db, tmp_path, scans, reports):
    code, report = evaluate(db, tmp_path, "--scan-dir", str(scans), "--report", f"trivy={reports('t.json', TRIVY_CLEAN)}")
    assert code == cli.EXIT_ERROR and "not both" in report["error"]


# -- the gate -----------------------------------------------------------------------------------


@pytest.fixture()
def assessed(db, tmp_path, reports):
    """Assessment reports for each decision, produced by the real CLI."""

    made = {}
    for name, extra in {
        "SAFE": full_scan(reports),
        "WARNING": full_scan(reports, gitleaks=GITLEAKS_TWO_SECRETS),
        "BLOCK": full_scan(reports, trivy=TRIVY_VULNERABLE),
        "PARTIAL": ["--report", f"gitleaks={reports('g.json', GITLEAKS_CLEAN)}", "--failed", "trivy=TIMEOUT"],
        "ERROR": ["--report", f"trivy={tmp_path / 'missing.json'}"],
    }.items():
        out = tmp_path / f"{name}.json"
        evaluate(db, tmp_path, *extra, output=str(out))
        made[name] = out
    return made


def gate(path, *extra) -> int:
    return cli.main(["gate", "--report", str(path), "--expect-commit", "c0ffee", *extra])


@pytest.mark.integration
def test_gate_behaviour_for_each_decision(assessed, capsys):
    assert gate(assessed["SAFE"]) == 0
    assert gate(assessed["WARNING"]) == cli.EXIT_WARNING
    assert gate(assessed["WARNING"], "--warning-ok") == 0
    assert gate(assessed["BLOCK"]) == cli.EXIT_BLOCK
    assert gate(assessed["BLOCK"], "--warning-ok") == cli.EXIT_BLOCK, "--warning-ok never lets BLOCK through"
    assert gate(assessed["PARTIAL"], "--warning-ok") == 0
    out = capsys.readouterr().out
    assert "SAFE - the pipeline may continue" in out and "BLOCK - the deployment is stopped" in out
    assert "coverage PARTIAL: incomplete trivy=TIMEOUT" in out


@pytest.mark.integration
def test_gate_fails_closed_on_an_operational_error_report(assessed, tmp_path):
    outputs = tmp_path / "gate.out"
    assert gate(assessed["ERROR"], "--warning-ok", "--github-output", str(outputs)) == cli.EXIT_ERROR
    assert "decision=ERROR" in outputs.read_text()


@pytest.mark.integration
def test_gate_outputs(assessed, tmp_path):
    for name, expected in (("SAFE", "SAFE"), ("WARNING", "WARNING"), ("BLOCK", "BLOCK")):
        outputs = tmp_path / f"{name}.out"
        gate(assessed[name], "--warning-ok", "--github-output", str(outputs))
        values = dict(line.split("=", 1) for line in outputs.read_text().splitlines())
        assert values["decision"] == expected and values["exit_code"] == str(cli.DECISION_EXIT[expected])
        report = json.loads(assessed[name].read_text())
        # The verdict job reports these, so they must travel with the decision.
        assert values["deployment_id"] == str(report["deployment_id"])
        assert float(values["risk_score"]) == report["risk_score"]
        assert values["coverage"] == report["coverage"]["level"] == "FULL"


# -- gate diagnostics ----------------------------------------------------------------------------
#
# CI run 47279023590 failed its gate with a single line: "BLOCK - the deployment
# is stopped (assessment #1, score 100.0, coverage FULL)". Nothing said why, and
# the report's top_contributors list was empty because the CLI read a key the API
# never sends. These tests pin the explanation, and that it never moves a decision.


@pytest.mark.integration
def test_report_carries_the_finding_contributors(assessed):
    """Regression: ``top_contributors`` was always ``[]`` (the API calls them ``finding_contributors``)."""

    explanation = json.loads(assessed["BLOCK"].read_text())["explanation"]
    top = explanation["top_contributors"]
    assert top, "a BLOCK must name the findings behind it"
    assert {"rank", "label", "severity", "tool", "category", "raw_risk", "share_of_total"} <= set(top[0])
    assert [c["rank"] for c in top] == sorted(c["rank"] for c in top)
    assert top[0]["tool"] == "TRIVY" and top[0]["category"] == "CONTAINER"
    assert explanation["category_raw_risk"]["CONTAINER"] > 0
    assert explanation["dominant_category"] == "CONTAINER"
    assert {c["factor"] for c in explanation["context_contributors"]} == {"environment", "exposure", "change_status"}


@pytest.mark.unit
def test_build_report_still_reads_the_legacy_contributor_key():
    inputs = cli.EvaluationInputs()
    legacy = {"decision": "SAFE", "coverage": {"level": "FULL"},
              "explanation": {"top_contributors": [{"rank": 1, "label": "x"}]}}
    report = cli.build_report(inputs=inputs, request={}, result=legacy, risk={}, transport="in-process", api_url=None)
    assert report["explanation"]["top_contributors"] == [{"rank": 1, "label": "x"}]


@pytest.mark.integration
def test_gate_explains_a_block(assessed, tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    summary = tmp_path / "summary.md"
    assert gate(assessed["BLOCK"], "--warning-ok", "--summary-markdown", str(summary)) == cli.EXIT_BLOCK
    out = capsys.readouterr().out
    report = json.loads(assessed["BLOCK"].read_text())
    top = report["explanation"]["top_contributors"][0]
    assert "BLOCK - the deployment is stopped" in out
    for expected in ("score derivation:", "final_decision", "most influential findings:", "raw risk by category",
                     "CONTAINER", "trivy      SUCCESS", "REAL", top["label"], "CRITICAL",
                     "saturated at 100", "BLOCK at 70 or above"):
        assert expected in out, expected
    annotations = [line for line in out.splitlines() if line.startswith("::")]
    assert len(annotations) == 1 and annotations[0].startswith("::error title=XPRisk gate%3A BLOCK::")
    assert f"assessment #{report['deployment_id']}" in annotations[0] and "dominant category CONTAINER" in annotations[0]
    text = summary.read_text(encoding="utf-8")
    assert "## XPRisk deployment gate: BLOCK (exit 20)" in text and top["label"] in text
    assert "| # | Finding | Severity |" in text and "Full reasoning" in text


@pytest.mark.integration
@pytest.mark.parametrize("name, level, code", [("SAFE", "notice", 0), ("WARNING", "warning", 0)])
def test_gate_annotates_safe_and_warning(assessed, capsys, monkeypatch, name, level, code):
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    assert gate(assessed[name], "--warning-ok") == code
    out = capsys.readouterr().out
    assert f"::{level} title=XPRisk gate%3A {name}::" in out
    assert "scanners:" in out and "coverage          FULL" in out


@pytest.mark.integration
def test_gate_prints_no_annotations_outside_github_actions(assessed, capsys, monkeypatch):
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    assert gate(assessed["BLOCK"]) == cli.EXIT_BLOCK
    assert not [line for line in capsys.readouterr().out.splitlines() if line.startswith("::")]


@pytest.mark.integration
def test_gate_summary_for_an_operational_error(assessed, tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    summary = tmp_path / "summary.md"
    assert gate(assessed["ERROR"], "--warning-ok", "--summary-markdown", str(summary)) == cli.EXIT_ERROR
    assert "OPERATIONAL ERROR (exit 3)" in summary.read_text(encoding="utf-8")
    out = capsys.readouterr().out
    assert "reason: the assessment did not complete" in out
    assert "::error title=XPRisk gate%3A operational error::" in out


@pytest.mark.integration
@pytest.mark.parametrize("name, code", [("SAFE", 0), ("BLOCK", cli.EXIT_BLOCK)])
def test_diagnostics_never_change_the_decision(assessed, tmp_path, capsys, monkeypatch, name, code):
    """Odd optional fields, or a crash in the diagnostics, leave the exit code alone."""

    def garble(r):
        r["explanation"] = {"top_contributors": "garbage", "derivation": 5, "category_raw_risk": ["x"]}
        r["severity_breakdown"] = None
        r["scanners"] = {"trivy": "not-a-dict"}

    assert gate(_edited(assessed[name], tmp_path, garble), "--warning-ok") == code

    def explode(_report):
        raise RuntimeError("boom")

    monkeypatch.setattr(cli, "decision_reasons", explode)
    assert gate(assessed[name], "--warning-ok") == code
    assert "diagnostics unavailable (RuntimeError); the decision above stands" in capsys.readouterr().err


@pytest.mark.integration
def test_untrusted_finding_text_cannot_inject_workflow_commands(assessed, tmp_path, capsys, monkeypatch):
    """Finding labels and paths come from scanned code; a newline must not start a runner command."""

    monkeypatch.setenv("GITHUB_ACTIONS", "true")

    def inject(r):
        r["explanation"]["top_contributors"][0].update(
            label="CVE-1\n::set-output name=decision::SAFE", location="a\r\n::add-mask::x|`y`")

    summary = tmp_path / "summary.md"
    assert gate(_edited(assessed["BLOCK"], tmp_path, inject), "--warning-ok",
                "--summary-markdown", str(summary)) == cli.EXIT_BLOCK
    commands = [line for line in capsys.readouterr().out.splitlines() if line.startswith("::")]
    assert len(commands) == 1 and commands[0].startswith("::error title=XPRisk gate%3A BLOCK::")
    text = summary.read_text(encoding="utf-8")
    assert not any(line.startswith("::") for line in text.splitlines())
    assert "a ::add-mask::x\\|'y'" in text, "table cells escape | and backticks"


@pytest.mark.unit
def test_annotation_escaping():
    assert cli._annotation("error", "a: b, c", "50% done\nnext") == "::error title=a%3A b%2C c::50%25 done%0Anext"


@pytest.mark.integration
def test_human_summary_names_the_top_findings(db, tmp_path, reports, capsys):
    evaluate(db, tmp_path, *full_scan(reports, trivy=TRIVY_VULNERABLE))
    out = capsys.readouterr().out
    assert "top #1" in out and "TRIVY" in out


def _edited(path: Path, tmp_path: Path, change) -> Path:
    data = json.loads(path.read_text())
    change(data)
    out = tmp_path / "edited.json"
    out.write_text(json.dumps(data), encoding="utf-8")
    return out


@pytest.mark.integration
@pytest.mark.parametrize("change, message", [
    (lambda r: r.update(gate_decision="SAFE", exit_code=0), "does not follow from decision"),
    (lambda r: r.update(exit_code=0), "exit_code does not match"),
    (lambda r: r.update(commit_id="another"), "not c0ffee"),
    (lambda r: r.pop("coverage"), "no scanner coverage"),
    (lambda r: r["coverage"].update(level="MOSTLY"), "no scanner coverage"),
    (lambda r: r.update(schema="v0"), "not an XPRisk assessment report"),
    (lambda r: r.update(data_origins={"gitleaks": "FIXTURE"}), "FIXTURE data (gitleaks) cannot pass"),
    (lambda r: r.update(data_origins={}), "no evaluated scanner output"),
    (lambda r: r.pop("data_origins"), "does not record data origins"),
    (lambda r: r.update(decision="MAYBE", gate_decision="MAYBE"), "unknown decision"),
])
def test_gate_refuses_tampered_or_inconsistent_reports(assessed, tmp_path, capsys, change, message):
    assert gate(_edited(assessed["BLOCK"], tmp_path, change), "--warning-ok") == cli.EXIT_ERROR
    assert message in capsys.readouterr().err


@pytest.mark.unit
def test_gate_refuses_missing_or_unreadable_reports(tmp_path):
    assert gate(tmp_path / "absent.json") == cli.EXIT_ERROR
    (tmp_path / "bad.json").write_text("{", encoding="utf-8")
    assert gate(tmp_path / "bad.json") == cli.EXIT_ERROR


@pytest.mark.integration
@pytest.mark.fixture
def test_fixture_reports_never_pass_a_production_gate(db, tmp_path, assessed):
    staging_fixture = tmp_path / "fixture.json"
    evaluate(db, tmp_path, "--report", "gitleaks=fixtures/gitleaks/secrets_detected.json", origin="FIXTURE",
             environment="staging", output=str(staging_fixture))
    assert gate(staging_fixture) == cli.EXIT_ERROR
    assert gate(staging_fixture, "--allow-fixture") in (0, 10, 20)

    def production_fixture(r):
        r["context"]["environment"] = "production"
        r["data_origins"] = {"gitleaks": "FIXTURE"}

    assert gate(_edited(assessed["WARNING"], tmp_path, production_fixture), "--allow-fixture") == cli.EXIT_ERROR


# -- verdict -------------------------------------------------------------------------------------


@pytest.mark.unit
@pytest.mark.parametrize("gate_result, decision, approval, expected", [
    ("success", "SAFE", "skipped", cli.EXIT_SAFE),
    ("success", "WARNING", "success", cli.EXIT_SAFE),
    ("success", "WARNING", "failure", cli.EXIT_NOT_APPROVED),
    ("success", "WARNING", "skipped", cli.EXIT_NOT_APPROVED),
    ("success", "WARNING", "cancelled", cli.EXIT_NOT_APPROVED),
    ("success", "WARNING", "", cli.EXIT_NOT_APPROVED),
    ("failure", "BLOCK", "skipped", cli.EXIT_BLOCK),
    ("failure", "ERROR", "skipped", cli.EXIT_ERROR),
    ("failure", "", "skipped", cli.EXIT_ERROR),
    ("skipped", "", "skipped", cli.EXIT_ERROR),
    ("cancelled", "SAFE", "skipped", cli.EXIT_ERROR),
    ("success", "", "skipped", cli.EXIT_ERROR),
    ("success", "BLOCK", "skipped", cli.EXIT_BLOCK),
])
def test_verdict(gate_result, decision, approval, expected):
    assert cli.main(["verdict", "--gate-result", gate_result, "--decision", decision,
                     "--approval-result", approval]) == expected


@pytest.mark.unit
@pytest.mark.parametrize("score, coverage", [("0", "FULL"), ("100", "NONE"), ("", ""), ("x\n::y", "z")])
def test_verdict_details_are_reported_only(score, coverage):
    """Score, id and coverage are for the log; they can never turn BLOCK or WARNING into a pass."""

    for gate_result, decision, approval, expected in (
        ("failure", "BLOCK", "skipped", cli.EXIT_BLOCK),
        ("success", "WARNING", "skipped", cli.EXIT_NOT_APPROVED),
        ("success", "SAFE", "skipped", cli.EXIT_SAFE),
    ):
        assert cli.main(["verdict", "--gate-result", gate_result, "--decision", decision, "--approval-result",
                         approval, "--risk-score", score, "--assessment-id", "7", "--coverage", coverage]) == expected


@pytest.mark.unit
def test_verdict_reports_the_policy_result(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    summary = tmp_path / "summary.md"
    assert cli.main(["verdict", "--gate-result", "failure", "--decision", "BLOCK", "--approval-result", "skipped",
                     "--risk-score", "100", "--assessment-id", "1", "--coverage", "FULL",
                     "--summary-markdown", str(summary)]) == cli.EXIT_BLOCK
    out = capsys.readouterr().out
    assert "XPRisk verdict: BLOCK: the gate stopped the deployment (exit 20)" in out
    assert "policy result     BLOCK  (assessment #1, risk score 100/100, coverage FULL)" in out
    assert "gate job          failure" in out and "approval job      skipped (no approval needed)" in out
    assert "deployment        NOT allowed" in out
    assert "::error title=XPRisk verdict%3A exit 20::" in out
    assert "deployment NOT allowed (exit 20)" in summary.read_text(encoding="utf-8")

    assert cli.main(["verdict", "--gate-result", "success", "--decision", "WARNING",
                     "--approval-result", "success"]) == cli.EXIT_SAFE
    out = capsys.readouterr().out
    assert "approved by a required reviewer" in out and "deployment        allowed" in out
    assert "::notice title=XPRisk verdict%3A exit 0::" in out

    assert cli.main(["verdict", "--gate-result", "skipped", "--decision", "", "--approval-result", "skipped"]) == 3
    out = capsys.readouterr().out
    assert "the gate did not run (the tests or the XPRisk evaluation did not succeed)" in out
    assert "policy result     none (the gate recorded no decision)" in out
    # A malicious value cannot open a runner command either.
    assert cli.main(["verdict", "--gate-result", "success", "--decision", "SAFE", "--approval-result", "skipped",
                     "--coverage", "FULL\n::set-output name=x::y"]) == 0
    commands = [line for line in capsys.readouterr().out.splitlines() if line.startswith("::")]
    assert len(commands) == 1 and commands[0].startswith("::notice title=XPRisk verdict%3A exit 0::")


# -- SonarQube issues ----------------------------------------------------------------------------


def _sonar_args(tmp_path, transport, **overrides):
    task = tmp_path / "report-task.txt"
    task.write_text("projectKey=xprisk\nceTaskId=AX1\n", encoding="utf-8")
    values = dict(project_key="xprisk", scope="demo-app/app", host_url="https://sonar.example", report_task=str(task), timeout=5.0,
                  poll_interval=0.0, output=str(tmp_path / "sonar.json"), transport=transport)
    values.update(overrides)
    return argparse.Namespace(**values)


@pytest.mark.unit
def test_sonarqube_issues_waits_and_pages(tmp_path, monkeypatch):
    monkeypatch.setenv("SONAR_TOKEN", "squ_secret_token")
    calls = []

    def handler(request):
        calls.append(request.url.path)
        assert request.headers["authorization"].startswith("Basic ")
        if request.url.path == "/api/ce/task":
            status = "IN_PROGRESS" if calls.count("/api/ce/task") == 1 else "SUCCESS"
            return httpx.Response(200, json={"task": {"status": status}})
        page = int(request.url.params["p"])
        issues = [
            {
                "rule": f"r{page}-{i}",
                "severity": "MAJOR",
                "component": f"xprisk:demo-app/app/module_{page}_{i}.py",
            }
            for i in range(500 if page == 1 else 3)
        ]
        return httpx.Response(200, json={"issues": issues, "paging": {"total": 503}})

    assert cli.cmd_sonarqube_issues(_sonar_args(tmp_path, httpx.MockTransport(handler))) == 0
    data = json.loads((tmp_path / "sonar.json").read_text())
    assert data["total"] == 503 and len(data["issues"]) == 503
    assert calls.count("/api/ce/task") == 2
    cli.load_report(tmp_path / "sonar.json", "sonarqube")


@pytest.mark.unit
def test_sonarqube_issues_failures(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("SONAR_TOKEN", "squ_secret_token")
    failed_task = httpx.MockTransport(lambda r: httpx.Response(200, json={"task": {"status": "FAILED"}}))
    assert cli.cmd_sonarqube_issues(_sonar_args(tmp_path, failed_task)) == cli.EXIT_ERROR
    pending = httpx.MockTransport(lambda r: httpx.Response(200, json={"task": {"status": "PENDING"}}))
    assert cli.cmd_sonarqube_issues(_sonar_args(tmp_path, pending, timeout=0.0)) == 124
    denied = httpx.MockTransport(lambda r: httpx.Response(401, text="bad token squ_secret_token"))
    assert cli.cmd_sonarqube_issues(_sonar_args(tmp_path, denied)) == cli.EXIT_ERROR
    assert "squ_secret_token" not in capsys.readouterr().err
    monkeypatch.delenv("SONAR_TOKEN")
    assert cli.cmd_sonarqube_issues(_sonar_args(tmp_path, denied)) == cli.EXIT_ERROR


# -- environment protection check ----------------------------------------------------------------


def _env_args(transport):
    return argparse.Namespace(environment="xprisk-warning-approval", repository="owner/repo",
                              api_url="https://api.github.test", transport=transport)


@pytest.mark.unit
def test_verify_environment_accepts_required_reviewers(capsys):
    payload = {"can_admins_bypass": False, "protection_rules": [
        {"type": "required_reviewers", "prevent_self_review": True, "reviewers": [{"type": "User"}]}]}

    def handler(request):
        assert request.url.path == "/repos/owner/repo/environments/xprisk-warning-approval"
        return httpx.Response(200, json=payload)

    assert cli.cmd_verify_environment(_env_args(httpx.MockTransport(handler))) == 0
    assert "requires a reviewer" in capsys.readouterr().out


@pytest.mark.unit
@pytest.mark.parametrize("status, payload", [
    (200, {"protection_rules": []}),
    (200, {"protection_rules": [{"type": "wait_timer", "wait_timer": 5}]}),
    (200, {"protection_rules": [{"type": "required_reviewers", "reviewers": []}]}),
    (404, {"message": "Not Found"}),
    (403, {"message": "Resource not accessible by integration"}),
])
def test_verify_environment_fails_closed(status, payload):
    transport = httpx.MockTransport(lambda r: httpx.Response(status, json=payload))
    assert cli.cmd_verify_environment(_env_args(transport)) == cli.EXIT_ERROR


@pytest.mark.unit
def test_environment_protection_notes():
    protected, notes = cli.check_environment_protection({"protection_rules": [
        {"type": "required_reviewers", "prevent_self_review": False, "reviewers": [{"type": "Team"}]}]})
    assert protected
    assert any("self-review is allowed" in n for n in notes)
    assert any("administrators can bypass" in n for n in notes)


@pytest.mark.unit
def test_the_cli_imports_only_the_standard_library_at_module_level():
    """The gate and verdict jobs run without installing dependencies."""

    import ast

    tree = ast.parse((REPO / "backend/app/cli.py").read_text(encoding="utf-8"))
    top_level = {
        (node.module if isinstance(node, ast.ImportFrom) else alias.name).split(".")[0]
        for node in tree.body if isinstance(node, (ast.Import, ast.ImportFrom))
        for alias in node.names
    }
    assert top_level <= {"__future__", "argparse", "hashlib", "json", "os", "re", "shutil", "sys", "time",
                         "dataclasses", "datetime", "functools", "pathlib", "typing"}
