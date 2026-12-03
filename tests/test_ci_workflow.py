"""The GitHub Actions workflow and its scripts (Sprint 6, Phases 15-16).

Two kinds of test:

* Structure: ``.github/workflows/xprisk.yml`` parsed as YAML. Jobs, ordering,
  permissions, action pinning, artifact handling and the absence of fixture
  inputs.
* Behaviour: the workflow's own ``run:`` scripts for evaluate, gate and verdict,
  and ``tools/ci/scan.sh``, executed with bash against representative SAFE /
  WARNING / BLOCK / failure inputs. Stand-in scanner executables replace the
  real tools, so no scanner or network is needed.

What this cannot test: GitHub itself (runners, artifact storage, and the
Environment approval pause). See docs/ci-cd.md, "What has and has not been
validated".
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

yaml = pytest.importorskip("yaml")

from backend.app import cli  # noqa: E402

REPO = Path(__file__).resolve().parent.parent
WORKFLOW_PATH = REPO / ".github" / "workflows" / "xprisk.yml"
WORKFLOW_TEXT = WORKFLOW_PATH.read_text(encoding="utf-8")
WORKFLOW = yaml.safe_load(WORKFLOW_TEXT)
#: The workflow without its full-line comments, for checks on what actually runs.
WORKFLOW_CODE = "\n".join(line for line in WORKFLOW_TEXT.splitlines() if not line.lstrip().startswith("#"))
JOBS = WORKFLOW["jobs"]
SCAN_JOBS = {f"scan-{name}": name for name in cli.SCANNERS}


def _bash() -> str | None:
    found = shutil.which("bash")
    if not found:
        return None
    if os.name == "nt" and "system32" in found.lower():
        return None  # the WSL launcher, not a POSIX bash for this checkout
    return found


BASH = _bash()
needs_bash = pytest.mark.skipif(BASH is None, reason="bash is not available")


def steps(job: str) -> list[dict]:
    return JOBS[job]["steps"]


def step(job: str, name: str) -> dict:
    for item in steps(job):
        if item.get("name") == name:
            return item
    raise AssertionError(f"{job} has no step named {name!r}")


def needs(job: str) -> set[str]:
    value = JOBS[job].get("needs", [])
    return {value} if isinstance(value, str) else set(value)


# -- structure ------------------------------------------------------------------------------------


def test_the_workflow_is_active_and_has_the_planned_jobs():
    assert "NOT YET WIRED" not in WORKFLOW_TEXT
    assert set(JOBS) == {"tests", *SCAN_JOBS, "evaluate", "gate", "warning-approval", "verdict", "deploy"}


def test_triggers_never_use_pull_request_target():
    triggers = WORKFLOW.get("on", WORKFLOW.get(True))  # PyYAML reads the key `on` as True
    assert set(triggers) == {"pull_request", "push", "workflow_dispatch"}
    assert "pull_request_target" not in WORKFLOW_CODE
    assert "workflow_run" not in WORKFLOW_CODE


def test_job_ordering():
    assert needs("evaluate") == set(SCAN_JOBS)
    assert needs("gate") == {"tests", "evaluate"}
    assert needs("warning-approval") == {"gate"}
    assert needs("verdict") == {"gate", "warning-approval"}
    assert needs("deploy") == {"verdict"}
    assert not needs("tests") and all(not needs(job) for job in SCAN_JOBS)


def test_job_conditions_fail_closed():
    assert JOBS["evaluate"]["if"] == "${{ !cancelled() }}"
    assert "if" not in JOBS["gate"], "the gate runs only when tests and evaluation both succeeded"
    assert JOBS["warning-approval"]["if"] == "${{ needs.gate.outputs.decision == 'WARNING' }}"
    assert JOBS["verdict"]["if"] == "${{ always() }}", "a skipped verdict would look like a passing check"
    assert "pull_request" in JOBS["deploy"]["if"] and "refs/heads/main" in JOBS["deploy"]["if"]


def test_permissions_are_read_only():
    assert WORKFLOW["permissions"] == {"contents": "read"}
    for name, job in JOBS.items():
        for scope, level in (job.get("permissions") or {}).items():
            assert level in ("read", "none"), f"{name} asks for {scope}: {level}"


def test_every_job_and_scanner_step_has_a_timeout():
    for name, job in JOBS.items():
        assert 0 < job["timeout-minutes"] <= 30, name
    for job in SCAN_JOBS:
        scanning = [s for s in steps(job) if s.get("name", "").startswith(("Run ", "Fetch ", "SonarQube analysis", "Build"))]
        assert scanning and all("timeout-minutes" in s for s in scanning), job
    assert int(WORKFLOW["env"]["XPRISK_SCAN_TIMEOUT"]) > 0


def test_actions_are_pinned_to_full_commit_shas():
    uses = re.findall(r"uses:\s*(\S+)(.*)", WORKFLOW_TEXT)
    assert uses
    for ref, comment in uses:
        action, _, version = ref.partition("@")
        assert re.fullmatch(r"[0-9a-f]{40}", version), f"{action} is pinned to {version!r}, not a commit SHA"
        assert re.search(r"#\s*v\d+\.\d+\.\d+", comment), f"{action}: add the release tag as a comment"
    assert {ref.partition("@")[0] for ref, _ in uses} <= {
        "actions/checkout", "actions/setup-python", "actions/upload-artifact", "actions/download-artifact",
        "SonarSource/sonarqube-scan-action",
    }


def test_checkouts_do_not_persist_the_token():
    for name, job in JOBS.items():
        for item in job.get("steps", []):
            if str(item.get("uses", "")).startswith("actions/checkout@"):
                assert item["with"]["persist-credentials"] is False, name


def test_scanner_downloads_are_pinned_and_checksum_verified():
    env = WORKFLOW["env"]
    assert re.fullmatch(r"\d+\.\d+\.\d+", env["GITLEAKS_VERSION"]) and re.fullmatch(r"[0-9a-f]{64}", env["GITLEAKS_SHA256"])
    assert re.fullmatch(r"\d+\.\d+\.\d+", env["TRIVY_VERSION"]) and re.fullmatch(r"[0-9a-f]{64}", env["TRIVY_SHA256"])
    assert re.fullmatch(r"\d+\.\d+\.\d+", env["CHECKOV_VERSION"])
    for job in ("scan-gitleaks", "scan-trivy"):
        script = next(s["run"] for s in steps(job) if s.get("name", "").startswith("Install ") and "sha256sum" in s.get("run", ""))
        assert "sha256sum --check --strict" in script
    assert '"checkov==${CHECKOV_VERSION}"' in step("scan-checkov", "Install Checkov (pinned, isolated virtualenv)")["run"]


def test_secrets_and_untrusted_input_never_appear_inside_scripts():
    for name, job in JOBS.items():
        for item in job.get("steps", []):
            script = item.get("run", "")
            assert "${{ secrets." not in script, f"{name}: pass secrets through env"
            assert "github.head_ref" not in script and "github.event." not in script, f"{name}: script injection risk"
            assert "${{" not in script, f"{name}/{item.get('name')}: use env variables inside run scripts"
    assert "set -x" not in WORKFLOW_CODE


def test_tests_job_runs_the_suite_and_the_comparative_check():
    scripts = " ".join(s.get("run", "") for s in steps("tests"))
    assert "pip install -r requirements-dev.txt" in scripts
    assert "pytest" in scripts and "xprisk_comparative.py --check" in scripts


def test_each_scan_job_always_uploads_its_status():
    for job, scanner in SCAN_JOBS.items():
        upload = step(job, "Upload scan result")
        assert upload["if"] == "${{ !cancelled() }}"
        assert upload["with"]["name"] == f"xprisk-scan-{scanner}"
        assert upload["with"]["if-no-files-found"] == "error"
        assert upload["with"]["path"] == f"scan-out/{scanner}/"
        runner = next(s for s in steps(job) if "tools/ci/scan.sh" in s.get("run", ""))
        assert runner["if"] == "${{ !cancelled() }}", f"{job}: the scan step must run even if installation failed"
        assert f"tools/ci/scan.sh {scanner} " in runner["run"] and f"scan-out/{scanner}" in runner["run"]
        assert "XPRISK_PRESCAN_ERROR" in runner["env"] or "XPRISK_NOT_CONFIGURED" in runner["env"]


def test_installation_failures_are_recorded_not_fatal():
    for job in ("scan-gitleaks", "scan-trivy", "scan-checkov"):
        install = next(s for s in steps(job) if s.get("id") == "install")
        assert install["continue-on-error"] is True
    assert step("scan-trivy", "Build the scan target image")["continue-on-error"] is True


def test_sonarqube_is_optional_but_never_silently_absent():
    config = step("scan-sonarqube", "Check SonarQube configuration")
    assert config["env"]["SONAR_TOKEN"] == "${{ secrets.SONAR_TOKEN }}"
    analysis = step("scan-sonarqube", "SonarQube analysis")
    assert analysis["if"] == "${{ steps.config.outputs.configured == 'true' }}"
    fetch = step("scan-sonarqube", "Fetch SonarQube issues")
    assert "XPRISK_NOT_CONFIGURED" in fetch["env"] and "XPRISK_PRESCAN_ERROR" in fetch["env"]
    evaluate = step("evaluate", "Evaluate (REAL scanner output only)")
    assert evaluate["env"]["XPRISK_MAY_SKIP"] == "${{ vars.XPRISK_REQUIRE_SONARQUBE == 'true' && '' || 'sonarqube' }}"


def test_evaluation_takes_real_scanner_artifacts_only():
    download = step("evaluate", "Download scan results")
    assert download["with"]["pattern"] == "xprisk-scan-*" and download["with"]["merge-multiple"] is False
    script = step("evaluate", "Evaluate (REAL scanner output only)")["run"]
    assert "--data-origin REAL" in script and "FIXTURE" not in script
    assert "--expect gitleaks,trivy,checkov,sonarqube" in script
    assert '--commit "$GITHUB_SHA"' in script
    assert "--api-url" not in script, "the API is never exposed: the endpoint runs in-process"
    upload = step("evaluate", "Upload the assessment report")
    assert upload["with"]["name"] == "xprisk-assessment" and upload["with"]["if-no-files-found"] == "error"


def test_no_fixture_reaches_the_pipeline():
    assert "--allow-fixture" not in WORKFLOW_CODE
    assert "fixtures/" not in WORKFLOW_CODE.replace("fixtures/**", ""), "only the Sonar exclusion may mention fixtures"
    assert "scan_fixture" not in WORKFLOW_CODE
    assert not re.search(r"/scan(?!\.sh)", WORKFLOW_CODE), "POST /scan (which can replay fixtures) is not used"


def test_gate_and_approval_configuration():
    script = step("gate", "Enforce the XPRisk decision")["run"]
    assert "gate" in script and "--warning-ok" in script and '--expect-commit "$GITHUB_SHA"' in script
    assert JOBS["gate"]["outputs"]["decision"] == "${{ steps.gate.outputs.decision }}"
    assert not any("pip install" in s.get("run", "") for s in steps("gate")), "the gate runs on the standard library"
    approval = JOBS["warning-approval"]
    assert approval["environment"]["name"] == "xprisk-warning-approval"
    assert "verify-environment --environment xprisk-warning-approval" in step(
        "warning-approval", "Confirm the environment requires a reviewer")["run"]
    verdict_env = step("verdict", "Combine the gate and approval results")["env"]
    assert verdict_env == {"GATE_RESULT": "${{ needs.gate.result }}",
                           "DECISION": "${{ needs.gate.outputs.decision }}",
                           "APPROVAL_RESULT": "${{ needs.warning-approval.result }}"}


def test_deploy_is_a_placeholder():
    script = " ".join(s.get("run", "") for s in steps("deploy"))
    assert "deploys nothing" in script and "uses" not in "".join(str(s) for s in steps("deploy"))


def test_scanner_versions_match_the_recorded_fixtures():
    readme = (REPO / "README.md").read_text(encoding="utf-8")
    for tool, key in (("Gitleaks", "GITLEAKS_VERSION"), ("Trivy", "TRIVY_VERSION"), ("Checkov", "CHECKOV_VERSION")):
        assert WORKFLOW["env"][key] in readme, f"{tool} {WORKFLOW['env'][key]} is not the version documented"


def test_the_docs_describe_the_manual_github_settings():
    text = (REPO / "docs" / "ci-cd.md").read_text(encoding="utf-8")
    for needle in ("xprisk-warning-approval", "Required reviewers", "Prevent self-review",
                   "Allow administrators to bypass", "XPRisk verdict", "SONAR_TOKEN", "XPRISK_REQUIRE_SONARQUBE",
                   "exit code", "not been validated"):
        assert needle.lower() in text.lower(), needle


# -- behaviour: the workflow's own scripts, run with bash -----------------------------------------

GITLEAKS_TWO = [dict(f, File=f"services/api/{Path(f['File']).name}") for f in json.loads(
    (REPO / "fixtures/gitleaks/secrets_detected.json").read_text(encoding="utf-8"))]
TRIVY_VULNERABLE = dict(json.loads((REPO / "fixtures/trivy/sample_image_scan.json").read_text(encoding="utf-8")),
                        ArtifactName="registry.example/app:legacy")
CLEAN = {"gitleaks": [], "trivy": {"SchemaVersion": 2, "Results": []},
         "checkov": {"results": {"passed_checks": [], "failed_checks": []}}}
SHA = "4f5e6d7c8b9a"


def run_step(script: str, workdir: Path, env: dict[str, str]) -> subprocess.CompletedProcess:
    """Run a step script the way GitHub's ``shell: bash`` does: ``bash --noprofile --norc -eo pipefail``."""

    path = workdir / "step.sh"
    path.write_text(script, encoding="utf-8", newline="\n")
    full_env = dict(os.environ)
    full_env.update(env)
    full_env["PATH"] = os.pathsep.join([str(Path(sys.executable).parent), full_env.get("PATH", "")])
    full_env["PYTHONPATH"] = str(REPO)
    return subprocess.run([BASH, "--noprofile", "--norc", "-eo", "pipefail", str(path)], cwd=workdir,
                          env=full_env, capture_output=True, text=True, timeout=300)


def outputs(path: Path) -> dict[str, str]:
    return dict(line.split("=", 1) for line in path.read_text(encoding="utf-8").splitlines() if "=" in line)


def make_artifacts(scans: Path, results: dict[str, object], sha: str = SHA) -> None:
    """What the four scan jobs upload, via the real ``record-scan``."""

    for scanner in cli.SCANNERS:
        value = results.get(scanner, "NOT_CONFIGURED" if scanner == "sonarqube" else None)
        if value is None:
            continue
        argv = ["record-scan", "--scanner", scanner, "--out-dir", str(scans / f"xprisk-scan-{scanner}"), "--commit", sha]
        if value == "NOT_CONFIGURED":
            argv.append("--not-configured")
        elif isinstance(value, int):
            argv += ["--exit-code", str(value)]
        else:
            raw = scans.parent / f"{scanner}.json"
            raw.write_text(json.dumps(value), encoding="utf-8")
            argv += ["--report", str(raw), "--ok-codes", "0,1"]
        assert cli.main(argv) == 0


def ci_env(work: Path, **extra: str) -> dict[str, str]:
    for name in ("out.txt", "summary.md"):
        (work / name).write_text("", encoding="utf-8")
    env = {
        "GITHUB_SHA": SHA, "GITHUB_OUTPUT": str(work / "out.txt"), "GITHUB_STEP_SUMMARY": str(work / "summary.md"),
        "RUNNER_TEMP": work.as_posix(), "XPRISK_ENVIRONMENT": "production", "XPRISK_EXPOSURE": "internet-facing",
        "XPRISK_BRANCH": "feature/$(touch pwned)", "XPRISK_MAY_SKIP": "sonarqube",
    }
    env.update(extra)
    return env


SCENARIOS = {
    "SAFE": dict(CLEAN),
    "WARNING": dict(CLEAN, gitleaks=GITLEAKS_TWO),
    "BLOCK": dict(CLEAN, trivy=TRIVY_VULNERABLE),
    "PARTIAL": dict(CLEAN, checkov=124),
}


@needs_bash
@pytest.mark.parametrize("scenario, decision, gate_code", [
    ("SAFE", "SAFE", 0), ("WARNING", "WARNING", 0), ("BLOCK", "BLOCK", 20), ("PARTIAL", "WARNING", 0),
])
def test_pipeline_scripts_end_to_end(tmp_path, scenario, decision, gate_code):
    """Evaluate step -> gate step -> verdict step, using the scripts in the workflow file."""

    make_artifacts(tmp_path / "scans", SCENARIOS[scenario])
    evaluated = run_step(step("evaluate", "Evaluate (REAL scanner output only)")["run"], tmp_path, ci_env(tmp_path))
    assert evaluated.returncode == 0, evaluated.stdout + evaluated.stderr
    assert outputs(tmp_path / "out.txt")["gate_decision"] == decision
    assert f"XPRisk assessment #" in (tmp_path / "summary.md").read_text()
    assert not (tmp_path / "pwned").exists(), "the branch name must not be executed"
    report = json.loads((tmp_path / "assessment" / "xprisk-assessment.json").read_text())
    assert report["branch"] == "feature/$(touch pwned)" and report["commit_id"] == SHA

    gated = run_step(step("gate", "Enforce the XPRisk decision")["run"], tmp_path, ci_env(tmp_path))
    assert gated.returncode == gate_code, gated.stdout + gated.stderr
    gate_decision = outputs(tmp_path / "out.txt")["decision"]
    assert gate_decision == decision

    gate_result = "success" if gated.returncode == 0 else "failure"
    approval = {"SAFE": "skipped", "WARNING": "success", "BLOCK": "skipped"}[decision]
    verdict = run_step(step("verdict", "Combine the gate and approval results")["run"], tmp_path,
                       {"GATE_RESULT": gate_result, "DECISION": gate_decision, "APPROVAL_RESULT": approval})
    assert (verdict.returncode == 0) == (decision != "BLOCK"), verdict.stdout
    if decision == "WARNING":
        rejected = run_step(step("verdict", "Combine the gate and approval results")["run"], tmp_path,
                            {"GATE_RESULT": "success", "DECISION": "WARNING", "APPROVAL_RESULT": "failure"})
        assert rejected.returncode == cli.EXIT_NOT_APPROVED


@needs_bash
@pytest.mark.parametrize("damage", ["missing", "corrupt", "stale", "no-artifacts"])
def test_evaluate_step_fails_on_bad_artifacts_and_the_gate_fails_closed(tmp_path, damage):
    scans = tmp_path / "scans"
    make_artifacts(scans, CLEAN, sha="0ld" if damage == "stale" else SHA)
    if damage == "missing":
        shutil.rmtree(scans / "xprisk-scan-trivy")
    elif damage == "corrupt":
        (scans / "xprisk-scan-checkov" / "report.json").write_text("{", encoding="utf-8")
    elif damage == "no-artifacts":
        shutil.rmtree(scans)
    evaluated = run_step(step("evaluate", "Evaluate (REAL scanner output only)")["run"], tmp_path, ci_env(tmp_path))
    assert evaluated.returncode == cli.EXIT_ERROR, evaluated.stdout
    assert "operational error" in evaluated.stdout
    assert outputs(tmp_path / "out.txt")["status"] == "error"
    # If someone re-ran only the gate on the uploaded error report, it would still refuse.
    gated = run_step(step("gate", "Enforce the XPRisk decision")["run"], tmp_path, ci_env(tmp_path))
    assert gated.returncode == cli.EXIT_ERROR


@needs_bash
def test_gate_step_refuses_a_report_for_another_commit(tmp_path):
    make_artifacts(tmp_path / "scans", SCENARIOS["SAFE"])
    assert run_step(step("evaluate", "Evaluate (REAL scanner output only)")["run"], tmp_path, ci_env(tmp_path)).returncode == 0
    gated = run_step(step("gate", "Enforce the XPRisk decision")["run"], tmp_path, ci_env(tmp_path, GITHUB_SHA="other"))
    assert gated.returncode == cli.EXIT_ERROR


@needs_bash
def test_required_sonarqube_that_is_not_configured_fails(tmp_path):
    make_artifacts(tmp_path / "scans", SCENARIOS["SAFE"])
    evaluated = run_step(step("evaluate", "Evaluate (REAL scanner output only)")["run"], tmp_path,
                         ci_env(tmp_path, XPRISK_MAY_SKIP=""))
    assert evaluated.returncode == cli.EXIT_ERROR


# -- behaviour: tools/ci/scan.sh with stand-in scanners -------------------------------------------

FAKE_GITLEAKS = """#!/usr/bin/env bash
if [ "$1" = version ]; then echo 8.30.1; exit 0; fi
out=""
while [ $# -gt 0 ]; do
  if [ "$1" = --report-path ]; then shift; out="$1"; fi
  shift
done
if [ -n "${FAKE_SLEEP:-}" ]; then sleep "$FAKE_SLEEP"; fi
if [ -n "${FAKE_REPORT+x}" ]; then printf '%s' "$FAKE_REPORT" > "$out"; fi
echo "fake gitleaks stderr" >&2
exit "${FAKE_EXIT:-0}"
"""


def run_scan(tmp_path: Path, scanner: str, **env: str) -> tuple[subprocess.CompletedProcess, dict]:
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir(exist_ok=True)
    fake = fake_bin / "gitleaks"
    fake.write_text(FAKE_GITLEAKS, encoding="utf-8", newline="\n")
    fake.chmod(0o755)
    out_dir = tmp_path / "out"
    full_env = dict(os.environ)
    full_env.update(env)
    full_env.update(PYTHON=Path(sys.executable).as_posix(), PYTHONPATH=str(REPO), GITHUB_SHA=SHA,
                    PATH=os.pathsep.join([str(fake_bin), full_env.get("PATH", "")]))
    result = subprocess.run([BASH, str(REPO / "tools/ci/scan.sh"), scanner, "target-dir", str(out_dir)],
                            cwd=tmp_path, env=full_env, capture_output=True, text=True, timeout=120)
    manifest = json.loads((out_dir / "status.json").read_text()) if (out_dir / "status.json").exists() else {}
    return result, manifest


@needs_bash
@pytest.mark.parametrize("env, status", [
    ({"FAKE_EXIT": "1", "FAKE_REPORT": json.dumps(GITLEAKS_TWO)}, "SUCCESS"),
    ({"FAKE_EXIT": "0", "FAKE_REPORT": "[]"}, "NO_FINDINGS"),
    ({"FAKE_EXIT": "2", "FAKE_REPORT": "[]"}, "FAILED"),
    ({"FAKE_EXIT": "0"}, "MALFORMED"),
    ({"FAKE_EXIT": "1", "FAKE_REPORT": "{truncated"}, "MALFORMED"),
    ({"FAKE_SLEEP": "10", "XPRISK_SCAN_TIMEOUT": "1", "FAKE_REPORT": "[]"}, "TIMEOUT"),
    ({"XPRISK_PRESCAN_ERROR": "Gitleaks could not be installed"}, "FAILED"),
    ({"XPRISK_NOT_CONFIGURED": "1"}, "NOT_CONFIGURED"),
])
def test_scan_wrapper_records_every_outcome(tmp_path, env, status):
    result, manifest = run_scan(tmp_path, "gitleaks", **env)
    assert result.returncode == 0, result.stdout + result.stderr
    assert manifest["status"] == status, result.stdout + result.stderr
    assert manifest["commit"] == SHA and manifest["data_origin"] == "REAL"
    assert ((tmp_path / "out" / "report.json").exists()) == (status in cli.COMPLETED_STATUSES)
    if status == "SUCCESS":
        assert manifest["parsed_findings"] == 2 and manifest["tool_version"] == "8.30.1"
    if "XPRISK_PRESCAN_ERROR" in env:
        assert "could not be installed" in manifest["error"]


@needs_bash
def test_scan_wrapper_reports_a_missing_scanner_as_unavailable(tmp_path):
    result, manifest = run_scan(tmp_path, "checkov", CHECKOV=str(tmp_path / "no-such-checkov"))
    assert result.returncode == 0 and manifest["status"] == "UNAVAILABLE"


@needs_bash
def test_scan_wrapper_rejects_bad_usage(tmp_path):
    result, manifest = run_scan(tmp_path, "nmap")
    assert result.returncode == 2 and not manifest


def test_scan_wrapper_uses_lf_line_endings():
    assert b"\r\n" not in (REPO / "tools/ci/scan.sh").read_bytes()
