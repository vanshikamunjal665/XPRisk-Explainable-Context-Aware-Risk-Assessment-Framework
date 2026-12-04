"""Phase 20 performance harness (``xprisk_performance.py``) and its report.

Timings are machine-dependent and are never asserted. What is asserted: the
harness measures the real pipeline (deterministic finding counts and decisions),
its statistics are right, synthetic inputs keep distinct identities, the wrapping
used to time persistence changes nothing, and the committed report and
docs/performance.md agree.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

import xprisk_performance as perf

REPO = Path(__file__).resolve().parent.parent
REPORT = REPO / "reports" / "performance_results.json"
DOC = REPO / "docs" / "performance.md"

EXPECTED_BY_TOOL = {
    "insecure": {"trivy": 651, "checkov": 24, "gitleaks": 2, "sonarqube": 2},
    "clean": {"trivy": 283, "checkov": 8, "gitleaks": 0, "sonarqube": 0},
}


@pytest.mark.unit
def test_summarize_reports_milliseconds_and_a_nearest_rank_p95():
    stats = perf.summarize([i / 1000 for i in range(1, 21)])  # 1..20 ms
    assert stats["n"] == 20 and stats["min_ms"] == 1.0 and stats["max_ms"] == 20.0
    assert stats["median_ms"] == 10.5 and stats["mean_ms"] == 10.5
    assert stats["p95_ms"] == 19.0  # rank ceil(0.95 * 20) = 19
    assert perf.summarize([0.005])["p95_ms"] == 5.0
    with pytest.raises(ValueError):
        perf.summarize([])


@pytest.mark.unit
def test_replicated_trivy_reports_keep_every_finding_distinct():
    parse, normalize, *_ = perf._pipeline()
    base = perf.load_reports("insecure")["trivy"]
    for copies in (1, 3):
        findings = normalize(parse({"trivy": perf.replicate_trivy(base, copies)}))
        assert len(findings) == 651 * copies
        assert len({f.id for f in findings}) == 651 * copies  # the stable id (findings.finding_uid)
    assert base["Results"][0]["Target"].endswith("]") is False  # the recorded report is not modified


@pytest.mark.unit
def test_the_in_memory_stages_score_the_recorded_fixtures():
    stages = perf.bench_stages(repetitions=1, warmup=0)
    for workload, expected in EXPECTED_BY_TOOL.items():
        result = stages[workload]
        assert result["findings_by_tool"] == expected
        assert result["findings"] == sum(expected.values())
        assert result["data"].startswith("FIXTURE")
        assert set(result["stages"]) == {"parse", "normalize", "score", "coverage", "explain"}
        assert all(t["n"] == 1 and t["median_ms"] >= 0 for t in result["stages"].values())


@pytest.mark.integration
@pytest.mark.slow
def test_a_quick_end_to_end_run_stores_compares_and_reads_history():
    api = perf.bench_api(None, assessments=2, read_repetitions=1, warmup=0)
    assert set(api) == {"sqlite"}
    evaluate = api["sqlite"]["evaluate"]
    assert evaluate["findings_per_assessment"] == 679
    assert evaluate["latest_comparison_status"] == "COMPARED"
    # the timing wrappers saw every assessment, and did not stop either step from running
    assert evaluate["save_assessment"]["n"] == 2 and evaluate["lifecycle_step"]["n"] == 2
    assert set(api["sqlite"]["reads_after_history"]) == set(perf.READ_ENDPOINTS)


@pytest.mark.unit
def test_the_committed_report_is_complete_and_labelled():
    report = json.loads(REPORT.read_text(encoding="utf-8"))
    assert report["schema_version"] == perf.SCHEMA_VERSION
    assert {"python", "platform", "processor", "logical_cpus", "packages"} <= set(report["environment"])
    assert "scanner execution time" in report["not_measured"]
    for workload, expected in EXPECTED_BY_TOOL.items():
        assert report["stages"][workload]["findings_by_tool"] == expected
    assert [r["copies"] for r in report["scaling"]] == list(perf.SCALE_COPIES)
    assert all(r["data"].startswith("SYNTHETIC") and r["findings"] == 651 * r["copies"] for r in report["scaling"])
    assert set(report["api"]) == {"sqlite", "postgresql"}, "the committed report covers both databases"
    for db in report["api"].values():
        assert db["evaluate"]["latest_comparison_status"] == "COMPARED"
        assert db["evaluate"]["with_baseline"]["n"] == report["parameters"]["assessments"] - 1
        assert set(db["reads_after_history"]) == set(perf.READ_ENDPOINTS)



@pytest.mark.unit
@pytest.mark.parametrize("artefact", ["reports/performance_results.json", "reports/comparative_study_results.json"])
def test_committed_research_artefacts_are_not_git_ignored(artefact):
    """Regression: reports/* is ignored, so an artefact the tests read was missing from the first push."""

    import shutil
    import subprocess

    git = shutil.which("git")
    if git is None or not (REPO / ".git").exists():
        pytest.fail("git and a checkout are required to check .gitignore")
    result = subprocess.run([git, "check-ignore", "-q", artefact], cwd=REPO, capture_output=True, timeout=60)
    assert result.returncode == 1, f"{artefact} is git-ignored, so it would not be committed (exit {result.returncode})"


@pytest.mark.unit
def test_the_documented_tables_are_generated_from_the_committed_report():
    doc = DOC.read_text(encoding="utf-8")
    generated = doc.split("<!-- generated:start -->\n", 1)[1].split("<!-- generated:end -->", 1)[0]
    assert generated == perf.markdown_tables(json.loads(REPORT.read_text(encoding="utf-8")))
