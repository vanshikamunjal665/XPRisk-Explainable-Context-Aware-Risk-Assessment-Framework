"""Guards for the comparative study (Sprint 2, task A6).

The first version of ``xprisk_comparative.py`` defined policies C and X as the
same ``RiskEngine(DEFAULT_RISK_SETTINGS)`` and left context switched on for S.
All 32 C-vs-X rows were identical, and ``docs/risk-model.md`` §9 described a
context-neutral C that the committed results contradicted. Nothing failed.

These tests pin the properties that make the study meaningful:

* C and S are context-invariant; X responds to context and equals C where every
  context multiplier is neutral.
* The severity gate G blocks exactly the finding sets containing a CRITICAL.
* The policies are genuinely distinct objects with distinct settings and results.
* The study is reproducible, and the committed report matches a fresh run.
* The report contradicts neither itself nor the tables in ``docs/risk-model.md``.
"""

from __future__ import annotations

import json
import re
from itertools import combinations, product
from pathlib import Path

import pytest

import xprisk_comparative as study
from normalizer.models import Severity
from risk_engine.context import ChangeStatus, ContextModel, Environment, Exposure
from risk_engine.engine import RiskEngine
from risk_engine.settings import DEFAULT_RISK_SETTINGS

REPO_ROOT = Path(__file__).resolve().parent.parent
COMMITTED = REPO_ROOT / "reports" / "comparative_study_results.json"
RISK_MODEL_DOC = REPO_ROOT / "docs" / "risk-model.md"

#: Every one of the 12 possible contexts, not only the four the report uses.
ALL_CONTEXTS = [
    ContextModel().build(environment=e, exposure=x, change_status=c)
    for e, x, c in product(Environment, Exposure, ChangeStatus)
]


@pytest.fixture(scope="module")
def report() -> dict:
    return study.run_study()


def _cell(report: dict, finding_set: str, context: str, policy: str) -> dict:
    return study._cell(report["rows"], finding_set, context, policy)


# -- context isolation --------------------------------------------------------


@pytest.mark.unit
@pytest.mark.parametrize("policy_key", ["S", "C", "G"])
def test_context_neutral_policies_ignore_every_context(policy_key):
    """Same findings, all 12 contexts, one score and one decision."""

    policy = study.POLICY_BY_KEY[policy_key]
    for name, findings in study.finding_sets().items():
        results = {policy.evaluate(findings, ctx) for ctx in ALL_CONTEXTS}
        assert len(results) == 1, f"{policy_key} varies with context on {name!r}: {results}"


@pytest.mark.unit
def test_c_scores_are_identical_across_report_contexts(report):
    for name in report["finding_sets"]:
        scores = {_cell(report, name, c, "C")["risk_score"] for c in report["contexts"]}
        assert len(scores) == 1, name


@pytest.mark.unit
def test_x_responds_to_context(report):
    """X rises from development to production for every non-saturated set."""

    responsive = 0
    for name in report["finding_sets"]:
        dev = _cell(report, name, "development/internal", "X")["risk_score"]
        prod = _cell(report, name, "production/internet-facing", "X")["risk_score"]
        if dev < 100.0:
            assert prod > dev, name
            responsive += 1
    assert responsive >= 7


@pytest.mark.unit
def test_x_equals_c_in_the_neutral_context():
    """C -> X adds context and nothing else."""

    neutral = study.CONTEXTS["development/internal"]
    x, c = study.POLICY_BY_KEY["X"], study.POLICY_BY_KEY["C"]
    for name, findings in study.finding_sets().items():
        assert x.evaluate(findings, neutral) == c.evaluate(findings, neutral), name


@pytest.mark.unit
def test_x_is_the_production_engine():
    """X must score exactly what the API and dashboard score."""

    production = RiskEngine(DEFAULT_RISK_SETTINGS)
    x = study.POLICY_BY_KEY["X"]
    for findings in study.finding_sets().values():
        for ctx in ALL_CONTEXTS:
            expected = production.assess(findings, ctx)
            got = x.evaluate(findings, ctx)
            assert got.score == expected.risk_score
            assert got.decision is expected.decision


@pytest.mark.unit
def test_s_differs_from_c_only_by_category():
    assert study.SEVERITY_ONLY_SETTINGS.category_multipliers != DEFAULT_RISK_SETTINGS.category_multipliers
    assert set(study.SEVERITY_ONLY_SETTINGS.category_multipliers.values()) == {1.0}
    for table in ("environment_multipliers", "exposure_multipliers", "change_multipliers"):
        assert getattr(study.SEVERITY_ONLY_SETTINGS, table) == getattr(study.CONTEXT_NEUTRAL_SETTINGS, table)
        assert set(getattr(study.CONTEXT_NEUTRAL_SETTINGS, table).values()) == {1.0}
    assert study.CONTEXT_NEUTRAL_SETTINGS.category_multipliers == DEFAULT_RISK_SETTINGS.category_multipliers


@pytest.mark.unit
def test_baselines_keep_the_production_curve_and_thresholds():
    """Only the layer under study may differ, or the comparison is confounded."""

    for settings in (study.SEVERITY_ONLY_SETTINGS, study.CONTEXT_NEUTRAL_SETTINGS):
        assert settings.score_anchors == DEFAULT_RISK_SETTINGS.score_anchors
        assert settings.threshold_safe == DEFAULT_RISK_SETTINGS.threshold_safe
        assert settings.threshold_warning == DEFAULT_RISK_SETTINGS.threshold_warning
        assert settings.severity_weights == DEFAULT_RISK_SETTINGS.severity_weights


# -- the severity gate --------------------------------------------------------


@pytest.mark.unit
def test_severity_gate_blocks_exactly_the_sets_with_a_critical(report):
    for name, findings in study.finding_sets().items():
        has_critical = any(f.severity is Severity.CRITICAL for f in findings)
        assert report["finding_sets"][name]["has_critical"] is has_critical
        for context in report["contexts"]:
            cell = _cell(report, name, context, "G")
            assert cell["decision"] == ("BLOCK" if has_critical else "SAFE"), (name, context)
            assert cell["risk_score"] is None


@pytest.mark.unit
def test_severity_gate_blocks_a_single_critical_the_scores_pass(report):
    """The headline difference between G and the score policies, pinned."""

    for context in report["contexts"]:
        assert _cell(report, "1 CRITICAL secret", context, "G")["decision"] == "BLOCK"
        for key in ("S", "C", "X"):
            assert _cell(report, "1 CRITICAL secret", context, key)["decision"] == "SAFE"


# -- distinctness -------------------------------------------------------------


@pytest.mark.unit
def test_policies_are_distinct_objects_with_distinct_results(report):
    keys = [p.key for p in study.POLICIES]
    assert keys == ["S", "C", "X", "G"]
    assert len({id(p.evaluate) for p in study.POLICIES}) == len(keys)
    for a, b in combinations(keys, 2):
        differing = [
            1
            for name in report["finding_sets"]
            for context in report["contexts"]
            if _cell(report, name, context, a) != {**_cell(report, name, context, b), "policy": a}
        ]
        assert differing, f"{a} and {b} produce identical rows"


@pytest.mark.unit
def test_c_and_x_are_no_longer_identical(report):
    """The original defect: 32/32 identical C-vs-X rows."""

    assert report["metrics"]["x_differs_from_c"]["rows"] > 0
    assert study.CONTEXT_NEUTRAL_SETTINGS != DEFAULT_RISK_SETTINGS


# -- reproducibility ------------------------------------------------------------


@pytest.mark.unit
def test_the_study_is_deterministic():
    assert study.serialize(study.run_study()) == study.serialize(study.run_study())


@pytest.mark.unit
def test_the_committed_report_matches_a_fresh_run():
    """If this fails, re-run ``python xprisk_comparative.py`` and update §9."""

    assert COMMITTED.read_text(encoding="utf-8").replace("\r\n", "\n") == study.serialize(study.run_study())
    assert study.main(["--check", "--output", str(COMMITTED)]) == 0


@pytest.mark.unit
def test_the_report_is_written_with_lf_line_endings(tmp_path):
    out = tmp_path / "report.json"
    study.write_report(study.run_study(), out)
    assert b"\r\n" not in out.read_bytes()


@pytest.mark.unit
def test_check_mode_detects_a_stale_report(tmp_path):
    stale = tmp_path / "stale.json"
    stale.write_text("[]\n", encoding="utf-8")
    assert study.main(["--check", "--output", str(stale)]) == 1


@pytest.mark.unit
def test_main_writes_where_it_is_told(tmp_path, capsys):
    out = tmp_path / "out.json"
    assert study.main(["--output", str(out)]) == 0
    assert json.loads(out.read_text(encoding="utf-8"))["report_version"] == study.REPORT_VERSION


# -- no fabricated baselines --------------------------------------------------


@pytest.mark.unit
@pytest.mark.fixture
def test_the_cvss_baseline_is_reported_unavailable_not_invented(report):
    assert study.cvss_data_available() is False
    assert "V" not in {p["key"] for p in report["policies"]}
    (baseline,) = report["unavailable_baselines"]
    assert baseline["key"] == "V" and baseline["cvss_data_available"] is False


# -- the report does not contradict itself ----------------------------------


@pytest.mark.unit
def test_policy_flags_match_observed_behaviour(report):
    """A policy declared context-neutral must actually be, and vice versa."""

    for policy in report["policies"]:
        varies = report["metrics"]["per_policy"][policy["key"]]["sets_whose_score_varies_with_context"]
        decision_varies = report["metrics"]["per_policy"][policy["key"]]["sets_whose_decision_varies_with_context"]
        if policy["uses_context"]:
            assert varies, policy["key"]
        else:
            assert varies == [] and decision_varies == [], policy["key"]


@pytest.mark.unit
def test_metrics_are_consistent_with_rows(report):
    rows, metrics = report["rows"], report["metrics"]
    assert len(rows) == len(report["finding_sets"]) * len(report["contexts"]) * len(report["policies"])
    for key, m in metrics["per_policy"].items():
        mine = [r for r in rows if r["policy"] == key]
        assert sum(m["decision_counts"].values()) == len(mine) == m["rows"]
    for pair, value in metrics["decision_agreement"].items():
        a, b = pair.split("-")
        agree = sum(
            1
            for name in report["finding_sets"]
            for context in report["contexts"]
            if _cell(report, name, context, a)["decision"] == _cell(report, name, context, b)["decision"]
        )
        assert agree == value["agree"], pair


# -- docs/risk-model.md §9 matches the report -------------------------------


def _section_9() -> str:
    text = RISK_MODEL_DOC.read_text(encoding="utf-8")
    return text[text.index("## 9. Comparative study"): text.index("## 10. Explainability")]


def _fmt(cell: dict) -> str:
    score = "n/a" if cell["risk_score"] is None else f"{cell['risk_score']:.1f}"
    return f"{score} {cell['decision']}"


@pytest.mark.unit
def test_every_scenario_row_in_section_9_matches_the_report(report):
    section = _section_9()
    checked = 0
    for line in section.splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) == 6 and cells[0] in report["finding_sets"] and cells[1] in report["contexts"]:
            expected = [_fmt(_cell(report, cells[0], cells[1], k)) for k in "SCXG"]
            assert cells[2:] == expected, line
            checked += 1
    assert checked == len(report["finding_sets"]) * len(report["contexts"])


@pytest.mark.unit
def test_the_metrics_tables_in_section_9_match_the_report(report):
    section = _section_9()
    n = len(report["finding_sets"])
    for key, m in report["metrics"]["per_policy"].items():
        saturated = "n/a" if m["saturated_rows"] is None else f"{m['saturated_rows']}/36"
        expected = (
            f"| {key} | {len(m['sets_whose_score_varies_with_context'])}/{n} | "
            f"{len(m['sets_whose_decision_varies_with_context'])}/{n} | {saturated} | "
            f"{m['critical_present_but_safe_rows']}/36 |"
        )
        assert expected in section, expected
    for pair, value in report["metrics"]["decision_agreement"].items():
        assert f"| {pair} | {value['agree']} | {value['total']} |" in section, pair
    xc = report["metrics"]["x_differs_from_c"]
    prose = re.sub(r"\s+", " ", section).replace("**", "")
    assert f"X differs from C in {xc['rows']} of {xc['total']} scores" in prose
    assert f"{xc['decision_rows']} of {xc['total']} decisions" in prose


@pytest.mark.unit
def test_section_9_does_not_claim_context_awareness_is_better():
    """The results do not support it, so the document must not say it."""

    section = re.sub(r"\s+", " ", _section_9()).lower()
    assert "do not show that the context-aware model makes better decisions" in section
    for claim in ("outperforms", "more accurate", "is better than", "superior"):
        assert claim not in section, claim


@pytest.mark.unit
def test_the_old_contradictory_claim_is_gone():
    section = _section_9()
    assert "C | development/internal | 81.4 | 45.2 | 1.80x" not in section
    assert "36.4 in both under C" not in section
