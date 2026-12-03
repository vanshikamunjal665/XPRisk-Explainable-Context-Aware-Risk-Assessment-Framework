"""Comparative study harness (methodology Step 4, corrected in Sprint 2 / A6).

Scores the same finding sets under several policies and four deployment
contexts, so the report can show what each layer of the model contributes
rather than asserting it.

Policies
--------
==  ===========================  ==========  ========  =======  ============
ID  Policy                       Severity    Category  Context  Output
==  ===========================  ==========  ========  =======  ============
S   severity-only score          weights     1.0       1.0      score + band
C   severity x category score    weights     XPRisk    1.0      score + band
X   XPRisk (production default)  weights     XPRisk    XPRisk   score + band
G   severity gate                CRITICAL?   -         -        BLOCK / SAFE
==  ===========================  ==========  ========  =======  ============

S, C and X all run through the unchanged production :class:`RiskEngine`; they
differ only in the injected :class:`RiskSettings`, so the comparison isolates
one model layer at a time:

* S -> C isolates the **category** multipliers.
* C -> X isolates the **deployment context** multipliers (and the uplift cap).

G is the conventional industry gate (e.g. ``trivy --exit-code 1 --severity
CRITICAL``): BLOCK if any CRITICAL finding exists, otherwise SAFE. It has no
score.

What changed from the original harness
--------------------------------------
The original defined C and X as the *same* object,
``RiskEngine(DEFAULT_RISK_SETTINGS)``, and left the context multipliers on for
S. All three policies therefore applied context, all 32 C-vs-X rows were
identical, and the study could not isolate the effect of context. C and S now
use neutral (1.0) environment, exposure and change multipliers.

A maximum-CVSS baseline is **not** run: the committed Trivy fixtures do not
carry CVSS data (``tools/regenerate_trivy_fixtures.py`` drops the field), and
the finding sets below are severity counts. The report records this, and
:func:`cvss_data_available` checks the fixtures rather than assuming.

There are no ground-truth labels, so the report computes label-free properties
only: context sensitivity, saturation, insecure-vs-hardened discrimination,
CRITICAL-present-but-SAFE counts, and pairwise decision agreement. It does not,
and cannot, measure which policy is *correct*.

Run from the repository root::

    python xprisk_comparative.py            # print and write the report
    python xprisk_comparative.py --check    # exit 1 if the committed report is stale
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass, replace
from itertools import combinations
from pathlib import Path
from typing import Callable

REPO_ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(REPO_ROOT))

from normalizer.models import Category, Severity, XPRiskFinding  # noqa: E402
from risk_engine.context import ChangeStatus, DeploymentContext, Environment, Exposure  # noqa: E402
from risk_engine.engine import RiskEngine  # noqa: E402
from risk_engine.settings import DEFAULT_RISK_SETTINGS, RiskSettings  # noqa: E402
from risk_engine.thresholds import Decision  # noqa: E402

DEFAULT_OUTPUT = REPO_ROOT / "reports" / "comparative_study_results.json"
REPORT_VERSION = 2

_MODEL = RiskEngine().context_model

#: The four deployment contexts every finding set is scored in. The first is the
#: neutral context: every context multiplier is 1.0 there, so X equals C.
CONTEXTS: dict[str, DeploymentContext] = {
    "development/internal": _MODEL.build(
        environment="development", exposure="internal", change_status="existing"
    ),
    "staging/internal": _MODEL.build(
        environment="staging", exposure="internal", change_status="existing"
    ),
    "production/internal": _MODEL.build(
        environment="production", exposure="internal", change_status="existing"
    ),
    "production/internet-facing": _MODEL.build(
        environment="production", exposure="internet-facing", change_status="new"
    ),
}

# -- policies -----------------------------------------------------------------

#: C: severity x category, with every deployment-context multiplier neutral.
CONTEXT_NEUTRAL_SETTINGS: RiskSettings = replace(
    DEFAULT_RISK_SETTINGS,
    environment_multipliers={environment: 1.0 for environment in Environment},
    exposure_multipliers={exposure: 1.0 for exposure in Exposure},
    change_multipliers={change: 1.0 for change in ChangeStatus},
)

#: S: C with the category multipliers neutral as well.
SEVERITY_ONLY_SETTINGS: RiskSettings = replace(
    CONTEXT_NEUTRAL_SETTINGS,
    category_multipliers={category: 1.0 for category in Category},
)


@dataclass(frozen=True)
class PolicyResult:
    score: float | None
    decision: Decision


@dataclass(frozen=True)
class Policy:
    key: str
    name: str
    description: str
    uses_category: bool
    uses_context: bool
    produces_score: bool
    evaluate: Callable[[list[XPRiskFinding], DeploymentContext], PolicyResult]

    def to_dict(self) -> dict:
        return {
            "key": self.key,
            "name": self.name,
            "description": self.description,
            "uses_category": self.uses_category,
            "uses_context": self.uses_context,
            "produces_score": self.produces_score,
        }


def _engine_policy(settings: RiskSettings):
    engine = RiskEngine(settings)

    def evaluate(findings: list[XPRiskFinding], context: DeploymentContext) -> PolicyResult:
        assessment = engine.assess(findings, context)
        return PolicyResult(score=assessment.risk_score, decision=assessment.decision)

    return evaluate


def _severity_gate(findings: list[XPRiskFinding], context: DeploymentContext) -> PolicyResult:
    blocked = any(f.severity is Severity.CRITICAL for f in findings)
    return PolicyResult(score=None, decision=Decision.BLOCK if blocked else Decision.SAFE)


POLICIES: tuple[Policy, ...] = (
    Policy(
        "S",
        "Severity-only score",
        "Severity weights through the production curve and thresholds; category "
        "and every context multiplier fixed at 1.0.",
        uses_category=False,
        uses_context=False,
        produces_score=True,
        evaluate=_engine_policy(SEVERITY_ONLY_SETTINGS),
    ),
    Policy(
        "C",
        "Severity x category score (context-neutral)",
        "Production severity weights and category multipliers; environment, "
        "exposure and change multipliers fixed at 1.0.",
        uses_category=True,
        uses_context=False,
        produces_score=True,
        evaluate=_engine_policy(CONTEXT_NEUTRAL_SETTINGS),
    ),
    Policy(
        "X",
        "XPRisk context-aware score (production default)",
        "DEFAULT_RISK_SETTINGS, exactly as the API and dashboard score.",
        uses_category=True,
        uses_context=True,
        produces_score=True,
        evaluate=_engine_policy(DEFAULT_RISK_SETTINGS),
    ),
    Policy(
        "G",
        "Severity gate (any CRITICAL blocks)",
        "BLOCK if any finding is CRITICAL, otherwise SAFE. No score.",
        uses_category=False,
        uses_context=False,
        produces_score=False,
        evaluate=_severity_gate,
    ),
)

POLICY_BY_KEY = {policy.key: policy for policy in POLICIES}


def cvss_data_available() -> bool:
    """True only if a committed Trivy fixture carries CVSS data."""

    for path in sorted((REPO_ROOT / "fixtures" / "trivy").glob("*.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        for result in data.get("Results") or []:
            for vuln in result.get("Vulnerabilities") or []:
                if vuln.get("CVSS"):
                    return True
    return False


# -- finding sets ---------------------------------------------------------------


def finding(idx: int, severity: Severity, category: Category, tool: str = "fixture") -> XPRiskFinding:
    return XPRiskFinding(
        id=f"xprisk-{idx:04d}",
        tool=tool,
        category=category,
        severity=severity,
        finding_id=f"F{idx:03d}",
        resource=f"res_{idx:03d}",
        file="main.tf",
        line=idx,
    )


def finding_sets() -> dict[str, list[XPRiskFinding]]:
    """The finding sets the comparative report is built from.

    Counts and severities are taken from verified scanner runs so the comparison
    reflects real scanner output rather than invented numbers.

    The container sets reproduce the severity breakdown of the two real Trivy
    0.75.0 scans exactly, including Trivy's ``UNKNOWN`` band, carried as XPRisk
    ``INFO`` because that is what ``normalizer.normalize_trivy`` maps it to:

    ==============================  ======  =====  =====  =====  ====  =====
    Image                          CRITICAL  HIGH  MEDIUM  LOW  INFO  Total
    ==============================  ======  =====  =====  =====  ====  =====
    xprisk-vulnerable:demo              31    174     257   179    10    651
    xprisk-clean:demo                     5     58     118   101     1    283
    ==============================  ======  =====  =====  =====  ====  =====

    "6 MEDIUM iac" is the set used by integration TEST 4 and TEST 5 in
    ``run_integration_scenarios.py``, included so the figures the README quotes
    for it can be checked against this report.
    """

    def n(count: int, severity: Severity, category: Category) -> list[XPRiskFinding]:
        return [finding(i, severity, category) for i in range(count)]

    return {
        # Gitleaks 8.30.1 on demo-app/scenarios/insecure -> 2 findings.
        "2 real secret findings": [
            finding(0, Severity.CRITICAL, Category.SECRET, "gitleaks"),
            finding(1, Severity.HIGH, Category.SECRET, "gitleaks"),
        ],
        # The threshold-relevant cases.
        "1 CRITICAL secret": n(1, Severity.CRITICAL, Category.SECRET),
        "5 MEDIUM iac": n(5, Severity.MEDIUM, Category.IAC),
        "6 MEDIUM iac": n(6, Severity.MEDIUM, Category.IAC),
        # Checkov 3.3.22 verified counts. Severity is MEDIUM for all of them
        # because Checkov reports none; see docs/risk-model.md section 7.3.
        "8 MEDIUM iac (clean)": n(8, Severity.MEDIUM, Category.IAC),
        "24 MEDIUM iac (insecure)": n(24, Severity.MEDIUM, Category.IAC),
        # xprisk-vulnerable:demo: 31 + 174 + 257 + 179 + 10 = 651.
        "651 CRIT/HIGH/MED/LOW container": (
            n(31, Severity.CRITICAL, Category.CONTAINER)
            + n(174, Severity.HIGH, Category.CONTAINER)
            + n(257, Severity.MEDIUM, Category.CONTAINER)
            + n(179, Severity.LOW, Category.CONTAINER)
            + n(10, Severity.INFO, Category.CONTAINER)
        ),
        # xprisk-clean:demo: 5 + 58 + 118 + 101 + 1 = 283.
        "283 CRIT/HIGH/MED/LOW container": (
            n(5, Severity.CRITICAL, Category.CONTAINER)
            + n(58, Severity.HIGH, Category.CONTAINER)
            + n(118, Severity.MEDIUM, Category.CONTAINER)
            + n(101, Severity.LOW, Category.CONTAINER)
            + n(1, Severity.INFO, Category.CONTAINER)
        ),
        # A critical finding alongside substantial background noise.
        "1 CRIT secret + 24 MEDIUM iac": (
            [finding(900, Severity.CRITICAL, Category.SECRET)]
            + n(24, Severity.MEDIUM, Category.IAC)
        ),
    }


#: Insecure vs hardened pairs from the same verified scanner runs. "Hardened" is
#: not "clean": the hardened image still has 283 advisories (5 CRITICAL).
DISCRIMINATION_PAIRS: tuple[tuple[str, str, str], ...] = (
    ("Checkov IaC", "24 MEDIUM iac (insecure)", "8 MEDIUM iac (clean)"),
    ("Trivy container", "651 CRIT/HIGH/MED/LOW container", "283 CRIT/HIGH/MED/LOW container"),
)

# -- the study ------------------------------------------------------------------


def run_study() -> dict:
    """Score every finding set under every policy and context. Pure and deterministic."""

    sets = finding_sets()
    rows: list[dict] = []
    for set_name, findings in sets.items():
        for context_label, context in CONTEXTS.items():
            for policy in POLICIES:
                result = policy.evaluate(findings, context)
                rows.append(
                    {
                        "finding_set": set_name,
                        "context": context_label,
                        "policy": policy.key,
                        "risk_score": result.score,
                        "decision": result.decision.value,
                    }
                )

    return {
        "report_version": REPORT_VERSION,
        "generated_by": "xprisk_comparative.py",
        "thresholds": {
            "safe": DEFAULT_RISK_SETTINGS.threshold_safe,
            "warning": DEFAULT_RISK_SETTINGS.threshold_warning,
        },
        "policies": [policy.to_dict() for policy in POLICIES],
        "unavailable_baselines": [
            {
                "key": "V",
                "name": "Maximum-CVSS baseline",
                "cvss_data_available": cvss_data_available(),
                "reason": (
                    "Not run. The committed Trivy fixtures carry no CVSS data "
                    "(tools/regenerate_trivy_fixtures.py omits the field) and the "
                    "finding sets are severity counts, so any CVSS score would be invented."
                ),
            }
        ],
        "contexts": {label: ctx.to_dict() for label, ctx in CONTEXTS.items()},
        "finding_sets": {
            name: {
                "count": len(findings),
                "has_critical": any(f.severity is Severity.CRITICAL for f in findings),
                "severities": _counts(f.severity.value for f in findings),
                "categories": _counts(f.category.value for f in findings),
            }
            for name, findings in sets.items()
        },
        "rows": rows,
        "metrics": _metrics(rows, sets),
    }


def _counts(values) -> dict[str, int]:
    out: dict[str, int] = {}
    for value in values:
        out[value] = out.get(value, 0) + 1
    return dict(sorted(out.items()))


def _cell(rows: list[dict], set_name: str, context: str, policy: str) -> dict:
    return next(
        r for r in rows
        if r["finding_set"] == set_name and r["context"] == context and r["policy"] == policy
    )


def _metrics(rows: list[dict], sets: dict[str, list[XPRiskFinding]]) -> dict:
    contexts = list(CONTEXTS)
    per_policy: dict[str, dict] = {}
    for policy in POLICIES:
        mine = [r for r in rows if r["policy"] == policy.key]
        score_varies = []
        decision_varies = []
        for set_name in sets:
            cells = [_cell(rows, set_name, c, policy.key) for c in contexts]
            if len({c["risk_score"] for c in cells}) > 1:
                score_varies.append(set_name)
            if len({c["decision"] for c in cells}) > 1:
                decision_varies.append(set_name)
        critical_sets = [name for name, fs in sets.items() if any(f.severity is Severity.CRITICAL for f in fs)]
        critical_safe = [
            r for r in mine if r["finding_set"] in critical_sets and r["decision"] == "SAFE"
        ]
        per_policy[policy.key] = {
            "sets_whose_score_varies_with_context": score_varies,
            "sets_whose_decision_varies_with_context": decision_varies,
            "saturated_rows": (
                sum(1 for r in mine if r["risk_score"] == 100.0) if policy.produces_score else None
            ),
            "critical_present_but_safe_rows": len(critical_safe),
            "rows": len(mine),
            "decision_counts": _counts(r["decision"] for r in mine),
        }

    agreement = {}
    for a, b in combinations([p.key for p in POLICIES], 2):
        pairs = [
            (_cell(rows, s, c, a)["decision"], _cell(rows, s, c, b)["decision"])
            for s in sets
            for c in contexts
        ]
        agreement[f"{a}-{b}"] = {
            "agree": sum(1 for x, y in pairs if x == y),
            "total": len(pairs),
        }

    discrimination = []
    for label, insecure, hardened in DISCRIMINATION_PAIRS:
        for policy in POLICIES:
            for context in contexts:
                hi = _cell(rows, insecure, context, policy.key)
                lo = _cell(rows, hardened, context, policy.key)
                ratio = None
                if hi["risk_score"] is not None and lo["risk_score"]:
                    ratio = round(hi["risk_score"] / lo["risk_score"], 4)
                discrimination.append(
                    {
                        "pair": label,
                        "policy": policy.key,
                        "context": context,
                        "insecure_score": hi["risk_score"],
                        "hardened_score": lo["risk_score"],
                        "score_ratio": ratio,
                        "insecure_decision": hi["decision"],
                        "hardened_decision": lo["decision"],
                        "decisions_differ": hi["decision"] != lo["decision"],
                    }
                )

    x_vs_c = [
        (s, c) for s in sets for c in contexts
        if _cell(rows, s, c, "X")["risk_score"] != _cell(rows, s, c, "C")["risk_score"]
    ]
    return {
        "per_policy": per_policy,
        "decision_agreement": agreement,
        "discrimination": discrimination,
        "x_differs_from_c": {
            "rows": len(x_vs_c),
            "total": len(sets) * len(contexts),
            "decision_rows": sum(
                1 for s in sets for c in contexts
                if _cell(rows, s, c, "X")["decision"] != _cell(rows, s, c, "C")["decision"]
            ),
        },
    }


# -- output ---------------------------------------------------------------------


def render_report(report: dict) -> str:
    keys = [p["key"] for p in report["policies"]]
    lines = []
    header = f"{'finding set':<32} {'context':<27}" + "".join(f"{k:>14}" for k in keys)
    lines += [header, "-" * len(header)]
    for set_name in report["finding_sets"]:
        for context in report["contexts"]:
            cells = []
            for key in keys:
                r = _cell(report["rows"], set_name, context, key)
                score = "  -  " if r["risk_score"] is None else f"{r['risk_score']:5.1f}"
                cells.append(f"{score} {r['decision']:<7}")
            lines.append(f"{set_name:<32} {context:<27}" + "".join(f"{c:>14}" for c in cells))
    lines.append("")
    metrics = report["metrics"]
    lines.append("Context sensitivity (sets whose score / decision changes across the 4 contexts)")
    for key in keys:
        m = metrics["per_policy"][key]
        lines.append(
            f"  {key}: score {len(m['sets_whose_score_varies_with_context'])}/"
            f"{len(report['finding_sets'])}, decision "
            f"{len(m['sets_whose_decision_varies_with_context'])}/{len(report['finding_sets'])}, "
            f"saturated rows {m['saturated_rows']}, CRITICAL-present-but-SAFE rows "
            f"{m['critical_present_but_safe_rows']}"
        )
    lines.append("")
    lines.append("Pairwise decision agreement")
    for pair, value in metrics["decision_agreement"].items():
        lines.append(f"  {pair}: {value['agree']}/{value['total']}")
    lines.append("")
    xc = metrics["x_differs_from_c"]
    lines.append(
        f"X differs from C in {xc['rows']}/{xc['total']} scores and "
        f"{xc['decision_rows']}/{xc['total']} decisions"
    )
    for baseline in report["unavailable_baselines"]:
        lines.append(f"{baseline['name']}: {baseline['reason']}")
    return "\n".join(lines)


def serialize(report: dict) -> str:
    """Stable JSON with LF line endings, so a re-run never dirties the tracked file."""

    return json.dumps(report, indent=2) + "\n"


def write_report(report: dict, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write(serialize(report))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument(
        "--check",
        action="store_true",
        help="do not write; exit 1 if the report at --output differs from a fresh run",
    )
    args = parser.parse_args(argv)

    report = run_study()
    if args.check:
        current = args.output.read_text(encoding="utf-8") if args.output.exists() else ""
        if current.replace("\r\n", "\n") != serialize(report):
            print(f"{args.output} is stale; re-run xprisk_comparative.py")
            return 1
        print(f"{args.output} matches a fresh run")
        return 0

    print(render_report(report))
    write_report(report, args.output)
    print()
    print(f"Wrote {len(report['rows'])} rows to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
