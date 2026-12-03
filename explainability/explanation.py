"""Structured explanation payloads (Phase 11).

Builds the "why did XPRisk decide that?" payload entirely from numbers the risk
engine actually used.

The derivability guarantee
---------------------------
:class:`Explanation` carries a ``derivation`` list: an ordered sequence of
``(label, expression, value)`` triples that reconstruct the score by hand. For a
24-finding assessment it reads roughly::

    severity x category weights   sum(finding.raw_risk)        = 105.6
    normalisation                 interpolate(105.6, anchors)  = 81.4
    context uplift                1.4 x 1.25 x 1.15 = 2.0125   capped to 1.6
    final score                   81.4 x 1.6 = 130.24         clamped to 100.0

Every value in that list is the same number the engine computed, not a
re-derivation. ``tests/test_explainability.py`` re-computes the score from the
payload and asserts equality, which is what stops an explanation from ever
drifting away from the decision it is explaining.

No canned narrative
-------------------
Sentences are composed from the assessment's own fields. There is no
lookup table of "interesting" messages and no per-scenario special-casing, so
an explanation for a finding set nobody anticipated is as valid as one for the
integration scenarios.

Scanner coverage (Sprint 1, A1)
-------------------------------
``build_explanation`` optionally takes a
:class:`~risk_engine.coverage.CoverageAssessment`. When it is supplied, the
explanation's ``decision`` is the *final* decision (the more restrictive of the
score band and the coverage floor), ``score_decision`` keeps the band the score
alone produced, and two derivation steps are appended after ``decision``:
``coverage`` and ``final_decision``. The score arithmetic is untouched, so the
re-derivation guarantee above still holds. When coverage is not supplied the
payload is exactly what it was before, with ``score_decision`` equal to
``decision``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from risk_engine.coverage import CoverageAssessment
from risk_engine.engine import RiskAssessment
from risk_engine.thresholds import Decision
from explainability.contributors import (
    ContextContributor,
    FindingContributor,
    category_raw_risk,
    dominant_category,
    select_context_contributors,
    select_finding_contributors,
    severity_counts,
)

__all__ = [
    "DerivationStep",
    "Explanation",
    "build_explanation",
    "DEFAULT_TOP_CONTRIBUTORS",
]

#: How many findings an explanation names by default. Enough to show what drove
#: a decision without burying it; the dashboard reads the full breakdown.
DEFAULT_TOP_CONTRIBUTORS = 5


@dataclass(frozen=True)
class DerivationStep:
    """One arithmetic step, in the order the engine applied it."""

    step: str
    expression: str
    value: float

    def to_dict(self) -> dict:
        return {"step": self.step, "expression": self.expression, "value": self.value}


@dataclass(frozen=True)
class Explanation:
    """The full, structured answer to "why this decision"."""

    decision: Decision
    risk_score: float
    base_score: float
    total_raw: float
    finding_count: int
    context: dict[str, Any]
    headline: str
    summary: str
    derivation: tuple[DerivationStep, ...]
    finding_contributors: tuple[FindingContributor, ...]
    context_contributors: tuple[ContextContributor, ...]
    severity_breakdown: dict[str, int]
    category_breakdown: dict[str, int]
    category_raw_risk: dict[str, float]
    dominant_category: str | None
    distance_to_edges: dict[str, float]
    context_capped: bool
    uncapped_multiplier: float
    capped_multiplier: float
    settings_snapshot: dict = field(default_factory=dict)
    #: The band the score alone maps to. Equals ``decision`` unless scanner
    #: coverage raised it.
    score_decision: Decision | None = None
    #: ``CoverageAssessment.to_dict()`` when coverage was evaluated, else None.
    coverage: dict | None = None

    # -- convenience --------------------------------------------------------

    @property
    def allows_deployment(self) -> bool:
        return self.decision.allows_deployment

    @property
    def top_share(self) -> float:
        """Combined share of raw risk held by the named contributors."""

        return sum(c.share_of_total for c in self.finding_contributors)

    def to_dict(self) -> dict:
        return {
            "decision": self.decision.value,
            "risk_score": self.risk_score,
            "base_score": self.base_score,
            "total_raw": self.total_raw,
            "finding_count": self.finding_count,
            "context": self.context,
            "headline": self.headline,
            "summary": self.summary,
            "derivation": [d.to_dict() for d in self.derivation],
            "finding_contributors": [c.to_dict() for c in self.finding_contributors],
            "context_contributors": [c.to_dict() for c in self.context_contributors],
            "severity_breakdown": dict(self.severity_breakdown),
            "category_breakdown": dict(self.category_breakdown),
            "category_raw_risk": dict(self.category_raw_risk),
            "dominant_category": self.dominant_category,
            "distance_to_edges": dict(self.distance_to_edges),
            "context_capped": self.context_capped,
            "uncapped_multiplier": self.uncapped_multiplier,
            "capped_multiplier": self.capped_multiplier,
            "settings_snapshot": dict(self.settings_snapshot),
            "score_decision": (self.score_decision or self.decision).value,
            "coverage": dict(self.coverage) if self.coverage is not None else None,
        }


def _headline(
    assessment: RiskAssessment,
    decision: Decision | None = None,
    coverage: CoverageAssessment | None = None,
) -> str:
    final = decision or assessment.decision
    text = f"Risk score {assessment.risk_score:.1f}/100 -> {final.value}"
    if final is not assessment.decision:
        text += (
            f" (score band {assessment.decision.value}, raised by incomplete "
            f"scanner coverage)"
        )
    elif coverage is not None and not coverage.is_complete:
        text += " (scanner coverage incomplete)"
    return text


def _coverage_sentence(
    assessment: RiskAssessment, coverage: CoverageAssessment, final: Decision
) -> str:
    """Describe coverage and, when it moved the decision, say so explicitly."""

    if coverage.is_complete:
        return f" Scanner coverage is complete: {coverage.reason()}."
    text = f" Scanner coverage is {coverage.level.value}: {coverage.reason()}."
    if final is not assessment.decision:
        text += (
            f" The score alone maps to {assessment.decision.value}, but incomplete "
            f"coverage sets a minimum decision of {coverage.floor.value}, so the "
            f"deployment is assessed as {final.value}. Findings from scanners that "
            "did not complete are unknown, not absent."
        )
    else:
        text += (
            f" The score already maps to {assessment.decision.value}, which is at least "
            f"as restrictive as the coverage minimum of {coverage.floor.value}."
        )
    return text


def _summary(
    assessment: RiskAssessment,
    top: tuple[FindingContributor, ...],
    dominant: str | None,
    coverage: CoverageAssessment | None = None,
    final: Decision | None = None,
) -> str:
    """Compose the summary sentence from the assessment's own numbers."""

    text = _score_summary(assessment, top, dominant, coverage)
    if coverage is not None:
        text += _coverage_sentence(assessment, coverage, final or assessment.decision)
    return text


def _score_summary(
    assessment: RiskAssessment,
    top: tuple[FindingContributor, ...],
    dominant: str | None,
    coverage: CoverageAssessment | None = None,
) -> str:
    count = assessment.finding_count
    if count == 0:
        if coverage is not None and not coverage.is_complete:
            return (
                "No findings were reported by the scanners that completed, so the "
                "base score is 0 and no context uplift applies."
            )
        return (
            "No findings were reported, so the base score is 0 and no context "
            "uplift applies. This deployment is assessed as SAFE."
        )

    sevs = severity_counts(assessment)
    parts = [f"{count} finding{'s' if count != 1 else ''}"]
    for name in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        if sevs.get(name):
            parts.append(f"{sevs[name]} {name}")
    breakdown = ", ".join(parts[1:]) if len(parts) > 1 else ""

    category_phrase = ""
    if dominant:
        category_phrase = f" Most raw risk ({dominant}) came from "

    lead = f"{count} finding{'s' if count != 1 else ''} were reported"
    if breakdown:
        lead += f": {breakdown}."
    text = f"{lead} They accumulate to {assessment.total_raw:.1f} raw risk units"
    if dominant:
        text += f", which normalises to a base score of {assessment.base_score:.1f}."
    else:
        text += f", giving a base score of {assessment.base_score:.1f}."

    if top:
        top_label = top[0].label
        text += (
            f" The largest single contributor is {top_label} "
            f"({top[0].raw_risk:.1f} raw units, {top[0].share_of_total * 100:.0f}% of the total)."
        )

    uplift = assessment.uplift
    if uplift.was_capped:
        cap = assessment.settings_snapshot.get("context_uplift_cap", uplift.capped)
        text += (
            f" Context uplift would have been {uplift.uncapped:.4f} but is capped at "
            f"{cap:g}, so the uplift applied was {uplift.capped:.4f}."
        )
    elif uplift.capped != 1.0:
        text += f" Context uplift multiplies the base score by {uplift.capped:.2f}."

    return text


def _derivation(
    assessment: RiskAssessment,
    coverage: CoverageAssessment | None = None,
    final: Decision | None = None,
) -> tuple[DerivationStep, ...]:
    """The ordered arithmetic that produced the score."""

    steps: list[DerivationStep] = []

    steps.append(
        DerivationStep(
            step="per_finding_risk",
            expression="sum over findings of (severity_weight x category_multiplier)",
            value=assessment.total_raw,
        )
    )
    steps.append(
        DerivationStep(
            step="normalise",
            expression=f"interpolate({assessment.total_raw:.4f}, anchors) -> base score",
            value=assessment.base_score,
        )
    )

    uplift = assessment.uplift
    steps.append(
        DerivationStep(
            step="context_uplift",
            expression=(
                f"{uplift.environment_multiplier} x {uplift.exposure_multiplier} x "
                f"{uplift.change_multiplier} = {uplift.uncapped:.4f}"
                + (f", capped to {uplift.capped:.4f}" if uplift.was_capped else "")
            ),
            value=uplift.capped,
        )
    )

    product = assessment.base_score * uplift.capped
    clamped = assessment.risk_score_unrounded
    if product > 100.0:
        steps.append(
            DerivationStep(
                step="final_score",
                expression=(
                    f"clamp({assessment.base_score:.4f} x {uplift.capped:.4f} = "
                    f"{product:.4f}, 0, 100)"
                ),
                value=clamped,
            )
        )
    else:
        steps.append(
            DerivationStep(
                step="final_score",
                expression=f"{assessment.base_score:.4f} x {uplift.capped:.4f}",
                value=clamped,
            )
        )

    steps.append(
        DerivationStep(
            step="decision",
            expression=(
                f"score {assessment.risk_score:.4f} against thresholds "
                f"safe={assessment.thresholds.safe:g} warning={assessment.thresholds.warning:g}"
            ),
            value=float(
                {"SAFE": 0, "WARNING": 1, "BLOCK": 2}[assessment.decision.value]
            ),
        )
    )

    if coverage is not None:
        final = final or coverage.apply(assessment.decision)
        steps.append(
            DerivationStep(
                step="coverage",
                expression=(
                    f"{coverage.level.value}: {coverage.reason()} -> minimum decision "
                    f"{coverage.floor.value}"
                ),
                value=float(coverage.floor.severity_rank),
            )
        )
        steps.append(
            DerivationStep(
                step="final_decision",
                expression=(
                    f"max(score band {assessment.decision.value}, coverage minimum "
                    f"{coverage.floor.value}) -> {final.value}"
                ),
                value=float(final.severity_rank),
            )
        )

    return tuple(steps)


def build_explanation(
    assessment: RiskAssessment,
    *,
    top_n: int = DEFAULT_TOP_CONTRIBUTORS,
    coverage: CoverageAssessment | None = None,
) -> Explanation:
    """Build the structured explanation for a completed assessment.

    ``coverage``, when given, makes the explanation describe the final decision
    rather than the score band alone. See the module docstring.
    """

    finding_contributors = select_finding_contributors(assessment, limit=top_n)
    context_contributors = select_context_contributors(assessment)
    dominant = dominant_category(assessment)
    final = coverage.apply(assessment.decision) if coverage is not None else assessment.decision

    return Explanation(
        decision=final,
        risk_score=assessment.risk_score,
        base_score=assessment.base_score,
        total_raw=assessment.total_raw,
        finding_count=assessment.finding_count,
        context=assessment.context.to_dict(),
        headline=_headline(assessment, final, coverage),
        summary=_summary(assessment, finding_contributors, dominant, coverage, final),
        derivation=_derivation(assessment, coverage, final),
        finding_contributors=finding_contributors,
        context_contributors=context_contributors,
        severity_breakdown=severity_counts(assessment),
        category_breakdown=dict(assessment.category_breakdown),
        category_raw_risk=category_raw_risk(assessment),
        dominant_category=dominant,
        distance_to_edges=assessment.distance_to_edges(),
        context_capped=assessment.uplift.was_capped,
        uncapped_multiplier=assessment.uplift.uncapped,
        capped_multiplier=assessment.uplift.capped,
        settings_snapshot=dict(assessment.settings_snapshot),
        score_decision=assessment.decision,
        coverage=coverage.to_dict() if coverage is not None else None,
    )