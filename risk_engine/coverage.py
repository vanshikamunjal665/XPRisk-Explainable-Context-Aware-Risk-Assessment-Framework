"""Scanner coverage evaluation (Sprint 1, task A1).

Answers a question the risk score cannot: *did the scanners actually look?*

The risk score is a function of the findings that were reported. A scanner that
never ran reports no findings, so on its own the score cannot tell "nothing is
wrong" apart from "nothing was checked". Before this module existed, a
deployment whose every scanner was missing or crashed scored 0.0 and was
recommended SAFE. That is fail-open behaviour in a component whose job is to
gate deployments.

Coverage is therefore evaluated separately from the score and combined with it
only at the decision step:

    final decision = the more restrictive of
                     (score band, coverage floor)

The score itself is never changed. Every number in the existing derivation
still holds, and the coverage step is reported as its own, additional step, so
an explanation can say exactly why the decision differs from the score band.

Status classification
---------------------
=================  ==========  ==============================================
Status             Completed?  Why
=================  ==========  ==============================================
``SUCCESS``        yes         The tool ran and reported findings.
``NO_FINDINGS``    yes         The tool ran and reported nothing. A clean
                               result is evidence, not a failure.
``UNAVAILABLE``    no          The executable or service was not reachable.
``FAILED``         no          The tool ran and exited with a real error.
``MALFORMED``      no          The tool ran but its output was unusable.
``TIMEOUT``        no          The tool did not finish in time.
anything else      no          Unknown statuses fail closed.
=================  ==========  ==============================================

Coverage levels
---------------
``FULL``     every selected scanner completed. No floor applies.
``PARTIAL``  at least one completed and at least one did not.
``NONE``     no scanner completed, including the case where none was selected.

The policy maps ``PARTIAL`` and ``NONE`` onto a minimum decision. ``NONE`` can
never map to SAFE: a deployment that nothing examined has not been shown to be
safe, and :class:`CoveragePolicy` rejects that configuration at construction.

This module reads nothing from the environment. :mod:`backend.app.config`
builds a :class:`CoveragePolicy` from ``XPRISK_COVERAGE_*`` and injects it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Mapping

from risk_engine.thresholds import Decision

__all__ = [
    "COMPLETED_STATUSES",
    "INCOMPLETE_STATUSES",
    "CoverageLevel",
    "CoveragePolicy",
    "DEFAULT_COVERAGE_POLICY",
    "ScannerCoverage",
    "CoverageAssessment",
    "evaluate_coverage",
]

#: Statuses meaning the tool ran to completion, with or without findings.
COMPLETED_STATUSES: frozenset[str] = frozenset({"SUCCESS", "NO_FINDINGS"})

#: Statuses meaning the tool did not produce a usable result.
INCOMPLETE_STATUSES: frozenset[str] = frozenset({"UNAVAILABLE", "FAILED", "MALFORMED", "TIMEOUT"})


class CoverageLevel(str, Enum):
    FULL = "FULL"
    PARTIAL = "PARTIAL"
    NONE = "NONE"


def _status_text(status: Any) -> str:
    value = status.value if isinstance(status, Enum) else status
    return str(value or "").strip().upper()


def _coerce_decision(value: Decision | str) -> Decision:
    if isinstance(value, Decision):
        return value
    try:
        return Decision(str(value).strip().upper())
    except ValueError:
        raise ValueError(
            f"unknown decision {value!r}; expected one of {[d.value for d in Decision]}"
        ) from None


@dataclass(frozen=True)
class CoveragePolicy:
    """Minimum decision for each incomplete coverage level.

    Defaults fail closed for no coverage and ask for human review on partial
    coverage, which keeps the existing rule that one failing tool never fails
    the whole scan while still refusing to call an unexamined deployment SAFE.
    """

    none_decision: Decision = Decision.BLOCK
    partial_decision: Decision = Decision.WARNING

    def __post_init__(self) -> None:
        object.__setattr__(self, "none_decision", _coerce_decision(self.none_decision))
        object.__setattr__(self, "partial_decision", _coerce_decision(self.partial_decision))
        if self.none_decision is Decision.SAFE:
            raise ValueError(
                "coverage none_decision cannot be SAFE: a deployment that no scanner "
                "examined has not been shown to be safe"
            )

    def floor_for(self, level: CoverageLevel) -> Decision:
        if level is CoverageLevel.NONE:
            return self.none_decision
        if level is CoverageLevel.PARTIAL:
            return self.partial_decision
        return Decision.SAFE

    def to_dict(self) -> dict[str, str]:
        return {
            "none_decision": self.none_decision.value,
            "partial_decision": self.partial_decision.value,
        }


DEFAULT_COVERAGE_POLICY = CoveragePolicy()


@dataclass(frozen=True)
class ScannerCoverage:
    """One selected scanner's outcome, as coverage sees it."""

    scanner: str
    status: str
    completed: bool
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "scanner": self.scanner,
            "status": self.status,
            "completed": self.completed,
            "error": self.error,
        }


@dataclass(frozen=True)
class CoverageAssessment:
    """Which scanners completed, and the minimum decision that follows."""

    scanners: tuple[ScannerCoverage, ...]
    level: CoverageLevel
    floor: Decision
    policy: CoveragePolicy = field(default=DEFAULT_COVERAGE_POLICY)

    @property
    def selected(self) -> tuple[str, ...]:
        return tuple(s.scanner for s in self.scanners)

    @property
    def completed(self) -> tuple[str, ...]:
        return tuple(s.scanner for s in self.scanners if s.completed)

    @property
    def incomplete(self) -> tuple[ScannerCoverage, ...]:
        return tuple(s for s in self.scanners if not s.completed)

    @property
    def is_complete(self) -> bool:
        return self.level is CoverageLevel.FULL

    def apply(self, score_decision: Decision) -> Decision:
        """The more restrictive of the score band and the coverage floor."""

        if self.floor.severity_rank > score_decision.severity_rank:
            return self.floor
        return score_decision

    def reason(self) -> str:
        """One sentence describing coverage, for headlines and summaries."""

        if not self.scanners:
            return "no scanner was selected, so nothing was examined"
        if self.level is CoverageLevel.FULL:
            names = ", ".join(self.completed)
            return f"all {len(self.scanners)} selected scanner(s) completed ({names})"
        failed = ", ".join(f"{s.scanner}={s.status}" for s in self.incomplete)
        if self.level is CoverageLevel.NONE:
            return f"no selected scanner completed ({failed})"
        return (
            f"{len(self.completed)} of {len(self.scanners)} selected scanners completed; "
            f"incomplete: {failed}"
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "level": self.level.value,
            "floor": self.floor.value,
            "selected": list(self.selected),
            "completed": list(self.completed),
            "incomplete": [s.to_dict() for s in self.incomplete],
            "scanners": [s.to_dict() for s in self.scanners],
            "reason": self.reason(),
            "policy": self.policy.to_dict(),
        }


def evaluate_coverage(
    statuses: Mapping[str, Any],
    *,
    errors: Mapping[str, str | None] | None = None,
    policy: CoveragePolicy | None = None,
) -> CoverageAssessment:
    """Classify each selected scanner and derive the coverage floor.

    ``statuses`` maps scanner name to its status, as a string or a str-Enum
    such as :class:`scanners.base.ScannerStatus`. Only scanners that were
    selected appear in it, so an empty mapping means nothing was selected.
    """

    policy = policy or DEFAULT_COVERAGE_POLICY
    errors = errors or {}
    scanners = tuple(
        ScannerCoverage(
            scanner=name,
            status=_status_text(status),
            completed=_status_text(status) in COMPLETED_STATUSES,
            error=errors.get(name),
        )
        for name, status in sorted(statuses.items())
    )
    completed = sum(1 for s in scanners if s.completed)
    if scanners and completed == len(scanners):
        level = CoverageLevel.FULL
    elif completed:
        level = CoverageLevel.PARTIAL
    else:
        level = CoverageLevel.NONE
    return CoverageAssessment(
        scanners=scanners,
        level=level,
        floor=policy.floor_for(level),
        policy=policy,
    )
