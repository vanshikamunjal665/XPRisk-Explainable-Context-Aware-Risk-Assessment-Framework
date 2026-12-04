"""Pure helpers that turn XPRisk API responses into rows, labels and counts.

No Streamlit, no HTTP and no scoring. Every number these functions return is
either copied from an API response or a count of items in one; nothing is
recomputed. That keeps them unit-testable without a browser or a server, and
keeps the dashboard from ever disagreeing with the API.
"""

from __future__ import annotations

import math
import re
from datetime import datetime
from typing import Any, Iterable

SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
DECISIONS = ["SAFE", "WARNING", "BLOCK"]
COVERAGE_LEVELS = ["FULL", "PARTIAL", "NONE"]
TOOLS = ["GITLEAKS", "TRIVY", "CHECKOV", "SONARQUBE"]
CATEGORIES = ["SECRET", "CONTAINER", "IAC", "SOURCE_CODE"]
ENVIRONMENTS = ["development", "staging", "production"]
EXPOSURES = ["internal", "internet-facing"]
CHANGE_STATUSES = ["new", "existing"]

DECISION_COLORS = {"SAFE": "#16A34A", "WARNING": "#D97706", "BLOCK": "#DC2626"}
SEVERITY_COLORS = {
    "CRITICAL": "#991B1B",
    "HIGH": "#DC2626",
    "MEDIUM": "#D97706",
    "LOW": "#2563EB",
    "INFO": "#64748B",
}
COVERAGE_COLORS = {"FULL": "#16A34A", "PARTIAL": "#D97706", "NONE": "#DC2626"}
LIFECYCLE_STATES = ["NEW", "PERSISTENT", "RECURRING", "RESOLVED", "UNKNOWN"]
LIFECYCLE_COLORS = {"NEW": "#DC2626", "PERSISTENT": "#D97706", "RECURRING": "#7C3AED", "RESOLVED": "#16A34A",
                    "UNKNOWN": "#64748B"}
#: What each ``assessment_state`` from the analytics API means, in words.
ASSESSMENT_STATE_TEXT = {
    "FINDINGS": "complete coverage, findings reported",
    "NO_FINDINGS": "complete coverage, no findings",
    "INCOMPLETE": "some selected scanners did not complete",
    "SCANNERS_UNAVAILABLE": "no selected scanner completed",
    "NO_SCANNER_DATA": "no scanner was selected",
    "NOT_RECORDED": "stored before complete records",
}

_SECRET_PATTERNS = [
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"(?i)(aws_secret_access_key|secret|password|passwd|token|api[_-]?key)\s*[:=]\s*\S+"),
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]+"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
]


def redact_text(text: Any) -> Any:
    """Mask anything that looks like a credential before it reaches the UI."""

    if not isinstance(text, str):
        return text
    for pattern in _SECRET_PATTERNS:
        text = pattern.sub("[REDACTED]", text)
    return text


# -- formatting ---------------------------------------------------------------------------


def fmt_score(value: Any) -> str:
    return "—" if value is None else f"{float(value):.1f}"


def fmt_time(value: Any) -> str:
    if not value:
        return "—"
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return str(value)
    return dt.strftime("%Y-%m-%d %H:%M UTC") if dt.utcoffset() is not None else dt.strftime("%Y-%m-%d %H:%M")


def parse_time(value: Any) -> datetime | None:
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None


def deployment_label(item: dict) -> str:
    branch = item.get("branch") or "no branch"
    return (
        f"#{item.get('id')} · {item.get('environment', '?')} · {branch} · "
        f"{item.get('decision') or '—'} {fmt_score(item.get('risk_score'))} · {fmt_time(item.get('timestamp'))}"
    )


# -- pagination ----------------------------------------------------------------------------


def page_count(total: int, limit: int) -> int:
    return max(1, math.ceil(max(total, 0) / max(limit, 1)))


def offset_for(page: int, limit: int) -> int:
    return max(page - 1, 0) * limit


def showing(total: int, limit: int, offset: int, shown: int) -> str:
    if total == 0 or shown == 0:
        return f"0 of {total}"
    return f"{offset + 1}–{offset + shown} of {total}"


# -- findings ------------------------------------------------------------------------------


def finding_target(finding: dict) -> str:
    file, line, resource = finding.get("file"), finding.get("line"), finding.get("resource")
    if file:
        location = f"{file}:{line}" if line is not None else file
        if resource and resource != file:
            return redact_text(f"{resource} ({location})")
        return redact_text(location)
    return redact_text(resource) or "—"


def remediation(finding: dict) -> tuple[str, str | None]:
    """Remediation information the scanner itself supplied, and a reference URL.

    Only metadata the scanner reported is used; when there is none the answer
    is "—", never advice the dashboard made up.
    """

    meta = finding.get("metadata") or {}
    trivy = meta.get("trivy") or {}
    if trivy:
        package = trivy.get("package") or "package"
        installed = trivy.get("installed_version") or "?"
        fixed = trivy.get("fixed_version")
        text = (f"Upgrade {package} {installed} → {fixed}" if fixed
                else f"No fixed version published ({package} {installed})")
        return text, trivy.get("primary_url")
    checkov = meta.get("checkov") or {}
    if checkov:
        name = checkov.get("name")
        return (f"Fix: {name}" if name else "—"), checkov.get("guideline")
    sonar = meta.get("sonarqube") or {}
    if sonar:
        effort = sonar.get("effort") or sonar.get("debt")
        return (f"Estimated effort: {effort}" if effort else "—"), None
    return "—", None


def finding_rows(items: Iterable[dict]) -> list[dict[str, Any]]:
    rows = []
    for f in items:
        fix, url = remediation(f)
        rows.append({
            "severity": f.get("severity"),
            "tool": f.get("tool"),
            "category": f.get("category"),
            "rule": f.get("finding_id"),
            "finding_uid": f.get("finding_uid") or "—",
            "target": finding_target(f),
            "description": redact_text(f.get("description")) or "—",
            "remediation": fix,
            "reference": url,
            "origin": (f.get("metadata") or {}).get("data_origin", "—"),
        })
    return rows


def ordered_counts(counts: dict[str, int] | None, order: list[str]) -> list[tuple[str, int]]:
    counts = counts or {}
    known = [(k, int(counts.get(k, 0))) for k in order]
    extra = [(k, int(v)) for k, v in counts.items() if k not in order]
    return known + extra


# -- deployments and overview -----------------------------------------------------------------


def history_rows(items: Iterable[dict]) -> list[dict[str, Any]]:
    return [
        {
            "id": d.get("id"),
            "time": fmt_time(d.get("timestamp")),
            "environment": d.get("environment"),
            "branch": d.get("branch") or "—",
            "commit": d.get("commit_id") or "—",
            "risk_score": d.get("risk_score"),
            "score_decision": d.get("score_decision") or "—",
            "decision": d.get("decision") or "—",
            "coverage": d.get("coverage_level") or "—",
            "findings": d.get("finding_count"),
            "source": d.get("source") or "—",
        }
        for d in items
    ]


def coverage_stats(items: Iterable[dict]) -> dict[str, Any]:
    """Coverage levels and incomplete scanners across a set of listed deployments."""

    levels = {level: 0 for level in COVERAGE_LEVELS}
    unknown = 0
    incomplete: dict[str, int] = {}
    n = 0
    for d in items:
        n += 1
        level = d.get("coverage_level")
        if level in levels:
            levels[level] += 1
        else:
            unknown += 1
        for scanner in d.get("incomplete_scanners") or []:
            incomplete[scanner] = incomplete.get(scanner, 0) + 1
    return {
        "sampled": n,
        "levels": levels,
        "unrecorded": unknown,
        "incomplete_scanners": dict(sorted(incomplete.items(), key=lambda kv: (-kv[1], kv[0]))),
    }


def trend_rows(points: Iterable[dict], *, decision: str | None = None) -> list[dict[str, Any]]:
    rows = []
    for p in points:
        if p.get("risk_score") is None:
            continue
        if decision and p.get("decision") != decision:
            continue
        rows.append({
            "timestamp": parse_time(p.get("timestamp")),
            "risk_score": p.get("risk_score"),
            "decision": p.get("decision") or "—",
            "deployment": f"#{p.get('deployment_id')}",
            "branch": p.get("branch") or "—",
            "environment": p.get("environment"),
        })
    return rows


# -- risk analysis -------------------------------------------------------------------------------


def contribution_rows(items: Iterable[dict]) -> list[dict[str, Any]]:
    return [
        {
            "rank": c.get("rank"),
            "finding": redact_text(c.get("label")),
            "tool": c.get("tool"),
            "category": c.get("category"),
            "severity": c.get("severity"),
            "severity_weight": c.get("severity_weight"),
            "category_multiplier": c.get("category_multiplier"),
            "raw_risk": c.get("raw_risk"),
            "share": c.get("share_of_total"),
            "location": redact_text(c.get("location")) or "—",
            "finding_id": c.get("finding_id"),
        }
        for c in items
    ]


def context_rows(context: dict, uplift: dict) -> list[dict[str, Any]]:
    labels = (("environment", "environment_multiplier"), ("exposure", "exposure_multiplier"),
              ("change_status", "change_multiplier"))
    return [
        {"factor": key.replace("_", " "), "value": context.get(key, "—"), "multiplier": uplift.get(mult)}
        for key, mult in labels
    ]


def is_saturated(risk: dict) -> bool:
    """True when the stored raw risk is at or past the top score anchor.

    Context cannot move a base score already pinned at 100. This compares two
    stored values; it computes nothing.
    """

    anchors = (risk.get("settings_snapshot") or {}).get("score_anchors") or []
    total_raw = risk.get("total_raw")
    if not anchors or total_raw is None:
        return False
    return float(total_raw) >= float(anchors[-1][0])


# -- explainability ---------------------------------------------------------------------------------


def derivation_rows(derivation: Iterable[dict]) -> list[dict[str, Any]]:
    return [
        {"#": i, "step": d.get("step", "").replace("_", " "), "expression": d.get("expression"), "value": d.get("value")}
        for i, d in enumerate(derivation, start=1)
    ]


def decision_reasons(explanation_payload: dict) -> list[str]:
    """The reasons behind a stored decision, worded from stored fields only."""

    exp = explanation_payload.get("explanation") or {}
    decision = explanation_payload.get("decision") or exp.get("decision")
    score_decision = explanation_payload.get("score_decision") or exp.get("score_decision")
    settings = exp.get("settings_snapshot") or {}
    reasons: list[str] = []

    safe, warning = settings.get("threshold_safe"), settings.get("threshold_warning")
    if exp.get("risk_score") is not None and safe is not None and warning is not None:
        reasons.append(
            f"The risk score {exp['risk_score']:.1f} falls in the {score_decision} band "
            f"(SAFE below {safe:g}, WARNING below {warning:g}, BLOCK otherwise)."
        )
    coverage = exp.get("coverage") or {}
    if coverage:
        if decision != score_decision:
            reasons.append(
                f"Scanner coverage is {coverage.get('level')}: {coverage.get('reason')}. The decision is raised "
                f"from {score_decision} to {decision}, the policy minimum for {coverage.get('level')} coverage."
            )
        else:
            reasons.append(f"Scanner coverage is {coverage.get('level')}: {coverage.get('reason')}.")
    contributors = exp.get("finding_contributors") or []
    if contributors:
        top = contributors[0]
        reasons.append(
            f"The largest contributor is {redact_text(top.get('label'))} ({top.get('severity')} "
            f"{top.get('category')}, {top.get('raw_risk')} raw units, {100 * (top.get('share_of_total') or 0):.0f}% of the total)."
        )
    if exp.get("dominant_category"):
        reasons.append(f"The dominant category is {exp['dominant_category']}.")
    applied = [c for c in exp.get("context_contributors") or [] if c.get("applied") and (c.get("multiplier") or 1) != 1]
    if applied and (exp.get("base_score") or 0) > 0:
        parts = ", ".join(f"{str(c.get('factor')).replace('_', ' ')} {c.get('value')} ×{c.get('multiplier')}" for c in applied)
        capped = " (capped)" if exp.get("context_capped") else ""
        reasons.append(f"Context amplified the score: {parts}; applied uplift ×{exp.get('capped_multiplier')}{capped}.")
    if exp.get("finding_count") == 0:
        reasons.append("No findings were reported by the scanners that completed.")
    return reasons


def fix_rows(findings_to_fix: Iterable[dict]) -> list[dict[str, Any]]:
    return [
        {
            "finding": redact_text(f.get("label")),
            "severity": f.get("severity"),
            "tool": f.get("tool"),
            "location": redact_text(f.get("location")) or "—",
            "score_before": f.get("score_before"),
            "score_after": f.get("score_after"),
            "reaches_target": f.get("reaches_target"),
        }
        for f in findings_to_fix
    ]


# -- historical analytics (Phase 17) --------------------------------------------------------------


def lifecycle_counts(counts: dict[str, int] | None) -> list[tuple[str, int]]:
    return ordered_counts(counts, LIFECYCLE_STATES)


def lifecycle_rows(items: Iterable[dict]) -> list[dict[str, Any]]:
    """``GET /analytics/findings/lifecycle`` items as table rows."""

    return [{
        "state": i.get("state"),
        "tool": i.get("tool"),
        "severity": i.get("severity") or "—",
        "rule": redact_text(i.get("rule")) or "—",
        "target": redact_text(i.get("package") or i.get("resource")) or "—",
        "origin": i.get("data_origin"),
        "first_seen": parse_time(i.get("first_seen_at")),
        "first_seen_in": f"#{i.get('first_seen_deployment_id')}",
        "last_seen": parse_time(i.get("last_seen_at")),
        "last_seen_in": f"#{i.get('last_seen_deployment_id')}",
        "resolved": parse_time(i.get("resolved_at")),
        "times_resolved": i.get("times_resolved"),
        "recurrences": i.get("recurrence_count"),
        "project": i.get("project"),
        "branch": i.get("branch"),
        "finding_uid": i.get("finding_uid"),
    } for i in items]


def event_rows(items: Iterable[dict]) -> list[dict[str, Any]]:
    """``GET /analytics/findings/{new,resolved,recurring}`` and comparison items as rows."""

    return [{
        "deployment": f"#{i['deployment_id']}" if i.get("deployment_id") else "—",
        "when": parse_time(i.get("timestamp")),
        "state": i.get("state"),
        "tool": i.get("tool"),
        "severity": i.get("severity") or "—",
        "rule": redact_text(i.get("rule")) or "—",
        "target": redact_text(i.get("package") or i.get("resource")) or "—",
        "baseline": f"#{i['baseline_deployment_id']}" if i.get("baseline_deployment_id") else "—",
        "finding_uid": i.get("finding_uid"),
    } for i in items]


def change_label(change: dict | None) -> str:
    """A score change in words; never "improved" unless the API said so."""

    change = change or {}
    direction = change.get("direction")
    if direction is None:
        return f"not comparable: {change.get('reason') or 'no compatible baseline'}"
    delta = change.get("risk_score_delta")
    shown = f" ({delta:+.1f})" if isinstance(delta, (int, float)) else ""
    return f"{direction}{shown} vs #{change.get('baseline_deployment_id')}"


def analytics_trend_rows(points: Iterable[dict]) -> list[dict[str, Any]]:
    """``GET /analytics/risk-trends`` points (newest first) as oldest-first rows."""

    rows = []
    for p in reversed(list(points)):
        rows.append({
            "timestamp": parse_time(p.get("timestamp")),
            "deployment": f"#{p.get('deployment_id')}",
            "risk_score": p.get("risk_score"),
            "base_score": p.get("base_score"),
            "uplift": p.get("uplift"),
            "decision": p.get("decision") or "—",
            "coverage": p.get("coverage_level") or "—",
            "assessment": ASSESSMENT_STATE_TEXT.get(p.get("assessment_state"), p.get("assessment_state")),
            "origin": p.get("data_origin"),
            "change": change_label(p.get("change")),
            "branch": p.get("branch") or "—",
            "environment": p.get("environment"),
        })
    return rows


def scanner_summary_rows(scanners: Iterable[dict]) -> list[dict[str, Any]]:
    """One row per scanner; missing data stays visibly missing, never 0."""

    rows = []
    for s in scanners:
        if s.get("data") != "AVAILABLE":
            rows.append({"scanner": s.get("tool"), "selected_in": 0, "statuses": "no data",
                         "new": None, "resolved": None, "persistent": None, "open": None})
            continue
        events = s.get("lifecycle_events") or {}
        statuses = s.get("status_counts") or {}
        rows.append({
            "scanner": s.get("tool"),
            "selected_in": s.get("assessments_selected"),
            "statuses": ", ".join(f"{k} {v}" for k, v in sorted(statuses.items())),
            "new": events.get("NEW"),
            "resolved": events.get("RESOLVED"),
            "persistent": events.get("PERSISTENT"),
            "open": sum((s.get("open_by_severity") or {}).values()),
        })
    return rows
