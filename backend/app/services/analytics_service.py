"""Historical security analytics (Phase 17): read side.

Every method reads the derived lifecycle tables written by
:class:`~backend.app.services.history_service.HistoryService` and the immutable
assessment rows. Counting and grouping happen in SQL (``GROUP BY``); the only
Python-side aggregation is over the per-scanner status maps, which are JSON
and read for a bounded number of recent assessments (``limit``).

Before answering, :meth:`AnalyticsService.catch_up` processes any assessment the
save path could not (``HistoryService.process_pending``), so a failed or
skipped processing step delays analytics but never loses it.

Honesty rules applied here
--------------------------
* Missing data is reported as missing (``null`` / ``NO_DATA``), never as 0.
* A score change is labelled ``improved``/``worsened`` only between an
  assessment and its compatible baseline, when context and risk settings are
  also unchanged. Otherwise the direction is ``null`` with the reason.
* Each assessment states which of these it is: ``FINDINGS``, ``NO_FINDINGS``,
  ``INCOMPLETE``, ``SCANNERS_UNAVAILABLE``, ``NO_SCANNER_DATA`` or
  ``NOT_RECORDED`` (stored before complete records).
"""

from __future__ import annotations

from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import raiseload

from backend.app.database.database import session_scope
from backend.app.models import AssessmentComparison, Deployment, Finding, FindingHistory, FindingLifecycleEvent
from backend.app.services.history_service import (
    COMPARED,
    LIFECYCLE_STATES,
    NEW,
    PERSISTENT,
    RESOLVED,
    AssessmentView,
    HistoryService,
    compatibility,
)
from backend.app.services.storage_service import StorageService, as_utc

__all__ = ["ASSESSMENT_STATES", "AnalyticsService", "assessment_state"]

ASSESSMENT_STATES = ("FINDINGS", "NO_FINDINGS", "INCOMPLETE", "SCANNERS_UNAVAILABLE", "NO_SCANNER_DATA",
                     "NOT_RECORDED")
TOOLS = ("GITLEAKS", "TRIVY", "CHECKOV", "SONARQUBE")
#: What each scanner's findings are grouped by in the scanner breakdown.
BREAKDOWN = {"TRIVY": "package", "CHECKOV": "rule", "GITLEAKS": "rule", "SONARQUBE": "rule"}
OPEN_STATES = tuple(s for s in LIFECYCLE_STATES if s != RESOLVED)
MAX_BREAKDOWN = 10


def assessment_state(dep: Any) -> str:
    """What an assessment's finding count can be taken to mean."""

    if dep.record_version is None:
        return "NOT_RECORDED"
    if not dep.scanner_statuses:
        return "NO_SCANNER_DATA"
    level = (dep.coverage or {}).get("level")
    if level == "NONE":
        return "SCANNERS_UNAVAILABLE"
    if level != "FULL":
        return "INCOMPLETE"
    return "NO_FINDINGS" if not dep.finding_count else "FINDINGS"


def _origin_kind(origins: dict[str, str] | None) -> str:
    values = set((origins or {}).values())
    if not values:
        return "UNKNOWN"
    return values.pop() if len(values) == 1 else "MIXED"


def _deployment_filters(project=None, branch=None, environment=None, source=None, since=None, until=None) -> list:
    conditions = []
    if project is not None:
        conditions.append(Deployment.project == project)
    if branch is not None:
        conditions.append(Deployment.branch == branch)
    if environment is not None:
        conditions.append(Deployment.environment == environment)
    if source is not None:
        conditions.append(Deployment.assessment_source == source)
    if since is not None:
        conditions.append(Deployment.timestamp >= as_utc(since))
    if until is not None:
        conditions.append(Deployment.timestamp <= as_utc(until))
    return conditions


def _history_filters(project=None, branch=None, environment=None, source=None, data_origin=None, tool=None,
                     severity=None, category=None) -> list:
    conditions = []
    for column, value in ((FindingHistory.project, project), (FindingHistory.branch, branch),
                          (FindingHistory.environment, environment), (FindingHistory.assessment_source, source),
                          (FindingHistory.data_origin, data_origin), (FindingHistory.tool, tool),
                          (FindingHistory.severity, severity), (FindingHistory.category, category)):
        if value is not None:
            conditions.append(column == value)
    return conditions


def _counts(rows) -> dict[str, int]:
    return {str(k): int(v) for k, v in rows if k is not None}


def _brief(dep: Any) -> dict[str, Any]:
    return {
        "deployment_id": dep.id,
        "timestamp": as_utc(dep.timestamp),
        "project": dep.project,
        "branch": dep.branch or None,
        "environment": dep.environment,
        "source": dep.assessment_source,
        "risk_score": dep.risk_score,
        "decision": dep.decision,
        "coverage_level": (dep.coverage or {}).get("level"),
        "data_origin": _origin_kind(dep.data_origins),
        "assessment_state": assessment_state(dep),
    }


def _event_out(event: FindingLifecycleEvent, dep: Any) -> dict[str, Any]:
    return {
        "deployment_id": event.deployment_id,
        "timestamp": as_utc(dep.timestamp),
        "project": dep.project,
        "branch": dep.branch or None,
        "environment": dep.environment,
        "tool": event.tool,
        "finding_uid": event.finding_uid,
        "state": event.state,
        "data_origin": event.data_origin,
        "severity": event.severity,
        "category": event.category,
        "rule": event.rule,
        "resource": event.resource,
        "package": event.package,
        "baseline_deployment_id": event.baseline_deployment_id,
        "reason": event.reason or None,
    }


def _history_out(h: FindingHistory) -> dict[str, Any]:
    return {
        "project": h.project,
        "branch": h.branch,
        "environment": h.environment,
        "source": h.assessment_source,
        "tool": h.tool,
        "data_origin": h.data_origin,
        "finding_uid": h.finding_uid,
        "state": h.state,
        "severity": h.severity,
        "category": h.category,
        "rule": h.rule,
        "resource": h.resource,
        "package": h.package,
        "first_seen_deployment_id": h.first_seen_deployment_id,
        "first_seen_at": as_utc(h.first_seen_at),
        "last_seen_deployment_id": h.last_seen_deployment_id,
        "last_seen_at": as_utc(h.last_seen_at),
        "resolved_deployment_id": h.resolved_deployment_id,
        "resolved_at": as_utc(h.resolved_at) if h.resolved_at else None,
        "times_resolved": h.times_resolved,
        "recurrence_count": h.recurrence_count,
    }


def _deployments():
    return select(Deployment).options(raiseload(Deployment.findings), raiseload(Deployment.risk_factors))


class AnalyticsService:
    def __init__(self, storage: StorageService) -> None:
        self._sf = storage.session_factory
        self._history = HistoryService(storage)

    def catch_up(self) -> int:
        return self._history.process_pending()

    # -- overview ------------------------------------------------------------------

    def overview(self, *, project=None, branch=None, environment=None, source=None) -> dict[str, Any]:
        self.catch_up()
        dep_where = _deployment_filters(project, branch, environment, source)
        hist_where = _history_filters(project, branch, environment, source)
        with session_scope(self._sf) as s:
            total = s.scalar(select(func.count(Deployment.id)).where(*dep_where)) or 0
            unrecorded = s.scalar(select(func.count(Deployment.id))
                                  .where(*dep_where, Deployment.project.is_(None))) or 0
            comparison = _counts(s.execute(
                select(AssessmentComparison.status, func.count(AssessmentComparison.id))
                .join(Deployment, Deployment.id == AssessmentComparison.deployment_id)
                .where(*dep_where).group_by(AssessmentComparison.status)))
            current = _counts(s.execute(select(FindingHistory.state, func.count(FindingHistory.id))
                                        .where(*hist_where).group_by(FindingHistory.state)))
            events = _counts(s.execute(
                select(FindingLifecycleEvent.state, func.count(FindingLifecycleEvent.id))
                .join(Deployment, Deployment.id == FindingLifecycleEvent.deployment_id)
                .where(*dep_where).group_by(FindingLifecycleEvent.state)))
            origins = _counts(s.execute(select(FindingHistory.data_origin, func.count(FindingHistory.id))
                                        .where(*hist_where).group_by(FindingHistory.data_origin)))
            projects = [p for p in s.scalars(
                select(Deployment.project).where(*dep_where, Deployment.project.is_not(None))
                .group_by(Deployment.project).order_by(Deployment.project).limit(100))]
            latest = s.execute(
                _deployments().add_columns(AssessmentComparison.status, AssessmentComparison.reasons)
                .outerjoin(AssessmentComparison, AssessmentComparison.deployment_id == Deployment.id)
                .where(*dep_where).order_by(Deployment.timestamp.desc(), Deployment.id.desc()).limit(1)
            ).first()
            latest_out = None
            if latest is not None:
                dep, status, reasons = latest
                latest_out = {**_brief(dep), "comparison_status": status, "comparison_reasons": reasons or []}
        empty = total == 0
        return {
            "filters": {"project": project, "branch": branch, "environment": environment, "source": source},
            "empty": empty,
            "message": ("No stored assessments match these filters." if empty else None),
            "assessments": total,
            "assessments_without_project": unrecorded,
            "comparison_status": {k: comparison.get(k, 0) for k in ("COMPARED", "NO_BASELINE", "NOT_COMPARABLE")},
            "current_states": {k: current.get(k, 0) for k in LIFECYCLE_STATES},
            "event_totals": {k: events.get(k, 0) for k in LIFECYCLE_STATES},
            "data_origins": origins,
            "projects": projects,
            "latest": latest_out,
        }

    # -- lifecycle -----------------------------------------------------------------

    def lifecycle(self, *, state=None, limit=100, offset=0, **filters) -> dict[str, Any]:
        self.catch_up()
        where = _history_filters(**filters)
        with session_scope(self._sf) as s:
            counts = _counts(s.execute(select(FindingHistory.state, func.count(FindingHistory.id))
                                       .where(*where).group_by(FindingHistory.state)))
            if state is not None:
                where.append(FindingHistory.state == state)
            total = s.scalar(select(func.count(FindingHistory.id)).where(*where)) or 0
            rows = s.scalars(select(FindingHistory).where(*where)
                             .order_by(FindingHistory.last_seen_at.desc(), FindingHistory.id.desc())
                             .limit(limit).offset(offset)).all()
            items = [_history_out(h) for h in rows]
        return {"items": items, "total": total, "limit": limit, "offset": offset,
                "counts": {k: counts.get(k, 0) for k in LIFECYCLE_STATES}}

    def events(self, state: str, *, limit=100, offset=0, tool=None, severity=None, category=None,
               data_origin=None, deployment_id=None, project=None, branch=None, environment=None, source=None,
               since=None, until=None) -> dict[str, Any]:
        """Lifecycle events of one state (``NEW``, ``RESOLVED``, ``RECURRING`` ...), newest first."""

        self.catch_up()
        where = [FindingLifecycleEvent.state == state,
                 *_deployment_filters(project, branch, environment, source, since, until)]
        for column, value in ((FindingLifecycleEvent.tool, tool), (FindingLifecycleEvent.severity, severity),
                              (FindingLifecycleEvent.category, category),
                              (FindingLifecycleEvent.data_origin, data_origin),
                              (FindingLifecycleEvent.deployment_id, deployment_id)):
            if value is not None:
                where.append(column == value)
        joined = select(func.count(FindingLifecycleEvent.id)).join(
            Deployment, Deployment.id == FindingLifecycleEvent.deployment_id)
        with session_scope(self._sf) as s:
            total = s.scalar(joined.where(*where)) or 0
            by_tool = _counts(s.execute(
                select(FindingLifecycleEvent.tool, func.count(FindingLifecycleEvent.id))
                .join(Deployment, Deployment.id == FindingLifecycleEvent.deployment_id)
                .where(*where).group_by(FindingLifecycleEvent.tool)))
            rows = s.execute(
                select(FindingLifecycleEvent, Deployment)
                .options(raiseload(Deployment.findings), raiseload(Deployment.risk_factors))
                .join(Deployment, Deployment.id == FindingLifecycleEvent.deployment_id)
                .where(*where)
                .order_by(Deployment.timestamp.desc(), Deployment.id.desc(), FindingLifecycleEvent.id)
                .limit(limit).offset(offset)).all()
            items = [_event_out(e, d) for e, d in rows]
        return {"state": state, "items": items, "total": total, "limit": limit, "offset": offset,
                "by_tool": by_tool}

    # -- risk trends ---------------------------------------------------------------

    def risk_trends(self, *, limit=100, offset=0, project=None, branch=None, environment=None, source=None,
                    since=None, until=None) -> dict[str, Any]:
        self.catch_up()
        where = _deployment_filters(project, branch, environment, source, since, until)
        with session_scope(self._sf) as s:
            total = s.scalar(select(func.count(Deployment.id)).where(*where)) or 0
            rows = s.execute(
                _deployments().add_columns(AssessmentComparison)
                .outerjoin(AssessmentComparison, AssessmentComparison.deployment_id == Deployment.id)
                .where(*where).order_by(Deployment.timestamp.desc(), Deployment.id.desc())
                .limit(limit).offset(offset)).all()
            baseline_ids = {c.baseline_deployment_id for _, c in rows if c is not None and c.baseline_deployment_id}
            baselines = {d.id: d for d in s.scalars(_deployments().where(Deployment.id.in_(baseline_ids)))} \
                if baseline_ids else {}
            points = [self._trend_point(d, c, baselines.get(c.baseline_deployment_id) if c else None)
                      for d, c in rows]
        return {"points": points, "total": total, "limit": limit, "offset": offset,
                "order": "newest first"}

    @staticmethod
    def _trend_point(dep: Any, comparison: Any, baseline: Any) -> dict[str, Any]:
        uplift = (dep.score_snapshot or {}).get("uplift") or {}
        change: dict[str, Any] = {"direction": None, "risk_score_delta": None, "base_score_delta": None,
                                  "baseline_deployment_id": None, "reason": None}
        if comparison is None:
            change["reason"] = "not processed yet"
        elif comparison.status != COMPARED or baseline is None:
            change["reason"] = "; ".join(comparison.reasons or []) or "no compatible baseline"
        else:
            change["baseline_deployment_id"] = baseline.id
            differs = [label for label, a, b in (
                ("exposure", dep.exposure, baseline.exposure),
                ("change status", dep.change_status, baseline.change_status),
                ("risk settings", dep.risk_settings, baseline.risk_settings)) if a != b]
            if differs:
                change["reason"] = (f"{', '.join(differs)} changed since the baseline, so the score change is "
                                    "not attributable to findings alone")
            elif dep.risk_score is None or baseline.risk_score is None:
                change["reason"] = "risk score not recorded"
            else:
                delta = round(dep.risk_score - baseline.risk_score, 4)
                change["risk_score_delta"] = delta
                if dep.base_score is not None and baseline.base_score is not None:
                    change["base_score_delta"] = round(dep.base_score - baseline.base_score, 4)
                change["direction"] = "unchanged" if abs(delta) < 1e-9 else ("improved" if delta < 0 else "worsened")
        return {
            **_brief(dep),
            "base_score": dep.base_score,
            "uplift": uplift.get("capped_multiplier"),
            "score_decision": dep.score_decision,
            "finding_count": dep.finding_count,
            "comparison_status": comparison.status if comparison else None,
            "lifecycle_counts": dict(comparison.counts) if comparison else None,
            "change": change,
        }

    # -- scanners ------------------------------------------------------------------

    def scanners(self, *, limit=200, project=None, branch=None, environment=None, source=None, since=None,
                 until=None) -> dict[str, Any]:
        self.catch_up()
        dep_where = _deployment_filters(project, branch, environment, source, since, until)
        hist_where = _history_filters(project, branch, environment, source)
        with session_scope(self._sf) as s:
            matching = s.scalar(select(func.count(Deployment.id)).where(*dep_where)) or 0
            recent = s.execute(
                select(Deployment.id, Deployment.timestamp, Deployment.scanner_statuses, Deployment.data_origins)
                .where(*dep_where).order_by(Deployment.timestamp.desc(), Deployment.id.desc()).limit(limit)).all()
            events = s.execute(
                select(FindingLifecycleEvent.tool, FindingLifecycleEvent.state, func.count(FindingLifecycleEvent.id))
                .join(Deployment, Deployment.id == FindingLifecycleEvent.deployment_id)
                .where(*dep_where).group_by(FindingLifecycleEvent.tool, FindingLifecycleEvent.state)).all()
            severity = s.execute(
                select(FindingHistory.tool, FindingHistory.severity, func.count(FindingHistory.id))
                .where(*hist_where, FindingHistory.state.in_(OPEN_STATES))
                .group_by(FindingHistory.tool, FindingHistory.severity)).all()
            breakdown: dict[str, list[dict[str, Any]]] = {}
            for tool, key in BREAKDOWN.items():
                column = getattr(FindingHistory, key)
                count = func.count(FindingHistory.id)
                breakdown[tool] = [
                    {key: value, "count": int(n)} for value, n in s.execute(
                        select(column, count)
                        .where(*hist_where, FindingHistory.tool == tool, FindingHistory.state.in_(OPEN_STATES),
                               column.is_not(None))
                        .group_by(column).order_by(count.desc(), column).limit(MAX_BREAKDOWN))
                ]

        per_tool: dict[str, dict[str, Any]] = {}
        for dep_id, ts, statuses, origins in recent:
            for name, status in (statuses or {}).items():
                tool = str(name).upper()
                entry = per_tool.setdefault(tool, {"statuses": {}, "origins": {}, "history": []})
                entry["statuses"][status] = entry["statuses"].get(status, 0) + 1
                origin = (origins or {}).get(name)
                if origin:
                    entry["origins"][origin] = entry["origins"].get(origin, 0) + 1
                entry["history"].append({"deployment_id": dep_id, "timestamp": as_utc(ts), "status": status})
        lifecycle: dict[str, dict[str, int]] = {}
        for tool, state, n in events:
            lifecycle.setdefault(tool, {})[state] = int(n)
        open_by_severity: dict[str, dict[str, int]] = {}
        for tool, sev, n in severity:
            open_by_severity.setdefault(tool, {})[sev or "UNKNOWN"] = int(n)

        out = []
        for tool in TOOLS:
            seen = per_tool.get(tool)
            if seen is None:
                out.append({"tool": tool, "data": "NO_DATA", "assessments_selected": 0,
                            "message": "not selected in any of the assessments considered; no data, not zero findings",
                            "status_counts": None, "data_origins": None, "lifecycle_events": None,
                            "open_by_severity": None, "breakdown_by": BREAKDOWN[tool], "breakdown": None,
                            "coverage_history": []})
                continue
            out.append({
                "tool": tool,
                "data": "AVAILABLE",
                "assessments_selected": sum(seen["statuses"].values()),
                "message": None,
                "status_counts": seen["statuses"],
                "data_origins": seen["origins"],
                "lifecycle_events": {k: lifecycle.get(tool, {}).get(k, 0) for k in LIFECYCLE_STATES},
                "open_by_severity": open_by_severity.get(tool, {}),
                "breakdown_by": BREAKDOWN[tool],
                "breakdown": breakdown[tool],
                "coverage_history": seen["history"],
            })
        return {"scanners": out, "assessments_considered": len(recent), "assessments_matching": matching,
                "truncated": matching > len(recent), "limit": limit}

    # -- comparison ----------------------------------------------------------------

    def comparison(self, deployment_id: int, *, against: int | None = None, limit=100, offset=0) -> dict | None:
        """``None`` if either assessment does not exist."""

        if against is None:
            self._history.process(deployment_id)
        with session_scope(self._sf) as s:
            dep = s.scalar(_deployments().where(Deployment.id == deployment_id))
            if dep is None:
                return None
            view = AssessmentView.of(dep)
            if against is None:
                stored = s.scalar(select(AssessmentComparison)
                                  .where(AssessmentComparison.deployment_id == deployment_id))
                baseline = (s.scalar(_deployments().where(Deployment.id == stored.baseline_deployment_id))
                            if stored and stored.baseline_deployment_id else None)
                status = stored.status if stored else None
                reasons = list(stored.reasons or []) if stored else ["not processed yet"]
                groups = self._stored_groups(s, deployment_id, limit, offset)
                mode = "stored"
            else:
                other = s.scalar(_deployments().where(Deployment.id == against))
                if other is None:
                    return None
                verdict = compatibility(view, AssessmentView.of(other))
                baseline = other
                status = COMPARED if verdict.compatible else "NOT_COMPARABLE"
                reasons = list(verdict.reasons)
                groups = self._adhoc_groups(s, deployment_id, against, limit, offset) if verdict.compatible else None
                mode = "requested"
            return {
                "deployment": _brief(dep),
                "baseline": _brief(baseline) if baseline is not None else None,
                "mode": mode,
                "status": status,
                "compatible": status == COMPARED,
                "reasons": reasons,
                "groups": groups,
                "limit": limit,
                "offset": offset,
                "note": ("RESOLVED means absent from a complete, compatible later assessment; "
                         "it does not prove the vulnerability is fixed."),
            }

    @staticmethod
    def _stored_groups(s, deployment_id: int, limit: int, offset: int) -> dict[str, Any]:
        counts = _counts(s.execute(
            select(FindingLifecycleEvent.state, func.count(FindingLifecycleEvent.id))
            .where(FindingLifecycleEvent.deployment_id == deployment_id).group_by(FindingLifecycleEvent.state)))
        groups = {}
        dep = s.get(Deployment, deployment_id)
        for state in LIFECYCLE_STATES:
            rows = s.scalars(select(FindingLifecycleEvent)
                             .where(FindingLifecycleEvent.deployment_id == deployment_id,
                                    FindingLifecycleEvent.state == state)
                             .order_by(FindingLifecycleEvent.tool, FindingLifecycleEvent.finding_uid)
                             .limit(limit).offset(offset)).all()
            groups[state] = {"total": counts.get(state, 0), "items": [_event_out(e, dep) for e in rows]}
        return groups

    @staticmethod
    def _adhoc_groups(s, current_id: int, baseline_id: int, limit: int, offset: int) -> dict[str, Any]:
        """NEW / PERSISTENT / RESOLVED between two compatible assessments, computed without writing."""

        def keyed(dep_id):
            rows = s.execute(select(Finding.tool, Finding.finding_uid, Finding.severity, Finding.category,
                                    Finding.finding_id, Finding.resource)
                             .where(Finding.deployment_id == dep_id, Finding.finding_uid.is_not(None))).all()
            return {(r[0], r[1]): r for r in rows}

        now, before = keyed(current_id), keyed(baseline_id)
        sets = {NEW: sorted(set(now) - set(before)), PERSISTENT: sorted(set(now) & set(before)),
                RESOLVED: sorted(set(before) - set(now))}
        groups = {}
        for state, keys in sets.items():
            source = before if state == RESOLVED else now
            groups[state] = {"total": len(keys), "items": [
                {"tool": t, "finding_uid": u, "state": state, "severity": source[(t, u)][2],
                 "category": source[(t, u)][3], "rule": source[(t, u)][4], "resource": source[(t, u)][5]}
                for t, u in keys[offset:offset + limit]]}
        return groups
