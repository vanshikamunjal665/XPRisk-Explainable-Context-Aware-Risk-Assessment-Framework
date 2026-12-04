"""Finding lifecycle across assessments (Phase 17).

Two parts, deliberately in one module so there is exactly one set of rules:

* **Compatibility** (:func:`comparability_reasons`, :func:`compatibility`):
  whether an assessment can take part in a historical comparison at all, and
  whether two assessments may be compared with each other. Every analytics
  endpoint and the lifecycle processor use these two functions and nothing else.
* **Lifecycle processing** (:class:`HistoryService`): classifies every finding of
  an assessment as NEW, PERSISTENT, RECURRING or UNKNOWN, and every finding of
  its baseline that is now absent as RESOLVED. It writes append-only
  ``finding_lifecycle_events``, a ``finding_histories`` projection and one
  ``assessment_comparisons`` row per assessment.

What "resolved" means here
--------------------------
A finding is RESOLVED when it was present in the baseline and is absent from a
later assessment that is complete (FULL scanner coverage) and compatible with
that baseline. That is a statement about scanner output, not about the deployed
system: it does not prove the vulnerability is fixed. A finding that is merely
missing from an incomplete, incompatible or unrecorded assessment is never
resolved; the assessment is NOT_COMPARABLE and its findings are UNKNOWN.

Rules (see docs/historical-analytics.md for the rationale)
------------------------------------------------------------
An assessment is **comparable** only if all of these hold:

1. it is a complete record (``record_version`` set; pre-Sprint 3 rows are not);
2. ``project``, ``branch``, ``assessment_source`` and ``finding_id_scheme`` were recorded;
3. at least one scanner was selected and coverage is ``FULL`` (every selected
   scanner completed: ``SUCCESS`` or ``NO_FINDINGS``);
4. a data origin (``REAL``/``FIXTURE``) is recorded for every selected scanner.

Two comparable assessments are **compatible** when they share the history
stream ``(project, branch, environment, assessment_source)``, the same finding-id
scheme (otherwise identities do not match) and the same scope:
the same selected scanners, each with the same data origin. REAL is therefore
never compared with FIXTURE, and adding or dropping a scanner starts a new
comparison basis instead of making the dropped scanner's findings "resolved".

The **baseline** of an assessment is the most recent earlier assessment
(by timestamp, then id) in its stream that is compatible with it.

Idempotency and order
---------------------
``assessment_comparisons.deployment_id`` is unique: processing an assessment
again is a no-op. Assessments are processed in stream order. If an assessment
arrives that is older than one already processed in its stream, that stream's
derived rows are deleted and rebuilt from the immutable assessments, in order.
Each assessment is processed in one transaction; a failure leaves nothing.
"""

from __future__ import annotations

import hashlib
import json
import logging
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Iterator

from sqlalchemy import and_, delete, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, raiseload

from backend.app.database.database import session_scope
from backend.app.models import AssessmentComparison, Deployment, Finding, FindingHistory, FindingLifecycleEvent
from backend.app.services.storage_service import StorageService, as_utc

__all__ = [
    "COMPARED",
    "LIFECYCLE_STATES",
    "NOT_COMPARABLE",
    "NO_BASELINE",
    "AssessmentView",
    "Compatibility",
    "HistoryService",
    "comparability_reasons",
    "compatibility",
    "scope_of",
    "stream_key",
    "stream_of",
]

logger = logging.getLogger(__name__)

NEW, PERSISTENT, RESOLVED, RECURRING, UNKNOWN = "NEW", "PERSISTENT", "RESOLVED", "RECURRING", "UNKNOWN"
LIFECYCLE_STATES = (NEW, PERSISTENT, RESOLVED, RECURRING, UNKNOWN)
COMPARED, NO_BASELINE, NOT_COMPARABLE = "COMPARED", "NO_BASELINE", "NOT_COMPARABLE"
COMPLETED_STATUSES = frozenset({"SUCCESS", "NO_FINDINGS"})
NO_BASELINE_REASON = "no earlier compatible assessment in this history"
UNRECORDED = "UNRECORDED"


# -- compatibility -----------------------------------------------------------------------


@dataclass(frozen=True)
class AssessmentView:
    """The fields of a deployment row that history depends on, as plain values."""

    id: int
    timestamp: datetime
    project: str | None
    branch: str
    environment: str
    source: str | None
    complete_record: bool
    coverage_level: str | None
    statuses: dict[str, str] = field(default_factory=dict)
    origins: dict[str, str] | None = None
    finding_id_scheme: str | None = None
    #: The timestamp exactly as the database returned it, for SQL comparisons
    #: (SQLite compares stored strings, so a normalised copy could misorder).
    raw_timestamp: Any = None

    @classmethod
    def of(cls, dep: Any) -> AssessmentView:
        coverage = dep.coverage or {}
        return cls(
            id=dep.id,
            timestamp=as_utc(dep.timestamp),
            project=dep.project,
            branch=dep.branch or "",
            environment=dep.environment,
            source=dep.assessment_source,
            complete_record=dep.record_version is not None,
            coverage_level=coverage.get("level"),
            statuses={str(k).lower(): str(v) for k, v in (dep.scanner_statuses or {}).items()},
            origins=({str(k).lower(): str(v) for k, v in dep.data_origins.items()}
                     if dep.data_origins is not None else None),
            finding_id_scheme=dep.finding_id_scheme,
            raw_timestamp=dep.timestamp,
        )


def stream_of(view: AssessmentView) -> tuple[str, str, str, str] | None:
    """``(project, branch, environment, source)``, or ``None`` if any part is unrecorded."""

    if not view.project or not view.branch or not view.source:
        return None
    return (view.project, view.branch, view.environment, view.source)


def stream_key(stream: tuple[str, str, str, str]) -> str:
    return hashlib.sha256(json.dumps(list(stream)).encode("utf-8")).hexdigest()


def scope_of(view: AssessmentView) -> dict[str, str] | None:
    """Selected scanner -> data origin, or ``None`` if an origin is missing."""

    if view.origins is None:
        return None
    scope = {}
    for scanner in view.statuses:
        origin = view.origins.get(scanner)
        if origin is None:
            return None
        scope[scanner] = origin
    return scope


def comparability_reasons(view: AssessmentView) -> list[str]:
    """Why ``view`` cannot take part in a comparison; empty when it can."""

    reasons = []
    if not view.complete_record:
        reasons.append("stored before complete records (Sprint 3): its inputs were not kept")
    if not view.project:
        reasons.append("no project recorded")
    if not view.branch:
        reasons.append("no branch recorded")
    if not view.source:
        reasons.append("assessment source (scan/evaluate) not recorded")
    if not view.finding_id_scheme:
        reasons.append("finding-id scheme not recorded, so finding identities cannot be matched")
    if not view.statuses:
        reasons.append("no scanner was selected, so nothing was examined")
    else:
        incomplete = sorted(f"{s} {st}" for s, st in view.statuses.items() if st not in COMPLETED_STATUSES)
        if incomplete or view.coverage_level != "FULL":
            detail = f" ({', '.join(incomplete)})" if incomplete else ""
            reasons.append(f"scanner coverage is {view.coverage_level or 'not recorded'}{detail}; "
                           "an absent finding could be a scanner that did not run")
        if view.origins is None:
            reasons.append("data origin (REAL/FIXTURE) not recorded")
        else:
            missing = sorted(s for s in view.statuses if s not in view.origins)
            if missing:
                reasons.append(f"data origin not recorded for {', '.join(missing)}")
    return reasons


@dataclass(frozen=True)
class Compatibility:
    compatible: bool
    reasons: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {"compatible": self.compatible, "reasons": list(self.reasons)}


def compatibility(current: AssessmentView, other: AssessmentView) -> Compatibility:
    """Whether two assessments may be compared, and every reason they may not."""

    reasons: list[str] = []
    if current.id == other.id:
        reasons.append("an assessment cannot be compared with itself")
    for view in (current, other):
        reasons += [f"assessment {view.id}: {r}" for r in comparability_reasons(view)]
    pairs = (("project", current.project, other.project), ("branch", current.branch, other.branch),
             ("environment", current.environment, other.environment),
             ("assessment source", current.source, other.source),
             ("finding-id scheme", current.finding_id_scheme, other.finding_id_scheme))
    for label, a, b in pairs:
        if a and b and a != b:
            reasons.append(f"different {label}: {a!r} vs {b!r}")
    a_scope, b_scope = scope_of(current), scope_of(other)
    if a_scope is not None and b_scope is not None:
        only_a, only_b = sorted(set(a_scope) - set(b_scope)), sorted(set(b_scope) - set(a_scope))
        if only_a or only_b:
            parts = [f"{', '.join(only_a)} only in assessment {current.id}" if only_a else "",
                     f"{', '.join(only_b)} only in assessment {other.id}" if only_b else ""]
            reasons.append("different scanner scope: " + "; ".join(p for p in parts if p))
        for scanner in sorted(set(a_scope) & set(b_scope)):
            if a_scope[scanner] != b_scope[scanner]:
                reasons.append(f"{scanner}: {a_scope[scanner]} vs {b_scope[scanner]} data cannot be compared")
    return Compatibility(not reasons, tuple(reasons))


# -- lifecycle processing ----------------------------------------------------------------


def _deployment_query():
    return select(Deployment).options(raiseload(Deployment.findings), raiseload(Deployment.risk_factors))


def _in_stream(stream: tuple[str, str, str, str]):
    project, branch, environment, source = stream
    return and_(Deployment.project == project, Deployment.branch == branch,
                Deployment.environment == environment, Deployment.assessment_source == source)


def _findings_of(session: Session, deployment_id: int) -> tuple[dict[tuple[str, str], dict[str, Any]], int]:
    """(tool, finding_uid) -> snapshot, deduplicated, and how many rows had no stable id."""

    rows = session.execute(
        select(Finding.tool, Finding.finding_uid, Finding.severity, Finding.category, Finding.finding_id,
               Finding.resource, Finding.metadata_)
        .where(Finding.deployment_id == deployment_id).order_by(Finding.id)
    ).all()
    found: dict[tuple[str, str], dict[str, Any]] = {}
    untracked = 0
    for tool, uid, severity, category, rule, resource, metadata in rows:
        if not uid:
            untracked += 1
            continue
        meta = metadata or {}
        package = meta.get("package") if tool == "TRIVY" else None
        found.setdefault((tool, uid), {"severity": severity, "category": category, "rule": rule,
                                       "resource": resource, "package": str(package)[:255] if package else None,
                                       "metadata_origin": meta.get("data_origin")})
    return found, untracked


class HistoryService:
    """Writes the derived lifecycle rows. Reads go through ``AnalyticsService``."""

    def __init__(self, storage: StorageService) -> None:
        self._sf = storage.session_factory

    # -- entry points --------------------------------------------------------------

    def process_pending(self) -> int:
        """Process every assessment that has no comparison row yet, oldest first."""

        with session_scope(self._sf) as s:
            ids = list(s.scalars(
                select(Deployment.id)
                .outerjoin(AssessmentComparison, AssessmentComparison.deployment_id == Deployment.id)
                .where(AssessmentComparison.id.is_(None))
                .order_by(Deployment.timestamp, Deployment.id)
            ))
        for deployment_id in ids:
            self.process(deployment_id)
        return len(ids)

    def process(self, deployment_id: int) -> str | None:
        """Classify one assessment. Returns its comparison status; a no-op if already done."""

        with session_scope(self._sf) as s:
            done = s.scalar(select(AssessmentComparison.status)
                            .where(AssessmentComparison.deployment_id == deployment_id))
            if done is not None:
                return done
            dep = s.scalar(_deployment_query().where(Deployment.id == deployment_id))
            if dep is None:
                return None
            view = AssessmentView.of(dep)
            stream = stream_of(view)
            out_of_order = stream is not None and self._later_processed_exists(s, view, stream_key(stream))
        if out_of_order:
            assert stream is not None
            self.rebuild_stream(stream)
            return self.status_of(deployment_id)
        try:
            with session_scope(self._sf) as s:
                return self._process_in(s, deployment_id)
        except IntegrityError:
            # Processed concurrently by another request: the unique key did its job.
            return self.status_of(deployment_id)

    def rebuild_stream(self, stream: tuple[str, str, str, str]) -> None:
        """Delete one stream's derived rows and reprocess its assessments in order."""

        key = stream_key(stream)
        logger.info("rebuilding lifecycle history for stream %s", key[:12])
        with session_scope(self._sf) as s:
            s.execute(delete(FindingLifecycleEvent).where(FindingLifecycleEvent.stream_key == key))
            s.execute(delete(FindingHistory).where(FindingHistory.stream_key == key))
            s.execute(delete(AssessmentComparison).where(AssessmentComparison.stream_key == key))
            ids = list(s.scalars(select(Deployment.id).where(_in_stream(stream))
                                 .order_by(Deployment.timestamp, Deployment.id)))
            for deployment_id in ids:
                self._process_in(s, deployment_id)
                s.flush()

    def status_of(self, deployment_id: int) -> str | None:
        with session_scope(self._sf) as s:
            return s.scalar(select(AssessmentComparison.status)
                            .where(AssessmentComparison.deployment_id == deployment_id))

    # -- internals -----------------------------------------------------------------

    @staticmethod
    def _later_processed_exists(s: Session, view: AssessmentView, key: str) -> bool:
        ts = view.raw_timestamp
        return s.scalar(
            select(AssessmentComparison.id)
            .join(Deployment, Deployment.id == AssessmentComparison.deployment_id)
            .where(AssessmentComparison.stream_key == key,
                   or_(Deployment.timestamp > ts, and_(Deployment.timestamp == ts, Deployment.id > view.id)))
            .limit(1)
        ) is not None

    @staticmethod
    def _earlier_in_stream(s: Session, view: AssessmentView, stream) -> Iterator[AssessmentView]:
        ts = view.raw_timestamp
        stmt = (_deployment_query()
                .where(_in_stream(stream),
                       or_(Deployment.timestamp < ts, and_(Deployment.timestamp == ts, Deployment.id < view.id)))
                .order_by(Deployment.timestamp.desc(), Deployment.id.desc()))
        offset, batch = 0, 50
        while True:
            rows = list(s.scalars(stmt.limit(batch).offset(offset)))
            for row in rows:
                yield AssessmentView.of(row)
            if len(rows) < batch:
                return
            offset += batch

    def _baseline(self, s: Session, view: AssessmentView, stream) -> AssessmentView | None:
        for candidate in self._earlier_in_stream(s, view, stream):
            if compatibility(view, candidate).compatible:
                return candidate
        return None

    def _process_in(self, s: Session, deployment_id: int) -> str:
        dep = s.scalar(_deployment_query().where(Deployment.id == deployment_id))
        view = AssessmentView.of(dep)
        stream = stream_of(view)
        key = stream_key(stream) if stream else None
        scope = scope_of(view) or {}
        current, untracked = _findings_of(s, deployment_id)
        counts: Counter[str] = Counter()
        reasons = comparability_reasons(view)
        baseline: AssessmentView | None = None

        histories: dict[tuple[str, str, str], FindingHistory] = {}
        if key is not None:
            for h in s.scalars(select(FindingHistory).where(FindingHistory.stream_key == key)):
                histories[(h.tool, h.data_origin, h.finding_uid)] = h

        def origin_of(tool: str, snap: dict[str, Any]) -> str:
            return scope.get(tool.lower()) or snap.get("metadata_origin") or UNRECORDED

        def event(tool, uid, snap, state, origin, reason=""):
            counts[state] += 1
            s.add(FindingLifecycleEvent(
                deployment_id=deployment_id, stream_key=key, tool=tool, finding_uid=uid, data_origin=origin,
                state=state, baseline_deployment_id=baseline.id if baseline else None,
                severity=snap.get("severity"), category=snap.get("category"), rule=snap.get("rule"),
                resource=snap.get("resource"), package=snap.get("package"), reason=reason[:255],
            ))

        def observe(tool, uid, snap, state, origin) -> FindingHistory | None:
            if key is None or stream is None:
                return None
            h = histories.get((tool, origin, uid))
            if h is None:
                h = FindingHistory(
                    stream_key=key, project=stream[0], branch=stream[1], environment=stream[2],
                    assessment_source=stream[3], tool=tool, data_origin=origin, finding_uid=uid,
                    first_seen_deployment_id=deployment_id, first_seen_at=view.timestamp,
                    times_resolved=0, recurrence_count=0, awaiting_recurrence=False,
                )
                s.add(h)
                histories[(tool, origin, uid)] = h
            h.last_seen_deployment_id, h.last_seen_at = deployment_id, view.timestamp
            h.severity, h.category, h.rule, h.resource = snap["severity"], snap["category"], snap["rule"], snap["resource"]
            h.package = snap["package"]
            h.state = state
            return h

        if reasons:
            status, reason = NOT_COMPARABLE, "; ".join(reasons)
            for (tool, uid), snap in current.items():
                origin = origin_of(tool, snap)
                event(tool, uid, snap, UNKNOWN, origin, reason)
                observe(tool, uid, snap, UNKNOWN, origin)
        else:
            assert stream is not None
            baseline = self._baseline(s, view, stream)
            if baseline is None:
                status, reasons = NO_BASELINE, [NO_BASELINE_REASON]
                for (tool, uid), snap in current.items():
                    origin = origin_of(tool, snap)
                    event(tool, uid, snap, UNKNOWN, origin, NO_BASELINE_REASON)
                    observe(tool, uid, snap, UNKNOWN, origin)
            else:
                status = COMPARED
                before, _ = _findings_of(s, baseline.id)
                for (tool, uid), snap in current.items():
                    origin = origin_of(tool, snap)
                    h = histories.get((tool, origin, uid))
                    if (tool, uid) in before:
                        state = PERSISTENT
                    elif h is not None and h.awaiting_recurrence:
                        state = RECURRING
                        h.recurrence_count += 1
                    else:
                        state = NEW
                    event(tool, uid, snap, state, origin)
                    h = observe(tool, uid, snap, state, origin)
                    if h is not None:
                        h.awaiting_recurrence = False
                for (tool, uid), snap in before.items():
                    if (tool, uid) in current:
                        continue
                    origin = origin_of(tool, snap)
                    event(tool, uid, snap, RESOLVED, origin, f"absent from complete assessment {deployment_id}")
                    h = histories.get((tool, origin, uid))
                    if h is None:  # baseline observed it, so this only happens after manual edits
                        h = FindingHistory(
                            stream_key=key, project=stream[0], branch=stream[1], environment=stream[2],
                            assessment_source=stream[3], tool=tool, data_origin=origin, finding_uid=uid,
                            first_seen_deployment_id=baseline.id, first_seen_at=baseline.timestamp,
                            last_seen_deployment_id=baseline.id, last_seen_at=baseline.timestamp,
                            severity=snap["severity"], category=snap["category"], rule=snap["rule"],
                            resource=snap["resource"], package=snap["package"], times_resolved=0, recurrence_count=0,
                        )
                        s.add(h)
                        histories[(tool, origin, uid)] = h
                    h.state = RESOLVED
                    h.resolved_deployment_id, h.resolved_at = deployment_id, view.timestamp
                    h.times_resolved += 1
                    h.awaiting_recurrence = True

        if untracked:
            counts["untracked"] = untracked
        s.add(AssessmentComparison(
            deployment_id=deployment_id, stream_key=key, status=status,
            baseline_deployment_id=baseline.id if baseline else None,
            reasons=list(reasons), counts=dict(counts),
        ))
        s.flush()
        return status
