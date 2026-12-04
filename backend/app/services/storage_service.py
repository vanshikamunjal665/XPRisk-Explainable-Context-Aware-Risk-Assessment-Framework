"""Storage service: persistence and querying of deployments, findings,
and risk factors (Phase 7, extended in Sprint 3).

Storage only. Does not calculate risk, does not run scanners, does not
normalize. Accepts Phase 6 ``XPRiskFinding`` objects for convenience.

Atomic assessments (Sprint 3, A7)
---------------------------------
:meth:`StorageService.save_assessment` writes the deployment, all of its
findings and all of its risk factors in **one** transaction. If any insert
fails, none of them is kept: there is never a deployment row without its
findings, or findings without the contributions that explain the score. The
three single-purpose writers (``create_deployment``, ``save_findings``,
``save_risk_factors``) accept an optional ``session`` so ``save_assessment``
reuses them inside its transaction rather than duplicating them. Called
without one, each still commits on its own, as before.

Complete records (Sprint 3, B1)
-------------------------------
:meth:`StorageService.load_assessment` rebuilds the engine's
:class:`~risk_engine.engine.RiskAssessment` and the
:class:`~risk_engine.coverage.CoverageAssessment` from the stored row alone.
Nothing is re-scored: every number comes from the database. Feeding them back
to :func:`explainability.explanation.build_explanation` therefore reproduces
the explanation the API returned when the scan ran, which
``tests/test_assessment_persistence.py`` asserts field for field.
"""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Iterable, Iterator, Mapping, Sequence

from sqlalchemy import func, select
from sqlalchemy.orm import Session, raiseload, sessionmaker

from backend.app.database.database import make_session_factory, session_scope
from backend.app.models import Deployment, Finding, RiskFactor
from backend.app.models.models import ASSESSMENT_RECORD_VERSION

__all__ = ["IncompleteAssessmentRecord", "StorageService", "StoredAssessment"]

#: ``risk_factors.factor_name`` is VARCHAR(128). PostgreSQL rejects a longer
#: value outright (SQLite does not check), and a label can be a scanner's full
#: description, so it is truncated here and kept whole in ``factor_value``.
_FACTOR_NAME_LENGTH = 128


def _enum_value(value: Any) -> Any:
    return value.value if hasattr(value, "value") else value


def as_utc(value: datetime | None) -> datetime | None:
    """A timezone-aware UTC datetime. Naive values are taken to be UTC.

    Deployment timestamps are written in UTC. SQLite returns them naive and
    compares them as text, so every bound filter value is normalised to UTC
    first; otherwise ``since=...+02:00`` would compare two hours off.
    """

    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


class IncompleteAssessmentRecord(LookupError):
    """The deployment predates complete records and cannot be rebuilt.

    Rows written before Sprint 3 kept the score and the decision but not the
    context, settings or coverage that produced them. Reconstructing them would
    mean inventing those inputs, so the storage layer refuses instead.
    """


@dataclass(frozen=True)
class StoredAssessment:
    """A historical assessment rebuilt from the database, without re-scoring."""

    deployment: Deployment
    findings: tuple[Finding, ...]
    #: The engine's result, rehydrated from stored values.
    assessment: Any
    #: The scanner-coverage result, rehydrated from stored values.
    coverage: Any
    #: Final decision, as stored.
    decision: str
    statuses: dict[str, str] = field(default_factory=dict)
    errors: list[dict[str, Any]] = field(default_factory=list)

    @property
    def score_decision(self) -> str:
        return self.assessment.decision.value

    def explanation(self, **kwargs: Any) -> Any:
        """The explanation, built from stored values only."""

        from explainability.explanation import build_explanation

        return build_explanation(self.assessment, coverage=self.coverage, **kwargs)

    def recommendation(self) -> Any:
        """The recommendation, built from stored values only."""

        from explainability.recommendation import build_recommendation

        return build_recommendation(self.assessment, coverage=self.coverage)


class StorageService:
    def __init__(self, session_factory: sessionmaker[Session] | None = None) -> None:
        if session_factory is None:
            from backend.app.database.database import make_engine

            session_factory = make_session_factory(make_engine())
        self._sf = session_factory

    @property
    def session_factory(self) -> sessionmaker[Session]:
        """The factory this service opens sessions from (used by the history service)."""

        return self._sf

    @contextmanager
    def _session(self, session: Session | None) -> Iterator[Session]:
        """Join the caller's transaction, or run in a new one that commits."""

        if session is not None:
            yield session
            return
        with session_scope(self._sf) as own:
            yield own

    # -- deployments --------------------------------------------------------

    def create_deployment(
        self,
        *,
        commit_id: str | None = None,
        branch: str = "",
        environment: str = "development",
        internet_exposed: bool = False,
        timestamp: datetime | None = None,
        risk_score: float | None = None,
        decision: str | None = None,
        session: Session | None = None,
        **record: Any,
    ) -> Deployment:
        """Insert a deployment.

        ``record`` takes the Sprint 3 columns (``exposure``, ``coverage`` and so
        on); :meth:`save_assessment` is the intended caller for those.
        """

        unknown = set(record) - set(Deployment.__table__.columns.keys())
        if unknown:
            raise TypeError(f"unknown deployment fields: {sorted(unknown)}")
        with self._session(session) as s:
            dep = Deployment(
                commit_id=commit_id,
                branch=branch,
                environment=environment,
                internet_exposed=internet_exposed,
                risk_score=risk_score,
                decision=decision,
                **record,
            )
            if timestamp is not None:
                dep.timestamp = timestamp
            s.add(dep)
            s.flush()
            if session is None:
                s.refresh(dep)
            return dep

    def get_deployment(self, deployment_id: int) -> Deployment | None:
        with session_scope(self._sf) as s:
            return s.get(Deployment, deployment_id)

    def list_deployments(self, *, limit: int | None = None) -> list[Deployment]:
        with session_scope(self._sf) as s:
            stmt = select(Deployment).order_by(Deployment.timestamp.desc(), Deployment.id.desc())
            if limit is not None:
                stmt = stmt.limit(limit)
            return list(s.scalars(stmt))

    def query_deployments(
        self,
        *,
        environment: str | None = None,
        decision: str | None = None,
        branch: str | None = None,
        source: str | None = None,
        since: datetime | None = None,
        until: datetime | None = None,
        limit: int = 50,
        offset: int = 0,
        newest_first: bool = True,
        project: str | None = None,
    ) -> tuple[list[Deployment], int]:
        """One page of deployments matching the filters, and the total match count.

        Findings and risk factors are *not* loaded (a single deployment can have
        hundreds); touching them on a returned row raises instead of silently
        issuing a query per row.
        """

        conditions = []
        if environment is not None:
            conditions.append(Deployment.environment == environment)
        if decision is not None:
            conditions.append(Deployment.decision == decision)
        if branch is not None:
            conditions.append(Deployment.branch == branch)
        if source is not None:
            conditions.append(Deployment.assessment_source == source)
        if project is not None:
            conditions.append(Deployment.project == project)
        if since is not None:
            conditions.append(Deployment.timestamp >= as_utc(since))
        if until is not None:
            conditions.append(Deployment.timestamp <= as_utc(until))

        order = (
            (Deployment.timestamp.desc(), Deployment.id.desc())
            if newest_first
            else (Deployment.timestamp.asc(), Deployment.id.asc())
        )
        with session_scope(self._sf) as s:
            total = s.scalar(select(func.count()).select_from(Deployment).where(*conditions)) or 0
            stmt = (
                select(Deployment)
                .where(*conditions)
                .options(raiseload(Deployment.findings), raiseload(Deployment.risk_factors))
                .order_by(*order)
                .limit(limit)
                .offset(offset)
            )
            return list(s.scalars(stmt)), int(total)

    def get_deployment_summary(self, deployment_id: int) -> Deployment | None:
        """A deployment row without its findings or risk factors."""

        with session_scope(self._sf) as s:
            stmt = (
                select(Deployment)
                .where(Deployment.id == deployment_id)
                .options(raiseload(Deployment.findings), raiseload(Deployment.risk_factors))
            )
            return s.scalars(stmt).first()

    # -- findings -----------------------------------------------------------

    def save_findings(
        self, deployment_id: int, findings: Iterable[Any], *, session: Session | None = None
    ) -> list[Finding]:
        """Persist findings for a deployment.

        Accepts Phase 6 ``XPRiskFinding`` objects or mappings with the
        canonical field names. Scanner-specific metadata is preserved in
        the JSON ``metadata`` column, and the finding's stable ``id`` is stored
        as ``finding_uid``.
        """

        rows: list[Finding] = []
        with self._session(session) as s:
            dep = s.get(Deployment, deployment_id)
            if dep is None:
                raise ValueError(f"deployment {deployment_id} not found")
            for f in findings:
                if isinstance(f, dict):
                    get = f.get
                else:
                    get = lambda k, d=None: getattr(f, k, d)  # noqa: E731
                rows.append(
                    Finding(
                        deployment_id=deployment_id,
                        tool=str(_enum_value(get("tool"))),
                        category=str(_enum_value(get("category"))),
                        severity=str(_enum_value(get("severity"))),
                        finding_id=get("finding_id"),
                        resource=get("resource"),
                        file=get("file"),
                        line=get("line"),
                        description=get("description"),
                        metadata_=dict(get("metadata") or {}),
                        finding_uid=get("id"),
                        commit_id=get("commit_id"),
                        detected_at=get("timestamp"),
                    )
                )
            s.add_all(rows)
            s.flush()
            if session is None:
                for r in rows:
                    s.refresh(r)
            return rows

    def get_findings_for_deployment(self, deployment_id: int) -> list[Finding]:
        with session_scope(self._sf) as s:
            return list(
                s.scalars(select(Finding).where(Finding.deployment_id == deployment_id).order_by(Finding.id))
            )

    def query_findings(
        self,
        *,
        deployment_id: int | None = None,
        tool: str | None = None,
        severity: str | None = None,
        category: str | None = None,
    ) -> list[Finding]:
        with session_scope(self._sf) as s:
            stmt = select(Finding)
            if deployment_id is not None:
                stmt = stmt.where(Finding.deployment_id == deployment_id)
            if tool is not None:
                stmt = stmt.where(Finding.tool == tool)
            if severity is not None:
                stmt = stmt.where(Finding.severity == severity)
            if category is not None:
                stmt = stmt.where(Finding.category == category)
            return list(s.scalars(stmt.order_by(Finding.id)))

    def query_findings_page(
        self,
        deployment_id: int,
        *,
        tool: str | None = None,
        severity: str | None = None,
        category: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> tuple[list[Finding], int]:
        """One page of a deployment's findings, in insertion order, and the total."""

        conditions = [Finding.deployment_id == deployment_id]
        if tool is not None:
            conditions.append(Finding.tool == tool)
        if severity is not None:
            conditions.append(Finding.severity == severity)
        if category is not None:
            conditions.append(Finding.category == category)
        with session_scope(self._sf) as s:
            total = s.scalar(select(func.count()).select_from(Finding).where(*conditions)) or 0
            stmt = (
                select(Finding)
                .where(*conditions)
                .options(raiseload(Finding.deployment))
                .order_by(Finding.id)
                .limit(limit)
                .offset(offset)
            )
            return list(s.scalars(stmt)), int(total)

    def search_findings(
        self,
        *,
        tool: str | None = None,
        severity: str | None = None,
        category: str | None = None,
        deployment_id: int | None = None,
        environment: str | None = None,
        branch: str | None = None,
        finding_uid: str | None = None,
        rule: str | None = None,
        since: datetime | None = None,
        until: datetime | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> tuple[list[tuple[Finding, Deployment]], int]:
        """Findings across every deployment, each with its deployment row, and the total.

        Ordered by deployment, newest first (timestamp, then id), then by finding
        id, so pages are stable. ``since``/``until`` bound the *deployment's*
        timestamp. Neither side's relationships are loaded.
        """

        conditions = []
        if tool is not None:
            conditions.append(Finding.tool == tool)
        if severity is not None:
            conditions.append(Finding.severity == severity)
        if category is not None:
            conditions.append(Finding.category == category)
        if deployment_id is not None:
            conditions.append(Finding.deployment_id == deployment_id)
        if finding_uid is not None:
            conditions.append(Finding.finding_uid == finding_uid)
        if rule is not None:
            conditions.append(Finding.finding_id == rule)
        if environment is not None:
            conditions.append(Deployment.environment == environment)
        if branch is not None:
            conditions.append(Deployment.branch == branch)
        if since is not None:
            conditions.append(Deployment.timestamp >= as_utc(since))
        if until is not None:
            conditions.append(Deployment.timestamp <= as_utc(until))
        joined = select(Finding, Deployment).join(Deployment, Finding.deployment_id == Deployment.id)
        with session_scope(self._sf) as s:
            total = s.scalar(
                select(func.count()).select_from(Finding)
                .join(Deployment, Finding.deployment_id == Deployment.id)
                .where(*conditions)
            ) or 0
            stmt = (
                joined.where(*conditions)
                .options(raiseload(Finding.deployment), raiseload(Deployment.findings), raiseload(Deployment.risk_factors))
                .order_by(Deployment.timestamp.desc(), Deployment.id.desc(), Finding.id.asc())
                .limit(limit)
                .offset(offset)
            )
            return [(f, d) for f, d in s.execute(stmt).all()], int(total)

    # -- risk factors -------------------------------------------------------

    def save_risk_factors(
        self,
        deployment_id: int,
        factors: Iterable[dict[str, Any]],
        *,
        session: Session | None = None,
    ) -> list[RiskFactor]:
        rows: list[RiskFactor] = []
        with self._session(session) as s:
            dep = s.get(Deployment, deployment_id)
            if dep is None:
                raise ValueError(f"deployment {deployment_id} not found")
            for f in factors:
                rows.append(
                    RiskFactor(
                        deployment_id=deployment_id,
                        factor_name=str(f["factor_name"])[:_FACTOR_NAME_LENGTH],
                        factor_value=f.get("factor_value"),
                        contribution=float(f.get("contribution", 0.0)),
                        finding_uid=f.get("finding_uid"),
                        position=f.get("position"),
                    )
                )
            s.add_all(rows)
            s.flush()
            if session is None:
                for r in rows:
                    s.refresh(r)
            return rows

    def get_risk_factors(self, deployment_id: int) -> list[RiskFactor]:
        with session_scope(self._sf) as s:
            return list(
                s.scalars(
                    select(RiskFactor).where(RiskFactor.deployment_id == deployment_id).order_by(RiskFactor.id)
                )
            )

    # -- complete assessments (Sprint 3) --------------------------------------

    def save_assessment(
        self,
        *,
        assessment: Any,
        findings: Sequence[Any],
        coverage: Any,
        statuses: Mapping[str, str] | None = None,
        errors: Sequence[Mapping[str, Any]] | None = None,
        commit_id: str | None = None,
        branch: str = "",
        finding_id_scheme: str | None = None,
        timestamp: datetime | None = None,
        assessment_source: str | None = None,
        data_origins: Mapping[str, str] | None = None,
        project: str | None = None,
    ) -> Deployment:
        """Persist one complete assessment atomically (A7) and completely (B1).

        ``assessment`` is a :class:`~risk_engine.engine.RiskAssessment` and
        ``coverage`` a :class:`~risk_engine.coverage.CoverageAssessment`. The
        stored decision is ``coverage.apply(assessment.decision)``, the same rule
        the scan service applies, so the two can never disagree.

        All rows are written in a single transaction. Any failure rolls back the
        deployment, its findings and its risk factors together and re-raises.
        """

        if finding_id_scheme is None:
            from normalizer.normalizer import FINDING_ID_SCHEME

            finding_id_scheme = FINDING_ID_SCHEME

        context = assessment.context
        record = {
            "record_version": ASSESSMENT_RECORD_VERSION,
            "exposure": context.exposure.value,
            "change_status": context.change_status.value,
            "score_decision": assessment.decision.value,
            "risk_score_unrounded": assessment.risk_score_unrounded,
            "base_score": assessment.base_score,
            "total_raw": assessment.total_raw,
            "finding_count": assessment.finding_count,
            "risk_settings": dict(assessment.settings_snapshot),
            "score_snapshot": {
                "uplift": assessment.uplift.to_dict(),
                "thresholds": assessment.thresholds.to_dict(),
                "severity_breakdown": dict(assessment.severity_breakdown),
                "category_breakdown": dict(assessment.category_breakdown),
            },
            "coverage": coverage.to_dict(),
            "scanner_statuses": {str(k): str(_enum_value(v)) for k, v in (statuses or {}).items()},
            "scanner_errors": [dict(e) for e in (errors or [])],
            "finding_id_scheme": finding_id_scheme,
            "assessment_source": assessment_source,
            "project": project,
            "data_origins": (
                {str(k): str(_enum_value(v)) for k, v in data_origins.items()}
                if data_origins is not None
                else None
            ),
        }

        with session_scope(self._sf) as s:
            deployment = self.create_deployment(
                commit_id=commit_id,
                branch=branch,
                environment=context.environment.value,
                internet_exposed=context.internet_exposed,
                timestamp=timestamp,
                risk_score=assessment.risk_score,
                decision=coverage.apply(assessment.decision).value,
                session=s,
                **record,
            )
            self.save_findings(deployment.id, findings, session=s)
            self.save_risk_factors(deployment.id, contribution_rows(assessment), session=s)
            return deployment

    def load_assessment(self, deployment_id: int) -> StoredAssessment | None:
        """Rebuild a stored assessment, or ``None`` if the id does not exist.

        Raises :class:`IncompleteAssessmentRecord` for rows written before
        complete records existed.
        """

        with session_scope(self._sf) as s:
            deployment = s.get(Deployment, deployment_id)
            if deployment is None:
                return None
            if not deployment.is_complete_record:
                raise IncompleteAssessmentRecord(
                    f"deployment {deployment_id} was stored before complete assessment records "
                    "(record_version is NULL); its context, settings and coverage were not kept"
                )
            findings = tuple(deployment.findings)
            factors = sorted(deployment.risk_factors, key=lambda r: (r.position is None, r.position, r.id))
            return StoredAssessment(
                deployment=deployment,
                findings=findings,
                assessment=_rehydrate_assessment(deployment, factors),
                coverage=_rehydrate_coverage(deployment.coverage or {}),
                decision=deployment.decision or "",
                statuses=dict(deployment.scanner_statuses or {}),
                errors=list(deployment.scanner_errors or []),
            )


# -- encoding and rehydration -------------------------------------------------


def contribution_rows(assessment: Any) -> list[dict[str, Any]]:
    """Flatten an assessment's contributions into ``risk_factors`` rows.

    ``contribution`` is the finding's raw risk contribution, not its share of the
    total. The share is derivable by dividing by ``total_raw``; the raw value is
    not recoverable from a share, so it is the one worth keeping. ``position``
    preserves the engine's contribution order exactly.
    """

    rows: list[dict[str, Any]] = []
    for position, item in enumerate(getattr(assessment, "contributions", ()) or ()):
        label = getattr(item, "label", None) or getattr(item, "finding_id", None) or "unknown"
        rows.append(
            {
                "factor_name": str(label),
                "factor_value": {
                    "finding_id": item.finding_id,
                    "label": str(label),
                    "tool": str(_enum_value(item.tool) or ""),
                    "category": str(_enum_value(item.category) or ""),
                    "severity": str(_enum_value(item.severity) or ""),
                    "severity_weight": item.severity_weight,
                    "category_multiplier": item.category_multiplier,
                    "share_of_total": item.share_of_total,
                    "location": item.location,
                },
                "contribution": float(item.raw_risk),
                "finding_uid": item.finding_id,
                "position": position,
            }
        )
    return rows


def _rehydrate_assessment(deployment: Deployment, factors: Sequence[RiskFactor]) -> Any:
    from normalizer.models import Category, Severity
    from risk_engine.context import ChangeStatus, DeploymentContext, Environment, Exposure
    from risk_engine.engine import FindingContribution, RiskAssessment
    from risk_engine.scoring import ContextUplift
    from risk_engine.thresholds import Decision, Thresholds

    snapshot = deployment.score_snapshot or {}
    uplift = snapshot["uplift"]
    thresholds = snapshot["thresholds"]

    contributions = tuple(
        FindingContribution(
            finding_id=(row.factor_value or {}).get("finding_id") or row.finding_uid or "",
            tool=row.factor_value["tool"],
            category=Category(row.factor_value["category"]),
            severity=Severity(row.factor_value["severity"]),
            severity_weight=row.factor_value["severity_weight"],
            category_multiplier=row.factor_value["category_multiplier"],
            raw_risk=row.contribution,
            share_of_total=row.factor_value["share_of_total"],
            label=row.factor_value.get("label") or row.factor_name,
            location=row.factor_value.get("location"),
        )
        for row in factors
    )

    return RiskAssessment(
        risk_score=deployment.risk_score,
        risk_score_unrounded=deployment.risk_score_unrounded,
        base_score=deployment.base_score,
        total_raw=deployment.total_raw,
        decision=Decision(deployment.score_decision),
        context=DeploymentContext(
            environment=Environment(deployment.environment),
            exposure=Exposure(deployment.exposure),
            change_status=ChangeStatus(deployment.change_status),
        ),
        uplift=ContextUplift(
            environment_multiplier=uplift["environment_multiplier"],
            exposure_multiplier=uplift["exposure_multiplier"],
            change_multiplier=uplift["change_multiplier"],
            uncapped=uplift["uncapped_multiplier"],
            capped=uplift["capped_multiplier"],
            was_capped=uplift["was_capped"],
        ),
        contributions=contributions,
        thresholds=Thresholds(safe=thresholds["safe"], warning=thresholds["warning"]),
        severity_breakdown=dict(snapshot.get("severity_breakdown") or {}),
        category_breakdown=dict(snapshot.get("category_breakdown") or {}),
        finding_count=deployment.finding_count or 0,
        settings_snapshot=dict(deployment.risk_settings or {}),
    )


def _rehydrate_coverage(data: Mapping[str, Any]) -> Any:
    from risk_engine.coverage import CoverageAssessment, CoverageLevel, CoveragePolicy, ScannerCoverage
    from risk_engine.thresholds import Decision

    return CoverageAssessment(
        scanners=tuple(
            ScannerCoverage(
                scanner=s["scanner"],
                status=s["status"],
                completed=s["completed"],
                error=s.get("error"),
            )
            for s in data.get("scanners", [])
        ),
        level=CoverageLevel(data["level"]),
        floor=Decision(data["floor"]),
        policy=CoveragePolicy(**data.get("policy", {})),
    )
