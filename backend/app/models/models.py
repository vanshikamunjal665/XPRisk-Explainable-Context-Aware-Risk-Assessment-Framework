"""SQLAlchemy ORM models for XPRisk persistence (Phase 7, extended in Sprint 3).

Storage only: no risk computation, no context analysis, no decisions.

The schema is owned by Alembic (``backend/alembic/versions``). These classes
describe it for the ORM; they do not create it. ``tests/test_migrations.py``
asserts the migrations and these models agree, column for column.

Complete assessment records (Sprint 3, B1)
------------------------------------------
A deployment row written by :meth:`StorageService.save_assessment` holds every
input the explanation layer reads, so a historical explanation can be rebuilt
from the database alone, without rerunning a scanner or re-scoring a finding:

* both decisions (``decision`` is final, ``score_decision`` is the score band),
* ``risk_score``, ``risk_score_unrounded``, ``base_score`` and ``total_raw``,
* the full context (``environment``, ``exposure``, ``change_status``),
* the risk settings in force (``risk_settings``) and the arithmetic they
  produced (``score_snapshot``: context uplift, thresholds, breakdowns),
* scanner coverage and every scanner's status and error,
* each finding's stable id (``findings.finding_uid``) and each finding's
  contribution (``risk_factors``, ordered by ``position``).

``record_version`` marks such rows. Rows written before Sprint 3 keep
``record_version`` NULL: they hold a score and a decision but not the inputs, and
the storage layer refuses to invent the missing ones.

Every Sprint 3 column is nullable so that migrating an existing database never
rewrites or rejects a historical row.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import JSON, Boolean, DateTime, Float, ForeignKey, Index, Integer, String, Text, UniqueConstraint
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.app.database.database import Base

# JSON on SQLite, JSONB on PostgreSQL.
JsonType = JSON().with_variant(JSONB(), "postgresql")

#: Version of the complete-assessment record layout written by
#: ``StorageService.save_assessment``. NULL on rows written before Sprint 3.
ASSESSMENT_RECORD_VERSION = 1


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Deployment(Base):
    __tablename__ = "deployments"
    #: Phase 17: one history stream is (project, branch, environment, source), read in time order.
    __table_args__ = (
        Index("ix_deployments_stream", "project", "branch", "environment", "assessment_source", "timestamp"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    commit_id: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    branch: Mapped[str] = mapped_column(String(255), nullable=False, default="", index=True)
    environment: Mapped[str] = mapped_column(String(64), nullable=False, default="development", index=True)
    internet_exposed: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow, index=True)
    risk_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    #: The final decision: the more restrictive of the score band and the
    #: scanner-coverage floor. What a gate reads.
    decision: Mapped[str | None] = mapped_column(String(32), nullable=True)

    # -- Sprint 3 (B1): the complete assessment -------------------------------
    #: Layout version of a complete record; NULL for pre-Sprint 3 rows.
    record_version: Mapped[int | None] = mapped_column(Integer, nullable=True)
    exposure: Mapped[str | None] = mapped_column(String(32), nullable=True)
    change_status: Mapped[str | None] = mapped_column(String(32), nullable=True)
    #: The band the risk score alone maps to.
    score_decision: Mapped[str | None] = mapped_column(String(32), nullable=True)
    risk_score_unrounded: Mapped[float | None] = mapped_column(Float, nullable=True)
    base_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    total_raw: Mapped[float | None] = mapped_column(Float, nullable=True)
    finding_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    #: ``RiskSettings.to_dict()`` for the policy that produced the score.
    risk_settings: Mapped[dict[str, Any] | None] = mapped_column(JsonType, nullable=True)
    #: ``{"uplift", "thresholds", "severity_breakdown", "category_breakdown"}``.
    score_snapshot: Mapped[dict[str, Any] | None] = mapped_column(JsonType, nullable=True)
    #: ``CoverageAssessment.to_dict()``.
    coverage: Mapped[dict[str, Any] | None] = mapped_column(JsonType, nullable=True)
    #: scanner name -> ``ScannerStatus`` value, for every selected scanner.
    scanner_statuses: Mapped[dict[str, Any] | None] = mapped_column(JsonType, nullable=True)
    #: ``ErrorRecord.to_dict()`` plus ``scanner``, one per failing scanner.
    scanner_errors: Mapped[list[Any] | None] = mapped_column(JsonType, nullable=True)
    #: ``normalizer.FINDING_ID_SCHEME`` used to derive ``findings.finding_uid``.
    finding_id_scheme: Mapped[str | None] = mapped_column(String(16), nullable=True)

    # -- Sprint 4: provenance ---------------------------------------------------
    #: ``scan`` (``POST /scan``) or ``evaluate`` (``POST /risk/evaluate``).
    assessment_source: Mapped[str | None] = mapped_column(String(16), nullable=True)
    #: scanner name -> ``REAL`` | ``FIXTURE`` for every scanner whose output was used.
    data_origins: Mapped[dict[str, Any] | None] = mapped_column(JsonType, nullable=True)

    # -- Phase 17: history identity ---------------------------------------------
    #: Repository or project the assessment belongs to (e.g. ``owner/repo``).
    #: NULL means not recorded: such a row is never compared with another.
    project: Mapped[str | None] = mapped_column(String(255), nullable=True)

    findings: Mapped[list["Finding"]] = relationship(
        back_populates="deployment",
        cascade="all, delete-orphan",
        lazy="selectin",
        order_by="Finding.id",
    )
    risk_factors: Mapped[list["RiskFactor"]] = relationship(
        back_populates="deployment",
        cascade="all, delete-orphan",
        lazy="selectin",
        order_by="RiskFactor.id",
    )

    @property
    def is_complete_record(self) -> bool:
        """Whether this row can be rebuilt into a full assessment."""

        return self.record_version is not None


class Finding(Base):
    __tablename__ = "findings"
    __table_args__ = (Index("ix_findings_deployment_uid", "deployment_id", "finding_uid"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    deployment_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("deployments.id", ondelete="CASCADE"), nullable=False, index=True
    )
    tool: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    category: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    finding_id: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    resource: Mapped[str | None] = mapped_column(Text, nullable=True)
    file: Mapped[str | None] = mapped_column(Text, nullable=True)
    line: Mapped[int | None] = mapped_column(Integer, nullable=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    metadata_: Mapped[dict[str, Any]] = mapped_column("metadata", JsonType, nullable=False, default=dict)

    # -- Sprint 3 -------------------------------------------------------------
    #: ``XPRiskFinding.id``: the stable, reproducible identity (A2). The same
    #: finding in two scans has the same value, which is what makes "new vs
    #: resolved" answerable later. ``finding_id`` above is the scanner's rule or
    #: vulnerability id and is shared by many findings.
    finding_uid: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    commit_id: Mapped[str | None] = mapped_column(String(255), nullable=True)
    #: ``XPRiskFinding.timestamp`` as reported. Deliberately not part of the id.
    detected_at: Mapped[str | None] = mapped_column(String(64), nullable=True)

    deployment: Mapped["Deployment"] = relationship(back_populates="findings")


class RiskFactor(Base):
    __tablename__ = "risk_factors"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    deployment_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("deployments.id", ondelete="CASCADE"), nullable=False, index=True
    )
    factor_name: Mapped[str] = mapped_column(String(128), nullable=False)
    factor_value: Mapped[Any] = mapped_column(JsonType, nullable=True)
    contribution: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)

    # -- Sprint 3 -------------------------------------------------------------
    #: The contributing finding's stable id (``findings.finding_uid``).
    finding_uid: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    #: Index in ``RiskAssessment.contributions``, so the stored order is the
    #: engine's order rather than whatever order the database returns rows in.
    position: Mapped[int | None] = mapped_column(Integer, nullable=True)

    deployment: Mapped["Deployment"] = relationship(back_populates="risk_factors")


# -- Phase 17: finding lifecycle ---------------------------------------------------------
#
# Derived from the immutable rows above; never the other way round. Deleting all
# three tables loses nothing that cannot be rebuilt by reprocessing assessments.


class AssessmentComparison(Base):
    """One row per processed assessment: how (and whether) it was compared."""

    __tablename__ = "assessment_comparisons"
    #: Unique: processing an assessment twice is a no-op, not a second set of events.
    __table_args__ = (UniqueConstraint("deployment_id", name="uq_assessment_comparison_deployment"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    deployment_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("deployments.id", ondelete="CASCADE"), nullable=False
    )
    #: SHA-256 of (project, branch, environment, source); NULL when the stream is unknown.
    stream_key: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    #: ``COMPARED`` | ``NO_BASELINE`` | ``NOT_COMPARABLE``.
    status: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    baseline_deployment_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("deployments.id", ondelete="SET NULL"), nullable=True
    )
    #: Why the assessment could not be compared, in plain words. Empty when compared.
    reasons: Mapped[list[Any]] = mapped_column(JsonType, nullable=False, default=list)
    #: state -> number of lifecycle events this assessment produced.
    counts: Mapped[dict[str, Any]] = mapped_column(JsonType, nullable=False, default=dict)
    processed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)


class FindingLifecycleEvent(Base):
    """Append-only: what one assessment established about one finding."""

    __tablename__ = "finding_lifecycle_events"
    __table_args__ = (
        UniqueConstraint("deployment_id", "tool", "finding_uid", name="uq_lifecycle_event"),
        Index("ix_lifecycle_events_stream_state", "stream_key", "state"),
        Index("ix_lifecycle_events_state_tool", "state", "tool"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    deployment_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("deployments.id", ondelete="CASCADE"), nullable=False, index=True
    )
    stream_key: Mapped[str | None] = mapped_column(String(64), nullable=True)
    tool: Mapped[str] = mapped_column(String(32), nullable=False)
    finding_uid: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    data_origin: Mapped[str | None] = mapped_column(String(16), nullable=True)
    #: ``NEW`` | ``PERSISTENT`` | ``RESOLVED`` | ``RECURRING`` | ``UNKNOWN``.
    state: Mapped[str] = mapped_column(String(16), nullable=False)
    #: The compatible assessment this one was compared with.
    baseline_deployment_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("deployments.id", ondelete="SET NULL"), nullable=True
    )
    #: Snapshot of the finding as last observed (for RESOLVED: as in the baseline).
    severity: Mapped[str | None] = mapped_column(String(16), nullable=True)
    category: Mapped[str | None] = mapped_column(String(32), nullable=True)
    rule: Mapped[str | None] = mapped_column(String(255), nullable=True)
    resource: Mapped[str | None] = mapped_column(Text, nullable=True)
    #: Affected package (Trivy only; from the finding's metadata).
    package: Mapped[str | None] = mapped_column(String(255), nullable=True)
    reason: Mapped[str] = mapped_column(String(255), nullable=False, default="")


class FindingHistory(Base):
    """Current state of one finding in one history stream (a projection of the events)."""

    __tablename__ = "finding_histories"
    __table_args__ = (
        UniqueConstraint("stream_key", "tool", "data_origin", "finding_uid", name="uq_finding_history"),
        Index("ix_finding_histories_stream_state", "stream_key", "state"),
        Index("ix_finding_histories_project_branch", "project", "branch", "environment"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    stream_key: Mapped[str] = mapped_column(String(64), nullable=False)
    project: Mapped[str] = mapped_column(String(255), nullable=False)
    branch: Mapped[str] = mapped_column(String(255), nullable=False)
    environment: Mapped[str] = mapped_column(String(64), nullable=False)
    assessment_source: Mapped[str | None] = mapped_column(String(16), nullable=True)
    tool: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    data_origin: Mapped[str] = mapped_column(String(16), nullable=False)
    finding_uid: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    severity: Mapped[str | None] = mapped_column(String(16), nullable=True)
    category: Mapped[str | None] = mapped_column(String(32), nullable=True)
    rule: Mapped[str | None] = mapped_column(String(255), nullable=True)
    resource: Mapped[str | None] = mapped_column(Text, nullable=True)
    #: Affected package (Trivy only; from the finding's metadata).
    package: Mapped[str | None] = mapped_column(String(255), nullable=True)
    state: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    first_seen_deployment_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("deployments.id", ondelete="CASCADE"), nullable=False
    )
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen_deployment_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("deployments.id", ondelete="CASCADE"), nullable=False
    )
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    resolved_deployment_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("deployments.id", ondelete="SET NULL"), nullable=True
    )
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    times_resolved: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    recurrence_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    #: Resolved and not yet seen again in a compatible assessment.
    awaiting_recurrence: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)


class GitHubAssessmentJob(Base):
    """Durable state for one dashboard-triggered GitHub Actions assessment."""

    __tablename__ = "github_assessment_jobs"
    __table_args__ = (
        UniqueConstraint("request_id", name="uq_github_assessment_request"),
        Index("ix_github_assessment_status", "status"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    request_id: Mapped[str] = mapped_column(String(64), nullable=False)
    repository: Mapped[str] = mapped_column(String(255), nullable=False)
    workflow: Mapped[str] = mapped_column(String(255), nullable=False)
    ref: Mapped[str] = mapped_column(String(255), nullable=False)
    scenario: Mapped[str] = mapped_column(String(32), nullable=False)
    repository_scan: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    scan_ref: Mapped[str | None] = mapped_column(String(255), nullable=True)
    requested_scanners: Mapped[list[str] | None] = mapped_column(JsonType, nullable=True)
    environment: Mapped[str] = mapped_column(String(32), nullable=False)
    exposure: Mapped[str] = mapped_column(String(32), nullable=False)
    change_status: Mapped[str] = mapped_column(String(32), nullable=False)
    branch: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    github_run_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    head_sha: Mapped[str | None] = mapped_column(String(64), nullable=True)
    scanner_statuses: Mapped[dict[str, Any] | None] = mapped_column(JsonType, nullable=True)
    result: Mapped[dict[str, Any] | None] = mapped_column(JsonType, nullable=True)
    deployment_id: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
