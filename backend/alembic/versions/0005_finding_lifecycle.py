"""Historical security analytics (Phase 17): project identity and finding lifecycle.

* ``deployments.project``: the repository or project an assessment belongs to.
  Nullable; rows written before this revision keep NULL, meaning "not recorded",
  and are never compared with anything (their findings are UNKNOWN).
* ``ix_deployments_stream``: (project, branch, environment, assessment_source,
  timestamp), the order in which one history stream is read.
* ``assessment_comparisons``: one row per processed assessment (unique), with the
  baseline it was compared with or the reasons it could not be.
* ``finding_lifecycle_events``: append-only, one row per (assessment, tool,
  finding_uid): NEW, PERSISTENT, RESOLVED, RECURRING or UNKNOWN.
* ``finding_histories``: the current state of each finding per stream, a
  projection of the events.

No existing column or row is modified. The three new tables are derived data:
they can be dropped (downgrade) and rebuilt from the assessments.

Revision ID: 0005
Revises: 0004
Create Date: 2026-12-04
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0005"
down_revision: Union[str, Sequence[str], None] = "0004"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

JsonType = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")
TZ = sa.DateTime(timezone=True)


def _fk(column: str, ondelete: str, nullable: bool) -> sa.Column:
    return sa.Column(column, sa.Integer(), sa.ForeignKey("deployments.id", ondelete=ondelete), nullable=nullable)


def upgrade() -> None:
    with op.batch_alter_table("deployments") as batch:
        batch.add_column(sa.Column("project", sa.String(length=255), nullable=True))
    op.create_index("ix_deployments_stream", "deployments",
                    ["project", "branch", "environment", "assessment_source", "timestamp"])

    op.create_table(
        "assessment_comparisons",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        _fk("deployment_id", "CASCADE", False),
        sa.Column("stream_key", sa.String(length=64), nullable=True),
        sa.Column("status", sa.String(length=16), nullable=False),
        _fk("baseline_deployment_id", "SET NULL", True),
        sa.Column("reasons", JsonType, nullable=False),
        sa.Column("counts", JsonType, nullable=False),
        sa.Column("processed_at", TZ, nullable=False),
        sa.UniqueConstraint("deployment_id", name="uq_assessment_comparison_deployment"),
    )
    op.create_index("ix_assessment_comparisons_stream_key", "assessment_comparisons", ["stream_key"])
    op.create_index("ix_assessment_comparisons_status", "assessment_comparisons", ["status"])

    op.create_table(
        "finding_lifecycle_events",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        _fk("deployment_id", "CASCADE", False),
        sa.Column("stream_key", sa.String(length=64), nullable=True),
        sa.Column("tool", sa.String(length=32), nullable=False),
        sa.Column("finding_uid", sa.String(length=64), nullable=False),
        sa.Column("data_origin", sa.String(length=16), nullable=True),
        sa.Column("state", sa.String(length=16), nullable=False),
        _fk("baseline_deployment_id", "SET NULL", True),
        sa.Column("severity", sa.String(length=16), nullable=True),
        sa.Column("category", sa.String(length=32), nullable=True),
        sa.Column("rule", sa.String(length=255), nullable=True),
        sa.Column("resource", sa.Text(), nullable=True),
        sa.Column("package", sa.String(length=255), nullable=True),
        sa.Column("reason", sa.String(length=255), nullable=False),
        sa.UniqueConstraint("deployment_id", "tool", "finding_uid", name="uq_lifecycle_event"),
    )
    op.create_index("ix_finding_lifecycle_events_deployment_id", "finding_lifecycle_events", ["deployment_id"])
    op.create_index("ix_finding_lifecycle_events_finding_uid", "finding_lifecycle_events", ["finding_uid"])
    op.create_index("ix_lifecycle_events_stream_state", "finding_lifecycle_events", ["stream_key", "state"])
    op.create_index("ix_lifecycle_events_state_tool", "finding_lifecycle_events", ["state", "tool"])

    op.create_table(
        "finding_histories",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("stream_key", sa.String(length=64), nullable=False),
        sa.Column("project", sa.String(length=255), nullable=False),
        sa.Column("branch", sa.String(length=255), nullable=False),
        sa.Column("environment", sa.String(length=64), nullable=False),
        sa.Column("assessment_source", sa.String(length=16), nullable=True),
        sa.Column("tool", sa.String(length=32), nullable=False),
        sa.Column("data_origin", sa.String(length=16), nullable=False),
        sa.Column("finding_uid", sa.String(length=64), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=True),
        sa.Column("category", sa.String(length=32), nullable=True),
        sa.Column("rule", sa.String(length=255), nullable=True),
        sa.Column("resource", sa.Text(), nullable=True),
        sa.Column("package", sa.String(length=255), nullable=True),
        sa.Column("state", sa.String(length=16), nullable=False),
        _fk("first_seen_deployment_id", "CASCADE", False),
        sa.Column("first_seen_at", TZ, nullable=False),
        _fk("last_seen_deployment_id", "CASCADE", False),
        sa.Column("last_seen_at", TZ, nullable=False),
        _fk("resolved_deployment_id", "SET NULL", True),
        sa.Column("resolved_at", TZ, nullable=True),
        sa.Column("times_resolved", sa.Integer(), nullable=False),
        sa.Column("recurrence_count", sa.Integer(), nullable=False),
        sa.Column("awaiting_recurrence", sa.Boolean(), nullable=False),
        sa.UniqueConstraint("stream_key", "tool", "data_origin", "finding_uid", name="uq_finding_history"),
    )
    op.create_index("ix_finding_histories_stream_state", "finding_histories", ["stream_key", "state"])
    op.create_index("ix_finding_histories_project_branch", "finding_histories", ["project", "branch", "environment"])
    op.create_index("ix_finding_histories_tool", "finding_histories", ["tool"])
    op.create_index("ix_finding_histories_finding_uid", "finding_histories", ["finding_uid"])
    op.create_index("ix_finding_histories_state", "finding_histories", ["state"])
    op.create_index("ix_finding_histories_last_seen_at", "finding_histories", ["last_seen_at"])


def downgrade() -> None:
    op.drop_table("finding_histories")
    op.drop_table("finding_lifecycle_events")
    op.drop_table("assessment_comparisons")
    op.drop_index("ix_deployments_stream", table_name="deployments")
    with op.batch_alter_table("deployments") as batch:
        batch.drop_column("project")
