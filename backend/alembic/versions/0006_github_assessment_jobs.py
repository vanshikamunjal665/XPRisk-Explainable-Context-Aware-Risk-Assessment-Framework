"""Persist dashboard-triggered GitHub Actions assessment jobs.

Revision ID: 0006
Revises: 0005
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql


revision: str = "0006"
down_revision: Union[str, Sequence[str], None] = "0005"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

JsonType = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


def upgrade() -> None:
    op.create_table(
        "github_assessment_jobs",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("request_id", sa.String(length=64), nullable=False),
        sa.Column("repository", sa.String(length=255), nullable=False),
        sa.Column("workflow", sa.String(length=255), nullable=False),
        sa.Column("ref", sa.String(length=255), nullable=False),
        sa.Column("scenario", sa.String(length=32), nullable=False),
        sa.Column("environment", sa.String(length=32), nullable=False),
        sa.Column("exposure", sa.String(length=32), nullable=False),
        sa.Column("change_status", sa.String(length=32), nullable=False),
        sa.Column("branch", sa.String(length=255), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("github_run_id", sa.String(length=64), nullable=True),
        sa.Column("head_sha", sa.String(length=64), nullable=True),
        sa.Column("scanner_statuses", JsonType, nullable=True),
        sa.Column("result", JsonType, nullable=True),
        sa.Column("deployment_id", sa.Integer(), nullable=True),
        sa.Column("error", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("request_id", name="uq_github_assessment_request"),
    )
    op.create_index("ix_github_assessment_status", "github_assessment_jobs", ["status"])
    op.create_index("ix_github_assessment_jobs_github_run_id", "github_assessment_jobs", ["github_run_id"])
    op.create_index("ix_github_assessment_jobs_deployment_id", "github_assessment_jobs", ["deployment_id"])


def downgrade() -> None:
    op.drop_index("ix_github_assessment_jobs_deployment_id", table_name="github_assessment_jobs")
    op.drop_index("ix_github_assessment_jobs_github_run_id", table_name="github_assessment_jobs")
    op.drop_index("ix_github_assessment_status", table_name="github_assessment_jobs")
    op.drop_table("github_assessment_jobs")
