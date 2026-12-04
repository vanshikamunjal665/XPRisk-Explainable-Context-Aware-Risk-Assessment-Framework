"""Complete assessment records and stable finding ids (Sprint 3, B1 + A2).

Adds the columns needed to rebuild a historical assessment and its explanation
from the database alone. Every column is nullable and no existing row is
rewritten: a deployment stored before this revision keeps its score and
decision, and ``record_version`` stays NULL to say its inputs were not stored.

* ``deployments``: both decisions, all three scores, the full context, the risk
  settings snapshot, the score arithmetic, scanner coverage, statuses, errors
  and the finding id scheme.
* ``findings``: the stable finding id (``finding_uid``), commit and detection
  time.
* ``risk_factors``: the contributing finding's stable id and its position in
  the engine's contribution order.

On SQLite the column additions run inside ``batch_alter_table``, which Alembic
turns into plain ``ALTER TABLE ... ADD COLUMN`` (supported for nullable
columns) and only recreates a table for the downgrade's column drops.

Revision ID: 0002
Revises: 0001
Create Date: 2026-12-03
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0002"
down_revision: Union[str, Sequence[str], None] = "0001"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

JsonType = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


def _deployment_columns() -> list[sa.Column]:
    # A function, not a constant: a Column can belong to one table only.
    return [
        sa.Column("record_version", sa.Integer(), nullable=True),
        sa.Column("exposure", sa.String(length=32), nullable=True),
        sa.Column("change_status", sa.String(length=32), nullable=True),
        sa.Column("score_decision", sa.String(length=32), nullable=True),
        sa.Column("risk_score_unrounded", sa.Float(), nullable=True),
        sa.Column("base_score", sa.Float(), nullable=True),
        sa.Column("total_raw", sa.Float(), nullable=True),
        sa.Column("finding_count", sa.Integer(), nullable=True),
        sa.Column("risk_settings", JsonType, nullable=True),
        sa.Column("score_snapshot", JsonType, nullable=True),
        sa.Column("coverage", JsonType, nullable=True),
        sa.Column("scanner_statuses", JsonType, nullable=True),
        sa.Column("scanner_errors", JsonType, nullable=True),
        sa.Column("finding_id_scheme", sa.String(length=16), nullable=True),
    ]


def _finding_columns() -> list[sa.Column]:
    # A function, not a constant: a Column can belong to one table only.
    return [
        sa.Column("finding_uid", sa.String(length=64), nullable=True),
        sa.Column("commit_id", sa.String(length=255), nullable=True),
        sa.Column("detected_at", sa.String(length=64), nullable=True),
    ]


def _risk_factor_columns() -> list[sa.Column]:
    # A function, not a constant: a Column can belong to one table only.
    return [
        sa.Column("finding_uid", sa.String(length=64), nullable=True),
        sa.Column("position", sa.Integer(), nullable=True),
    ]


def upgrade() -> None:
    with op.batch_alter_table("deployments") as batch:
        for column in _deployment_columns():
            batch.add_column(column)

    with op.batch_alter_table("findings") as batch:
        for column in _finding_columns():
            batch.add_column(column)
    op.create_index("ix_findings_finding_uid", "findings", ["finding_uid"])
    op.create_index("ix_findings_deployment_uid", "findings", ["deployment_id", "finding_uid"])

    with op.batch_alter_table("risk_factors") as batch:
        for column in _risk_factor_columns():
            batch.add_column(column)
    op.create_index("ix_risk_factors_finding_uid", "risk_factors", ["finding_uid"])


def downgrade() -> None:
    op.drop_index("ix_risk_factors_finding_uid", table_name="risk_factors")
    with op.batch_alter_table("risk_factors") as batch:
        for column in reversed(_risk_factor_columns()):
            batch.drop_column(column.name)

    op.drop_index("ix_findings_deployment_uid", table_name="findings")
    op.drop_index("ix_findings_finding_uid", table_name="findings")
    with op.batch_alter_table("findings") as batch:
        for column in reversed(_finding_columns()):
            batch.drop_column(column.name)

    with op.batch_alter_table("deployments") as batch:
        for column in reversed(_deployment_columns()):
            batch.drop_column(column.name)
