"""Indexes for the read side: deployment time, branch, environment and rule id.

``GET /deployments``, ``GET /trends`` and ``GET /findings`` filter and order by
``deployments.timestamp``, and filter by ``deployments.branch`` and
``deployments.environment``; ``GET /findings?rule=`` filters by
``findings.finding_id``. None of those columns was indexed, so each of those
queries scanned the whole table. No column changes: data is untouched.

Each index is created only if absent, because a database built by
``create_all`` at head and later adopted (``migrations.upgrade_database``) is
recognised by its columns alone, which are the same at 0003 and 0004, so it is
stamped 0003 while already holding these indexes.

Revision ID: 0004
Revises: 0003
Create Date: 2026-12-04
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0004"
down_revision: Union[str, Sequence[str], None] = "0003"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

#: (index name, table, column). Names follow SQLAlchemy's ``index=True`` default,
#: so the ORM models and this revision describe the same schema.
INDEXES = (
    ("ix_deployments_timestamp", "deployments", "timestamp"),
    ("ix_deployments_branch", "deployments", "branch"),
    ("ix_deployments_environment", "deployments", "environment"),
    ("ix_findings_finding_id", "findings", "finding_id"),
)


def _existing(table: str) -> set[str]:
    return {ix["name"] for ix in sa.inspect(op.get_bind()).get_indexes(table)}


def upgrade() -> None:
    for name, table, column in INDEXES:
        if name not in _existing(table):
            op.create_index(name, table, [column])


def downgrade() -> None:
    for name, table, _column in reversed(INDEXES):
        if name in _existing(table):
            op.drop_index(name, table_name=table)
