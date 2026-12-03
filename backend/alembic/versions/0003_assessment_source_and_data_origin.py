"""Record where an assessment's scanner data came from (Sprint 4).

* ``deployments.assessment_source``: ``scan`` for ``POST /scan`` (scanners run
  or fixtures replayed by the server) or ``evaluate`` for ``POST /risk/evaluate``
  (reports supplied by the caller).
* ``deployments.data_origins``: scanner name -> ``REAL`` or ``FIXTURE``, one
  entry per scanner whose output was used. This is what lets a stored
  assessment say whether it was computed from real scanner output or from
  recorded fixtures, including for a scanner that reported nothing.

Both are nullable. Rows written before this revision keep NULL, meaning
"not recorded", not "real".

Revision ID: 0003
Revises: 0002
Create Date: 2026-12-03
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0003"
down_revision: Union[str, Sequence[str], None] = "0002"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

JsonType = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


def upgrade() -> None:
    with op.batch_alter_table("deployments") as batch:
        batch.add_column(sa.Column("assessment_source", sa.String(length=16), nullable=True))
        batch.add_column(sa.Column("data_origins", JsonType, nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("deployments") as batch:
        batch.drop_column("data_origins")
        batch.drop_column("assessment_source")
