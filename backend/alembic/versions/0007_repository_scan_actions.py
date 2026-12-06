"""Add GitHub Actions repository-scan request metadata.

Revision ID: 0007
Revises: 0006
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op


revision: str = "0007"
down_revision: Union[str, Sequence[str], None] = "0006"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    conn = op.get_bind()
    insp = sa.inspect(conn)
    cols = {c["name"] for c in insp.get_columns("github_assessment_jobs")}
    if "repository_scan" not in cols:
        op.add_column("github_assessment_jobs", sa.Column("repository_scan", sa.Boolean(), nullable=False, server_default=sa.false()))
    if "scan_ref" not in cols:
        op.add_column("github_assessment_jobs", sa.Column("scan_ref", sa.String(length=255), nullable=True))
    if "requested_scanners" not in cols:
        op.add_column("github_assessment_jobs", sa.Column("requested_scanners", sa.JSON(), nullable=True))


def downgrade() -> None:
    conn = op.get_bind()
    insp = sa.inspect(conn)
    cols = {c["name"] for c in insp.get_columns("github_assessment_jobs")}
    if "requested_scanners" in cols:
        op.drop_column("github_assessment_jobs", "requested_scanners")
    if "scan_ref" in cols:
        op.drop_column("github_assessment_jobs", "scan_ref")
    if "repository_scan" in cols:
        op.drop_column("github_assessment_jobs", "repository_scan")