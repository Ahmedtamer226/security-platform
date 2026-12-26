"""M08-04: privilege limits, data minimisation and privacy status of each AI model.

Revision ID: 0004_ai_governance
Revises: 0003_phases_4_6
Create Date: 2026-12-25

Downgrading drops the three columns. It refuses while any of them holds recorded data, unless
GRC_ALLOW_DESTRUCTIVE_DOWNGRADE=1 is set after the database has been backed up.
"""

from __future__ import annotations

import os

import sqlalchemy as sa
from alembic import op

revision = "0004_ai_governance"
down_revision = "0003_phases_4_6"
branch_labels = None
depends_on = None

COLUMNS = ("autonomy_privilege_limits", "data_minimisation", "privacy_compliance")


def upgrade() -> None:
    op.add_column(
        "ai_models",
        sa.Column("autonomy_privilege_limits", sa.JSON(), nullable=False, server_default="[]"),
    )
    op.add_column(
        "ai_models",
        sa.Column("data_minimisation", sa.Text(), nullable=False, server_default=""),
    )
    op.add_column(
        "ai_models",
        sa.Column("privacy_compliance", sa.JSON(), nullable=False, server_default="[]"),
    )


def downgrade() -> None:
    if os.environ.get("GRC_ALLOW_DESTRUCTIVE_DOWNGRADE") != "1":
        recorded = op.get_bind().scalar(
            sa.text(
                "SELECT COUNT(*) FROM ai_models WHERE data_minimisation <> '' "
                "OR CAST(autonomy_privilege_limits AS TEXT) <> '[]' "
                "OR CAST(privacy_compliance AS TEXT) <> '[]'"
            )
        )
        if recorded:
            raise RuntimeError(
                f"Refusing to downgrade: {recorded} AI model record(s) hold governance data "
                "that would be deleted. Back up the database, then set "
                "GRC_ALLOW_DESTRUCTIVE_DOWNGRADE=1."
            )
    for name in reversed(COLUMNS):
        op.drop_column("ai_models", name)
