"""service_pack_config

Revision ID: 0006
Revises: 0005
Create Date: 2026-12-08 00:00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0006"
down_revision: str | None = "0005"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # Add nullable pack_id and port to service_instances
    with op.batch_alter_table("service_instances", schema=None) as batch_op:
        batch_op.add_column(
            sa.Column("pack_id", sa.String(length=64), nullable=True)
        )
        batch_op.add_column(sa.Column("port", sa.Integer(), nullable=True))


def downgrade() -> None:
    # Remove pack_id and port from service_instances
    with op.batch_alter_table("service_instances", schema=None) as batch_op:
        batch_op.drop_column("port")
        batch_op.drop_column("pack_id")
