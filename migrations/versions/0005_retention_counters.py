"""retention_counters

Revision ID: 0005
Revises: 0004
Create Date: 2026-12-06 00:00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0005"
down_revision: str | None = "0004"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # Add event_count and last_activity_at to service_instances
    with op.batch_alter_table("service_instances", schema=None) as batch_op:
        batch_op.add_column(
            sa.Column(
                "event_count",
                sa.Integer(),
                nullable=False,
                server_default="0",
            )
        )
        batch_op.add_column(
            sa.Column(
                "last_activity_at",
                sa.DateTime(),
                nullable=True,
            )
        )

    # Add hit_count and last_hit_at to canary_tokens
    with op.batch_alter_table("canary_tokens", schema=None) as batch_op:
        batch_op.add_column(
            sa.Column(
                "hit_count",
                sa.Integer(),
                nullable=False,
                server_default="0",
            )
        )
        batch_op.add_column(
            sa.Column(
                "last_hit_at",
                sa.DateTime(),
                nullable=True,
            )
        )

    # Create retention_runs table
    op.create_table(
        "retention_runs",
        sa.Column("id", sa.Integer(), nullable=False, primary_key=True),
        sa.Column("ran_at", sa.DateTime(), nullable=False),
        sa.Column("reason", sa.String(length=32), nullable=False),
        sa.Column("deleted", sa.JSON(), nullable=False, server_default="{}"),
        sa.Column("freed_bytes", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("created_at", sa.DateTime(), nullable=False, server_default=sa.text("CURRENT_TIMESTAMP")),
    )


def downgrade() -> None:
    # Drop retention_runs table
    op.drop_table("retention_runs")

    # Remove columns from canary_tokens
    with op.batch_alter_table("canary_tokens", schema=None) as batch_op:
        batch_op.drop_column("last_hit_at")
        batch_op.drop_column("hit_count")

    # Remove columns from service_instances
    with op.batch_alter_table("service_instances", schema=None) as batch_op:
        batch_op.drop_column("last_activity_at")
        batch_op.drop_column("event_count")