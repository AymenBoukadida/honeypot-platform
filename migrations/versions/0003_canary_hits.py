"""canary hits

Revision ID: 0003
Revises: 0002
Create Date: 2026-12-06 00:00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0003"
down_revision: str | None = "0002"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "canary_hits",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("token_id", sa.String(length=36), nullable=True),
        sa.Column("kind", sa.String(length=32), nullable=False),
        sa.Column("provider_token_sha256", sa.String(length=64), nullable=False),
        sa.Column("memo", sa.String(length=128), nullable=False),
        sa.Column("token_type", sa.String(length=32), nullable=True),
        sa.Column("channel", sa.String(length=32), nullable=True),
        sa.Column("provider_time", sa.DateTime(), nullable=True),
        sa.Column("received_at", sa.DateTime(), nullable=False),
        sa.Column("source_ip", sa.String(length=45), nullable=True),
        sa.Column("source_data", sa.JSON(), nullable=False),
        sa.Column("additional_data", sa.JSON(), nullable=False),
        sa.Column("raw_payload_id", sa.String(length=36), nullable=True),
        sa.Column("dedupe_key", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(["raw_payload_id"], ["raw_payloads.id"]),
        sa.ForeignKeyConstraint(["token_id"], ["canary_tokens.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("dedupe_key"),
    )
    op.create_index(
        "ix_canary_hits_token_id", "canary_hits", ["token_id"], unique=False
    )
    op.create_index(
        "ix_canary_hits_raw_payload_id",
        "canary_hits",
        ["raw_payload_id"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index(
        "ix_canary_hits_raw_payload_id", table_name="canary_hits"
    )
    op.drop_index("ix_canary_hits_token_id", table_name="canary_hits")
    op.drop_table("canary_hits")