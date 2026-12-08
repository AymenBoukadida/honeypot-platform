"""canary artifacts

Revision ID: 0002
Revises: 0001
Create Date: 2026-12-06
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0002"
down_revision: str | None = "0001"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "artifacts",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("service_instance_id", sa.String(length=36), nullable=False),
        sa.Column("template_name", sa.String(length=128), nullable=False),
        sa.Column("content_template", sa.Text(), nullable=False),
        sa.Column("display_name", sa.String(length=128), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("content_sha256", sa.String(length=64), nullable=False),
        sa.Column("size", sa.Integer(), nullable=False),
        sa.Column("quarantine_id", sa.String(length=36), unique=True, nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(["service_instance_id"], ["service_instances.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_artifacts_service_instance_id", "artifacts", ["service_instance_id"], unique=False
    )
    op.create_index(
        "ix_artifacts_quarantine_id", "artifacts", ["quarantine_id"], unique=True
    )

    op.create_table(
        "canary_tokens",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("deployment_id", sa.String(length=36), nullable=False),
        sa.Column("service_instance_id", sa.String(length=36), nullable=False),
        sa.Column("artifact_id", sa.String(length=36), nullable=False),
        sa.Column("public_registration_id", sa.String(length=64), unique=True, nullable=False),
        sa.Column("token_type", sa.String(length=32), nullable=False),
        sa.Column("state", sa.String(length=32), nullable=False),
        sa.Column("memo", sa.String(length=128), nullable=False),
        sa.Column("material", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.Column("planted_at", sa.DateTime(), nullable=True),
        sa.Column("triggered_at", sa.DateTime(), nullable=True),
        sa.ForeignKeyConstraint(["deployment_id"], ["deployments.id"]),
        sa.ForeignKeyConstraint(["service_instance_id"], ["service_instances.id"]),
        sa.ForeignKeyConstraint(["artifact_id"], ["artifacts.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_canary_tokens_deployment_id", "canary_tokens", ["deployment_id"], unique=False
    )
    op.create_index(
        "ix_canary_tokens_service_instance_id",
        "canary_tokens",
        ["service_instance_id"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index(
        "ix_canary_tokens_service_instance_id", table_name="canary_tokens"
    )
    op.drop_index(
        "ix_canary_tokens_deployment_id", table_name="canary_tokens"
    )
    op.drop_table("canary_tokens")
    op.drop_index(
        "ix_artifacts_quarantine_id", table_name="artifacts"
    )
    op.drop_index(
        "ix_artifacts_service_instance_id", table_name="artifacts"
    )
    op.drop_table("artifacts")
