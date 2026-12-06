"""core schema

Revision ID: 0001
Revises:
Create Date: 2026-12-06
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0001"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "deployments",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("name", name="uq_deployments_name"),
    )

    op.create_table(
        "service_instances",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("deployment_id", sa.String(length=36), nullable=False),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("service_type", sa.String(length=64), nullable=False),
        sa.Column("hostname", sa.String(length=255), nullable=True),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column(
            "is_enabled", sa.Boolean(), server_default=sa.text("1"), nullable=False
        ),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(["deployment_id"], ["deployments.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "deployment_id", "name", name="uq_service_instances_deployment_name"
        ),
        sa.UniqueConstraint("token_hash", name="uq_service_instances_token_hash"),
    )
    op.create_index(
        "ix_service_instances_deployment_id",
        "service_instances",
        ["deployment_id"],
        unique=False,
    )

    op.create_table(
        "sessions",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("service_instance_id", sa.String(length=36), nullable=False),
        sa.Column("external_id", sa.String(length=128), nullable=True),
        sa.Column("protocol", sa.String(length=32), nullable=True),
        sa.Column("source_ip", sa.String(length=45), nullable=True),
        sa.Column("source_port", sa.Integer(), nullable=True),
        sa.Column("destination_port", sa.Integer(), nullable=True),
        sa.Column("started_at", sa.DateTime(), nullable=False),
        sa.Column("ended_at", sa.DateTime(), nullable=True),
        sa.Column("parser_metadata", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(["service_instance_id"], ["service_instances.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "service_instance_id",
            "external_id",
            name="uq_sessions_service_instance_external_id",
        ),
    )
    op.create_index(
        "ix_sessions_service_instance_id",
        "sessions",
        ["service_instance_id"],
        unique=False,
    )
    op.create_index("ix_sessions_started_at", "sessions", ["started_at"], unique=False)

    op.create_table(
        "raw_payloads",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("owner_kind", sa.String(length=32), nullable=False),
        sa.Column("owner_id", sa.String(length=36), nullable=False),
        sa.Column("encoding", sa.String(length=16), nullable=False),
        sa.Column("sha256", sa.String(length=64), nullable=False),
        sa.Column("original_size", sa.Integer(), nullable=False),
        sa.Column("body", sa.LargeBinary(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_raw_payloads_owner", "raw_payloads", ["owner_kind", "owner_id"], unique=False
    )
    op.create_index(
        "ix_raw_payloads_original_size", "raw_payloads", ["original_size"], unique=False
    )
    op.create_index(
        "ix_raw_payloads_created_at", "raw_payloads", ["created_at"], unique=False
    )

    op.create_table(
        "events",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("service_instance_id", sa.String(length=36), nullable=False),
        sa.Column("session_id", sa.String(length=36), nullable=True),
        sa.Column("ingestion_id", sa.String(length=128), nullable=False),
        sa.Column("event_type", sa.String(length=64), nullable=False),
        sa.Column("occurred_at", sa.DateTime(), nullable=False),
        sa.Column("received_at", sa.DateTime(), nullable=False),
        sa.Column("source_ip", sa.String(length=45), nullable=True),
        sa.Column("source_port", sa.Integer(), nullable=True),
        sa.Column("destination_port", sa.Integer(), nullable=True),
        sa.Column("username", sa.String(length=256), nullable=True),
        sa.Column("normalized", sa.JSON(), nullable=False),
        sa.Column("raw_payload_id", sa.String(length=36), nullable=True),
        sa.ForeignKeyConstraint(["raw_payload_id"], ["raw_payloads.id"]),
        sa.ForeignKeyConstraint(["service_instance_id"], ["service_instances.id"]),
        sa.ForeignKeyConstraint(["session_id"], ["sessions.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("ingestion_id", name="uq_events_ingestion_id"),
    )
    op.create_index(
        "ix_events_service_instance_id",
        "events",
        ["service_instance_id"],
        unique=False,
    )
    op.create_index("ix_events_session_id", "events", ["session_id"], unique=False)
    op.create_index("ix_events_event_type", "events", ["event_type"], unique=False)
    op.create_index("ix_events_occurred_at", "events", ["occurred_at"], unique=False)
    op.create_index("ix_events_received_at", "events", ["received_at"], unique=False)

    op.create_table(
        "ingestion_receipts",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("source", sa.String(length=32), nullable=False),
        sa.Column("deduplication_key", sa.String(length=128), nullable=False),
        sa.Column("payload_hash", sa.String(length=64), nullable=False),
        sa.Column("result", sa.String(length=16), nullable=False),
        sa.Column("event_id", sa.String(length=36), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "deduplication_key", name="uq_ingestion_receipts_deduplication_key"
        ),
    )
    op.create_index(
        "ix_ingestion_receipts_created_at",
        "ingestion_receipts",
        ["created_at"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index(
        "ix_ingestion_receipts_created_at", table_name="ingestion_receipts"
    )
    op.drop_table("ingestion_receipts")

    op.drop_index("ix_events_received_at", table_name="events")
    op.drop_index("ix_events_occurred_at", table_name="events")
    op.drop_index("ix_events_event_type", table_name="events")
    op.drop_index("ix_events_session_id", table_name="events")
    op.drop_index("ix_events_service_instance_id", table_name="events")
    op.drop_table("events")

    op.drop_index("ix_raw_payloads_created_at", table_name="raw_payloads")
    op.drop_index("ix_raw_payloads_original_size", table_name="raw_payloads")
    op.drop_index("ix_raw_payloads_owner", table_name="raw_payloads")
    op.drop_table("raw_payloads")

    op.drop_index("ix_sessions_started_at", table_name="sessions")
    op.drop_index("ix_sessions_service_instance_id", table_name="sessions")
    op.drop_table("sessions")

    op.drop_index(
        "ix_service_instances_deployment_id", table_name="service_instances"
    )
    op.drop_table("service_instances")

    op.drop_table("deployments")
