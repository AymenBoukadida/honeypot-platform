from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def new_id() -> str:
    return str(uuid.uuid4())


def utc_now() -> datetime:
    """Return the current UTC time as a naive datetime for SQLite storage."""
    return datetime.now(UTC).replace(tzinfo=None)


class Base(DeclarativeBase):
    pass


class Deployment(Base):
    __tablename__ = "deployments"
    __table_args__ = (UniqueConstraint("name", name="uq_deployments_name"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utc_now)

    service_instances: Mapped[list[ServiceInstance]] = relationship(
        back_populates="deployment"
    )
    canary_tokens: Mapped[list["CanaryToken"]] = relationship(
        back_populates="deployment"
    )


class ServiceInstance(Base):
    __tablename__ = "service_instances"
    __table_args__ = (
        UniqueConstraint(
            "deployment_id", "name", name="uq_service_instances_deployment_name"
        ),
        UniqueConstraint("token_hash", name="uq_service_instances_token_hash"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    deployment_id: Mapped[str] = mapped_column(
        ForeignKey("deployments.id"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    service_type: Mapped[str] = mapped_column(String(64), nullable=False)
    pack_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    hostname: Mapped[str | None] = mapped_column(String(255))
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    is_enabled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default="1"
    )
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utc_now)
    event_count: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0
    )
    last_activity_at: Mapped[datetime | None] = mapped_column(
        DateTime, nullable=True
    )

    deployment: Mapped[Deployment] = relationship(back_populates="service_instances")
    artifacts: Mapped[list["Artifact"]] = relationship(back_populates="service_instance")
    canary_tokens: Mapped[list["CanaryToken"]] = relationship(
        back_populates="service_instance"
    )
    sessions: Mapped[list[Session]] = relationship(back_populates="service_instance")
    events: Mapped[list[Event]] = relationship(back_populates="service_instance")


class Session(Base):
    __tablename__ = "sessions"
    __table_args__ = (
        UniqueConstraint(
            "service_instance_id",
            "external_id",
            name="uq_sessions_service_instance_external_id",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    service_instance_id: Mapped[str] = mapped_column(
        ForeignKey("service_instances.id"), nullable=False, index=True
    )
    external_id: Mapped[str | None] = mapped_column(String(128))
    protocol: Mapped[str | None] = mapped_column(String(32))
    source_ip: Mapped[str | None] = mapped_column(String(45))
    source_port: Mapped[int | None] = mapped_column(Integer)
    destination_port: Mapped[int | None] = mapped_column(Integer)
    started_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, index=True)
    ended_at: Mapped[datetime | None] = mapped_column(DateTime)
    parser_metadata: Mapped[dict[str, Any]] = mapped_column(
        JSON, nullable=False, default=dict
    )
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utc_now)

    service_instance: Mapped[ServiceInstance] = relationship(back_populates="sessions")
    events: Mapped[list[Event]] = relationship(back_populates="session")


class RawPayload(Base):
    """Compressed original body shared by service events and Nest callbacks."""

    __tablename__ = "raw_payloads"
    __table_args__ = (Index("ix_raw_payloads_owner", "owner_kind", "owner_id"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    owner_kind: Mapped[str] = mapped_column(String(32), nullable=False)
    owner_id: Mapped[str] = mapped_column(String(36), nullable=False)
    encoding: Mapped[str] = mapped_column(String(16), nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    original_size: Mapped[int] = mapped_column(Integer, nullable=False, index=True)
    body: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=utc_now, index=True
    )


class Event(Base):
    __tablename__ = "events"
    __table_args__ = (
        UniqueConstraint("ingestion_id", name="uq_events_ingestion_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    service_instance_id: Mapped[str] = mapped_column(
        ForeignKey("service_instances.id"), nullable=False, index=True
    )
    session_id: Mapped[str | None] = mapped_column(
        ForeignKey("sessions.id"), index=True
    )
    ingestion_id: Mapped[str] = mapped_column(String(128), nullable=False)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    occurred_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, index=True
    )
    received_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=utc_now, index=True
    )
    source_ip: Mapped[str | None] = mapped_column(String(45))
    source_port: Mapped[int | None] = mapped_column(Integer)
    destination_port: Mapped[int | None] = mapped_column(Integer)
    username: Mapped[str | None] = mapped_column(String(256))
    normalized: Mapped[dict[str, Any]] = mapped_column(
        JSON, nullable=False, default=dict
    )
    raw_payload_id: Mapped[str | None] = mapped_column(ForeignKey("raw_payloads.id"))

    service_instance: Mapped[ServiceInstance] = relationship(back_populates="events")
    session: Mapped[Session | None] = relationship(back_populates="events")
    raw_payload: Mapped[RawPayload | None] = relationship()


class IngestionReceipt(Base):
    __tablename__ = "ingestion_receipts"
    __table_args__ = (
        UniqueConstraint(
            "deduplication_key", name="uq_ingestion_receipts_deduplication_key"
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    source: Mapped[str] = mapped_column(String(32), nullable=False)
    deduplication_key: Mapped[str] = mapped_column(String(128), nullable=False)
    payload_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    result: Mapped[str] = mapped_column(String(16), nullable=False)
    event_id: Mapped[str | None] = mapped_column(String(36))
    created_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=utc_now, index=True
    )


class Artifact(Base):
    __tablename__ = "artifacts"

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=new_id
    )
    service_instance_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("service_instances.id"), nullable=False, index=True
    )
    template_name: Mapped[str] = mapped_column(String(128), nullable=False)
    content_template: Mapped[str] = mapped_column(Text, nullable=False)
    display_name: Mapped[str] = mapped_column(String(128), nullable=False)
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    content_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    size: Mapped[int] = mapped_column(Integer, nullable=False)
    quarantine_id: Mapped[str] = mapped_column(
        String(36), unique=True, nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=utc_now
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=utc_now, onupdate=utc_now
    )

    service_instance: Mapped[ServiceInstance] = relationship(
        back_populates="artifacts"
    )
    canary_tokens: Mapped[list["CanaryToken"]] = relationship(
        back_populates="artifact"
    )


class CanaryHit(Base):
    __tablename__ = "canary_hits"

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=new_id
    )
    token_id: Mapped[str | None] = mapped_column(
        String(36),
        ForeignKey("canary_tokens.id"),
        nullable=True,
        index=True,
    )
    kind: Mapped[str] = mapped_column(
        String(32), nullable=False
    )  # one of: hit, provider_notice, validation
    provider_token_sha256: Mapped[str] = mapped_column(
        String(64), nullable=False
    )
    memo: Mapped[str] = mapped_column(String(128), nullable=False)
    token_type: Mapped[str | None] = mapped_column(String(32), nullable=True)
    channel: Mapped[str | None] = mapped_column(String(32), nullable=True)
    provider_time: Mapped[datetime | None] = mapped_column(
        DateTime, nullable=True
    )
    received_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=utc_now
    )
    source_ip: Mapped[str | None] = mapped_column(String(45), nullable=True)
    source_data: Mapped[dict[str, Any]] = mapped_column(
        JSON, nullable=False, default=dict
    )
    additional_data: Mapped[dict[str, Any]] = mapped_column(
        JSON, nullable=False, default=dict
    )
    raw_payload_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("raw_payloads.id"), nullable=True, index=True
    )
    dedupe_key: Mapped[str] = mapped_column(
        String(64), unique=True, nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=utc_now
    )

    token: Mapped["CanaryToken | None"] = relationship(
        back_populates="canary_hits"
    )


class Alert(Base):
    __tablename__ = "alerts"

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=new_id
    )
    rule_id: Mapped[str] = mapped_column(
        String(64), nullable=False, index=True
    )
    severity: Mapped[str] = mapped_column(
        String(16), nullable=False
    )
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    token_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("canary_tokens.id"), nullable=True, index=True
    )
    event_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("events.id"), nullable=True, index=True
    )
    session_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("sessions.id"), nullable=True
    )
    source_ip: Mapped[str | None] = mapped_column(String(45), nullable=True)
    details: Mapped[dict[str, Any]] = mapped_column(
        JSON, nullable=False, default=dict
    )
    state: Mapped[str] = mapped_column(
        String(16), nullable=False, default="open"
    )
    delivery_state: Mapped[dict[str, Any]] = mapped_column(
        JSON, nullable=False, default=dict
    )
    dedupe_key: Mapped[str | None] = mapped_column(
        String(64), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=utc_now
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=utc_now, onupdate=utc_now
    )
    acknowledged_at: Mapped[datetime | None] = mapped_column(
        DateTime, nullable=True
    )

    __table_args__ = (
        UniqueConstraint("dedupe_key", name="uq_alerts_dedupe_key"),
    )


class RetentionRun(Base):
    __tablename__ = "retention_runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ran_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    reason: Mapped[str] = mapped_column(String(32), nullable=False)
    deleted: Mapped[dict[str, Any]] = mapped_column(
        JSON, nullable=False, default=dict
    )
    freed_bytes: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, server_default=text("CURRENT_TIMESTAMP")
    )


class CanaryToken(Base):
    __tablename__ = "canary_tokens"

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=new_id
    )
    deployment_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("deployments.id"), nullable=False, index=True
    )
    service_instance_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("service_instances.id"), nullable=False, index=True
    )
    artifact_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("artifacts.id"), nullable=False
    )
    public_registration_id: Mapped[str] = mapped_column(
        String(64), unique=True, nullable=False
    )
    token_type: Mapped[str] = mapped_column(String(32), nullable=False)
    state: Mapped[str] = mapped_column(String(32), nullable=False)
    memo: Mapped[str] = mapped_column(String(128), nullable=False)
    material: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=utc_now
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=utc_now, onupdate=utc_now
    )
    planted_at: Mapped[datetime | None] = mapped_column(
        DateTime, nullable=True
    )
    triggered_at: Mapped[datetime | None] = mapped_column(
        DateTime, nullable=True
    )
    hit_count: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0
    )
    last_hit_at: Mapped[datetime | None] = mapped_column(
        DateTime, nullable=True
    )

    deployment: Mapped["Deployment"] = relationship(
        back_populates="canary_tokens"
    )
    service_instance: Mapped["ServiceInstance"] = relationship(
        back_populates="canary_tokens"
    )
    artifact: Mapped["Artifact"] = relationship(
        back_populates="canary_tokens"
    )
    canary_hits: Mapped[list["CanaryHit"]] = relationship(
        back_populates="token"
    )
