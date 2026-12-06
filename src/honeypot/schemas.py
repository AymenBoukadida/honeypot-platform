from __future__ import annotations

import ipaddress
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator


class ServiceEventEnvelope(BaseModel):
    """Normalized event emitted by a decoy service adapter."""

    model_config = ConfigDict(extra="forbid")

    ingestion_id: str = Field(min_length=1, max_length=128)
    event_type: str = Field(min_length=1, max_length=64)
    occurred_at: datetime
    session_id: str | None = Field(default=None, max_length=128)
    source_ip: str | None = None
    source_port: int | None = Field(default=None, ge=0, le=65535)
    destination_port: int | None = Field(default=None, ge=0, le=65535)
    username: str | None = Field(default=None, max_length=256)
    normalized: dict[str, Any] = Field(default_factory=dict)
    raw: Any = None

    @field_validator("occurred_at")
    @classmethod
    def _require_utc(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            return value.replace(tzinfo=UTC)
        return value.astimezone(UTC)

    @field_validator("source_ip")
    @classmethod
    def _valid_ip(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return str(ipaddress.ip_address(value))
