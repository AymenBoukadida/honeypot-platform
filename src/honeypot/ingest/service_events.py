import hashlib
import json
import zlib
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Annotated, Any, Callable, Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session as OrmSession

from honeypot.models import (
    Event,
    IngestionReceipt,
    RawPayload,
    ServiceInstance,
    Session as SessionRecord,
    new_id,
    utc_now,
)
from honeypot.schemas import ServiceEventEnvelope
from honeypot.security import hash_service_token, verify_service_token

MAX_BODY_BYTES = 1024 * 1024
SOURCE = "service_event"
RAW_ENCODING = "zlib"

IngestStatus = Literal["created", "duplicate"]


@dataclass(frozen=True, slots=True)
class IngestResult:
    status: IngestStatus
    ingestion_id: str
    event_id: str | None

    @property
    def created(self) -> bool:
        return self.status == "created"


def ingest_service_event(
    session: OrmSession,
    service_instance: ServiceInstance,
    envelope: ServiceEventEnvelope,
    raw_body: bytes,
) -> IngestResult:
    """Record one event and its compressed body, deduplicating on ingestion_id.

    The caller owns the transaction and must commit. All writes for this event
    happen inside a savepoint, so a conflict rolls back only this event while
    leaving the caller's transaction usable.

    A first-attempt conflict can come from another writer inserting the same
    decoy session. In that case the winner's session is visible after the
    savepoint rollback, so the event is retried once against it. A conflict on
    the ingestion receipt is reported as a duplicate instead.
    """
    ingestion_id = envelope.ingestion_id
    existing = _find_receipt(session, ingestion_id)
    if existing is not None:
        return _duplicate(ingestion_id, existing)

    try:
        return _write_event(session, service_instance, envelope, raw_body)
    except IntegrityError:
        existing = _find_receipt(session, ingestion_id)
        if existing is not None:
            return _duplicate(ingestion_id, existing)

        session_record = _find_session(
            session, service_instance, envelope.session_id
        )
        if session_record is None:
            raise
        return _write_event(
            session,
            service_instance,
            envelope,
            raw_body,
            session_record=session_record,
        )


def _write_event(
    session: OrmSession,
    service_instance: ServiceInstance,
    envelope: ServiceEventEnvelope,
    raw_body: bytes,
    session_record: SessionRecord | None = None,
) -> IngestResult:
    ingestion_id = envelope.ingestion_id
    with session.begin_nested():
        occurred_at = _naive_utc(envelope.occurred_at)
        if session_record is None:
            session_record = _resolve_session(
                session, service_instance, envelope, occurred_at
            )
        else:
            _touch_session(session_record, envelope, occurred_at)

        event_id = new_id()
        payload_hash = hashlib.sha256(raw_body).hexdigest()
        raw_payload = RawPayload(
            id=new_id(),
            owner_kind=SOURCE,
            owner_id=event_id,
            encoding=RAW_ENCODING,
            sha256=payload_hash,
            original_size=len(raw_body),
            body=zlib.compress(raw_body),
        )
        event = Event(
            id=event_id,
            service_instance_id=service_instance.id,
            session=session_record,
            ingestion_id=ingestion_id,
            event_type=envelope.event_type,
            occurred_at=occurred_at,
            received_at=utc_now(),
            source_ip=envelope.source_ip,
            source_port=envelope.source_port,
            destination_port=envelope.destination_port,
            username=envelope.username,
            normalized=envelope.normalized,
            raw_payload=raw_payload,
        )
        receipt = IngestionReceipt(
            source=SOURCE,
            deduplication_key=ingestion_id,
            payload_hash=payload_hash,
            result="created",
            event_id=event_id,
        )
        session.add_all([raw_payload, event, receipt])
        session.flush()
        _increment_service_counters(session, service_instance, occurred_at)

    return IngestResult(status="created", ingestion_id=ingestion_id, event_id=event_id)


def _find_receipt(session: OrmSession, ingestion_id: str) -> IngestionReceipt | None:
    return session.scalar(
        select(IngestionReceipt).where(
            IngestionReceipt.deduplication_key == ingestion_id
        )
    )


def _duplicate(ingestion_id: str, receipt: IngestionReceipt) -> IngestResult:
    return IngestResult(
        status="duplicate", ingestion_id=ingestion_id, event_id=receipt.event_id
    )


def _find_session(
    session: OrmSession,
    service_instance: ServiceInstance,
    external_id: str | None,
) -> SessionRecord | None:
    if external_id is None:
        return None
    return session.scalar(
        select(SessionRecord).where(
            SessionRecord.service_instance_id == service_instance.id,
            SessionRecord.external_id == external_id,
        )
    )


def _resolve_session(
    session: OrmSession,
    service_instance: ServiceInstance,
    envelope: ServiceEventEnvelope,
    occurred_at: datetime,
) -> SessionRecord | None:
    record = _find_session(session, service_instance, envelope.session_id)
    if record is None:
        if envelope.session_id is None:
            return None
        record = SessionRecord(
            id=new_id(),
            service_instance_id=service_instance.id,
            external_id=envelope.session_id,
            protocol=_protocol(envelope),
            source_ip=envelope.source_ip,
            source_port=envelope.source_port,
            destination_port=envelope.destination_port,
            started_at=occurred_at,
            ended_at=occurred_at,
        )
        session.add(record)
        return record

    _touch_session(record, envelope, occurred_at)
    return record


def _touch_session(
    record: SessionRecord,
    envelope: ServiceEventEnvelope,
    occurred_at: datetime,
) -> None:
    if record.ended_at is None or occurred_at > record.ended_at:
        record.ended_at = occurred_at
    if record.source_ip is None and envelope.source_ip is not None:
        record.source_ip = envelope.source_ip
    if record.source_port is None and envelope.source_port is not None:
        record.source_port = envelope.source_port
    if record.destination_port is None and envelope.destination_port is not None:
        record.destination_port = envelope.destination_port


def _increment_service_counters(
    session: "OrmSession",
    service_instance: ServiceInstance,
    occurred_at: datetime,
) -> None:
    if service_instance.event_count is None:
        service_instance.event_count = 0
    service_instance.event_count += 1
    if (
        service_instance.last_activity_at is None
        or occurred_at > service_instance.last_activity_at
    ):
        service_instance.last_activity_at = occurred_at

def _protocol(envelope: ServiceEventEnvelope) -> str | None:
    protocol = envelope.normalized.get("protocol")
    return protocol if isinstance(protocol, str) else None


def _naive_utc(value: datetime) -> datetime:
    return value.astimezone(UTC).replace(tzinfo=None)


def build_router(session_dependency: Callable[..., Any]) -> APIRouter:
    router = APIRouter()

    @router.post("/internal/v1/events")
    async def ingest_event(
        request: Request,
        session: Annotated[OrmSession, Depends(session_dependency)],
    ) -> JSONResponse:
        instance = _authenticate(session, request.headers.get("authorization"))
        if instance is None:
            raise HTTPException(
                status_code=401,
                detail="unauthorized",
                headers={"WWW-Authenticate": "Bearer"},
            )

        body = await _read_body(request)
        envelope = _parse_envelope(body)
        if envelope is None:
            raise HTTPException(status_code=422, detail="invalid envelope")

        result = ingest_service_event(session, instance, envelope, body)
        session.commit()

        status_code = 201 if result.created else 200
        return JSONResponse(
            status_code=status_code,
            content={
                "status": result.status,
                "ingestion_id": result.ingestion_id,
                "event_id": result.event_id,
            },
        )

    return router


def _authenticate(
    session: OrmSession, authorization: str | None
) -> ServiceInstance | None:
    token = _bearer_token(authorization)
    if token is None:
        return None

    instance = session.scalar(
        select(ServiceInstance).where(
            ServiceInstance.token_hash == hash_service_token(token),
            ServiceInstance.is_enabled.is_(True),
        )
    )
    if instance is None or not verify_service_token(token, instance.token_hash):
        return None
    return instance


def _bearer_token(authorization: str | None) -> str | None:
    if not authorization:
        return None
    scheme, _, value = authorization.partition(" ")
    if scheme.lower() != "bearer":
        return None
    token = value.strip()
    return token or None


async def _read_body(request: Request) -> bytes:
    declared = request.headers.get("content-length")
    if declared is not None:
        try:
            declared_length = int(declared)
        except ValueError:
            declared_length = 0
        if declared_length > MAX_BODY_BYTES:
            raise HTTPException(status_code=413, detail="payload too large")

    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > MAX_BODY_BYTES:
            raise HTTPException(status_code=413, detail="payload too large")
        chunks.append(chunk)
    return b"".join(chunks)


def _parse_envelope(body: bytes) -> ServiceEventEnvelope | None:
    try:
        payload = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    try:
        return ServiceEventEnvelope.model_validate(payload)
    except ValidationError:
        return None
