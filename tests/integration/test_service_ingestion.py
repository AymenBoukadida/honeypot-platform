from __future__ import annotations

import hashlib
import json
import zlib
from collections.abc import Iterator
from datetime import datetime
from pathlib import Path

import pytest
from alembic import command as alembic_command
from alembic.config import Config as AlembicConfig
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from honeypot.app import create_app
from honeypot.ingest import service_events
from honeypot.ingest.service_events import ingest_service_event
from honeypot.models import (
    Deployment,
    Event,
    IngestionReceipt,
    RawPayload,
    ServiceInstance,
)
from honeypot.models import Session as SessionRecord
from honeypot.schemas import ServiceEventEnvelope
from honeypot.security import hash_service_token
from honeypot.settings import Settings

REPO_ROOT = Path(__file__).resolve().parents[2]
SERVICE_TOKEN = "svc_ingest_9f2b6c1d4a8e7f30b5c9d6e2a1f4b8c7"
AUTH_HEADERS = {"Authorization": f"Bearer {SERVICE_TOKEN}"}


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return Settings.for_test(tmp_path / "data")


@pytest.fixture
def migrated(settings: Settings, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HP_DATA_DIR", str(settings.data_dir))
    monkeypatch.setenv("HP_ADMIN_PASSWORD_HASH", "test-admin-password-hash")
    monkeypatch.setenv("HP_SESSION_SECRET", "test-session-secret")
    monkeypatch.setenv("HP_NEST_WEBHOOK_SECRET", "test-nest-webhook-secret")
    monkeypatch.setenv("HP_DECOY_HOSTNAME", "decoy.invalid")
    monkeypatch.setenv("HP_HOOKS_HOSTNAME", "hooks.invalid")
    alembic_command.upgrade(AlembicConfig(str(REPO_ROOT / "alembic.ini")), "head")


@pytest.fixture
def app(settings: Settings, migrated: None):
    application = create_app(settings)
    try:
        yield application
    finally:
        application.state.engine.dispose()


@pytest.fixture
def client(app) -> Iterator[TestClient]:
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture
def service_token() -> str:
    return SERVICE_TOKEN


@pytest.fixture
def service_instance(app, service_token: str) -> str:
    with Session(app.state.engine) as session:
        deployment = Deployment(name="default")
        instance = ServiceInstance(
            deployment=deployment,
            name="cowrie-1",
            service_type="cowrie",
            token_hash=hash_service_token(service_token),
        )
        session.add(instance)
        session.commit()
        instance_id = instance.id
    return instance_id


@pytest.fixture
def db_session(app) -> Iterator[Session]:
    with Session(app.state.engine) as session:
        yield session


def _event_payload(**overrides: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "ingestion_id": "evt-1",
        "event_type": "connect",
        "occurred_at": "2026-12-06T10:00:00Z",
    }
    payload.update(overrides)
    return payload


def _envelope(**overrides: object) -> ServiceEventEnvelope:
    return ServiceEventEnvelope.model_validate(_event_payload(**overrides))


def _event_count(session: Session) -> int:
    return session.scalar(select(func.count()).select_from(Event))


def test_internal_event_requires_service_token(client, service_instance):
    response = client.post("/internal/v1/events", json={"event_type": "connect"})
    assert response.status_code == 401


def test_internal_event_rejects_unknown_token(client, service_instance):
    response = client.post(
        "/internal/v1/events",
        json=_event_payload(),
        headers={"Authorization": "Bearer not-the-token"},
    )
    assert response.status_code == 401


def test_internal_event_is_idempotent(client, service_instance, service_token):
    payload = {"ingestion_id": "evt-1", "event_type": "connect", "occurred_at": "2026-12-06T10:00:00Z"}
    first = client.post("/internal/v1/events", json=payload, headers={"Authorization": f"Bearer {service_token}"})
    second = client.post("/internal/v1/events", json=payload, headers={"Authorization": f"Bearer {service_token}"})
    assert first.status_code == 201
    assert second.status_code == 200
    assert second.json()["status"] == "duplicate"


def test_ingest_updates_service_activity_counters(
    client, service_instance, db_session
):
    first = client.post(
        "/internal/v1/events",
        json=_event_payload(
            ingestion_id="evt-counter-a",
            occurred_at="2026-12-06T10:00:00Z",
        ),
        headers=AUTH_HEADERS,
    )
    second = client.post(
        "/internal/v1/events",
        json=_event_payload(
            ingestion_id="evt-counter-b",
            occurred_at="2026-12-06T12:00:00Z",
        ),
        headers=AUTH_HEADERS,
    )
    assert first.status_code == 201
    assert second.status_code == 201

    db_session.rollback()
    instance = db_session.get(ServiceInstance, service_instance)
    assert instance.event_count == 2
    assert instance.last_activity_at == datetime(2026, 12, 6, 12, 0, 0)


def test_duplicate_does_not_write_event_or_raw_payload(    client, service_instance, db_session
):
    payload = _event_payload()
    assert client.post("/internal/v1/events", json=payload, headers=AUTH_HEADERS).status_code == 201
    assert client.post("/internal/v1/events", json=payload, headers=AUTH_HEADERS).status_code == 200

    assert db_session.scalar(select(func.count()).select_from(Event)) == 1
    assert db_session.scalar(select(func.count()).select_from(RawPayload)) == 1
    assert db_session.scalar(select(func.count()).select_from(IngestionReceipt)) == 1


def test_created_event_stores_normalized_fields_and_compressed_raw(
    client, service_instance, db_session
):
    payload = _event_payload(
        session_id="cowrie-session-1",
        source_ip="203.0.113.10",
        source_port=51000,
        destination_port=2222,
        username="root",
        normalized={"command": "uname -a"},
        raw={"original": True},
    )
    body = json.dumps(payload).encode()
    response = client.post(
        "/internal/v1/events",
        content=body,
        headers={**AUTH_HEADERS, "Content-Type": "application/json"},
    )
    assert response.status_code == 201
    assert response.json()["status"] == "created"

    event = db_session.scalars(select(Event)).one()
    assert event.ingestion_id == "evt-1"
    assert event.event_type == "connect"
    assert event.occurred_at == datetime(2026, 12, 6, 10, 0, 0)
    assert event.source_ip == "203.0.113.10"
    assert event.source_port == 51000
    assert event.destination_port == 2222
    assert event.username == "root"
    assert event.normalized == {"command": "uname -a"}
    assert event.service_instance_id == service_instance

    raw = db_session.scalars(select(RawPayload)).one()
    assert raw.owner_kind == "service_event"
    assert raw.owner_id == event.id
    assert raw.encoding == "zlib"
    assert raw.original_size == len(body)
    assert raw.sha256 == hashlib.sha256(body).hexdigest()
    assert zlib.decompress(raw.body) == body
    assert event.raw_payload_id == raw.id


def test_event_session_id_links_to_session_record(client, service_instance, db_session):
    response = client.post(
        "/internal/v1/events",
        json=_event_payload(session_id="cowrie-session-1", source_ip="203.0.113.10"),
        headers=AUTH_HEADERS,
    )
    assert response.status_code == 201

    session_record = db_session.scalars(select(SessionRecord)).one()
    assert session_record.external_id == "cowrie-session-1"
    assert session_record.source_ip == "203.0.113.10"
    event = db_session.scalars(select(Event)).one()
    assert event.session_id == session_record.id


def test_oversized_body_is_rejected_before_parsing(client, service_instance):
    oversized = b"{" + b" " * (1024 * 1024)
    response = client.post(
        "/internal/v1/events",
        content=oversized,
        headers={**AUTH_HEADERS, "Content-Type": "application/json"},
    )
    assert response.status_code == 413


def test_malformed_json_is_rejected(client, service_instance):
    response = client.post(
        "/internal/v1/events",
        content=b"{not json",
        headers={**AUTH_HEADERS, "Content-Type": "application/json"},
    )
    assert response.status_code == 422


def test_invalid_envelope_is_rejected(client, service_instance):
    response = client.post(
        "/internal/v1/events",
        json={"ingestion_id": "evt-2"},
        headers=AUTH_HEADERS,
    )
    assert response.status_code == 422


def test_service_token_is_stored_only_as_hash(app, service_instance, service_token):
    with Session(app.state.engine) as session:
        instance = session.scalars(select(ServiceInstance)).one()
        assert instance.token_hash != service_token
        assert instance.token_hash == hash_service_token(service_token)


def test_two_events_share_one_session_record(client, service_instance, db_session):
    for ingestion_id in ("evt-shared-a", "evt-shared-b"):
        response = client.post(
            "/internal/v1/events",
            json=_event_payload(
                ingestion_id=ingestion_id,
                session_id="shared-cowrie-session",
            ),
            headers=AUTH_HEADERS,
        )
        assert response.status_code == 201

    assert db_session.scalar(select(func.count()).select_from(SessionRecord)) == 1
    assert _event_count(db_session) == 2


def test_session_insert_conflict_is_recovered_without_dropping_event(
    app, service_instance, db_session, monkeypatch
):
    with Session(app.state.engine) as setup:
        existing = SessionRecord(
            service_instance_id=service_instance,
            external_id="raced-cowrie-session",
            started_at=datetime(2026, 12, 6, 9, 0, 0),
            ended_at=datetime(2026, 12, 6, 9, 0, 0),
        )
        setup.add(existing)
        setup.commit()
        existing_id = existing.id

    original_find_session = service_events._find_session
    calls = {"count": 0}

    def missed_first_lookup(*args, **kwargs):
        calls["count"] += 1
        if calls["count"] == 1:
            return None
        return original_find_session(*args, **kwargs)

    monkeypatch.setattr(service_events, "_find_session", missed_first_lookup)

    with Session(app.state.engine) as session:
        session.add(Deployment(name="caller-deployment"))
        session.flush()
        instance = session.get(ServiceInstance, service_instance)
        envelope = _envelope(
            ingestion_id="evt-raced",
            session_id="raced-cowrie-session",
        )
        result = ingest_service_event(
            session, instance, envelope, envelope.model_dump_json().encode()
        )
        assert result.created
        session.commit()

    assert calls["count"] == 2

    with Session(app.state.engine) as verify:
        assert _event_count(verify) == 1
        assert verify.scalar(select(func.count()).select_from(SessionRecord)) == 1
        event = verify.scalars(select(Event)).one()
        assert event.session_id == existing_id
        assert (
            verify.scalar(
                select(Deployment).where(Deployment.name == "caller-deployment")
            )
            is not None
        )


def test_ingest_leaves_caller_transaction_usable(app, service_instance):
    with Session(app.state.engine) as session:
        session.add(Deployment(name="caller-order"))
        session.flush()
        instance = session.get(ServiceInstance, service_instance)
        envelope = _envelope(ingestion_id="evt-caller")
        result = ingest_service_event(
            session, instance, envelope, envelope.model_dump_json().encode()
        )
        assert result.created
        session.commit()

    with Session(app.state.engine) as verify:
        assert (
            verify.scalar(select(Deployment).where(Deployment.name == "caller-order"))
            is not None
        )
        assert _event_count(verify) == 1


def test_ingest_without_prior_flush_can_be_rolled_back_by_caller(
    app, service_instance
):
    # No flush on the caller's transaction before ingest: the savepoint in
    # ingest_service_event is the first transaction-opening statement, so
    # this only passes if the engine opened a real outer transaction.
    envelope = _envelope(
        ingestion_id="evt-rollback",
        session_id="rollback-cowrie-session",
    )
    body = envelope.model_dump_json().encode()
    with Session(app.state.engine) as session:
        instance = session.get(ServiceInstance, service_instance)
        result = ingest_service_event(session, instance, envelope, body)
        assert result.created
        session.rollback()

        instance = session.get(ServiceInstance, service_instance)
        retry = ingest_service_event(session, instance, envelope, body)
        assert retry.created
        session.commit()

    with Session(app.state.engine) as verify:
        assert _event_count(verify) == 1
        assert verify.scalar(select(func.count()).select_from(RawPayload)) == 1
        assert verify.scalar(select(func.count()).select_from(SessionRecord)) == 1
        assert (
            verify.scalar(select(func.count()).select_from(IngestionReceipt)) == 1
        )


def test_duplicate_ingest_keeps_caller_transaction(
    app, service_instance, db_session
):
    envelope = _envelope(ingestion_id="evt-repeat")
    body = envelope.model_dump_json().encode()
    with Session(app.state.engine) as session:
        instance = session.get(ServiceInstance, service_instance)
        first = ingest_service_event(session, instance, envelope, body)
        second = ingest_service_event(session, instance, envelope, body)
        session.commit()
    assert first.created
    assert not second.created
    assert _event_count(db_session) == 1
    assert db_session.scalar(select(func.count()).select_from(RawPayload)) == 1
