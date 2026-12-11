"""Shared fixtures for the retention and export tests."""

from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session as OrmSession

from honeypot.artifacts import ArtifactStore
from honeypot.models import (
    Alert,
    Artifact,
    Base,
    CanaryHit,
    CanaryToken,
    Deployment,
    Event,
    RawPayload,
    ServiceInstance,
    new_id,
    utc_now,
)
from honeypot.models import Session as SessionRecord
from honeypot.settings import Settings


def build_service(session: OrmSession, name: str = "decoy") -> ServiceInstance:
    deployment = Deployment(name=f"deploy-{name}", created_at=utc_now())
    session.add(deployment)
    session.flush()
    service = ServiceInstance(
        deployment_id=deployment.id,
        name=name,
        service_type="http",
        token_hash=f"hash-{name}",
        created_at=utc_now(),
    )
    session.add(service)
    session.flush()
    return service


def make_event(
    session: OrmSession,
    service: ServiceInstance,
    *,
    occurred_at: datetime,
    event_type: str = "request",
    source_ip: str = "203.0.113.10",
    normalized: dict | None = None,
    session_id: str | None = None,
    raw_payload_id: str | None = None,
) -> Event:
    event = Event(
        service_instance_id=service.id,
        session_id=session_id,
        ingestion_id=new_id(),
        event_type=event_type,
        occurred_at=occurred_at,
        received_at=occurred_at,
        source_ip=source_ip,
        normalized=normalized or {},
        raw_payload_id=raw_payload_id,
    )
    session.add(event)
    session.flush()
    return event


def make_payload(session: OrmSession, owner_id: str, body: bytes = b"body") -> RawPayload:
    payload = RawPayload(
        owner_kind="event",
        owner_id=owner_id,
        encoding="gzip",
        sha256="a" * 64,
        original_size=len(body),
        body=body,
    )
    session.add(payload)
    session.flush()
    return payload


def make_token(
    session: OrmSession,
    service: ServiceInstance,
    artifact: Artifact,
    *,
    hit_count: int = 1,
) -> CanaryToken:
    token = CanaryToken(
        deployment_id=service.deployment_id,
        service_instance_id=service.id,
        artifact_id=artifact.id,
        public_registration_id=new_id(),
        token_type="web_bug",
        state="triggered",
        memo="hp_deploy_artifact",
        material="secret-material",
        created_at=utc_now(),
        updated_at=utc_now(),
        hit_count=hit_count,
    )
    session.add(token)
    session.flush()
    return token


def make_artifact(
    session: OrmSession, service: ServiceInstance, store: ArtifactStore
) -> Artifact:
    stored = store.store(__import__("io").BytesIO(b"planted"), "invoice.csv")
    artifact = Artifact(
        service_instance_id=service.id,
        template_name="invoice",
        content_template="planted",
        display_name="invoice.csv",
        version=1,
        content_sha256=stored.sha256,
        size=stored.size,
        quarantine_id=stored.artifact_id,
        created_at=utc_now(),
        updated_at=utc_now(),
    )
    session.add(artifact)
    session.flush()
    return artifact


@pytest.fixture
def file_session(tmp_path: Path):
    data_dir = tmp_path / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    engine = create_engine(f"sqlite+pysqlite:///{data_dir / 'honeypot.db'}")
    Base.metadata.create_all(engine)
    with OrmSession(engine) as session:
        yield session
        session.rollback()
    engine.dispose()


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return replace(
        Settings.for_test(tmp_path / "data"),
        database_budget_bytes=8 * 1024 * 1024 * 1024,
        artifact_quota_bytes=1024 * 1024 * 1024,
    )


@pytest.fixture
def store(tmp_path: Path) -> ArtifactStore:
    return ArtifactStore(tmp_path / "store")


@pytest.fixture
def retention_world(file_session, settings, store):
    now = utc_now()
    service = build_service(file_session)
    artifact = make_artifact(file_session, service, store)
    token = make_token(file_session, service, artifact)

    old_payload = make_payload(file_session, "old-event")
    old_event = make_event(
        file_session,
        service,
        occurred_at=now - timedelta(days=31),
        raw_payload_id=old_payload.id,
    )
    new_event = make_event(
        file_session,
        service,
        occurred_at=now - timedelta(days=1),
    )

    old_hit = CanaryHit(
        token_id=token.id,
        kind="hit",
        provider_token_sha256="b" * 64,
        memo=token.memo,
        token_type=token.token_type,
        received_at=now - timedelta(days=31),
        source_ip="203.0.113.99",
        source_data={},
        additional_data={},
        dedupe_key=new_id(),
        created_at=now - timedelta(days=31),
    )
    file_session.add(old_hit)
    file_session.flush()

    return {
        "session": file_session,
        "settings": settings,
        "store": store,
        "now": now,
        "service": service,
        "artifact": artifact,
        "token": token,
        "old_payload": old_payload,
        "old_event": old_event,
        "new_event": new_event,
        "old_hit": old_hit,
    }


@pytest.fixture
def export_world(file_session, store):
    service = build_service(file_session, "export")
    artifact = make_artifact(file_session, service, store)
    token = make_token(file_session, service, artifact)

    session_row = SessionRecord(
        service_instance_id=service.id,
        external_id="ext-1",
        protocol="http",
        source_ip="203.0.113.44",
        started_at=utc_now() - timedelta(hours=2),
        parser_metadata={"agent": "curl"},
    )
    file_session.add(session_row)
    file_session.flush()

    event = make_event(
        file_session,
        service,
        occurred_at=utc_now() - timedelta(hours=1),
        source_ip="203.0.113.44",
        normalized={
            "password": "hunter2",
            "Authorization": "Bearer abc",
            "token": "provider-token",
            "manage_url": "https://canarytokens.org/manage/secret",
            "long_field": "x" * 2500,
            "path": "/admin",
        },
        session_id=session_row.id,
    )
    make_event(file_session, service, occurred_at=utc_now(), source_ip="198.51.100.7")

    hit = CanaryHit(
        token_id=token.id,
        kind="hit",
        provider_token_sha256="c" * 64,
        memo=token.memo,
        token_type=token.token_type,
        received_at=utc_now(),
        source_ip="203.0.113.44",
        source_data={"manage_url": "https://canarytokens.org/manage/secret"},
        additional_data={},
        dedupe_key=new_id(),
        created_at=utc_now(),
    )
    file_session.add(hit)

    alert = Alert(
        rule_id="canary_triggered",
        severity="high",
        title="Canary token triggered",
        reason="hit",
        token_id=token.id,
        session_id=session_row.id,
        source_ip="203.0.113.44",
        details={"manage_url": "https://canarytokens.org/manage/secret"},
        state="open",
        delivery_state={},
        dedupe_key=new_id(),
        created_at=utc_now(),
        updated_at=utc_now(),
    )
    file_session.add(alert)
    file_session.flush()

    return {
        "session": file_session,
        "store": store,
        "service": service,
        "artifact": artifact,
        "token": token,
        "session_row": session_row,
        "event": event,
        "hit": hit,
        "alert": alert,
    }
