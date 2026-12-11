"""Alerts must be raised by production ingestion, not only by tests."""

from __future__ import annotations

import hashlib
import uuid
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import pytest
from alembic import command as alembic_command
from alembic.config import Config as AlembicConfig
from sqlalchemy import select
from sqlalchemy.orm import Session as OrmSession

from honeypot.alerts import ops
from honeypot.alerts.delivery import WebhookChannel
from honeypot.alerts.notify import deliver_alert_by_id
from honeypot.artifacts import ArtifactStore
from honeypot.db import build_engine
from honeypot.ingest.nest import ingest_nest_callback
from honeypot.ingest.service_events import ingest_service_event
from honeypot.ingest.spool import EventSpool
from honeypot.models import (
    Alert,
    Artifact,
    CanaryToken,
    Deployment,
    ServiceInstance,
    utc_now,
)
from honeypot.retention import RetentionService
from honeypot.schemas import ServiceEventEnvelope
from honeypot.settings import Settings

REPO_ROOT = Path(__file__).resolve().parents[2]
MEMO = "memo-alert-wiring"
MATERIAL = "https://canary.example.com/t/alert"


@pytest.fixture
def settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Settings:
    resolved = Settings.for_test(tmp_path / "data")
    monkeypatch.setenv("HP_DATA_DIR", str(resolved.data_dir))
    monkeypatch.setenv("HP_ADMIN_PASSWORD_HASH", resolved.admin_password_hash)
    monkeypatch.setenv("HP_SESSION_SECRET", resolved.session_secret)
    monkeypatch.setenv("HP_NEST_WEBHOOK_SECRET", resolved.nest_webhook_secret)
    monkeypatch.setenv("HP_DECOY_HOSTNAME", resolved.decoy_hostname)
    monkeypatch.setenv("HP_HOOKS_HOSTNAME", resolved.hooks_hostname)
    alembic_command.upgrade(AlembicConfig(str(REPO_ROOT / "alembic.ini")), "head")
    return resolved


@pytest.fixture
def seeded(settings: Settings) -> dict:
    engine = build_engine(settings)
    try:
        with OrmSession(engine) as session:
            deployment = Deployment(name="default")
            session.add(deployment)
            session.flush()
            service = ServiceInstance(
                deployment_id=deployment.id,
                name="http-decoy",
                service_type="http-decoy",
                pack_id="http-decoy",
                port=8080,
                token_hash="b" * 64,
            )
            session.add(service)
            session.flush()
            artifact = Artifact(
                service_instance_id=service.id,
                template_name="web-bug",
                content_template="<img src='{{token}}'>",
                display_name="index.html",
                content_sha256=hashlib.sha256(b"").hexdigest(),
                size=0,
                quarantine_id=uuid.uuid4().hex,
            )
            session.add(artifact)
            session.flush()
            token = CanaryToken(
                deployment_id=deployment.id,
                service_instance_id=service.id,
                artifact_id=artifact.id,
                public_registration_id=uuid.uuid4().hex,
                token_type="web_bug",
                state="planted",
                memo=MEMO,
                material=MATERIAL,
            )
            session.add(token)
            session.commit()
            return {"service_id": service.id, "token_id": token.id}
    finally:
        engine.dispose()


def test_real_nest_callback_records_a_high_alert(
    settings: Settings, seeded: dict
) -> None:
    engine = build_engine(settings)
    try:
        with OrmSession(engine) as session:
            result = ingest_nest_callback(
                session,
                settings.nest_webhook_secret,
                {
                    "token": MATERIAL,
                    "memo": MEMO,
                    "time": "2026-12-09T10:00:00Z",
                    "src_ip": "203.0.113.5",
                },
                utc_now(),
                EventSpool(settings.data_dir / "spool"),
            )
            session.commit()
            alert = session.scalar(
                select(Alert).where(Alert.token_id == seeded["token_id"])
            )

        assert result.alert_id is not None
        assert alert is not None
        assert alert.severity == "high"
        assert alert.rule_id == "canary_triggered"
    finally:
        engine.dispose()


def test_validation_callback_records_no_alert(
    settings: Settings, seeded: dict
) -> None:
    engine = build_engine(settings)
    try:
        with OrmSession(engine) as session:
            result = ingest_nest_callback(
                session,
                settings.nest_webhook_secret,
                {
                    "token": MATERIAL,
                    "memo": MEMO,
                    "time": "2026-12-09T10:01:00Z",
                    "additional_data": {"validation": True},
                },
                utc_now(),
                EventSpool(settings.data_dir / "spool"),
            )
            session.commit()
            assert session.scalar(select(Alert)) is None

        assert result.alert_id is None
    finally:
        engine.dispose()


def test_download_of_a_tokened_artifact_records_a_medium_alert(
    settings: Settings, seeded: dict
) -> None:
    envelope = ServiceEventEnvelope(
        ingestion_id="evt-alert-download",
        event_type="download_attempt",
        occurred_at=datetime.now(UTC),
        source_ip="203.0.113.9",
        normalized={"name": "index.html", "size": 32},
    )
    engine = build_engine(settings)
    try:
        with OrmSession(engine) as session:
            service = session.get(ServiceInstance, seeded["service_id"])
            result = ingest_service_event(
                session, service, envelope, b'{"name":"index.html"}'
            )
            session.commit()
            alert = session.scalar(select(Alert))

        assert result.alert_id is not None
        assert alert is not None
        assert alert.severity == "medium"
        assert alert.rule_id == "token_artifact_access"
        assert alert.token_id == seeded["token_id"]
    finally:
        engine.dispose()


def test_first_event_of_a_session_records_a_new_session_alert(
    settings: Settings, seeded: dict
) -> None:
    envelope = ServiceEventEnvelope(
        ingestion_id="evt-alert-session",
        event_type="page_view",
        occurred_at=datetime.now(UTC),
        session_id="session-1",
        source_ip="203.0.113.11",
        normalized={"path": "/"},
    )
    engine = build_engine(settings)
    try:
        with OrmSession(engine) as session:
            service = session.get(ServiceInstance, seeded["service_id"])
            result = ingest_service_event(session, service, envelope, b"{}")
            session.commit()
            alert = session.scalar(select(Alert))

        assert result.alert_id is not None
        assert alert is not None
        assert alert.rule_id == "new_service_session"
        assert alert.severity == "low"
    finally:
        engine.dispose()


def test_second_nest_hit_for_same_token_does_not_redeliver_alert(
    settings: Settings, seeded: dict
) -> None:
    engine = build_engine(settings)
    try:
        with OrmSession(engine) as session:
            spool = EventSpool(settings.data_dir / "spool")
            first = ingest_nest_callback(
                session,
                settings.nest_webhook_secret,
                {
                    "token": MATERIAL,
                    "memo": MEMO,
                    "time": "2026-12-09T10:00:00Z",
                    "src_ip": "203.0.113.5",
                },
                utc_now(),
                spool,
            )
            session.commit()
            second = ingest_nest_callback(
                session,
                settings.nest_webhook_secret,
                {
                    "token": MATERIAL,
                    "memo": MEMO,
                    "time": "2026-12-09T10:02:00Z",
                    "src_ip": "203.0.113.6",
                },
                utc_now(),
                spool,
            )
            session.commit()
            alerts = session.scalars(select(Alert)).all()

        assert first.alert_id is not None
        assert second.alert_id is None
        assert len(alerts) == 1
    finally:
        engine.dispose()

def test_operational_alert_is_recorded_once_per_bucket(settings: Settings) -> None:
    engine = build_engine(settings)
    try:
        with OrmSession(engine) as session:
            first, first_created = ops.raise_operational(
                session, "quota_reached", "budget hit"
            )
            session.commit()
            first_id = first.id
            second, second_created = ops.raise_operational(
                session, "quota_reached", "budget hit again"
            )
            session.commit()
            second_id = second.id

        assert first_created is True
        assert second_created is False
        assert first_id == second_id
    finally:
        engine.dispose()


def test_retention_quota_raises_an_operational_alert(
    settings: Settings,
) -> None:
    constrained = replace(settings, database_budget_bytes=1)
    engine = build_engine(constrained)
    try:
        with OrmSession(engine) as session:
            report = RetentionService(
                session,
                ArtifactStore(constrained.data_dir),
                constrained,
            ).prune(utc_now())
            session.commit()
            alert = session.scalar(
                select(Alert).where(Alert.rule_id == "storage_quota_reached")
            )
            severity = alert.severity if alert is not None else None

        assert report.reason == "budget"
        assert report.operational_alert_id is not None
        assert severity == "operational"
    finally:
        engine.dispose()


def test_failed_delivery_records_an_operational_alert(
    settings: Settings, seeded: dict, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "honeypot.alerts.delivery._http_post", lambda *args, **kwargs: 500
    )
    monkeypatch.setattr("honeypot.alerts.delivery.time.sleep", lambda _: None)
    engine = build_engine(settings)
    try:
        with OrmSession(engine) as session:
            alert, _ = ops.raise_operational(session, "quota_reached", "seed")
            session.commit()
            alert_id = alert.id
            deliver_alert_by_id(
                session,
                alert_id,
                [WebhookChannel(url="https://receiver.invalid/hook")],
            )
            session.commit()
            failure = session.scalar(
                select(Alert).where(Alert.rule_id == "webhook_delivery_failed")
            )
            failure_details = dict(failure.details) if failure is not None else {}

        assert failure is not None
        assert failure_details["alert_id"] == alert_id
    finally:
        engine.dispose()


def test_repeated_downloads_in_one_hour_share_one_alert(
    settings: Settings, seeded: dict
) -> None:
    engine = build_engine(settings)
    try:
        with OrmSession(engine) as session:
            service = session.get(ServiceInstance, seeded["service_id"])
            first = ingest_service_event(
                session,
                service,
                ServiceEventEnvelope(
                    ingestion_id="evt-download-1",
                    event_type="download_attempt",
                    occurred_at=datetime.now(UTC),
                    session_id="session-download",
                    source_ip="203.0.113.20",
                    normalized={"name": "index.html", "size": 32},
                ),
                b'{"name":"index.html"}',
            )
            session.commit()
            second = ingest_service_event(
                session,
                service,
                ServiceEventEnvelope(
                    ingestion_id="evt-download-2",
                    event_type="download_attempt",
                    occurred_at=datetime.now(UTC),
                    session_id="session-download",
                    source_ip="203.0.113.20",
                    normalized={"name": "index.html", "size": 32},
                ),
                b'{"name":"index.html"}',
            )
            session.commit()
            alerts = session.scalars(
                select(Alert).where(Alert.rule_id == "token_artifact_access")
            ).all()

        assert first.alert_id is not None
        assert second.alert_id is None
        assert len(alerts) == 1
    finally:
        engine.dispose()
