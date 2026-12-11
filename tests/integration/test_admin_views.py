"""Read-only admin investigation UI integration tests (Task 11)."""

from __future__ import annotations

import re
from io import BytesIO
from pathlib import Path
from typing import Iterator

import pytest
from alembic import command as alembic_command
from alembic.config import Config as AlembicConfig
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session as OrmSession

from honeypot.admin.auth import hash_password
from honeypot.app import create_app
from honeypot.artifacts import ArtifactStore
from honeypot.models import (
    Alert,
    Artifact,
    CanaryHit,
    CanaryToken,
    Deployment,
    Event,
    ServiceInstance,
    utc_now,
)
from honeypot.models import Session as SessionRecord
from honeypot.settings import Settings

REPO_ROOT = Path(__file__).resolve().parents[2]
ADMIN_PASSWORD = "operator-secret"
CSRF_PATTERN = re.compile(r'name="csrf" value="([^"]+)"')


@pytest.fixture
def settings(tmp_path: Path):
    from dataclasses import replace

    return replace(
        Settings.for_test(tmp_path / "data"),
        admin_password_hash=hash_password(ADMIN_PASSWORD),
    )


@pytest.fixture
def migrated(settings: Settings, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HP_DATA_DIR", str(settings.data_dir))
    monkeypatch.setenv("HP_ADMIN_PASSWORD_HASH", settings.admin_password_hash)
    monkeypatch.setenv("HP_SESSION_SECRET", "test-session-secret")
    monkeypatch.setenv("HP_NEST_WEBHOOK_SECRET", "test-nest-webhook-secret")
    monkeypatch.setenv("HP_DECOY_HOSTNAME", "decoy.invalid")
    monkeypatch.setenv("HP_HOOKS_HOSTNAME", "hooks.invalid")
    alembic_command.upgrade(AlembicConfig(str(REPO_ROOT / "alembic.ini")), "head")


@pytest.fixture
def app(settings: Settings, migrated) -> Iterator[FastAPI]:
    application = create_app(settings)
    try:
        yield application
    finally:
        application.state.engine.dispose()


@pytest.fixture
def admin_client(app) -> Iterator[TestClient]:
    with TestClient(app) as test_client:
        page = test_client.get("/admin/login")
        assert page.status_code == 200
        token = CSRF_PATTERN.search(page.text).group(1)
        response = test_client.post(
            "/admin/login",
            data={"csrf": token, "password": ADMIN_PASSWORD},
            follow_redirects=False,
        )
        assert response.status_code == 303
        yield test_client


@pytest.fixture
def investigation_world(app) -> dict:
    with OrmSession(app.state.engine) as session:
        deployment = Deployment(name="admin-investigation")
        session.add(deployment)
        session.flush()
        service = ServiceInstance(
            deployment_id=deployment.id,
            name="decoy-1",
            service_type="http",
            token_hash="hash-admin-investigation",
            created_at=utc_now(),
        )
        session.add(service)
        session.flush()
        store = ArtifactStore(app.state.settings.data_dir / "artifacts")
        stored = store.store(BytesIO(b"token-url"), "backup.tar.gz")
        artifact = Artifact(
            service_instance_id=service.id,
            template_name="backup",
            content_template="{{token}}",
            display_name="backup.tar.gz",
            version=1,
            content_sha256=stored.sha256,
            size=stored.size,
            quarantine_id=stored.artifact_id,
            created_at=utc_now(),
            updated_at=utc_now(),
        )
        session.add(artifact)
        session.flush()
        token = CanaryToken(
            deployment_id=deployment.id,
            service_instance_id=service.id,
            artifact_id=artifact.id,
            public_registration_id="reg-investigation-1",
            token_type="web_bug",
            state="triggered",
            memo="hp_deploy_backup",
            material="secret-material-xyz",
            created_at=utc_now(),
            updated_at=utc_now(),
            hit_count=1,
            last_hit_at=utc_now(),
        )
        session.add(token)
        session.flush()
        session_row = SessionRecord(
            service_instance_id=service.id,
            external_id="ext-investigation",
            protocol="http",
            source_ip="203.0.113.9",
            started_at=utc_now(),
            ended_at=utc_now(),
        )
        session.add(session_row)
        session.flush()
        login_event = Event(
            service_instance_id=service.id,
            session_id=session_row.id,
            ingestion_id="ing-admin-login",
            event_type="login_attempt",
            occurred_at=utc_now(),
            received_at=utc_now(),
            source_ip="203.0.113.9",
            username="<script>alert(1)</script>",
            normalized={},
        )
        session.add(login_event)
        session.flush()
        download_event = Event(
            service_instance_id=service.id,
            session_id=session_row.id,
            ingestion_id="ing-admin-download",
            event_type="download_attempt",
            occurred_at=utc_now(),
            received_at=utc_now(),
            source_ip="203.0.113.9",
            normalized={"name": "backup.tar.gz"},
        )
        session.add(download_event)
        session.flush()
        hit = CanaryHit(
            token_id=token.id,
            kind="hit",
            provider_token_sha256="a" * 64,
            memo=token.memo,
            token_type="web_bug",
            channel="web",
            provider_time=utc_now(),
            received_at=utc_now(),
            source_ip="203.0.113.9",
            source_data={},
            additional_data={},
            dedupe_key="hit-admin-1",
            created_at=utc_now(),
        )
        session.add(hit)
        alert = Alert(
            rule_id="canary_triggered",
            severity="high",
            title="Canary token triggered",
            reason="hit",
            token_id=token.id,
            session_id=session_row.id,
            source_ip="203.0.113.9",
            details={},
            state="open",
            delivery_state={},
            dedupe_key="alert-admin-1",
            created_at=utc_now(),
            updated_at=utc_now(),
        )
        session.add(alert)
        session.commit()

        return {
            "service_id": service.id,
            "artifact_id": artifact.id,
            "artifact_quarantine_id": artifact.quarantine_id,
            "artifact_display_name": artifact.display_name,
            "token_id": token.id,
            "token_memo": token.memo,
            "token_state": token.state,
            "alert_id": alert.id,
            "session_source_ip": session_row.source_ip,
            "store_dir": store.quarantine_dir,
        }


def _csrf(admin_client: TestClient) -> str:
    page = admin_client.get("/admin/timeline")
    assert page.status_code == 200
    return CSRF_PATTERN.search(page.text).group(1)


def test_timeline_renders_service_and_token_events(
    admin_client: TestClient, investigation_world: dict
) -> None:
    response = admin_client.get(f"/admin/timeline?token_id={investigation_world['token_id']}")
    assert response.status_code == 200
    assert "canary hit" in response.text
    assert "artifact download" in response.text


def test_timeline_escapes_captured_username(admin_client: TestClient, investigation_world: dict) -> None:
    response = admin_client.get("/admin/timeline")
    assert response.status_code == 200
    assert "Service event: login_attempt" in response.text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in response.text
    assert "<script>alert(1)</script>" not in response.text


def test_alert_acknowledgement_requires_csrf(admin_client: TestClient, investigation_world: dict) -> None:
    response = admin_client.post(
        f"/admin/alerts/{investigation_world['alert_id']}/ack",
        follow_redirects=False,
    )
    assert response.status_code == 403


def test_alert_acknowledgement_with_csrf_marks_acknowledged(
    admin_client: TestClient, investigation_world: dict, app
) -> None:
    csrf = _csrf(admin_client)
    response = admin_client.post(
        f"/admin/alerts/{investigation_world['alert_id']}/ack",
        data={"csrf": csrf},
        follow_redirects=False,
    )
    assert response.status_code == 303
    assert response.headers["location"] == "/admin/alerts"

    with OrmSession(app.state.engine) as session:
        alert = session.get(Alert, investigation_world["alert_id"])
        assert alert is not None
        assert alert.state == "acknowledged"


def test_unknown_alert_ack_returns_404(admin_client: TestClient, investigation_world: dict) -> None:
    csrf = _csrf(admin_client)
    response = admin_client.post(
        "/admin/alerts/does-not-exist/ack",
        data={"csrf": csrf},
        follow_redirects=False,
    )
    assert response.status_code == 404


def test_tokens_page_never_renders_token_material(
    admin_client: TestClient, investigation_world: dict
) -> None:
    response = admin_client.get("/admin/tokens")
    assert response.status_code == 200
    assert "secret-material-xyz" not in response.text
    assert investigation_world["token_memo"] in response.text


def test_artifacts_page_never_renders_quarantine_path(
    admin_client: TestClient, investigation_world: dict
) -> None:
    response = admin_client.get("/admin/artifacts")
    assert response.status_code == 200
    assert str(investigation_world["store_dir"] / investigation_world["artifact_quarantine_id"]) not in response.text


def test_storage_page_shows_retention_days(admin_client: TestClient, settings: Settings) -> None:
    response = admin_client.get("/admin/storage")
    assert response.status_code == 200
    assert "retention days" in response.text
    assert str(settings.retention_days) in response.text


def test_sessions_page_renders(admin_client: TestClient, investigation_world: dict) -> None:
    response = admin_client.get("/admin/sessions")
    assert response.status_code == 200
    assert investigation_world["session_source_ip"] in response.text
