"""Integration tests for the setup wizard and service configuration (Task 12)."""

from __future__ import annotations

import re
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
    ServiceInstance,
    utc_now,
)
from honeypot.settings import Settings

REPO_ROOT = Path(__file__).resolve().parents[2]
ADMIN_PASSWORD = "operator-secret"
CSRF_PATTERN = re.compile(r'name="csrf" value="([^"]+)"')
WEB_BUG_MATERIAL = "https://decoy.example.invalid/pixel?token=abc123"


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
def db_session(app) -> Iterator[OrmSession]:
    with OrmSession(app.state.engine) as session:
        yield session


def _csrf(client: TestClient) -> str:
    page = client.get("/admin/setup")
    assert page.status_code == 200
    return CSRF_PATTERN.search(page.text).group(1)


def _enroll_csrf(client: TestClient, token_id: str) -> str:
    page = client.get(f"/admin/tokens/{token_id}/enroll")
    assert page.status_code == 200
    return CSRF_PATTERN.search(page.text).group(1)


def _setup_service(client: TestClient, pack_id: str, port: str, **extra: str) -> object:
    data: dict[str, str] = {"csrf": _csrf(client), "pack_id": pack_id, "port": port}
    data.update(extra)
    return client.post("/admin/setup/services", data=data, follow_redirects=False)


def _draft_token(db_session, instance_id: str, token_type: str) -> CanaryToken:
    token = (
        db_session.query(CanaryToken)
        .filter(
            CanaryToken.service_instance_id == instance_id,
            CanaryToken.token_type == token_type,
            CanaryToken.state == "draft",
        )
        .one()
    )
    return token


def test_setup_page_lists_builtin_packs_and_ports(admin_client: TestClient) -> None:
    response = admin_client.get("/admin/setup")
    assert response.status_code == 200
    assert "cowrie-ssh" in response.text
    assert "http-decoy" in response.text
    assert "2222" in response.text
    assert "8080" in response.text


def test_setup_services_creates_service_and_drafts(
    admin_client: TestClient, db_session: OrmSession
) -> None:
    response = _setup_service(admin_client, "cowrie-ssh", "2222")
    assert response.status_code == 200
    assert "/hooks/nest/" in response.text

    instance = db_session.query(ServiceInstance).one()
    assert instance.pack_id == "cowrie-ssh"
    assert instance.port == 2222
    assert instance.service_type == "cowrie-ssh"


def test_setup_services_creates_artifacts_and_draft_tokens_for_every_template(
    admin_client: TestClient, db_session: OrmSession
) -> None:
    response = _setup_service(admin_client, "cowrie-ssh", "2222")
    assert response.status_code == 200

    instance = db_session.query(ServiceInstance).one()
    artifacts = (
        db_session.query(Artifact)
        .filter(Artifact.service_instance_id == instance.id)
        .all()
    )
    assert len(artifacts) == 12

    tokens = (
        db_session.query(CanaryToken)
        .filter(CanaryToken.service_instance_id == instance.id)
        .all()
    )
    assert len(tokens) == 12
    assert all(token.state == "draft" for token in tokens)
    assert all(token.material == "" for token in tokens)


def test_setup_services_unknown_pack_returns_422(admin_client: TestClient) -> None:
    response = _setup_service(admin_client, "nope", "2222")
    assert response.status_code == 422


def test_setup_services_undeclared_port_requires_confirmation(
    admin_client: TestClient, db_session: OrmSession
) -> None:
    response = _setup_service(admin_client, "http-decoy", "9090")
    assert response.status_code == 422

    response = _setup_service(admin_client, "http-decoy", "9090", confirm_custom_port="1")
    assert response.status_code == 200


    instance = db_session.query(ServiceInstance).one()
    assert instance.port == 9090


def test_setup_services_port_22_requires_ssh_confirmation(
    admin_client: TestClient, db_session: OrmSession
) -> None:
    response = _setup_service(
        admin_client, "cowrie-ssh", "22", confirm_custom_port="1"
    )
    assert response.status_code == 422

    response = _setup_service(
        admin_client,
        "cowrie-ssh",
        "22",
        confirm_custom_port="1",
        confirm_ssh="1",
    )
    assert response.status_code == 200

    instance = db_session.query(ServiceInstance).one()
    assert instance.port == 22


def test_setup_services_duplicate_port_returns_422(
    admin_client: TestClient, db_session: OrmSession
) -> None:
    first = _setup_service(admin_client, "cowrie-ssh", "2222")
    assert first.status_code == 200

    second = _setup_service(admin_client, "cowrie-ssh", "2222")
    assert second.status_code == 422

    assert db_session.query(ServiceInstance).count() == 1


def test_setup_services_post_without_csrf_returns_403(admin_client: TestClient) -> None:
    response = admin_client.post(
        "/admin/setup/services",
        data={"pack_id": "cowrie-ssh", "port": "2222"},
        follow_redirects=False,
    )
    assert response.status_code == 403


def test_invalid_token_material_keeps_draft(
    admin_client: TestClient, db_session: OrmSession
) -> None:
    response = _setup_service(admin_client, "cowrie-ssh", "2222")
    assert response.status_code == 200

    instance = db_session.query(ServiceInstance).one()
    token = _draft_token(db_session, instance.id, "web_bug")

    response = admin_client.post(
        f"/admin/tokens/{token.id}/material",
        data={"csrf": _enroll_csrf(admin_client, token.id), "material": "bad"},
        follow_redirects=False,
    )
    assert response.status_code == 422
    assert "expected" in response.text.lower()

    db_session.expire_all()
    token = db_session.get(CanaryToken, token.id)
    assert token.state == "draft"
    assert token.material == ""


def test_valid_web_bug_material_plants_token(
    admin_client: TestClient, db_session: OrmSession, app
) -> None:
    response = _setup_service(admin_client, "cowrie-ssh", "2222")
    assert response.status_code == 200

    instance = db_session.query(ServiceInstance).one()
    token = _draft_token(db_session, instance.id, "web_bug")

    response = admin_client.post(
        f"/admin/tokens/{token.id}/material",
        data={"csrf": _enroll_csrf(admin_client, token.id), "material": WEB_BUG_MATERIAL},
        follow_redirects=False,
    )
    assert response.status_code == 303
    assert response.headers["location"] == f"/admin/tokens/{token.id}/enroll?enrolled=1"

    db_session.rollback()
    db_session.expire_all()
    token = db_session.get(CanaryToken, token.id)
    assert token.state == "planted"

    artifact = db_session.get(Artifact, token.artifact_id)
    store = ArtifactStore(app.state.settings.data_dir)
    stored_text = store.quarantine_path(artifact.quarantine_id).read_text(encoding="utf-8")
    assert stored_text.count(WEB_BUG_MATERIAL) == 1


def test_selftest_creates_validation_hit(
    admin_client: TestClient, db_session: OrmSession
) -> None:
    response = _setup_service(admin_client, "cowrie-ssh", "2222")
    assert response.status_code == 200

    instance = db_session.query(ServiceInstance).one()
    token = _draft_token(db_session, instance.id, "web_bug")
    admin_client.post(
        f"/admin/tokens/{token.id}/material",
        data={"csrf": _enroll_csrf(admin_client, token.id), "material": WEB_BUG_MATERIAL},
        follow_redirects=False,
    )

    db_session.rollback()
    db_session.expire_all()
    token = db_session.get(CanaryToken, token.id)
    assert token.state == "planted"

    response = admin_client.post(
        f"/admin/tokens/{token.id}/selftest",
        data={"csrf": _enroll_csrf(admin_client, token.id)},
        follow_redirects=False,
    )
    assert response.status_code == 303
    assert response.headers["location"] == f"/admin/tokens/{token.id}/enroll?selftest=1"

    db_session.rollback()
    hits = db_session.query(CanaryHit).all()
    assert len(hits) == 1
    assert hits[0].kind == "validation"
    assert hits[0].token_id == token.id
    assert hits[0].memo.startswith("selftest_")

    db_session.expire_all()
    token = db_session.get(CanaryToken, token.id)
    assert token.hit_count == 0

    alerts = db_session.query(Alert).all()
    assert len(alerts) == 0


def test_timeline_labels_only_the_selftest_hit(
    admin_client: TestClient, db_session: OrmSession
) -> None:
    response = _setup_service(admin_client, "cowrie-ssh", "2222")
    assert response.status_code == 200

    instance = db_session.query(ServiceInstance).one()
    token = _draft_token(db_session, instance.id, "web_bug")
    admin_client.post(
        f"/admin/tokens/{token.id}/material",
        data={"csrf": _enroll_csrf(admin_client, token.id), "material": WEB_BUG_MATERIAL},
        follow_redirects=False,
    )
    admin_client.post(
        f"/admin/tokens/{token.id}/selftest",
        data={"csrf": _enroll_csrf(admin_client, token.id)},
        follow_redirects=False,
    )

    db_session.rollback()
    db_session.expire_all()
    real_hit = CanaryHit(
        token_id=token.id,
        kind="hit",
        provider_token_sha256="0" * 64,
        memo="hp_real_hit",
        token_type=token.token_type,
        channel="web",
        provider_time=utc_now(),
        received_at=utc_now(),
        source_ip="203.0.113.77",
        source_data={},
        additional_data={},
        dedupe_key="real-hit-for-label-test",
    )
    db_session.add(real_hit)
    db_session.commit()

    page = admin_client.get("/admin/timeline")
    assert page.status_code == 200
    assert page.text.count("provider test") == 1


def test_selftest_requires_planted_token(
    admin_client: TestClient, db_session: OrmSession
) -> None:
    response = _setup_service(admin_client, "cowrie-ssh", "2222")
    assert response.status_code == 200

    instance = db_session.query(ServiceInstance).one()
    token = _draft_token(db_session, instance.id, "web_bug")

    response = admin_client.post(
        f"/admin/tokens/{token.id}/selftest",
        data={"csrf": _enroll_csrf(admin_client, token.id)},
        follow_redirects=False,
    )
    assert response.status_code == 409


def test_service_toggle_flips_collecting_state(
    admin_client: TestClient, db_session: OrmSession
) -> None:
    _setup_service(admin_client, "http-decoy", "8080")
    instance = db_session.query(ServiceInstance).one()
    assert instance.is_enabled is True

    response = admin_client.post(
        f"/admin/services/{instance.id}/toggle",
        data={"enabled": "0"},
        follow_redirects=False,
    )
    assert response.status_code == 403

    response = admin_client.post(
        f"/admin/services/{instance.id}/toggle",
        data={"csrf": _csrf(admin_client), "enabled": "0"},
        follow_redirects=False,
    )
    assert response.status_code == 303
    db_session.rollback()
    assert db_session.query(ServiceInstance).one().is_enabled is False

    response = admin_client.post(
        f"/admin/services/{instance.id}/toggle",
        data={"csrf": _csrf(admin_client), "enabled": "1"},
        follow_redirects=False,
    )
    assert response.status_code == 303
    db_session.rollback()
    assert db_session.query(ServiceInstance).one().is_enabled is True


def test_setup_page_shows_progress_steps_and_pack_selector(
    admin_client: TestClient,
) -> None:
    response = admin_client.get("/admin/setup")
    assert response.status_code == 200
    assert "Setup progress" in response.text
    assert "Create a service" in response.text
    assert "canarytokens.org" in response.text
    assert '<select name="pack_id">' in response.text


def test_services_page_lists_draft_tokens_for_enrollment(
    admin_client: TestClient, db_session: OrmSession
) -> None:
    _setup_service(admin_client, "http-decoy", "8080")

    response = admin_client.get("/admin/services")
    assert response.status_code == 200
    assert "enroll web-bug" in response.text
    assert "enroll dns-leak" in response.text
    assert "enroll mysql-dump" in response.text
    assert "/disable" not in response.text
    assert ">disable</button>" in response.text
