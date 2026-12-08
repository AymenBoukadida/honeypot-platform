"""Integration tests for the service configuration pages (Task 12)."""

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
from honeypot.models import CanaryToken, ServiceInstance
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
def db_session(app) -> Iterator[OrmSession]:
    with OrmSession(app.state.engine) as session:
        yield session


def _csrf(client: TestClient) -> str:
    page = client.get("/admin/timeline")
    assert page.status_code == 200
    return CSRF_PATTERN.search(page.text).group(1)


def _setup_service(client: TestClient, pack_id: str, port: str) -> object:
    return client.post(
        "/admin/setup/services",
        data={"csrf": _csrf(client), "pack_id": pack_id, "port": port},
        follow_redirects=False,
    )


def _draft_token(db_session, instance_id: str, token_type: str) -> CanaryToken:
    return (
        db_session.query(CanaryToken)
        .filter(
            CanaryToken.service_instance_id == instance_id,
            CanaryToken.token_type == token_type,
            CanaryToken.state == "draft",
        )
        .one()
    )


def test_services_page_shows_configured_service_and_not_material(
    admin_client: TestClient, db_session: OrmSession
) -> None:
    response = _setup_service(admin_client, "cowrie-ssh", "2222")
    assert response.status_code == 200
    raw_token = response.text.split("<code>svc_", 1)[1].split("</code>", 1)[0]

    response = admin_client.get("/admin/services")
    assert response.status_code == 200
    assert "cowrie-ssh" in response.text
    assert "2222" in response.text
    assert raw_token not in response.text
    assert "svc_" not in response.text


def test_enroll_page_shows_memo_and_webhook_without_material(
    admin_client: TestClient, db_session: OrmSession
) -> None:
    response = _setup_service(admin_client, "cowrie-ssh", "2222")
    assert response.status_code == 200

    instance = db_session.query(ServiceInstance).one()
    token = _draft_token(db_session, instance.id, "web_bug")

    response = admin_client.get(f"/admin/tokens/{token.id}/enroll")
    assert response.status_code == 200
    assert token.memo in response.text
    assert "https://hooks.invalid/hooks/nest/test-nest-webhook-secret" in response.text
    assert "bad-material-value" not in response.text
    assert 'name="material"' in response.text


def test_enroll_unknown_token_returns_404(admin_client: TestClient) -> None:
    page = admin_client.get("/admin/tokens/does-not-exist/enroll")
    assert page.status_code == 404

    response = admin_client.post(
        "/admin/tokens/does-not-exist/material",
        data={"csrf": _csrf(admin_client), "material": "bad"},
        follow_redirects=False,
    )
    assert response.status_code == 404
