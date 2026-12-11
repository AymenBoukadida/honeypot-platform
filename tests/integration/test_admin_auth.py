"""Loopback-only admin authentication integration tests (Task 11)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Iterator

import pytest
from alembic import command as alembic_command
from alembic.config import Config as AlembicConfig
from fastapi import FastAPI
from fastapi.testclient import TestClient

from honeypot.admin import auth
from honeypot.admin.auth import hash_password
from honeypot.app import create_app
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
def client(app) -> Iterator[TestClient]:
    with TestClient(app) as test_client:
        yield test_client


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
        assert response.headers["location"] == "/admin/timeline"
        yield test_client


def _post_login(client: TestClient, password: str):
    page = client.get("/admin/login")
    assert page.status_code == 200
    token = CSRF_PATTERN.search(page.text).group(1)
    return client.post(
        "/admin/login",
        data={"csrf": token, "password": password},
        follow_redirects=False,
    )


def test_admin_rejects_non_loopback_client(app: FastAPI) -> None:
    client = TestClient(app, client=("203.0.113.10", 50000))
    assert client.get("/admin").status_code == 403
    assert client.get("/admin/login").status_code == 403
    assert client.get("/admin/static/app.css").status_code == 403


def test_admin_requires_login(client: TestClient) -> None:
    response = client.get("/admin", follow_redirects=False)
    assert response.status_code == 303
    assert response.headers["location"] == "/admin/login"


def test_login_wrong_password_returns_401_without_session_cookie(client: TestClient) -> None:
    response = _post_login(client, "wrong-password")
    assert response.status_code == 401
    assert "hp_admin" not in client.cookies


def test_login_csrf_token_is_single_use(client: TestClient) -> None:
    page = client.get("/admin/login")
    token = CSRF_PATTERN.search(page.text).group(1)
    first = client.post(
        "/admin/login",
        data={"csrf": token, "password": ADMIN_PASSWORD},
        follow_redirects=False,
    )
    assert first.status_code == 303
    client.cookies.clear()
    replay = client.post(
        "/admin/login",
        data={"csrf": token, "password": ADMIN_PASSWORD},
        follow_redirects=False,
    )
    assert replay.status_code == 403


def test_login_is_throttled_after_repeated_failures(client: TestClient) -> None:
    for _ in range(auth.LOGIN_MAX_FAILURES):
        assert _post_login(client, "wrong-password").status_code == 401
    assert _post_login(client, ADMIN_PASSWORD).status_code == 429


def test_login_rejects_unsigned_csrf_token(client: TestClient) -> None:
    response = client.post(
        "/admin/login",
        data={"csrf": "0" * 32, "password": ADMIN_PASSWORD},
        follow_redirects=False,
    )
    assert response.status_code == 403
    assert "hp_admin" not in client.cookies


def test_login_success_sets_loopback_session_cookie(client: TestClient) -> None:
    response = _post_login(client, ADMIN_PASSWORD)
    assert response.status_code == 303
    assert response.headers["location"] == "/admin/timeline"
    set_cookie = "; ".join(response.headers.get_list("set-cookie"))
    assert "hp_admin=" in set_cookie
    lowered = set_cookie.lower()
    assert "httponly" in lowered
    assert "samesite=strict" in lowered
    assert "path=/admin" in lowered
    assert "secure" not in lowered


def test_login_success_sets_secure_session_cookie_when_enabled(tmp_path: Path) -> None:
    from dataclasses import replace

    secure_settings = replace(
        Settings.for_test(tmp_path / "data"),
        admin_password_hash=hash_password(ADMIN_PASSWORD),
        admin_secure_cookie=True,
    )
    application = create_app(secure_settings)
    try:
        with TestClient(application) as secure_client:
            page = secure_client.get("/admin/login")
            token = CSRF_PATTERN.search(page.text).group(1)
            response = secure_client.post(
                "/admin/login",
                data={"csrf": token, "password": ADMIN_PASSWORD},
                follow_redirects=False,
            )
            assert response.status_code == 303
            set_cookie = "; ".join(response.headers.get_list("set-cookie"))
            assert "secure" in set_cookie.lower()
    finally:
        application.state.engine.dispose()


def test_expired_or_tampered_session_redirects_to_login(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    _post_login(client, ADMIN_PASSWORD)
    monkeypatch.setattr(auth, "SESSION_MAX_AGE", -1)
    response = client.get("/admin", follow_redirects=False)
    assert response.status_code == 303
    assert response.headers["location"] == "/admin/login"


def test_logout_requires_csrf(admin_client: TestClient) -> None:
    response = admin_client.post("/admin/logout", follow_redirects=False)
    assert response.status_code == 403


def test_logout_with_csrf_clears_session(admin_client: TestClient) -> None:
    page = admin_client.get("/admin/timeline")
    assert page.status_code == 200
    token = CSRF_PATTERN.search(page.text).group(1)
    response = admin_client.post(
        "/admin/logout", data={"csrf": token}, follow_redirects=False
    )
    assert response.status_code == 303
    assert response.headers["location"] == "/admin/login"
    follow_up = admin_client.get("/admin", follow_redirects=False)
    assert follow_up.status_code == 303
    assert follow_up.headers["location"] == "/admin/login"
