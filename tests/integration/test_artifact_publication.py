"""Canary artifacts must be servable by the decoy, not just stored."""

from __future__ import annotations

import hashlib
import uuid
from pathlib import Path

import pytest
from alembic import command as alembic_command
from alembic.config import Config as AlembicConfig
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session as OrmSession

from honeypot.artifacts import ArtifactStore
from honeypot.canary.lifecycle import TokenService
from honeypot.db import build_engine
from honeypot.decoys.http.app import DecoySettings, create_http_decoy
from honeypot.ingest.spool import EventSpool
from honeypot.models import Artifact, Deployment, ServiceInstance
from honeypot.settings import Settings

REPO_ROOT = Path(__file__).resolve().parents[2]
MATERIAL = "https://canary.example.com/t/abc123"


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


def _plant(settings: Settings, pack_id: str = "http-decoy") -> tuple[str, str]:
    engine = build_engine(settings)
    try:
        with OrmSession(engine) as session:
            deployment = session.scalar(
                select(Deployment).where(Deployment.name == "default")
            )
            if deployment is None:
                deployment = Deployment(name="default")
                session.add(deployment)
                session.flush()
            service = ServiceInstance(
                deployment_id=deployment.id,
                name=pack_id,
                service_type=pack_id,
                pack_id=pack_id,
                port=8080,
                token_hash=uuid.uuid4().hex + uuid.uuid4().hex,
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

            service_impl = TokenService(
                session,
                ArtifactStore(settings.data_dir),
                rendered_dir=settings.rendered_dir,
            )
            token = service_impl.register(
                service.id, artifact.id, "web_bug", MATERIAL
            )
            service_impl.plant(token.id)
            session.commit()
            return token.id, token.artifact_id
    finally:
        engine.dispose()


def test_plant_writes_the_rendered_artifact_to_the_served_directory(
    settings: Settings,
) -> None:
    _plant(settings)
    rendered = settings.rendered_dir / "index.html"
    assert rendered.is_file()
    assert rendered.read_text(encoding="utf-8") == f"<img src='{MATERIAL}'>"


def test_retire_removes_the_rendered_artifact(settings: Settings) -> None:
    token_id, _ = _plant(settings)
    engine = build_engine(settings)
    try:
        with OrmSession(engine) as session:
            TokenService(
                session,
                ArtifactStore(settings.data_dir),
                rendered_dir=settings.rendered_dir,
            ).retire(token_id)
            session.commit()
    finally:
        engine.dispose()
    assert not (settings.rendered_dir / "index.html").exists()


def test_decoy_serves_the_rendered_artifact_over_the_pack_file(
    tmp_path: Path,
) -> None:
    content_root = tmp_path / "content"
    content_root.mkdir()
    (content_root / "index.html").write_text("placeholder {{token}}", encoding="utf-8")
    rendered_root = tmp_path / "rendered"
    rendered_root.mkdir()
    (rendered_root / "index.html").write_text("planted canary", encoding="utf-8")

    app = create_http_decoy(
        DecoySettings(
            spool=EventSpool(tmp_path / "spool"),
            content_root=content_root,
            rendered_root=rendered_root,
        )
    )
    with TestClient(app) as client:
        response = client.get("/backups/index.html")

    assert response.status_code == 200
    assert response.text == "planted canary"


def test_decoy_still_serves_pack_files_without_a_rendered_copy(
    tmp_path: Path,
) -> None:
    content_root = tmp_path / "content"
    content_root.mkdir()
    (content_root / "index.html").write_text("pack content", encoding="utf-8")
    rendered_root = tmp_path / "rendered"
    rendered_root.mkdir()

    app = create_http_decoy(
        DecoySettings(
            spool=EventSpool(tmp_path / "spool"),
            content_root=content_root,
            rendered_root=rendered_root,
        )
    )
    with TestClient(app) as client:
        response = client.get("/backups/index.html")

    assert response.status_code == 200
    assert response.text == "pack content"


def test_publish_rejects_a_display_name_that_escapes_the_directory(
    settings: Settings,
) -> None:
    from honeypot.canary.lifecycle import TokenService

    service = TokenService(
        None,  # type: ignore[arg-type]
        ArtifactStore(settings.data_dir),
        rendered_dir=settings.rendered_dir,
    )
    with pytest.raises(ValueError):
        service._publish("../escape.html", "content")
    assert not (settings.data_dir / "escape.html").exists()


def test_republish_restores_a_missing_rendered_file(settings: Settings) -> None:
    _plant(settings)
    rendered = settings.rendered_dir / "index.html"
    rendered.unlink()

    engine = build_engine(settings)
    try:
        with OrmSession(engine) as session:
            published = TokenService(
                session,
                ArtifactStore(settings.data_dir),
                rendered_dir=settings.rendered_dir,
            ).republish_all()
            session.commit()
    finally:
        engine.dispose()

    assert published == 1
    assert rendered.read_text(encoding="utf-8") == f"<img src='{MATERIAL}'>"


def test_cowrie_plant_does_not_overwrite_the_http_rendered_file(
    settings: Settings,
) -> None:
    http_token, _ = _plant(settings, pack_id="http-decoy")
    rendered = settings.rendered_dir / "index.html"
    http_content = rendered.read_text(encoding="utf-8")

    _plant(settings, pack_id="cowrie-ssh")

    assert rendered.read_text(encoding="utf-8") == http_content
    assert rendered.read_text(encoding="utf-8") == f"<img src='{MATERIAL}'>"
