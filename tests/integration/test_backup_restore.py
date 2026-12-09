"""Backup and restore integration tests."""

from __future__ import annotations

import hashlib
import io
import tarfile
import uuid
from pathlib import Path

import pytest
from alembic import command as alembic_command
from alembic.config import Config as AlembicConfig
from sqlalchemy.orm import Session as OrmSession

from honeypot.db import build_engine
from honeypot.models import (
    Artifact,
    CanaryToken,
    Deployment,
    Event,
    ServiceInstance,
    utc_now,
)
from honeypot.ops.backup import create_backup
from honeypot.ops.restore import RestoreError, restore_backup
from honeypot.settings import Settings

REPO_ROOT = Path(__file__).resolve().parents[2]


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
    data_dir = settings.data_dir
    quarantine_id = uuid.uuid4().hex
    content = b"canary payload for backup\n"
    artifact_path = data_dir / "quarantine" / quarantine_id
    artifact_path.parent.mkdir(parents=True, exist_ok=True)
    artifact_path.write_bytes(content)
    digest = hashlib.sha256(content).hexdigest()

    engine = build_engine(settings)
    try:
        with OrmSession(engine) as session:
            deployment = Deployment(name="default")
            session.add(deployment)
            session.flush()

            service = ServiceInstance(
                deployment_id=deployment.id,
                name="decoy",
                service_type="http-decoy",
                pack_id="http-decoy",
                port=8080,
                token_hash="a" * 64,
            )
            session.add(service)
            session.flush()

            artifact = Artifact(
                service_instance_id=service.id,
                template_name="web-bug",
                content_template="<img src='{{token}}'>",
                display_name="index.html",
                content_sha256=digest,
                size=len(content),
                quarantine_id=quarantine_id,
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
                memo="backup-test",
                material="<img src='https://canarytokens.org/x'>",
            )
            session.add(token)

            for index in range(2):
                session.add(
                    Event(
                        service_instance_id=service.id,
                        ingestion_id=f"seed-{index}",
                        event_type="page_view",
                        occurred_at=utc_now(),
                        normalized={"index": index},
                    )
                )
            session.commit()
            token_id = token.id
    finally:
        engine.dispose()

    return {
        "data_dir": data_dir,
        "event_count": 2,
        "token_ids": [token_id],
        "artifact_hashes": {f"quarantine/{quarantine_id}": digest},
    }


def test_backup_restore_preserves_events_tokens_and_artifact_hashes(
    seeded: dict, tmp_path: Path
) -> None:
    archive = create_backup(tmp_path / "backup.tar.gz", data_dir=seeded["data_dir"])
    assert archive.is_file() and archive.stat().st_size > 0

    restored = restore_backup(archive, tmp_path / "restore", run_migrations=False)

    assert restored.event_count == seeded["event_count"]
    assert restored.token_ids == seeded["token_ids"]
    assert restored.artifact_hashes == seeded["artifact_hashes"]
    assert restored.database_path.is_file()


def test_restore_refuses_a_non_empty_destination(seeded: dict, tmp_path: Path) -> None:
    archive = create_backup(tmp_path / "backup.tar.gz", data_dir=seeded["data_dir"])
    destination = tmp_path / "restore"
    destination.mkdir()
    (destination / "existing.txt").write_text("keep", encoding="utf-8")

    with pytest.raises(FileExistsError):
        restore_backup(archive, destination, run_migrations=False)
    assert (destination / "existing.txt").read_text(encoding="utf-8") == "keep"


def test_restore_rejects_a_tampered_database(seeded: dict, tmp_path: Path) -> None:
    archive = create_backup(tmp_path / "backup.tar.gz", data_dir=seeded["data_dir"])
    tampered = tmp_path / "tampered.tar.gz"

    with tarfile.open(archive, "r:gz") as source, tarfile.open(
        tampered, "w:gz"
    ) as target:
        for member in source.getmembers():
            payload = source.extractfile(member).read() if member.isfile() else b""
            if member.name == "honeypot.db":
                payload = bytes([payload[0] ^ 0xFF]) + payload[1:]
            member.size = len(payload)
            target.addfile(member, io.BytesIO(payload) if member.isfile() else None)

    destination = tmp_path / "restore"
    with pytest.raises(RestoreError):
        restore_backup(tampered, destination, run_migrations=False)
    assert not destination.exists()


def test_restore_runs_migrations_by_default(seeded: dict, tmp_path: Path) -> None:
    archive = create_backup(tmp_path / "backup.tar.gz", data_dir=seeded["data_dir"])
    restored = restore_backup(archive, tmp_path / "restore")

    import sqlite3

    connection = sqlite3.connect(restored.database_path)
    try:
        version = connection.execute(
            "SELECT version_num FROM alembic_version"
        ).fetchone()
    finally:
        connection.close()
    assert version is not None and version[0]


def test_restore_rejects_path_traversal(tmp_path: Path) -> None:
    archive = tmp_path / "evil.tar.gz"
    with tarfile.open(archive, "w:gz") as bundle:
        info = tarfile.TarInfo("../evil.txt")
        payload = b"escape"
        info.size = len(payload)
        bundle.addfile(info, io.BytesIO(payload))

    destination = tmp_path / "restore"
    with pytest.raises(RestoreError):
        restore_backup(archive, destination, run_migrations=False)
    assert not destination.exists()
    assert not (tmp_path / "evil.txt").exists()
