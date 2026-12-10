"""Create a consistent, self-verifying backup of the honeypot data directory."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import tarfile
import tempfile
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path

from honeypot.settings import Settings

FORMAT_VERSION = 1
DATABASE_NAME = "honeypot.db"
QUARANTINE_DIR = "quarantine"
SPOOL_DIRS = ("spool_pending", "spool_accepted", "spool_rejected")
SPOOL_FILES = ("spool_lost.json",)
CHUNK_SIZE = 64 * 1024


@dataclass(frozen=True, slots=True)
class BackupManifest:
    format_version: int
    created_at: str
    database_sha256: str
    database_bytes: int
    artifacts: dict[str, str]
    artifact_bytes: int
    spool_files: int


def create_backup(destination: Path, *, data_dir: Path | None = None) -> Path:
    """Write a tar.gz backup of *data_dir* to *destination* and return its path.

    The SQLite database is copied with the online backup API, because copying
    a WAL database file is not safe. Only regular files are archived; symlinks
    are skipped.
    """
    data = Path(data_dir) if data_dir is not None else Settings.from_env().data_dir
    database = data / DATABASE_NAME
    if not database.is_file():
        raise FileNotFoundError(f"no database in {data}")

    target = Path(destination)
    target.parent.mkdir(parents=True, exist_ok=True)

    # The snapshot and archive are built on the data volume. Writing them to
    # /tmp would use the container's small tmpfs and could OOM the app.
    workspace_root = data / ".backup-tmp"
    workspace_root.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(
        prefix="hp-backup-", dir=workspace_root
    ) as workspace:
        scratch = Path(workspace)
        snapshot = scratch / DATABASE_NAME
        database_sha256, database_bytes = _snapshot_database(database, snapshot)

        artifacts: dict[str, str] = {}
        artifact_bytes = 0
        artifact_files: list[Path] = []
        quarantine = data / QUARANTINE_DIR
        if quarantine.is_dir():
            for path in sorted(quarantine.rglob("*")):
                if not path.is_file() or path.is_symlink():
                    continue
                relative = path.relative_to(data).as_posix()
                artifacts[relative] = _sha256(path)
                artifact_bytes += path.stat().st_size
                artifact_files.append(path)

        spool_files: list[Path] = []
        for name in SPOOL_DIRS:
            directory = data / name
            if directory.is_dir():
                for path in sorted(directory.rglob("*")):
                    if path.is_file() and not path.is_symlink():
                        spool_files.append(path)
        for name in SPOOL_FILES:
            path = data / name
            if path.is_file() and not path.is_symlink():
                spool_files.append(path)

        manifest = BackupManifest(
            format_version=FORMAT_VERSION,
            created_at=datetime.now(UTC).isoformat(),
            database_sha256=database_sha256,
            database_bytes=database_bytes,
            artifacts=artifacts,
            artifact_bytes=artifact_bytes,
            spool_files=len(spool_files),
        )
        manifest_path = scratch / "manifest.json"
        manifest_path.write_text(
            json.dumps(asdict(manifest), indent=2, sort_keys=True), encoding="utf-8"
        )

        temporary = target.with_name(target.name + ".partial")
        try:
            with tarfile.open(temporary, "w:gz") as archive:
                archive.add(snapshot, arcname=DATABASE_NAME)
                archive.add(manifest_path, arcname="manifest.json")
                for path in artifact_files:
                    try:
                        archive.add(path, arcname=path.relative_to(data).as_posix())
                    except FileNotFoundError:
                        continue
                for path in spool_files:
                    try:
                        archive.add(path, arcname=path.relative_to(data).as_posix())
                    except FileNotFoundError:
                        continue
            descriptor = os.open(temporary, os.O_RDWR)
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
            os.replace(temporary, target)
            os.chmod(target, 0o600)
        except BaseException:
            temporary.unlink(missing_ok=True)
            raise

    return target


def _snapshot_database(database: Path, snapshot: Path) -> tuple[str, int]:
    source_uri = database.resolve().as_uri() + "?mode=ro"
    source = sqlite3.connect(source_uri, uri=True)
    try:
        destination = sqlite3.connect(snapshot)
        try:
            source.backup(destination)
            destination.execute("PRAGMA journal_mode=DELETE")
            destination.commit()
        finally:
            destination.close()
    finally:
        source.close()
    return _sha256(snapshot), snapshot.stat().st_size


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(CHUNK_SIZE)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()
