"""Restore a honeypot backup after full verification."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
import tarfile
import uuid
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from honeypot.ops.backup import CHUNK_SIZE, DATABASE_NAME, FORMAT_VERSION, QUARANTINE_DIR

REPO_ROOT = Path(__file__).resolve().parents[3]


class RestoreError(RuntimeError):
    """Raised when an archive is unsafe or does not match its manifest."""


@dataclass(frozen=True, slots=True)
class RestoreReport:
    event_count: int
    token_ids: list[str]
    artifact_hashes: dict[str, str]
    database_path: Path


def restore_backup(
    archive: Path,
    destination: Path,
    *,
    run_migrations: bool = True,
) -> RestoreReport:
    """Restore *archive* into *destination* and return what was restored.

    The archive is extracted into a staging directory next to the destination
    and renamed only after every hash and size matches the manifest. A failed
    restore leaves no destination behind.
    """
    archive = Path(archive)
    destination = Path(destination)
    if destination.exists():
        if not destination.is_dir() or any(destination.iterdir()):
            raise FileExistsError(f"destination is not empty: {destination}")

    staging = destination.with_name(f".{destination.name}.restore-{uuid.uuid4().hex}")
    if staging.exists():
        shutil.rmtree(staging)
    staging.mkdir(parents=True)

    try:
        with tarfile.open(archive, "r:gz") as bundle:
            members = bundle.getmembers()
            _validate_members(members)
            bundle.extractall(staging, filter="data")

        manifest = _load_manifest(staging / "manifest.json")
        _verify_database(staging, manifest)
        _verify_artifacts(staging, manifest)

        if run_migrations:
            _run_migrations(staging)

        if destination.exists():
            destination.rmdir()
        staging.rename(destination)
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        raise

    _restrict_permissions(destination)
    return _report(destination)


def _validate_members(members: list[tarfile.TarInfo]) -> None:
    seen: set[str] = set()
    for member in members:
        name = member.name
        if member.issym() or member.islnk():
            raise RestoreError(f"archive contains a link: {name}")
        pure = PurePosixPath(name)
        if pure.is_absolute() or ".." in pure.parts:
            raise RestoreError(f"archive contains an unsafe path: {name}")
        if not member.isfile() and not member.isdir():
            raise RestoreError(f"archive contains an unsupported entry: {name}")
        if name in seen:
            raise RestoreError(f"archive contains a duplicate entry: {name}")
        seen.add(name)


def _load_manifest(path: Path) -> dict:
    if not path.is_file():
        raise RestoreError("archive has no manifest")
    try:
        manifest = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise RestoreError("manifest is not valid JSON") from error
    if manifest.get("format_version") != FORMAT_VERSION:
        raise RestoreError("unsupported manifest format version")
    for field in ("database_sha256", "database_bytes", "artifacts", "artifact_bytes"):
        if field not in manifest:
            raise RestoreError(f"manifest is missing {field}")
    return manifest


def _verify_database(staging: Path, manifest: dict) -> None:
    database = staging / DATABASE_NAME
    if not database.is_file():
        raise RestoreError("archive has no database")
    if database.stat().st_size != int(manifest["database_bytes"]):
        raise RestoreError("database size does not match the manifest")
    if _sha256(database) != manifest["database_sha256"]:
        raise RestoreError("database hash does not match the manifest")


def _verify_artifacts(staging: Path, manifest: dict) -> None:
    artifacts = manifest["artifacts"]
    if not isinstance(artifacts, dict):
        raise RestoreError("manifest artifacts must be an object")

    present: set[str] = set()
    quarantine = staging / QUARANTINE_DIR
    if quarantine.is_dir():
        for path in quarantine.rglob("*"):
            if path.is_file() and not path.is_symlink():
                present.add(path.relative_to(staging).as_posix())

    expected = set(artifacts)
    missing = expected - present
    if missing:
        raise RestoreError(f"archive is missing artifacts: {sorted(missing)[0]}")
    extra = present - expected
    if extra:
        raise RestoreError(f"archive has unlisted artifacts: {sorted(extra)[0]}")
    for relative, digest in artifacts.items():
        if _sha256(staging / relative) != digest:
            raise RestoreError(f"artifact hash does not match: {relative}")


def _migrations_dir() -> Path:
    """Find the Alembic scripts both from a source tree and from the image."""
    override = os.environ.get("HP_MIGRATIONS_DIR", "").strip()
    if override:
        candidate = Path(override)
        if (candidate / "env.py").is_file():
            return candidate
        raise RestoreError(
            f"HP_MIGRATIONS_DIR does not contain migrations: {candidate}"
        )
    for candidate in (
        REPO_ROOT / "migrations",
        Path("/app/migrations"),
        Path.cwd() / "migrations",
    ):
        if (candidate / "env.py").is_file():
            return candidate
    raise RestoreError(
        "cannot locate the migrations directory; set HP_MIGRATIONS_DIR"
    )


def _run_migrations(staging: Path) -> None:
    from alembic import command
    from alembic.config import Config

    migrations = _migrations_dir()
    previous = os.environ.get("HP_DATA_DIR")
    os.environ["HP_DATA_DIR"] = str(staging)
    try:
        config = Config()
        config.set_main_option("script_location", str(migrations))
        config.set_main_option("prepend_sys_path", str(migrations.parent / "src"))
        command.upgrade(config, "head")
    finally:
        if previous is None:
            os.environ.pop("HP_DATA_DIR", None)
        else:
            os.environ["HP_DATA_DIR"] = previous


def _restrict_permissions(root: Path) -> None:
    os.chmod(root, 0o700)
    for path in root.rglob("*"):
        if path.is_symlink():
            continue
        os.chmod(path, 0o700 if path.is_dir() else 0o600)


def _report(destination: Path) -> RestoreReport:
    database = destination / DATABASE_NAME
    connection = sqlite3.connect(database)
    try:
        event_count = int(connection.execute("SELECT COUNT(*) FROM events").fetchone()[0])
        token_ids = [
            row[0]
            for row in connection.execute(
                "SELECT id FROM canary_tokens ORDER BY id"
            ).fetchall()
        ]
    finally:
        connection.close()

    hashes: dict[str, str] = {}
    quarantine = destination / QUARANTINE_DIR
    if quarantine.is_dir():
        for path in sorted(quarantine.rglob("*")):
            if path.is_file() and not path.is_symlink():
                hashes[path.relative_to(destination).as_posix()] = _sha256(path)
    return RestoreReport(
        event_count=event_count,
        token_ids=token_ids,
        artifact_hashes=hashes,
        database_path=database,
    )


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(CHUNK_SIZE)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()
