from __future__ import annotations

import hashlib
import os
import re
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

CHUNK_SIZE = 64 * 1024
STORED_ID_PATTERN = re.compile(r"[0-9a-f]{32}")


class ArtifactValidationError(ValueError):
    """Raised when an artifact filename or id is invalid."""


class ArtifactTooLarge(ArtifactValidationError):
    """Raised when an uploaded file exceeds the size limit."""


@dataclass(frozen=True, slots=True)
class StoredArtifact:
    artifact_id: str
    display_name: str
    size: int
    sha256: str


def _display_name(filename: str) -> str:
    """Return the safe basename of an artifact filename."""
    if not filename or not filename.strip():
        raise ArtifactValidationError("filename must not be empty")
    if "/" in filename or "\\" in filename:
        raise ArtifactValidationError("filename must not contain path separators")
    if ".." in filename or "\x00" in filename:
        raise ArtifactValidationError("filename must not contain traversal or NUL")
    return filename.strip()[:128]


class ArtifactStore:
    """Stores captured and planted artifacts in a private quarantine directory.

    Files are written once, hashed while streaming, and published with an
    atomic rename. Stored names are random; the display name stays metadata.
    """

    def __init__(self, root: Path, max_bytes: int = 10 * 1024 * 1024) -> None:
        self.root = root
        self.max_bytes = max_bytes
        self.quarantine_dir = root / "quarantine"
        self.quarantine_dir.mkdir(parents=True, exist_ok=True)

    def store(
        self, stream: BinaryIO, filename: str, max_bytes: int | None = None
    ) -> StoredArtifact:
        display_name = _display_name(filename)
        limit = self.max_bytes if max_bytes is None else max_bytes
        artifact_id = uuid.uuid4().hex
        temp_path = self.quarantine_dir / f".{artifact_id}.tmp"
        final_path = self.quarantine_dir / artifact_id

        digest = hashlib.sha256()
        total = 0
        try:
            with temp_path.open("xb") as handle:
                while True:
                    chunk = stream.read(CHUNK_SIZE)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > limit:
                        raise ArtifactTooLarge(
                            f"artifact exceeds maximum size of {limit} bytes"
                        )
                    digest.update(chunk)
                    handle.write(chunk)
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(temp_path, 0o600)
            os.replace(temp_path, final_path)
        except BaseException:
            try:
                temp_path.unlink()
            except OSError:
                pass
            raise

        return StoredArtifact(
            artifact_id=artifact_id,
            display_name=display_name,
            size=total,
            sha256=digest.hexdigest(),
        )

    def quarantine_path(self, artifact_id: str) -> Path:
        if not STORED_ID_PATTERN.fullmatch(artifact_id):
            raise ArtifactValidationError("invalid artifact id")
        return self.quarantine_dir / artifact_id

    def total_bytes(self) -> int:
        return sum(
            entry.stat().st_size
            for entry in self.quarantine_dir.iterdir()
            if entry.is_file()
        )

    def delete_oldest(self, count: int = 1, exclude: set[str] | None = None) -> int:
        if count <= 0:
            return 0
        skip = exclude or set()
        files = sorted(
            (
                entry
                for entry in self.quarantine_dir.iterdir()
                if entry.is_file() and entry.name not in skip
            ),
            key=lambda entry: entry.stat().st_mtime,
        )
        deleted = 0
        for entry in files[:count]:
            try:
                entry.unlink()
            except OSError:
                continue
            deleted += 1
        return deleted
