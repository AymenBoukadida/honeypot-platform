from __future__ import annotations

import json
import logging
import os
import tempfile
import time
import uuid
from pathlib import Path

import httpx

LOGGER = logging.getLogger(__name__)

# A 4xx means the payload can never be accepted. These two are transient.
RETRYABLE_CLIENT_STATUSES = frozenset({408, 429})

# Accepted and rejected markers exist for diagnosis, not as a log. Keep a
# bounded tail so a busy decoy cannot exhaust inodes on a small VPS.
MAX_ACCEPTED_MARKERS = 2000
MAX_REJECTED_MARKERS = 5000


def read_spool_stats(data_dir: Path) -> dict[str, int]:
    """Read spool counters without creating any directory.

    Used by the admin storage page, which may see a read-only spool volume.
    """
    data_dir = Path(data_dir)
    pending_dir = data_dir / "spool_pending"
    pending = 0
    pending_bytes = 0
    try:
        entries = list(pending_dir.iterdir())
    except OSError:
        entries = []
    for entry in entries:
        if not entry.is_file() or not entry.name.startswith("."):
            continue
        name = entry.name[1:]
        if not name.isdigit():
            continue
        pending += 1
        try:
            pending_bytes += entry.stat().st_size
        except OSError:
            pass

    def _count(directory: Path) -> int:
        try:
            return sum(1 for entry in directory.iterdir() if entry.is_file())
        except OSError:
            return 0

    try:
        lost = max(
            0, int((data_dir / "spool_lost.json").read_text(encoding="utf-8").strip())
        )
    except (OSError, ValueError):
        lost = 0

    return {
        "pending": pending,
        "pending_bytes": pending_bytes,
        "accepted": _count(data_dir / "spool_accepted"),
        "rejected": _count(data_dir / "spool_rejected"),
        "lost": lost,
    }


class EventSpool:
    """Durable event spool with atomic writes and ordered drain.

    Each payload is written to a temporary file, fsync'd, then atomically
    renamed into a pending directory.  Drain reads events in FIFO order,
    attempts delivery to a collector endpoint, and deletes only those
    confirmed with a 2xx response.

    Exposes pending event count and total pending bytes.
    """

    def __init__(self, data_dir: Path, max_bytes: int = 8 * 1024 * 1024):
        self._data_dir = data_dir.resolve()
        self._max_bytes = max_bytes
        self._pending_dir = self._data_dir / "spool_pending"
        self._accepted_dir = self._data_dir / "spool_accepted"
        self._rejected_dir = self._data_dir / "spool_rejected"
        self._lost_path = self._data_dir / "spool_lost.json"
        self._pending_dir.mkdir(parents=True, exist_ok=True)
        self._accepted_dir.mkdir(parents=True, exist_ok=True)
        self._rejected_dir.mkdir(parents=True, exist_ok=True)

    def _pending_path(self, index: int) -> Path:
        return self._pending_dir / f".{index:06d}"

    def append(self, payload: bytes) -> None:
        """Append a payload to the spool.

        Writes to a temp file, fsyncs, then atomically renames into the
        pending directory.  Enforces the configured byte limit.
        """
        total = self._current_pending_bytes()
        if total + len(payload) > self._max_bytes:
            # Trim oldest events until within limit
            self._trim_to_fit(len(payload))

        index = self._next_index()
        target = self._pending_path(index)
        # Write to temp file in same filesystem, then rename
        fd, tmp = tempfile.mkstemp(dir=self._pending_dir, prefix=".tmp_")
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(payload)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, target)  # atomic replace on same filesystem
        except Exception:
            # Clean up temp file on failure
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    def _current_pending_bytes(self) -> int:
        """Return total bytes of all pending event files."""
        total = 0
        if not self._pending_dir.exists():
            return 0
        for f in self._pending_dir.iterdir():
            if f.is_file():
                name = f.name[1:]  # strip leading "."
                if name.isdigit():
                    try:
                        total += f.stat().st_size
                    except OSError:
                        pass
        return total

    def _next_index(self) -> int:
        """Get the next index for a new event file."""
        existing = []
        if self._pending_dir.exists():
            for f in self._pending_dir.iterdir():
                if f.is_file():
                    name = f.name[1:]  # strip leading "."
                    if name.isdigit():
                        existing.append(int(name))
        return max(existing) + 1 if existing else 0

    def _trim_to_fit(self, needed: int) -> None:
        """Remove oldest pending events until there's room for `needed` bytes."""
        dropped = 0
        while self._current_pending_bytes() + needed > self._max_bytes:
            # Collect all pending indices, sort ascending (oldest first)
            indices = []
            if self._pending_dir.exists():
                for f in self._pending_dir.iterdir():
                    if f.is_file():
                        name = f.name[1:]  # strip leading "."
                        if name.isdigit():
                            indices.append(int(name))
            if not indices:
                break
            indices.sort()  # oldest (lowest index) first
            index = indices[0]  # evict the oldest pending event
            path = self._pending_path(index)
            try:
                path.unlink()
            except OSError:
                break
            dropped += 1
        if dropped:
            self._record_loss(dropped)
            LOGGER.warning("spool full: dropped %d undelivered events", dropped)

    def lost_count(self) -> int:
        """Return how many events were dropped because the spool was full."""
        try:
            return max(0, int(self._lost_path.read_text(encoding="utf-8").strip()))
        except (OSError, ValueError):
            return 0

    def _record_loss(self, count: int) -> None:
        """Persist an explicit dropped-event counter; loss is never silent."""
        total = self.lost_count() + count
        temporary = self._data_dir / ".spool_lost.tmp"
        try:
            temporary.write_text(str(total), encoding="utf-8")
            os.replace(temporary, self._lost_path)
        except OSError:
            pass

    def pending_count(self) -> int:
        """Return the number of pending (not yet delivered) events."""
        if not self._pending_dir.exists():
            return 0
        count = 0
        for f in self._pending_dir.iterdir():
            if f.is_file():
                name = f.name[1:]  # strip leading "."
                if name.isdigit():
                    count += 1
        return count

    def pending_bytes(self) -> int:
        """Return total bytes of pending events."""
        return self._current_pending_bytes()

    def oldest_pending_age_seconds(self, *, now: float | None = None) -> float | None:
        """Return the age of the oldest pending event, or None when empty."""
        entries = self._indexed_files(self._pending_dir)
        if not entries:
            return None
        try:
            oldest = min(entry.stat().st_mtime for _, entry in entries)
        except OSError:
            return None
        return max(0.0, (time.time() if now is None else now) - oldest)

    def rejected_count(self) -> int:
        """Return how many events were permanently rejected."""
        return self._count_files(self._rejected_dir)

    def accepted_count(self) -> int:
        """Return how many accepted markers are retained."""
        return self._count_files(self._accepted_dir)

    def record_dropped(self, count: int) -> None:
        """Record events lost outside the spool (for example a write error)."""
        if count > 0:
            self._record_loss(count)
            LOGGER.warning("spool: recorded %d undelivered event(s)", count)

    def pending_items(self) -> list[tuple[int, bytes]]:
        """Return pending events in FIFO order for in-process replay."""
        items: list[tuple[int, bytes]] = []
        for index, path in self._indexed_files(self._pending_dir):
            try:
                items.append((index, path.read_bytes()))
            except OSError:
                continue
        return items

    def accept(self, index: int) -> None:
        """Mark one pending event accepted and remove it from the queue."""
        path = self._pending_path(index)
        try:
            path.unlink()
        except OSError:
            return
        self._write_marker(self._accepted_dir, index, "accepted")

    def reject(self, index: int) -> None:
        """Quarantine one pending event that can never be replayed."""
        self._reject(index)

    @staticmethod
    def _count_files(directory: Path) -> int:
        if not directory.exists():
            return 0
        try:
            return sum(1 for entry in directory.iterdir() if entry.is_file())
        except OSError:
            return 0

    @staticmethod
    def _indexed_files(directory: Path) -> list[tuple[int, Path]]:
        """Return numeric spool entries sorted by index, ignoring temp files."""
        entries: list[tuple[int, Path]] = []
        if not directory.exists():
            return entries
        try:
            candidates = list(directory.iterdir())
        except OSError:
            return entries
        for entry in candidates:
            if not entry.is_file() or not entry.name.startswith("."):
                continue
            name = entry.name[1:]
            if name.isdigit():
                entries.append((int(name), entry))
        entries.sort(key=lambda item: item[0])
        return entries

    def _write_marker(self, directory: Path, index: int, status: str) -> None:
        target = directory / f".{index:06d}"
        try:
            target.write_text(
                json.dumps({"status": status, "index": index}), encoding="utf-8"
            )
        except OSError:
            pass

    def _reject(self, index: int) -> None:
        """Move a permanently rejected event out of the pending queue.

        The payload is preserved: an operator may need it to explain why the
        collector refused the event.
        """
        path = self._pending_path(index)
        target = self._rejected_dir / f".{index:06d}.{uuid.uuid4().hex[:8]}"
        try:
            os.replace(path, target)
        except OSError:
            try:
                path.unlink()
            except OSError:
                pass

    def _prune_markers(self) -> None:
        """Keep marker directories bounded; markers are diagnostics only."""
        self._prune_dir(self._accepted_dir, MAX_ACCEPTED_MARKERS)
        self._prune_dir(self._rejected_dir, MAX_REJECTED_MARKERS)

    @staticmethod
    def _prune_dir(directory: Path, limit: int) -> None:
        try:
            entries = sorted(
                (entry for entry in directory.iterdir() if entry.is_file()),
                key=lambda entry: entry.stat().st_mtime,
            )
        except OSError:
            return
        for entry in entries[: max(0, len(entries) - limit)]:
            try:
                entry.unlink()
            except OSError:
                continue

    def drain(self, endpoint: str, token: str) -> int:
        """Drain pending events, attempting delivery to *endpoint*.

        Sends each event in order via POST.  Only a 2xx response causes the
        event file to be deleted.  Returns the count of events accepted (2xx).

        Gaps in the index sequence are normal: rejected events leave holes.
        The loop must step over them, otherwise one permanent rejection would
        stop every later event forever.

        Must never raise on transport failure; returns 0 in that case.
        """
        if not self._pending_dir.exists() or self.pending_count() == 0:
            return 0

        accepted = 0

        for index, path in self._indexed_files(self._pending_dir):
            try:
                payload_bytes = path.read_bytes()
            except OSError:
                continue

            try:
                response = httpx.post(
                    endpoint,
                    content=payload_bytes,
                    headers={"Authorization": f"Bearer {token}"},
                    timeout=5.0,
                )
                status_code = getattr(response, "status_code", 200)
                if response.is_success:
                    self.accept(index)
                    accepted += 1
                elif (
                    400 <= status_code < 500
                    and status_code not in RETRYABLE_CLIENT_STATUSES
                ):
                    # Permanent rejection: quarantine it so it cannot block
                    # every later event behind a head-of-line failure.
                    LOGGER.warning(
                        "spool: collector rejected event %d with status %s",
                        index,
                        status_code,
                    )
                    self._reject(index)
                else:
                    # Retryable or temporary failure: keep this event and
                    # everything after it, stop this pass.
                    break
            except (httpx.ConnectError, httpx.TimeoutException, httpx.RequestError):
                # Transport failure: keep events, stop draining
                break

        self._prune_markers()
        return accepted
