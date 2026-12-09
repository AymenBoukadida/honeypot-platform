from __future__ import annotations

import json
import logging
import os
import tempfile
from pathlib import Path
from typing import Optional

import httpx

from honeypot.schemas import ServiceEventEnvelope

LOGGER = logging.getLogger(__name__)

# A 4xx means the payload can never be accepted. These two are transient.
RETRYABLE_CLIENT_STATUSES = frozenset({408, 429})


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

    def _accepted_path(self, index: int) -> Path:
        return self._accepted_dir / f".{index:06d}"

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

    def _reject(self, index: int) -> None:
        """Move a permanently rejected event out of the pending queue."""
        path = self._pending_path(index)
        target = self._rejected_dir / path.name
        try:
            path.unlink()
        except OSError:
            return
        try:
            target.write_text(
                json.dumps({"status": "rejected", "index": index}), encoding="utf-8"
            )
        except OSError:
            pass

    def drain(self, endpoint: str, token: str) -> int:
        """Drain pending events, attempting delivery to *endpoint*.

        Sends each event in order via POST.  Only a 2xx response causes the
        event file to be deleted.  Returns the count of events accepted (2xx).

        Must never raise on transport failure; returns 0 in that case.
        """
        if not self._pending_dir.exists() or self.pending_count() == 0:
            return 0

        accepted = 0
        index = 0

        while True:
            path = self._pending_path(index)
            if not path.is_file():
                break

            try:
                payload_bytes = path.read_bytes()
            except OSError:
                index += 1
                continue

            try:
                response = httpx.post(
                    endpoint,
                    content=payload_bytes,
                    headers={"Authorization": f"Bearer {token}"},
                    timeout=5.0,
                )
                if response.is_success:
                    # 2xx: delete the pending file and move to accepted
                    try:
                        path.unlink()
                        self._accepted_dir.mkdir(parents=True, exist_ok=True)
                        self._accepted_path(index).write_text(
                            json.dumps({"status": "accepted", "index": index})
                        )
                    except OSError:
                        pass
                    accepted += 1
                elif (
                    400 <= getattr(response, "status_code", 200) < 500
                    and response.status_code not in RETRYABLE_CLIENT_STATUSES
                ):
                    # Permanent rejection: quarantine it so it cannot block
                    # every later event behind a head-of-line failure.
                    self._reject(index)
                else:
                    # Non-2xx: keep the event, stop draining
                    break
            except (httpx.ConnectError, httpx.TimeoutException, httpx.RequestError):
                # Transport failure: keep events, stop draining
                break

            index += 1

        return accepted
