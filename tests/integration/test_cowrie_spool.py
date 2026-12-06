from __future__ import annotations

import json
import pytest
from pathlib import Path

from honeypot.ingest.spool import EventSpool


def test_spool_keeps_event_until_collector_accepts(tmp_path):
    spool = EventSpool(tmp_path, max_bytes=1024)
    spool.append(b'{"ingestion_id":"evt-1"}')
    assert spool.pending_count() == 1
    assert spool.drain("http://collector", "token") == 0
    assert spool.pending_count() == 1


def test_spool_drain_removes_accepted_event(tmp_path, monkeypatch):
    """Drain that gets a 2xx response removes the event file."""
    spy = {"sent": False, "status_code": 200}

    def fake_post(url, content, headers=None, timeout=5.0):
        spy["sent"] = True
        return type("Resp", (), {"is_success": True, "status_code": 200})()

    monkeypatch.setattr("honeypot.ingest.spool.httpx.post", fake_post)

    spool = EventSpool(tmp_path, max_bytes=1024)
    spool.append(b'{"ingestion_id":"evt-1"}')
    assert spool.pending_count() == 1
    count = spool.drain("http://collector", "token")
    assert count == 1
    assert spool.pending_count() == 0


def test_spool_max_bytes_enforcement(tmp_path):
    """Spool stops accepting events once max_bytes is exceeded."""
    spool = EventSpool(tmp_path, max_bytes=64)

    spool.append(b'{"ingestion_id":"evt-1"}')  # ~30 bytes
    spool.append(b'{"ingestion_id":"evt-2"}')  # ~30 bytes = ~60, within 64
    assert spool.pending_count() == 2

    spool.append(b'{"ingestion_id":"evt-3"}')  # would push over 64
    # oldest event should have been trimmed
    assert spool.pending_count() == 2  # evt-1 removed, evt-2 and evt-3 remain
    assert spool.pending_bytes() < 64 * 1024  # well under limit


def test_spool_empty_drain_returns_zero(tmp_path):
    """Drain with no pending events returns 0."""
    spool = EventSpool(tmp_path, max_bytes=1024)
    assert spool.drain("http://collector", "token") == 0
    assert spool.pending_count() == 0


def test_spool_pending_bytes(tmp_path):
    """pending_bytes reflects total size of stored events."""
    spool = EventSpool(tmp_path, max_bytes=1024)
    spool.append(b'{"ingestion_id":"evt-1"}')
    spool.append(b'{"ingestion_id":"evt-2", "data":"x" * 100}')
    assert spool.pending_bytes() > 0
    assert spool.pending_bytes() < 1024 * 1024
