"""Spool failure handling: quarantine permanent rejections, report loss."""

from __future__ import annotations

import pytest

from honeypot.ingest.spool import EventSpool


class _Response:
    def __init__(self, status_code: int) -> None:
        self.status_code = status_code
        self.is_success = 200 <= status_code < 300


def test_permanent_rejection_does_not_block_later_events(tmp_path, monkeypatch):
    statuses = iter([422, 201])
    posted: list[bytes] = []

    def fake_post(url, content, headers=None, timeout=5.0):
        posted.append(content)
        return _Response(next(statuses))

    monkeypatch.setattr("honeypot.ingest.spool.httpx.post", fake_post)

    spool = EventSpool(tmp_path, max_bytes=1024)
    spool.append(b'{"ingestion_id":"bad"}')
    spool.append(b'{"ingestion_id":"good"}')

    assert spool.drain("http://collector", "token") == 1
    assert spool.pending_count() == 0
    assert len(posted) == 2
    assert list((tmp_path / "spool_rejected").iterdir())


def test_rate_limited_response_keeps_the_event_queued(tmp_path, monkeypatch):
    def fake_post(url, content, headers=None, timeout=5.0):
        return _Response(429)

    monkeypatch.setattr("honeypot.ingest.spool.httpx.post", fake_post)

    spool = EventSpool(tmp_path, max_bytes=1024)
    spool.append(b'{"ingestion_id":"retry"}')

    assert spool.drain("http://collector", "token") == 0
    assert spool.pending_count() == 1


def test_trimming_records_the_dropped_event_count(tmp_path):
    spool = EventSpool(tmp_path, max_bytes=64)
    spool.append(b'{"ingestion_id":"evt-1"}')
    spool.append(b'{"ingestion_id":"evt-2"}')
    spool.append(b'{"ingestion_id":"evt-3"}')

    assert spool.lost_count() == 1
