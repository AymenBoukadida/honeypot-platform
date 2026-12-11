"""Spool gaps must never stall later events or lose evidence."""

from __future__ import annotations

from pathlib import Path

from honeypot.ingest.spool import EventSpool


class _Response:
    def __init__(self, status_code: int) -> None:
        self.status_code = status_code
        self.is_success = 200 <= status_code < 300


def test_rejected_head_does_not_block_events_after_a_retry(tmp_path, monkeypatch):
    statuses = iter([422, 429, 201, 201])

    def fake_post(url, content, headers=None, timeout=5.0):
        return _Response(next(statuses))

    monkeypatch.setattr("honeypot.ingest.spool.httpx.post", fake_post)

    spool = EventSpool(tmp_path, max_bytes=1024)
    spool.append(b'{"ingestion_id":"bad"}')
    spool.append(b'{"ingestion_id":"retry"}')

    assert spool.drain("http://collector", "token") == 0
    assert spool.pending_count() == 1

    spool.append(b'{"ingestion_id":"later"}')
    assert spool.drain("http://collector", "token") == 2
    assert spool.pending_count() == 0


def test_rejected_payload_is_preserved_for_review(tmp_path, monkeypatch):
    def fake_post(url, content, headers=None, timeout=5.0):
        return _Response(422)

    monkeypatch.setattr("honeypot.ingest.spool.httpx.post", fake_post)

    spool = EventSpool(tmp_path, max_bytes=1024)
    spool.append(b'{"ingestion_id":"bad-payload"}')
    assert spool.drain("http://collector", "token") == 0

    rejected = list((tmp_path / "spool_rejected").iterdir())
    assert len(rejected) == 1
    assert b"bad-payload" in rejected[0].read_bytes()


def test_recorded_drop_is_visible(tmp_path: Path) -> None:
    spool = EventSpool(tmp_path / "spool", max_bytes=1024)
    spool.record_dropped(2)
    assert spool.lost_count() == 2
