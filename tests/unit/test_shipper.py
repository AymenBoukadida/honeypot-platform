"""Unit tests for the decoy telemetry shipper."""

from __future__ import annotations

import json
from pathlib import Path

from honeypot.shipper import ship_cowrie_log


class _Response:
    def __init__(self, status: int) -> None:
        self.status_code = status

    @property
    def is_success(self) -> bool:
        return 200 <= self.status_code < 300


class _Client:
    def __init__(self, status: int = 201) -> None:
        self.status = status
        self.calls: list[dict] = []

    def post(self, url: str, *, content: bytes, headers: dict[str, str]) -> _Response:
        self.calls.append({"url": url, "content": content, "headers": headers})
        return _Response(self.status)


def _event(session_id: str) -> str:
    return json.dumps(
        {
            "eventid": "cowrie.session.connect",
            "timestamp": "2026-12-08T00:00:00.000000Z",
            "src_ip": "203.0.113.9",
            "src_port": 40000,
            "dst_port": 2222,
            "sessionid": session_id,
        }
    )


def test_ship_cowrie_log_sends_complete_lines_and_advances_offset(tmp_path: Path) -> None:
    log = tmp_path / "cowrie.json"
    lines = [_event("s1"), _event("s2")]
    log.write_text("\n".join(lines) + "\n", encoding="utf-8")
    client = _Client()

    result = ship_cowrie_log(log, "http://app/internal/v1/events", "token", client=client)

    assert result.sent == 2
    assert result.offset == log.stat().st_size
    assert len(client.calls) == 2
    first = json.loads(client.calls[0]["content"])
    assert first["session_id"] == "s1"
    assert client.calls[0]["headers"]["Authorization"] == "Bearer token"


def test_ship_cowrie_log_retries_the_failed_line(tmp_path: Path) -> None:
    log = tmp_path / "cowrie.json"
    log.write_text(_event("s1") + "\n" + _event("s2") + "\n", encoding="utf-8")
    first_line = log.read_bytes().index(b"\n") + 1
    client = _Client(status=500)

    result = ship_cowrie_log(log, "http://app/internal/v1/events", "token", client=client)

    assert result.sent == 0
    assert result.offset == 0

    client.status = 201
    resumed = ship_cowrie_log(
        log,
        "http://app/internal/v1/events",
        "token",
        offset=first_line,
        client=client,
    )
    assert resumed.sent == 1
    assert resumed.offset == log.stat().st_size


def test_ship_cowrie_log_never_consumes_a_partial_line(tmp_path: Path) -> None:
    log = tmp_path / "cowrie.json"
    log.write_text(_event("s1") + "\n{\"eventid\":", encoding="utf-8")
    client = _Client()

    result = ship_cowrie_log(log, "http://app/internal/v1/events", "token", client=client)

    assert result.sent == 1
    assert result.offset == log.read_bytes().index(b"\n") + 1


def test_ship_cowrie_log_missing_file_is_not_an_error(tmp_path: Path) -> None:
    result = ship_cowrie_log(
        tmp_path / "absent.json", "http://app/internal/v1/events", "token"
    )
    assert result.sent == 0
    assert result.offset == 0
