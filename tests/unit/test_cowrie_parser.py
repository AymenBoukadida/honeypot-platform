from __future__ import annotations

from pathlib import Path
import pytest

from honeypot.adapters.cowrie import parse_cowrie_line


def test_parse_cowrie_login_failure():
    events = parse_cowrie_line(Path("tests/fixtures/cowrie/login_failed.json").read_text())
    assert events[0].event_type == "auth_failed"
    assert events[0].source_ip == "203.0.113.10"
    assert events[0].username == "root"


def test_parse_unknown_cowrie_event_is_ignored():
    assert parse_cowrie_line('{"eventid": "cowrie.unknown"}') == []


def test_parse_command_input():
    events = parse_cowrie_line(Path("tests/fixtures/cowrie/command.json").read_text())
    assert len(events) == 1
    assert events[0].event_type == "command_input"
    assert events[0].username == "root"
    assert events[0].normalized.get("input") == "uname -a"


def test_parse_connect_event():
    line = '{"eventid": "cowrie.connection.connect", "timestamp": "2026-12-06T10:00:00Z", "src_ip": "1.2.3.4", "session": {"id": "sess-1"}}'
    events = parse_cowrie_line(line)
    assert len(events) == 1
    assert events[0].event_type == "connect"
    assert events[0].source_ip == "1.2.3.4"
    assert events[0].session_id == "sess-1"


def test_parse_disconnect_event():
    line = '{"eventid": "cowrie.connection.disconnect", "timestamp": "2026-12-06T10:01:00Z", "src_ip": "1.2.3.4"}'
    events = parse_cowrie_line(line)
    assert len(events) == 1
    assert events[0].event_type == "disconnect"
    assert events[0].source_ip == "1.2.3.4"


def test_parse_login_success():
    line = '{"eventid": "cowrie.login.success", "timestamp": "2026-12-06T10:00:00Z", "src_ip": "5.6.7.8", "username": "admin"}'
    events = parse_cowrie_line(line)
    assert len(events) == 1
    assert events[0].event_type == "auth_succeeded"
    assert events[0].source_ip == "5.6.7.8"
    assert events[0].username == "admin"
