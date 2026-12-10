from __future__ import annotations

from pathlib import Path
import pytest

from honeypot.adapters.cowrie import parse_cowrie_line

HONEYFS_DIR = Path("src/honeypot/packs/cowrie/honeyfs")


def test_cowrie_honeyfs_templates_exist():
    """Assert the three V1 token templates exist and are non-empty."""
    templates = ["web_bug.txt", "dns.txt", "mysql_dump.txt"]
    for name in templates:
        path = HONEYFS_DIR / name
        assert path.exists(), f"Template {name} does not exist at {path}"
        assert path.stat().st_size > 0, f"Template {name} is empty"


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


def test_parse_naive_timestamp_is_utc():
    """A naive ISO timestamp (no tzinfo) must be treated as UTC, regardless of host timezone."""
    from datetime import timezone, timedelta
    line = '{"eventid": "cowrie.login.failed", "timestamp": "2026-12-06T10:00:00", "src_ip": "1.2.3.4"}'
    events = parse_cowrie_line(line)
    # 10:00 naive → must be 10:00 UTC after fixing
    assert events[0].occurred_at.hour == 10
    assert events[0].occurred_at.tzinfo is not None


def test_ingestion_id_unique_across_lines():
    """Two distinct login_failed lines with the same eventid must get different ingestion_ids."""
    line1 = '{"eventid": "cowrie.login.failed", "timestamp": "2026-12-06T10:00:00Z", "src_ip": "1.2.3.4", "username": "admin"}'
    line2 = '{"eventid": "cowrie.login.failed", "timestamp": "2026-12-06T10:01:00Z", "src_ip": "5.6.7.8", "username": "root"}'
    events1 = parse_cowrie_line(line1)
    events2 = parse_cowrie_line(line2)
    assert events1[0].ingestion_id != events2[0].ingestion_id


def test_ingestion_id_dedup_same_line():
    """Parsing the same line twice must yield identical ingestion_ids."""
    line = '{"eventid": "cowrie.login.failed", "timestamp": "2026-12-06T10:00:00Z", "src_ip": "1.2.3.4", "username": "admin"}'
    events1 = parse_cowrie_line(line)
    events2 = parse_cowrie_line(line)
    assert events1[0].ingestion_id == events2[0].ingestion_id


def test_parse_real_cowrie_connect_uses_the_string_session():
    line = '{"session": "5e6f15bd8fc2", "protocol": "ssh", "src_ip": "198.51.100.9", "src_port": 5000, "dst_port": 2222, "eventid": "cowrie.session.connect", "timestamp": "2026-12-10T07:46:23.166631Z"}'

    events = parse_cowrie_line(line)

    assert events[0].event_type == "connect"
    assert events[0].session_id == "5e6f15bd8fc2"
    assert events[0].source_ip == "198.51.100.9"
    assert events[0].source_port == 5000


def test_parse_real_cowrie_session_closed_is_a_disconnect():
    line = '{"session": "5e6f15bd8fc2", "src_ip": "198.51.100.9", "eventid": "cowrie.session.closed", "timestamp": "2026-12-10T07:47:00Z"}'

    events = parse_cowrie_line(line)

    assert events[0].event_type == "disconnect"
    assert events[0].session_id == "5e6f15bd8fc2"


def test_parse_real_cowrie_file_download_event():
    line = '{"session": "abc123", "src_ip": "198.51.100.9", "eventid": "cowrie.session.file_download", "url": "http://example.invalid/x", "timestamp": "2026-12-10T07:48:00Z"}'

    events = parse_cowrie_line(line)

    assert events[0].event_type == "file_download"
    assert events[0].normalized["url"] == "http://example.invalid/x"
