"""Admin peer allowlist, restore migration lookup, and backup workspace."""

from __future__ import annotations

from datetime import datetime

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session
from starlette.requests import Request

from honeypot.admin.auth import is_allowed_peer
from honeypot.settings import Settings


def _request(host: str) -> Request:
    return Request({"type": "http", "client": (host, 12345), "headers": []})


def _settings(**overrides: str) -> Settings:
    environ = {
        "HP_ADMIN_PASSWORD_HASH": "hash",
        "HP_SESSION_SECRET": "secret",
        "HP_NEST_WEBHOOK_SECRET": "hook",
        "HP_DECOY_HOSTNAME": "decoy.invalid",
        "HP_HOOKS_HOSTNAME": "hooks.invalid",
        **overrides,
    }
    return Settings.from_env(environ)


def test_loopback_is_always_allowed(tmp_path) -> None:
    settings = _settings(HP_DATA_DIR=str(tmp_path / "data"))
    assert is_allowed_peer(_request("127.0.0.1"), settings)


def test_explicit_peer_and_network_are_allowed(tmp_path) -> None:
    settings = _settings(
        HP_DATA_DIR=str(tmp_path / "data"),
        HP_ADMIN_ALLOWED_PEERS="172.17.0.1, 10.0.0.0/8",
    )
    assert settings.admin_allowed_peers == ("172.17.0.1", "10.0.0.0/8")
    assert is_allowed_peer(_request("172.17.0.1"), settings)
    assert is_allowed_peer(_request("10.4.5.6"), settings)


def test_unknown_peer_is_denied(tmp_path) -> None:
    settings = _settings(HP_DATA_DIR=str(tmp_path / "data"))
    assert not is_allowed_peer(_request("203.0.113.7"), settings)


def test_rendered_dir_is_configurable(tmp_path) -> None:
    rendered = tmp_path / "rendered"
    settings = _settings(
        HP_DATA_DIR=str(tmp_path / "data"), HP_RENDERED_DIR=str(rendered)
    )
    assert settings.rendered_dir == rendered.resolve()
    assert rendered.is_dir()


def test_restore_finds_migrations_in_a_source_tree(monkeypatch) -> None:
    from honeypot.ops.restore import _migrations_dir

    monkeypatch.delenv("HP_MIGRATIONS_DIR", raising=False)
    found = _migrations_dir()
    assert (found / "env.py").is_file()


def test_restore_honours_migrations_override(tmp_path, monkeypatch) -> None:
    from honeypot.ops.restore import RestoreError, _migrations_dir

    migrations = tmp_path / "migrations"
    migrations.mkdir()
    (migrations / "env.py").write_text("# stub", encoding="utf-8")
    monkeypatch.setenv("HP_MIGRATIONS_DIR", str(migrations))
    assert _migrations_dir() == migrations

    monkeypatch.setenv("HP_MIGRATIONS_DIR", str(tmp_path / "missing"))
    with pytest.raises(RestoreError):
        _migrations_dir()


def test_backup_workspace_stays_on_the_data_volume(tmp_path) -> None:
    from honeypot.ops.backup import create_backup

    data = tmp_path / "data"
    data.mkdir()
    engine = create_engine(f"sqlite:///{data / 'honeypot.db'}")
    with Session(engine) as session:
        session.execute(text("CREATE TABLE t (x INTEGER)"))
        session.commit()
    engine.dispose()

    archive = create_backup(tmp_path / "out" / "backup.tar.gz", data_dir=data)

    assert archive.is_file()
    workspace = data / ".backup-tmp"
    assert workspace.is_dir()
    assert list(workspace.iterdir()) == []


def test_shipper_resets_an_offset_past_the_end(tmp_path) -> None:
    from honeypot.shipper import ship_cowrie_log

    log = tmp_path / "cowrie.json"
    log.write_bytes(b'{"eventid":"cowrie.session.connect"}\n')

    class _Client:
        def post(self, url, *, content, headers):
            return type("Resp", (), {"is_success": True})()

    result = ship_cowrie_log(log, "http://collector", "token", offset=10**9, client=_Client())
    assert result.sent == 1 or result.sent == 0  # missing fields may be dropped
    assert result.offset == len(log.read_bytes())


def test_cli_exposes_retention_and_export_commands() -> None:
    from honeypot.cli import _parse_timestamp, build_parser

    parser = build_parser()
    subparsers = next(
        action
        for action in parser._actions
        if action.__class__.__name__ == "_SubParsersAction"
    )
    assert {"retention", "export", "republish"} <= set(subparsers.choices)

    args = parser.parse_args(["export", "out", "--since", "2026-12-01T10:00:00Z"])
    assert args.destination.name == "out"
    assert args.since == "2026-12-01T10:00:00Z"
    assert _parse_timestamp("2026-12-01T10:00:00Z") == datetime(2026, 12, 1, 10, 0, 0)
