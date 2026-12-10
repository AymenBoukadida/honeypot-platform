"""Unit tests for deployment preflight, env generation, and compose contract."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
import yaml

from honeypot.preflight import (
    MIN_FREE_DISK_BYTES,
    MIN_FREE_MEMORY_BYTES,
    generate_env,
    run_preflight,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
COMPOSE_FILE = REPO_ROOT / "compose.yaml"


@pytest.fixture
def occupied_22(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("honeypot.preflight._default_port_in_use", lambda port: port == 22)


def _ready_probes() -> dict:
    return {
        "docker_compose_version": lambda: "v2.24.0",
        "free_memory_bytes": lambda: 1024 * 1024 * 1024,
        "disk_free_bytes": lambda path: 20 * 1024 * 1024 * 1024,
        "hostname_resolves": lambda host: True,
    }


def test_preflight_does_not_change_host_ssh(monkeypatch, occupied_22):
    result = run_preflight(requested_ports=[22])
    assert result.requires_confirmation is True
    assert result.ssh_changes == []


def test_preflight_ok_when_ready(tmp_path):
    result = run_preflight(
        [8080, 2222],
        environ={
            "HP_HOOKS_HOSTNAME": "hooks.example.com",
            "HP_DECOY_HOSTNAME": "decoy.example.com",
        },
        data_dir=tmp_path,
        platform_name="Linux",
        port_occupied=lambda port: False,
        **_ready_probes(),
    )
    assert result.ok is True
    assert result.requires_confirmation is False
    assert result.ssh_changes == []
    assert all(check.ok for check in result.checks)


def test_preflight_blocks_when_compose_missing(tmp_path):
    result = run_preflight(
        [2222],
        environ={"HP_HOOKS_HOSTNAME": "hooks.example.com"},
        data_dir=tmp_path,
        docker_compose_version=lambda: None,
        free_memory_bytes=lambda: 1024 * 1024 * 1024,
        disk_free_bytes=lambda path: 20 * 1024 * 1024 * 1024,
        hostname_resolves=lambda host: True,
        port_occupied=lambda port: False,
    )
    compose_check = next(check for check in result.checks if check.name == "docker_compose")
    assert compose_check.ok is False
    assert result.ok is False
    assert result.requires_confirmation is False


def test_preflight_requires_confirmation_for_occupied_port(tmp_path):
    result = run_preflight(
        [8080],
        environ={"HP_HOOKS_HOSTNAME": "hooks.example.com"},
        data_dir=tmp_path,
        port_occupied=lambda port: True,
        docker_compose_version=lambda: "v2.24.0",
        free_memory_bytes=lambda: 1024 * 1024 * 1024,
        disk_free_bytes=lambda path: 20 * 1024 * 1024 * 1024,
        hostname_resolves=lambda host: True,
    )
    ports_check = next(check for check in result.checks if check.name == "ports")
    assert ports_check.ok is True
    assert result.requires_confirmation is True
    assert any("8080" in confirmation for confirmation in result.confirmations)


def test_preflight_blocks_low_memory(tmp_path):
    result = run_preflight(
        [2222],
        environ={"HP_HOOKS_HOSTNAME": "hooks.example.com"},
        data_dir=tmp_path,
        docker_compose_version=lambda: "v2.24.0",
        free_memory_bytes=lambda: 100 * 1024 * 1024,
        disk_free_bytes=lambda path: 20 * 1024 * 1024 * 1024,
        hostname_resolves=lambda host: True,
        port_occupied=lambda port: False,
    )
    memory_check = next(check for check in result.checks if check.name == "memory")
    assert memory_check.ok is False
    assert memory_check.detail == f"only {100 * 1024 * 1024} free bytes; minimum {MIN_FREE_MEMORY_BYTES}"
    assert result.ok is False


def test_preflight_requires_min_free_disk(tmp_path):
    result = run_preflight(
        [2222],
        environ={"HP_HOOKS_HOSTNAME": "hooks.example.com"},
        data_dir=tmp_path,
        docker_compose_version=lambda: "v2.24.0",
        free_memory_bytes=lambda: 1024 * 1024 * 1024,
        disk_free_bytes=lambda path: 1024 * 1024 * 1024,
        hostname_resolves=lambda host: True,
        port_occupied=lambda port: False,
    )
    disk_check = next(check for check in result.checks if check.name == "disk")
    assert disk_check.ok is False
    assert disk_check.detail == f"only {1024 * 1024 * 1024} free bytes; minimum {MIN_FREE_DISK_BYTES}"


def test_generate_env_writes_private_file(tmp_path):
    path = tmp_path / ".env"
    written = generate_env(
        path,
        environ={
            "HP_DECOY_HOSTNAME": "decoy.example.com",
            "HP_HOOKS_HOSTNAME": "hooks.example.com",
        },
    )
    assert written == path
    assert path.is_file()
    if os.name == "posix":
        assert (path.stat().st_mode & 0o777) == 0o600
    content = path.read_text(encoding="utf-8")
    assert "HP_ADMIN_PASSWORD_HASH=" in content
    assert "HP_SESSION_SECRET=" in content
    assert "HP_NEST_WEBHOOK_SECRET=" in content
    session_secret = content.split("HP_SESSION_SECRET=", 1)[1].splitlines()[0]
    nest_secret = content.split("HP_NEST_WEBHOOK_SECRET=", 1)[1].splitlines()[0]
    assert len(session_secret) == 64
    assert all(character in "0123456789abcdef" for character in session_secret)
    assert len(nest_secret) == 64
    assert all(character in "0123456789abcdef" for character in nest_secret)


def test_generate_env_writes_a_compose_safe_password_hash(tmp_path, capsys):
    from honeypot.admin.auth import verify_password
    from honeypot.settings import Settings

    path = tmp_path / ".env"
    generate_env(
        path,
        environ={
            "HP_DECOY_HOSTNAME": "decoy.example.com",
            "HP_HOOKS_HOSTNAME": "hooks.example.com",
        },
    )
    content = path.read_text(encoding="utf-8")
    raw_hash = content.split("HP_ADMIN_PASSWORD_HASH=", 1)[1].splitlines()[0]
    assert raw_hash.startswith("b64:")
    assert "$" not in raw_hash
    password = capsys.readouterr().out.strip().rsplit(" ", 1)[-1]

    environ = dict(
        line.split("=", 1) for line in content.splitlines() if "=" in line
    )
    environ["HP_DATA_DIR"] = str(tmp_path / "data")
    environ["HP_RENDERED_DIR"] = str(tmp_path / "rendered")
    settings = Settings.from_env(environ)
    assert settings.admin_password_hash.startswith("$argon2")
    assert verify_password(password, settings.admin_password_hash)


def test_generate_env_refuses_overwrite(tmp_path):
    path = tmp_path / ".env"
    path.write_text("HP_ADMIN_PASSWORD_HASH=keep\n", encoding="utf-8")
    with pytest.raises(FileExistsError):
        generate_env(path)


def test_compose_has_no_host_privilege_or_host_network() -> None:
    services = _compose_services()
    for name, service in services.items():
        assert service.get("privileged") is not True, name
        assert service.get("network_mode") != "host", name
        for mount in service.get("volumes") or []:
            assert "docker.sock" not in str(mount), name


def _compose_services() -> dict:
    document = yaml.load(COMPOSE_FILE.read_text(encoding="utf-8"), Loader=yaml.BaseLoader)
    services = document.get("services") or {}
    assert isinstance(services, dict)
    return services


def test_compose_publishing_contract() -> None:
    services = _compose_services()
    assert str(services["app"].get("ports")) == "['127.0.0.1:8000:8000']"
    assert str(services["caddy"].get("ports")) == "['80:80', '443:443']"
    assert str(services["cowrie"].get("ports")) == "['2222:2222']"
    assert str(services["http-decoy"].get("ports") or []) == "[]"


def test_compose_services_have_healthcheck_limits_and_restart() -> None:
    services = _compose_services()
    for name, service in services.items():
        assert service.get("healthcheck"), name
        limits = (service.get("deploy") or {}).get("resources") or {}
        assert limits.get("limits"), name
        assert service.get("restart") == "unless-stopped", name


def test_compose_builds_decoys_and_ships_without_publishing_them() -> None:
    services = _compose_services()
    assert services["http-decoy"].get("build"), "http-decoy must build from a Dockerfile"
    assert not services["http-decoy"].get("ports")
    assert not services["cowrie-shipper"].get("ports")
    assert services["cowrie-shipper"].get("command") == ["python", "-m", "honeypot.shipper"]


def test_caddy_never_routes_admin_and_never_logs_hook_paths() -> None:
    caddyfile = (REPO_ROOT / "deploy" / "Caddyfile").read_text(encoding="utf-8")
    assert caddyfile.count("output discard") >= 3
    assert caddyfile.count("handle /admin*") == 2
    assert "respond 404" in caddyfile
    for block in caddyfile.split("handle /admin*"):
        assert "reverse_proxy app" not in block.split("}")[0]


def test_decoy_dockerfile_exists() -> None:
    assert (REPO_ROOT / "deploy" / "Dockerfile.decoy").is_file()
    assert (REPO_ROOT / "src" / "honeypot" / "decoys" / "http" / "main.py").is_file()
