"""Deployment preflight checks for the honeypot platform."""

from __future__ import annotations

import base64
import os
import secrets
import socket
import subprocess
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from platform import system
from shutil import disk_usage

from honeypot.admin.auth import hash_password

MIN_FREE_MEMORY_BYTES = 512 * 1024 * 1024
MIN_FREE_DISK_BYTES = 2 * 1024 * 1024 * 1024
DEFAULT_REQUESTED_PORTS = (8080, 2222)
SSH_PORT = 22


@dataclass(frozen=True, slots=True)
class CheckResult:
    name: str
    ok: bool
    detail: str


@dataclass(frozen=True, slots=True)
class PreflightResult:
    checks: list[CheckResult]
    confirmations: list[str]
    ssh_changes: list[str]

    @property
    def ok(self) -> bool:
        return all(check.ok for check in self.checks)

    @property
    def requires_confirmation(self) -> bool:
        return bool(self.confirmations)


def run_preflight(
    requested_ports: list[int],
    *,
    environ: Mapping[str, str] | None = None,
    data_dir: Path | None = None,
    platform_name: str | None = None,
    port_occupied: Callable[[int], bool] | None = None,
    docker_compose_version: Callable[[], str | None] | None = None,
    free_memory_bytes: Callable[[], int | None] | None = None,
    disk_free_bytes: Callable[[Path], int | None] | None = None,
    hostname_resolves: Callable[[str], bool] | None = None,
) -> PreflightResult:
    source = os.environ if environ is None else dict(environ)
    data_path = data_dir if data_dir is not None else Path(source.get("HP_DATA_DIR") or "data")
    resolved_platform = platform_name or source.get("HP_PLATFORM_NAME") or system()
    linux_ok = resolved_platform.strip().lower() == "linux"

    checks: list[CheckResult] = [
        CheckResult(
            name="linux",
            ok=linux_ok,
            detail=f"kernel {resolved_platform}",
        )
    ]

    compose_version = (
        docker_compose_version()
        if docker_compose_version is not None
        else _default_docker_compose_version()
    )
    compose_ok = compose_version is not None
    checks.append(
        CheckResult(
            name="docker_compose",
            ok=compose_ok,
            detail=f"docker compose v2: {compose_version}" if compose_ok else "docker compose v2 not found",
        )
    )

    free_memory = free_memory_bytes() if free_memory_bytes is not None else _default_free_memory_bytes()
    memory_ok = free_memory is not None and free_memory >= MIN_FREE_MEMORY_BYTES
    if free_memory is None:
        memory_detail = "memory probe unavailable"
    elif memory_ok:
        memory_detail = f"{free_memory} free bytes; minimum {MIN_FREE_MEMORY_BYTES}"
    else:
        memory_detail = f"only {free_memory} free bytes; minimum {MIN_FREE_MEMORY_BYTES}"
    checks.append(CheckResult(name="memory", ok=memory_ok, detail=memory_detail))

    free_disk = (
        disk_free_bytes(data_path) if disk_free_bytes is not None else _default_disk_free_bytes(data_path)
    )
    disk_ok = free_disk is not None and free_disk >= MIN_FREE_DISK_BYTES
    if free_disk is None:
        disk_detail = "disk probe unavailable"
    elif disk_ok:
        disk_detail = f"{free_disk} free bytes; minimum {MIN_FREE_DISK_BYTES}"
    else:
        disk_detail = f"only {free_disk} free bytes; minimum {MIN_FREE_DISK_BYTES}"
    checks.append(CheckResult(name="disk", ok=disk_ok, detail=disk_detail))

    data_ok = _is_writable(data_path)
    checks.append(CheckResult(name="data_dir", ok=data_ok, detail=f"{data_path} writable"))

    hook_host = (source.get("HP_HOOKS_HOSTNAME") or source.get("HP_DECOY_HOSTNAME") or "").strip()
    dns_ok = False
    if hook_host:
        dns_ok = (
            hostname_resolves(hook_host) if hostname_resolves is not None else _default_hostname_resolves(hook_host)
        )
    checks.append(
        CheckResult(
            name="dns",
            ok=dns_ok,
            detail=f"{hook_host} resolves" if dns_ok else f"{hook_host} does not resolve",
        )
    )

    confirmations: list[str] = []
    port_details: list[str] = []
    for port in list(requested_ports) if requested_ports else list(DEFAULT_REQUESTED_PORTS):
        occupied = port_occupied(port) if port_occupied is not None else _default_port_in_use(port)
        if occupied:
            confirmations.append(f"port {port} is occupied; operator confirmation required before use")
        if port == SSH_PORT:
            confirmations.append(f"port {SSH_PORT} requires explicit operator confirmation to expose")
        port_details.append(f"port {port}: {'occupied (confirmed)' if occupied else 'free'}")
    checks.append(CheckResult(name="ports", ok=True, detail=" ".join(port_details)))

    checks.append(
        CheckResult(name="ssh", ok=True, detail="host ssh configuration untouched")
    )

    return PreflightResult(checks=checks, confirmations=confirmations, ssh_changes=[])


def generate_env(path: Path, *, environ: Mapping[str, str] | None = None) -> Path:
    """Write a fresh .env with restrictive permissions and generated secrets."""
    source = os.environ if environ is None else dict(environ)
    resolved = Path(path).expanduser()
    if resolved.exists():
        raise FileExistsError(f"refusing to overwrite existing environment file: {resolved}")

    admin_password = secrets.token_urlsafe(18)
    # Base64 has no "$": Compose interpolates "$name" in .env values and would
    # corrupt an argon2 hash before the container ever sees it.
    password_hash = "b64:" + base64.b64encode(
        hash_password(admin_password).encode("utf-8")
    ).decode("ascii")
    session_secret = secrets.token_hex(32)
    nest_webhook_secret = secrets.token_hex(32)

    content = "\n".join(
        [
            "HP_DATA_DIR=/data",
            f"HP_ADMIN_PASSWORD_HASH={password_hash}",
            f"HP_SESSION_SECRET={session_secret}",
            f"HP_NEST_WEBHOOK_SECRET={nest_webhook_secret}",
            f"HP_DECOY_HOSTNAME={source.get('HP_DECOY_HOSTNAME') or 'decoy.invalid'}",
            f"HP_HOOKS_HOSTNAME={source.get('HP_HOOKS_HOSTNAME') or 'hooks.invalid'}",
            f"HP_SITE_SCHEME={source.get('HP_SITE_SCHEME') or 'http'}",
            f"PUBLIC_IP={source.get('PUBLIC_IP') or ''}",
            f"HP_RETENTION_DAYS={source.get('HP_RETENTION_DAYS') or 30}",
            f"HP_DATABASE_BUDGET_BYTES={source.get('HP_DATABASE_BUDGET_BYTES') or 8589934592}",
            f"HP_ARTIFACT_QUOTA_BYTES={source.get('HP_ARTIFACT_QUOTA_BYTES') or 1073741824}",
            f"HP_ADMIN_SECURE_COOKIE={source.get('HP_ADMIN_SECURE_COOKIE') or 0}",
            "HP_HTTP_DECOY_TOKEN=",
            "HP_COWRIE_TOKEN=",
            "",
        ]
    )

    descriptor = os.open(resolved, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(content)
        handle.flush()
        os.fsync(handle.fileno())
    os.chmod(resolved, 0o600)

    print(f"generated honeypot admin password: {admin_password}")
    return resolved


def _default_docker_compose_version() -> str | None:
    try:
        completed = subprocess.run(
            ["docker", "compose", "version", "--short"],
            capture_output=True,
            text=True,
            timeout=30,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if completed.returncode != 0:
        return None
    version = (completed.stdout or "").strip()
    return version or None


def _default_free_memory_bytes() -> int | None:
    try:
        values: dict[str, str] = {}
        for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
            if ":" in line:
                key, value = line.split(":", 1)
                values[key.strip()] = value.strip()
        raw = values.get("MemAvailable") or values.get("MemTotal") or "0"
        return int(raw.split()[0]) * 1024
    except (OSError, ValueError, IndexError):
        return None


def _default_disk_free_bytes(path: Path) -> int | None:
    try:
        return int(disk_usage(path).free)
    except (OSError, ValueError):
        return None


def _default_hostname_resolves(hostname: str) -> bool:
    try:
        socket.getaddrinfo(hostname, None)
        return True
    except OSError:
        return False


def _default_port_in_use(port: int) -> bool:
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        # Occupancy probe only; nothing listens on the socket.
        probe.bind(("0.0.0.0", port))  # nosec B104
        return False
    except OSError:
        return True
    finally:
        probe.close()


def _is_writable(path: Path) -> bool:
    resolved = path.expanduser().resolve()
    try:
        resolved.mkdir(parents=True, exist_ok=True)
        return os.access(resolved, os.W_OK)
    except OSError:
        return False
