"""End-to-end public surface tests (require Docker; skipped when unavailable)."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

E2E_SCRIPT = Path(__file__).resolve().parents[2] / "deploy" / "e2e.sh"


def _docker_compose_available() -> bool:
    if shutil.which("docker") is None:
        return False
    if shutil.which("bash") is None:
        return False
    bash_probe = subprocess.run(
        ["bash", "-c", "true"],
        capture_output=True,
        text=True,
        timeout=60,
    )
    if bash_probe.returncode != 0:
        return False
    version = subprocess.run(
        ["docker", "compose", "version"],
        capture_output=True,
        text=True,
        timeout=60,
    )
    if version.returncode != 0:
        return False
    info = subprocess.run(
        ["docker", "info"],
        capture_output=True,
        text=True,
        timeout=60,
    )
    return info.returncode == 0


requires_e2e = pytest.mark.skipif(
    not E2E_SCRIPT.exists() or not _docker_compose_available(),
    reason="deploy/e2e.sh or docker compose unavailable",
)


@requires_e2e
def test_public_surfaces_e2e() -> None:
    completed = subprocess.run(
        ["bash", str(E2E_SCRIPT)],
        capture_output=True,
        text=True,
        timeout=3600,
    )
    if completed.returncode == 77:
        pytest.skip("e2e: docker unavailable")
    assert completed.returncode == 0, completed.stdout + completed.stderr
    assert "e2e: ok" in completed.stdout
