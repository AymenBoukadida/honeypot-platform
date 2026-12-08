from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from honeypot.packs.builtins import load_builtin_packs
from honeypot.packs.contract import (
    PackValidationError,
    ServicePack,
    load_pack,
    validate_pack,
)


@pytest.fixture()
def valid_pack_data() -> dict:
    return {
        "pack_id": "cowrie-ssh",
        "image_digest": "sha256:" + "a" * 64,
        "parser_version": "1",
        "ports": [{"port": 2222, "protocol": "tcp"}],
        "artifact_templates": [
            {
                "name": "db-backup",
                "path": "/srv/backup.sql",
                "token_type": "mysql_dump",
                "content_template": "SELECT 1; -- {{token}}",
            }
        ],
        "token_types": ["web_bug", "dns", "mysql_dump"],
        "healthcheck": {"cmd": ["python", "-c", "print('ok')"]},
        "resource_limits": {"cpus": "0.50", "memory": "256m", "pids": 128},
        "egress_policy": "deny_all",
        "container": {
            "network_mode": "none",
            "privileged": False,
            "pid_mode": "private",
            "mounts": [],
        },
    }


def test_valid_pack_passes_validation(valid_pack_data):
    pack = ServicePack.model_validate(valid_pack_data)
    validate_pack(pack)
    assert pack.pack_id == "cowrie-ssh"


def test_pack_rejects_host_network(valid_pack_data):
    valid_pack_data["container"]["network_mode"] = "host"
    with pytest.raises(PackValidationError, match="network_mode"):
        validate_pack(ServicePack.model_validate(valid_pack_data))


def test_pack_requires_healthcheck(valid_pack_data):
    valid_pack_data.pop("healthcheck")
    with pytest.raises(PackValidationError, match="healthcheck"):
        validate_pack(ServicePack.model_validate(valid_pack_data))


def test_pack_rejects_privileged_container(valid_pack_data):
    valid_pack_data["container"]["privileged"] = True
    with pytest.raises(PackValidationError, match="privileged"):
        validate_pack(ServicePack.model_validate(valid_pack_data))


def test_pack_rejects_host_pid(valid_pack_data):
    valid_pack_data["container"]["pid_mode"] = "host"
    with pytest.raises(PackValidationError, match="pid"):
        validate_pack(ServicePack.model_validate(valid_pack_data))


def test_pack_rejects_docker_socket_mount(valid_pack_data):
    valid_pack_data["container"]["mounts"] = ["/var/run/docker.sock:/var/run/docker.sock"]
    with pytest.raises(PackValidationError, match="docker.sock"):
        validate_pack(ServicePack.model_validate(valid_pack_data))


def test_pack_rejects_missing_resource_limits(valid_pack_data):
    valid_pack_data.pop("resource_limits")
    with pytest.raises(PackValidationError, match="resource_limits"):
        validate_pack(ServicePack.model_validate(valid_pack_data))


def test_pack_rejects_unknown_token_type(valid_pack_data):
    valid_pack_data["token_types"] = ["web_bug", "not_a_real_token"]
    with pytest.raises(PackValidationError, match="unknown token type"):
        validate_pack(ServicePack.model_validate(valid_pack_data))


def test_load_pack_reads_yaml(valid_pack_data, tmp_path: Path):
    pack_path = tmp_path / "pack.yaml"
    pack_path.write_text(yaml.safe_dump(valid_pack_data), encoding="utf-8")

    pack = load_pack(pack_path)

    assert pack.pack_id == "cowrie-ssh"
    assert pack.ports[0].port == 2222


def test_pack_rejects_missing_artifact_templates_yaml(valid_pack_data, tmp_path: Path):
    """A pack without artifact_templates key in YAML is rejected by validate_pack."""
    data = {**valid_pack_data}
    del data["artifact_templates"]
    pack_path = tmp_path / "pack.yaml"
    pack_path.write_text(yaml.safe_dump(data), encoding="utf-8")
    with pytest.raises(PackValidationError, match="artifact_templates"):
        load_pack(pack_path)


def test_load_builtin_packs_rejects_duplicate_ids(valid_pack_data, tmp_path: Path):
    for name in ("a", "b"):
        pack_dir = tmp_path / name
        pack_dir.mkdir()
        (pack_dir / "pack.yaml").write_text(
            yaml.safe_dump(valid_pack_data), encoding="utf-8"
        )

    with pytest.raises(PackValidationError, match="duplicate pack id"):
        load_builtin_packs(tmp_path)


def test_shipped_paks_validate_and_load():
    """Every pack.yaml shipped in the package must pass its own validator."""
    packs = load_builtin_packs()

    assert "cowrie-ssh" in packs
    assert packs["cowrie-ssh"].ports[0].port == 2222
    assert all(pack.artifact_templates for pack in packs.values())
