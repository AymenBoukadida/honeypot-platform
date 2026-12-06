from __future__ import annotations

from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator

ALLOWED_TOKEN_TYPES = frozenset({"web_bug", "dns", "mysql_dump"})
ALLOWED_NETWORK_MODES = frozenset({"none", "bridge"})


class PackValidationError(ValueError):
    """Raised when a service pack violates the runtime contract."""


class PortSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    port: int = Field(ge=1, le=65535)
    protocol: str = "tcp"

    @field_validator("protocol")
    @classmethod
    def _protocol(cls, value: str) -> str:
        normalized = value.lower().strip()
        if normalized not in {"tcp", "udp"}:
            raise ValueError("protocol must be tcp or udp")
        return normalized


class ArtifactTemplate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=128)
    path: str = Field(min_length=1, max_length=512)
    token_type: str = Field(min_length=1, max_length=64)
    content_template: str = Field(min_length=1)


class Healthcheck(BaseModel):
    model_config = ConfigDict(extra="forbid")

    cmd: list[str] = Field(min_length=1)

    @field_validator("cmd")
    @classmethod
    def _cmd_parts(cls, value: list[str]) -> list[str]:
        if any(not part or not part.strip() for part in value):
            raise ValueError("healthcheck cmd entries must not be empty")
        return value


class ResourceLimits(BaseModel):
    model_config = ConfigDict(extra="forbid")

    cpus: str | float | int
    memory: str = Field(min_length=1)
    pids: int = Field(ge=16)


class ContainerSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    network_mode: str = "none"
    privileged: bool = False
    pid_mode: str = "private"
    mounts: list[str] = Field(default_factory=list)


class ServicePack(BaseModel):
    model_config = ConfigDict(extra="forbid")

    pack_id: str = Field(min_length=1, max_length=64, pattern=r"^[a-z0-9][a-z0-9-]*$")
    image_digest: str = Field(min_length=1)
    parser_version: str = Field(min_length=1, max_length=32)
    ports: list[PortSpec] = Field(min_length=1)
    artifact_templates: list[ArtifactTemplate] = Field(min_length=1)
    token_types: list[str] = Field(min_length=1)
    healthcheck: Healthcheck | None = None
    resource_limits: ResourceLimits | None = None
    egress_policy: str = Field(min_length=1)
    container: ContainerSpec = Field(default_factory=ContainerSpec)

    @field_validator("image_digest")
    @classmethod
    def _digest(cls, value: str) -> str:
        digest = value.strip()
        if not digest.startswith("sha256:") or len(digest) != 71:
            raise ValueError("image_digest must be a sha256 digest")
        return digest

    @field_validator("egress_policy")
    @classmethod
    def _egress_policy(cls, value: str) -> str:
        normalized = value.strip().lower()
        if not normalized:
            raise ValueError("egress_policy must not be empty")
        return normalized


def _is_docker_socket_mount(mount: str) -> bool:
    normalized = mount.strip().lower().replace("\\", "/")
    if not normalized:
        return False
    # Covers bind mounts like "/var/run/docker.sock:/var/run/docker.sock",
    # named/anonymous docker.sock paths, and raw socket paths.
    parts = [part for part in normalized.split(":") if part]
    return any(part == "docker.sock" or part.endswith("/docker.sock") for part in parts)


def validate_pack(pack: ServicePack) -> None:
    errors: list[str] = []

    if pack.healthcheck is None:
        errors.append("healthcheck is required")
    if pack.resource_limits is None:
        errors.append("resource_limits are required")
    if not pack.ports:
        errors.append("ports are required")
    if not pack.token_types:
        errors.append("token_types are required")
    if not pack.egress_policy:
        errors.append("egress_policy is required")
    if not pack.artifact_templates:
        errors.append("artifact_templates is required")

    unknown = sorted(set(pack.token_types) - ALLOWED_TOKEN_TYPES)
    declared_token_types = set(pack.token_types)
    if unknown:
        errors.append(f"unknown token type: {', '.join(unknown)}")

    declared_token_types = set(pack.token_types)
    for template in pack.artifact_templates:
        if template.token_type not in ALLOWED_TOKEN_TYPES:
            errors.append(
                f"unknown token type in artifact template {template.name}: {template.token_type}"
            )
        elif template.token_type not in declared_token_types:
            errors.append(
                f"artifact template {template.name} uses undeclared token type {template.token_type}"
            )

    container = pack.container
    if container.privileged:
        errors.append("privileged containers are not allowed")
    if container.network_mode.strip().lower() == "host":
        errors.append("network_mode=host is not allowed")
    elif container.network_mode.strip().lower() not in ALLOWED_NETWORK_MODES:
        errors.append(
            f"network_mode must be one of: {', '.join(sorted(ALLOWED_NETWORK_MODES))}"
        )
    if container.pid_mode.strip().lower() == "host":
        errors.append("pid_mode=host is not allowed")
    for mount in container.mounts:
        if _is_docker_socket_mount(mount):
            errors.append(f"docker.sock mounts are not allowed: {mount}")

    if errors:
        raise PackValidationError("; ".join(errors))


def load_pack(path: Path) -> ServicePack:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise PackValidationError(f"pack file must contain a mapping: {path}")
    try:
        pack = ServicePack.model_validate(data)
    except Exception as exc:
        raise PackValidationError(f"invalid pack {path}: {exc}") from exc
    validate_pack(pack)
    return pack
