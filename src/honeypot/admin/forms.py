"""Admin form parsing helpers for the setup wizard."""

from __future__ import annotations

from collections.abc import Mapping

from honeypot.packs.contract import ServicePack

_TRUE_VALUES = frozenset({"1", "true", "yes"})


class FormError(ValueError):
    """Raised when an admin setup form fails validation."""

    def __init__(self, field: str, message: str) -> None:
        super().__init__(message)
        self.field = field
        self.message = message


def _truthy(value: object) -> bool:
    return isinstance(value, str) and value.strip().lower() in _TRUE_VALUES


def parse_service_selection(
    form: Mapping[str, str],
    packs: Mapping[str, ServicePack],
    used_ports: set[int],
) -> tuple[ServicePack, int]:
    """Validate a submitted service pack and port selection."""
    pack_id = str(form.get("pack_id") or "").strip()
    if not pack_id:
        raise FormError("pack_id", "pack_id is required")
    pack = packs.get(pack_id)
    if pack is None:
        raise FormError("pack_id", f"unknown service pack: {pack_id}")

    raw_port = str(form.get("port") or "").strip()
    try:
        port = int(raw_port)
    except ValueError:
        raise FormError("port", "port must be an integer between 1 and 65535") from None
    if not 1 <= port <= 65535:
        raise FormError("port", "port must be between 1 and 65535")

    if port in used_ports:
        raise FormError("port", f"port {port} is already configured")

    declared = {spec.port for spec in pack.ports}
    if port not in declared and not _truthy(form.get("confirm_custom_port")):
        raise FormError(
            "confirm_custom_port",
            f"port {port} is not declared by pack {pack.pack_id}; confirmation required",
        )

    if port == 22 and not _truthy(form.get("confirm_ssh")):
        raise FormError("confirm_ssh", "port 22 requires explicit confirmation")

    return pack, port


def parse_token_material(form: Mapping[str, str]) -> str:
    """Normalize submitted provider token material."""
    material = form.get("material")
    value = str(material).strip().replace("\r\n", "\n") if material is not None else ""
    if not value:
        raise FormError("material", "token material is required")
    return value
