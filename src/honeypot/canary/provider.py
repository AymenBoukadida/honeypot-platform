from __future__ import annotations

import re
from urllib.parse import urlparse

ALLOWED_TOKEN_TYPES = frozenset({"web_bug", "dns", "mysql_dump"})
HOSTNAME_PATTERN = re.compile(
    r"^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]*[a-z0-9])?$"
)
MEMO_SAFE_PATTERN = re.compile(r"[^a-z0-9-]+")
MEMO_MAX_LENGTH = 128


class TokenMaterialError(ValueError):
    """Raised when token material is invalid for the given token type."""


def validate_material(token_type: str, material: str) -> str:
    """Validate and normalize token material for one of the V1 token types."""
    if token_type not in ALLOWED_TOKEN_TYPES:
        raise TokenMaterialError(f"unknown token type: {token_type}")

    value = material.strip()

    if token_type == "web_bug":
        _validate_web_bug(value)
        return value
    if token_type == "dns":
        return _validate_dns(value)
    _validate_mysql_dump(value)
    return value


def _validate_web_bug(value: str) -> None:
    parsed = urlparse(value)
    if parsed.scheme not in ("http", "https"):
        raise TokenMaterialError("web_bug material must be an absolute http(s) URL")
    if not parsed.hostname:
        raise TokenMaterialError("web_bug material must include a host")
    if "/nest/manage" in parsed.path:
        raise TokenMaterialError("web_bug material must not be a management URL")
    if "manage" in parsed.query:
        raise TokenMaterialError("web_bug material must not be a management URL")


def _validate_dns(value: str) -> str:
    if not value:
        raise TokenMaterialError("dns material must not be empty")
    if value != value.lower():
        value = value.lower()
    if "://" in value or "/" in value or " " in value:
        raise TokenMaterialError("dns material must be a bare hostname")
    if len(value) > 253:
        raise TokenMaterialError("dns material must be at most 253 characters")
    if not HOSTNAME_PATTERN.fullmatch(value):
        raise TokenMaterialError("dns material must be a valid hostname")
    return value


def _validate_mysql_dump(value: str) -> None:
    if not value:
        raise TokenMaterialError("mysql_dump material must not be empty")
    if "\x00" in value:
        raise TokenMaterialError("mysql_dump material must not contain NUL bytes")
    if len(value) > 65536:
        raise TokenMaterialError("mysql_dump material must be at most 65536 characters")


def registration_memo(
    public_registration_id: str, deployment_name: str, artifact_name: str
) -> str:
    """Build a non-sensitive Nest memo of the form hp_<deployment>_<artifact>_<id>.

    The registration id is never truncated, because callbacks are correlated on it.
    """
    deployment = MEMO_SAFE_PATTERN.sub("-", deployment_name.strip().lower()).strip("-")
    artifact = MEMO_SAFE_PATTERN.sub("-", artifact_name.strip().lower()).strip("-")

    names = f"hp_{deployment}_{artifact}"
    budget = MEMO_MAX_LENGTH - len(public_registration_id) - 1
    if len(names) > budget:
        names = names[:budget].rstrip("-")
    return f"{names}_{public_registration_id}"
