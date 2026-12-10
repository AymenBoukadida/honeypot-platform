from __future__ import annotations

import json
import re
from urllib.parse import urlparse

ALLOWED_TOKEN_TYPES = frozenset(
    {
        "web_bug",
        "dns",
        "mysql_dump",
        "aws_keys",
        "credit_card",
        "wireguard",
        "kubeconfig",
        "mcp_config",
        "sql_server",
        "sensitive_command",
        "unique_email",
        "svg",
    }
)
HOSTNAME_PATTERN = re.compile(
    r"^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]*[a-z0-9])?$"
)
EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
AWS_KEY_ID_PATTERN = re.compile(r"AKIA[0-9A-Z]{16}")
URL_IN_TEXT_PATTERN = re.compile(r"https?://[^\s\"'<]+")
MAX_MATERIAL_LENGTH = 65536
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
    if token_type == "svg":
        return _validate_svg(value)
    if token_type == "dns":
        return _validate_dns(value)
    if token_type == "credit_card":
        return _validate_credit_card(value)
    if token_type == "unique_email":
        return _validate_unique_email(value)
    if token_type == "sensitive_command":
        _validate_sensitive_command(value)
        return value
    if token_type == "aws_keys":
        _validate_block(value, token_type, ("aws_access_key_id",), AWS_KEY_ID_PATTERN)
        return value
    if token_type == "wireguard":
        _validate_block(value, token_type, ("[interface]", "privatekey"))
        return value
    if token_type == "kubeconfig":
        _validate_block(value, token_type, ("apiversion", "clusters"))
        return value
    if token_type == "mcp_config":
        return _validate_mcp_config(value)
    if token_type == "sql_server":
        _validate_block(
            value, token_type, ("server=", "data source="), require_all=False
        )
        return value
    _validate_mysql_dump(value)
    return value


def _validate_web_bug(value: str, label: str = "web_bug") -> None:
    parsed = urlparse(value)
    if parsed.scheme not in ("http", "https"):
        raise TokenMaterialError(f"{label} material must be an absolute http(s) URL")
    if not parsed.hostname:
        raise TokenMaterialError(f"{label} material must include a host")
    if "/nest/manage" in parsed.path:
        raise TokenMaterialError(f"{label} material must not be a management URL")
    if "manage" in parsed.query:
        raise TokenMaterialError(f"{label} material must not be a management URL")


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


def _validate_svg(value: str) -> str:
    if "<svg" in value.lower():
        match = URL_IN_TEXT_PATTERN.search(value)
        if match is None:
            raise TokenMaterialError("svg material must contain an http(s) URL")
        url = match.group(0).rstrip(")>")
        _validate_web_bug(url, "svg")
        return url
    _validate_web_bug(value, "svg")
    return value


def _validate_credit_card(value: str) -> str:
    digits = re.sub(r"[\s-]", "", value)
    match = re.search(r"\d{13,19}", digits)
    if match is None or not _luhn_ok(match.group(0)):
        raise TokenMaterialError(
            "credit_card material must contain a valid card number"
        )
    return value


def _luhn_ok(number: str) -> bool:
    total = 0
    alternate = False
    for char in reversed(number):
        digit = int(char)
        if alternate:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
        alternate = not alternate
    return total % 10 == 0


def _validate_unique_email(value: str) -> str:
    if len(value) > 254 or not EMAIL_PATTERN.fullmatch(value):
        raise TokenMaterialError("unique_email material must be an email address")
    return value.lower()


def _validate_sensitive_command(value: str) -> None:
    if not value or len(value) > 4096 or "\x00" in value or "\n" in value:
        raise TokenMaterialError(
            "sensitive_command material must be a single line at most 4096 characters"
        )


def _validate_block(
    value: str,
    token_type: str,
    markers: tuple[str, ...],
    pattern: re.Pattern[str] | None = None,
    require_all: bool = True,
) -> None:
    if not value:
        raise TokenMaterialError(f"{token_type} material must not be empty")
    if "\x00" in value:
        raise TokenMaterialError(f"{token_type} material must not contain NUL bytes")
    if len(value) > MAX_MATERIAL_LENGTH:
        raise TokenMaterialError(
            f"{token_type} material must be at most {MAX_MATERIAL_LENGTH} characters"
        )
    if pattern is not None and pattern.search(value):
        return
    lowered = value.lower()
    markers_ok = (
        all(marker in lowered for marker in markers)
        if require_all
        else any(marker in lowered for marker in markers)
    )
    if markers_ok:
        return
    raise TokenMaterialError(f"{token_type} material is not recognized")


def _validate_mcp_config(value: str) -> str:
    if not value:
        raise TokenMaterialError("mcp_config material must not be empty")
    if len(value) > MAX_MATERIAL_LENGTH:
        raise TokenMaterialError(
            f"mcp_config material must be at most {MAX_MATERIAL_LENGTH} characters"
        )
    try:
        parsed = json.loads(value)
    except json.JSONDecodeError:
        parsed = None
    if isinstance(parsed, dict):
        return value
    if "mcpservers" in value.lower():
        return value
    raise TokenMaterialError("mcp_config material must be JSON containing mcpServers")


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
