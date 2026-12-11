from __future__ import annotations

import base64
import binascii
import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path


class SettingsError(RuntimeError):
    pass


REQUIRED_ENV_VARS = (
    "HP_ADMIN_PASSWORD_HASH",
    "HP_SESSION_SECRET",
    "HP_NEST_WEBHOOK_SECRET",
    "HP_DECOY_HOSTNAME",
    "HP_HOOKS_HOSTNAME",
)


def _env_bool(source: Mapping[str, str], name: str, default: bool) -> bool:
    raw = source.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes"}


def _env_int(source: Mapping[str, str], name: str, default: int, minimum: int = 0) -> int:
    raw = source.get(name)
    if raw is None:
        return default
    try:
        return max(minimum, int(raw.strip()))
    except ValueError:
        return default


def _env_list(source: Mapping[str, str], name: str) -> tuple[str, ...]:
    raw = source.get(name, "")
    return tuple(part.strip() for part in raw.split(",") if part.strip())


def _env_text(source: Mapping[str, str], name: str, default: str = "") -> str:
    return source.get(name, "").strip() or default


def _decode_password_hash(raw: str) -> str:
    """Accept a raw argon2 hash or the base64 form written by generate_env."""
    value = raw.strip()
    if not value.startswith("b64:"):
        return value
    try:
        return base64.b64decode(value[4:], validate=True).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError) as error:
        raise SettingsError("HP_ADMIN_PASSWORD_HASH is not valid base64") from error


@dataclass(frozen=True, slots=True)
class Settings:
    data_dir: Path
    admin_password_hash: str = field(repr=False)
    session_secret: str = field(repr=False)
    nest_webhook_secret: str = field(repr=False)
    decoy_hostname: str
    hooks_hostname: str
    retention_days: int = field(default=30, repr=False)
    retention_interval_hours: int = field(default=24, repr=False)
    database_budget_bytes: int = field(default=8 * 1024 * 1024 * 1024, repr=False)
    artifact_quota_bytes: int = field(default=1 * 1024 * 1024 * 1024, repr=False)
    decoy_spool_dir: Path | None = field(default=None, repr=False)
    admin_secure_cookie: bool = field(default=False, repr=False)
    rendered_dir: Path = field(default=Path("rendered"), repr=False)
    admin_allowed_peers: tuple[str, ...] = field(default=(), repr=False)
    alert_webhook_url: str = field(default="", repr=False)
    smtp_host: str = field(default="", repr=False)
    smtp_port: int = field(default=587, repr=False)
    smtp_sender: str = field(default="", repr=False)
    smtp_recipients: tuple[str, ...] = field(default=(), repr=False)
    smtp_username: str = field(default="", repr=False)
    smtp_password: str = field(default="", repr=False)

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> Settings:
        source = os.environ if environ is None else environ
        missing = [
            name for name in REQUIRED_ENV_VARS if not source.get(name, "").strip()
        ]
        if missing:
            raise SettingsError(
                "missing required environment variables: " + ", ".join(missing)
            )

        data_dir = _prepare_data_dir(Path(source.get("HP_DATA_DIR", "data")))
        rendered_dir = _prepare_data_dir(
            Path(source.get("HP_RENDERED_DIR", str(data_dir / "rendered")))
        )
        return cls(
            data_dir=data_dir,
            rendered_dir=rendered_dir,
            admin_password_hash=_decode_password_hash(
                source["HP_ADMIN_PASSWORD_HASH"]
            ),
            session_secret=source["HP_SESSION_SECRET"].strip(),
            nest_webhook_secret=source["HP_NEST_WEBHOOK_SECRET"].strip(),
            decoy_hostname=source["HP_DECOY_HOSTNAME"].strip(),
            hooks_hostname=source["HP_HOOKS_HOSTNAME"].strip(),
            retention_days=_env_int(source, "HP_RETENTION_DAYS", 30, minimum=1),
            retention_interval_hours=_env_int(
                source, "HP_RETENTION_INTERVAL_HOURS", 24, minimum=0
            ),
            decoy_spool_dir=(
                Path(source["HP_DECOY_SPOOL_DIR"]).expanduser().resolve()
                if source.get("HP_DECOY_SPOOL_DIR", "").strip()
                else None
            ),
            database_budget_bytes=_env_int(
                source, "HP_DATABASE_BUDGET_BYTES", 8 * 1024 * 1024 * 1024, minimum=1
            ),
            artifact_quota_bytes=_env_int(
                source, "HP_ARTIFACT_QUOTA_BYTES", 1 * 1024 * 1024 * 1024, minimum=1
            ),
            admin_secure_cookie=_env_bool(source, "HP_ADMIN_SECURE_COOKIE", False),
            admin_allowed_peers=_env_list(source, "HP_ADMIN_ALLOWED_PEERS"),
            alert_webhook_url=_env_text(source, "HP_ALERT_WEBHOOK_URL"),
            smtp_host=_env_text(source, "HP_SMTP_HOST"),
            smtp_port=_env_int(source, "HP_SMTP_PORT", 587, minimum=1),
            smtp_sender=_env_text(source, "HP_SMTP_SENDER"),
            smtp_recipients=_env_list(source, "HP_SMTP_RECIPIENTS"),
            smtp_username=_env_text(source, "HP_SMTP_USERNAME"),
            smtp_password=_env_text(source, "HP_SMTP_PASSWORD"),
        )

    @classmethod
    def for_test(cls, data_dir: Path) -> Settings:
        resolved = _prepare_data_dir(data_dir)
        return cls(
            data_dir=resolved,
            rendered_dir=_prepare_data_dir(resolved / "rendered"),
            admin_password_hash="test-admin-password-hash",
            session_secret="test-session-secret",
            nest_webhook_secret="test-nest-webhook-secret",
            decoy_hostname="decoy.invalid",
            hooks_hostname="hooks.invalid",
        )

    @property
    def database_path(self) -> Path:
        return self.data_dir / "honeypot.db"


def _prepare_data_dir(path: Path) -> Path:
    resolved = path.expanduser().resolve()
    resolved.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(resolved, 0o700)
    return resolved
