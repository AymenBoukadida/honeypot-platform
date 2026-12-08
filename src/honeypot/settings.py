from __future__ import annotations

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


@dataclass(frozen=True, slots=True)
class Settings:
    data_dir: Path
    admin_password_hash: str = field(repr=False)
    session_secret: str = field(repr=False)
    nest_webhook_secret: str = field(repr=False)
    decoy_hostname: str
    hooks_hostname: str
    retention_days: int = field(default=30, repr=False)
    database_budget_bytes: int = field(default=8 * 1024 * 1024 * 1024, repr=False)
    artifact_quota_bytes: int = field(default=1 * 1024 * 1024 * 1024, repr=False)
    admin_secure_cookie: bool = field(default=False, repr=False)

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
        return cls(
            data_dir=data_dir,
            admin_password_hash=source["HP_ADMIN_PASSWORD_HASH"].strip(),
            session_secret=source["HP_SESSION_SECRET"].strip(),
            nest_webhook_secret=source["HP_NEST_WEBHOOK_SECRET"].strip(),
            decoy_hostname=source["HP_DECOY_HOSTNAME"].strip(),
            hooks_hostname=source["HP_HOOKS_HOSTNAME"].strip(),
            retention_days=_env_int(source, "HP_RETENTION_DAYS", 30, minimum=1),
            database_budget_bytes=_env_int(
                source, "HP_DATABASE_BUDGET_BYTES", 8 * 1024 * 1024 * 1024, minimum=1
            ),
            artifact_quota_bytes=_env_int(
                source, "HP_ARTIFACT_QUOTA_BYTES", 1 * 1024 * 1024 * 1024, minimum=1
            ),
            admin_secure_cookie=_env_bool(source, "HP_ADMIN_SECURE_COOKIE", False),
        )

    @classmethod
    def for_test(cls, data_dir: Path) -> Settings:
        resolved = _prepare_data_dir(data_dir)
        return cls(
            data_dir=resolved,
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
