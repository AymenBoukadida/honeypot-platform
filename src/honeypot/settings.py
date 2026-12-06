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


@dataclass(frozen=True, slots=True)
class Settings:
    data_dir: Path
    admin_password_hash: str = field(repr=False)
    session_secret: str = field(repr=False)
    nest_webhook_secret: str = field(repr=False)
    decoy_hostname: str
    hooks_hostname: str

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
