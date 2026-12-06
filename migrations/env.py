from __future__ import annotations

from alembic import context

from honeypot.db import build_engine
from honeypot.settings import Settings


def _engine():
    return build_engine(Settings.from_env())


def run_migrations_offline() -> None:
    engine = _engine()
    context.configure(
        url=engine.url,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
    )
    with context.begin_transaction():
        context.run_migrations()
    engine.dispose()


def run_migrations_online() -> None:
    engine = _engine()
    with engine.connect() as connection:
        context.configure(
            connection=connection,
            target_metadata=None,
            render_as_batch=True,
        )
        with context.begin_transaction():
            context.run_migrations()
    engine.dispose()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
