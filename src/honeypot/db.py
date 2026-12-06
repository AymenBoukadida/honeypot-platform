from __future__ import annotations

from sqlalchemy import Engine, create_engine, event
from sqlalchemy.engine import URL

from honeypot.settings import Settings

BUSY_TIMEOUT_MS = 5000


def build_engine(settings: Settings) -> Engine:
    url = URL.create("sqlite+pysqlite", database=str(settings.database_path))
    engine = create_engine(url)

    @event.listens_for(engine, "connect")
    def _set_sqlite_pragmas(dbapi_connection, _connection_record) -> None:
        # Disable pysqlite's implicit BEGIN so SQLAlchemy owns the
        # transaction. Without this, a savepoint opened as the first
        # statement starts the transaction itself, and releasing that
        # outermost savepoint commits it, so a caller rollback() after
        # ingest cannot undo the event.
        dbapi_connection.isolation_level = None
        cursor = dbapi_connection.cursor()
        try:
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.execute(f"PRAGMA busy_timeout={BUSY_TIMEOUT_MS}")
        finally:
            cursor.close()

    @event.listens_for(engine, "begin")
    def _begin_transaction(connection) -> None:
        connection.exec_driver_sql("BEGIN")

    return engine
