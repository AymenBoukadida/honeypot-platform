from __future__ import annotations

import asyncio
import json
import logging
import os
import tempfile
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session
from starlette.requests import Request as StarletteRequest
from starlette.types import Receive, Scope, Send

from honeypot.admin import auth as admin_auth
from honeypot.admin.routes import build_admin_router
from honeypot.alerts import ops
from honeypot.alerts.notify import configured_channels, deliver_alert_by_id
from honeypot.artifacts import ArtifactStore
from honeypot.db import build_engine
from honeypot.ingest.nest import (
    CallbackError,
    DurableWriteError,
    ingest_nest_callback,
)
from honeypot.ingest.nest import build_router as build_nest_router
from honeypot.ingest.service_events import build_router as build_service_event_router
from honeypot.ingest.spool import EventSpool
from honeypot.models import utc_now
from honeypot.retention import RetentionService
from honeypot.settings import Settings

LOGGER = logging.getLogger(__name__)

REPLAY_INTERVAL_SECONDS = 30.0
MONITOR_INTERVAL_SECONDS = 300.0
STALLED_SPOOL_SECONDS = 600.0


class _DiscardSpool:
    """No-op spool used while replaying so a failure cannot duplicate files."""

    def append(self, payload: bytes) -> None:
        return


async def get_session(request: Request) -> AsyncIterator[Session]:
    with Session(request.app.state.engine) as session:
        yield session


def create_app(settings: Settings | None = None) -> FastAPI:
    resolved = settings if settings is not None else Settings.from_env()
    engine = build_engine(resolved)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        _verify_writable(resolved.data_dir)
        tasks: list[asyncio.Task[None]] = [
            asyncio.create_task(
                _replay_forever(engine, resolved, _app.state.spool),
                name="spool-replay",
            ),
            asyncio.create_task(
                _monitor_forever(engine, resolved, _app.state.spool),
                name="spool-monitor",
            ),
        ]
        if resolved.retention_interval_hours > 0:
            tasks.append(
                asyncio.create_task(
                    _retention_forever(engine, resolved),
                    name="retention",
                )
            )
        try:
            yield
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            engine.dispose()

    app = FastAPI(title="honeypot", lifespan=lifespan)
    app.state.settings = resolved
    app.state.engine = engine
    app.state.session_dependency = get_session
    app.state.nest_callback_handler = ingest_nest_callback

    # Create spool for durable callback acknowledgment
    spool = EventSpool(data_dir=resolved.data_dir / "spool")
    app.state.spool = spool

    app.include_router(build_service_event_router(get_session))
    app.include_router(build_nest_router(resolved, get_session))
    app.include_router(build_admin_router(get_session))

    static_files = StaticFiles(directory=str(Path(__file__).parent / "admin" / "static"))

    async def admin_static(scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http":
            request = StarletteRequest(scope, receive)
            if not admin_auth.is_allowed_peer(request, resolved):
                response = JSONResponse(
                    status_code=403,
                    content={"detail": "admin access is restricted to loopback"},
                )
                await response(scope, receive, send)
                return
        await static_files(scope, receive, send)

    app.mount("/admin/static", app=admin_static, name="admin-static")

    @app.get("/healthz")
    def healthz() -> JSONResponse:
        try:
            with Session(engine) as session:
                session.execute(text("SELECT 1"))
        except SQLAlchemyError:
            return JSONResponse(
                status_code=503,
                content={"status": "error", "database": "error"},
            )
        return JSONResponse(content={"status": "ok", "database": "ok"})

    return app


def _deliver_alert(engine, settings: Settings, alert_id: str) -> None:
    channels = configured_channels(settings)
    if not channels:
        return
    with Session(engine) as session:
        try:
            deliver_alert_by_id(session, alert_id, channels)
            session.commit()
        except SQLAlchemyError:
            session.rollback()


def _replay_pending(engine, settings: Settings, spool: EventSpool) -> int:
    """Replay Nest callbacks that were spooled during a database outage."""
    replayed = 0
    for index, raw in spool.pending_items():
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            spool.reject(index)
            continue
        if not isinstance(payload, dict):
            spool.reject(index)
            continue

        with Session(engine) as session:
            try:
                result = ingest_nest_callback(
                    session,
                    settings.nest_webhook_secret,
                    payload,
                    utc_now(),
                    _DiscardSpool(),
                )
                session.commit()
            except CallbackError:
                session.rollback()
                spool.reject(index)
                continue
            except (DurableWriteError, SQLAlchemyError):
                session.rollback()
                # Database still unavailable: keep this and later events.
                break

        spool.accept(index)
        replayed += 1
        alert_id = getattr(result, "alert_id", None)
        if alert_id:
            _deliver_alert(engine, settings, alert_id)
    return replayed


def _run_retention(engine, settings: Settings) -> str | None:
    with Session(engine) as session:
        try:
            report = RetentionService(
                session, ArtifactStore(settings.data_dir), settings
            ).prune(utc_now())
            session.commit()
        except SQLAlchemyError:
            session.rollback()
            raise
    return report.operational_alert_id


async def _replay_forever(engine, settings: Settings, spool: EventSpool) -> None:
    failures = 0
    while True:
        await asyncio.sleep(REPLAY_INTERVAL_SECONDS)
        try:
            await asyncio.to_thread(_replay_pending, engine, settings, spool)
            failures = 0
        except Exception:  # noqa: BLE001 - the loop must never die
            LOGGER.exception("spool replay failed")
            failures += 1
            if failures == 3:
                await asyncio.to_thread(
                    _raise_operational,
                    engine,
                    "service_unhealthy",
                    "Collector spool replay is failing repeatedly",
                    {"failures": failures},
                )


async def _monitor_forever(engine, settings: Settings, spool: EventSpool) -> None:
    while True:
        await asyncio.sleep(MONITOR_INTERVAL_SECONDS)
        age = spool.oldest_pending_age_seconds()
        if age is None or age < STALLED_SPOOL_SECONDS:
            continue
        await asyncio.to_thread(
            _raise_operational,
            engine,
            "ingestion_failure",
            "Collector spool has undelivered events older than 10 minutes",
            {"pending": spool.pending_count(), "oldest_age_seconds": int(age)},
        )


async def _retention_forever(engine, settings: Settings) -> None:
    failures = 0
    interval = max(1, settings.retention_interval_hours) * 3600
    while True:
        await asyncio.sleep(interval)
        try:
            alert_id = await asyncio.to_thread(_run_retention, engine, settings)
            failures = 0
        except Exception:  # noqa: BLE001 - the loop must never die
            LOGGER.exception("scheduled retention failed")
            failures += 1
            if failures == 3:
                await asyncio.to_thread(
                    _raise_operational,
                    engine,
                    "service_unhealthy",
                    "Scheduled retention keeps failing",
                    {"failures": failures},
                )
            continue
        if alert_id:
            await asyncio.to_thread(_deliver_alert, engine, settings, alert_id)


def _raise_operational(
    engine, event_type: str, reason: str, details: dict
) -> None:
    with Session(engine) as session:
        try:
            ops.raise_operational(session, event_type, reason, details)
            session.commit()
        except SQLAlchemyError:
            session.rollback()


def _verify_writable(data_dir: Path) -> None:
    descriptor, name = tempfile.mkstemp(dir=data_dir, prefix=".write-probe-")
    try:
        os.close(descriptor)
    finally:
        os.unlink(name)
