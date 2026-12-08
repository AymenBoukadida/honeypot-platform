from __future__ import annotations

import os
import tempfile
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from honeypot.admin.routes import build_admin_router
from honeypot.db import build_engine
from honeypot.ingest.nest import build_router as build_nest_router
from honeypot.ingest.nest import ingest_nest_callback
from honeypot.ingest.service_events import build_router as build_service_event_router
from honeypot.ingest.spool import EventSpool
from honeypot.settings import Settings
from honeypot.admin import auth as admin_auth
from fastapi.staticfiles import StaticFiles
from starlette.requests import Request as StarletteRequest
from starlette.responses import JSONResponse
from starlette.types import Receive, Scope, Send


async def get_session(request: Request) -> AsyncIterator[Session]:
    with Session(request.app.state.engine) as session:
        yield session


def create_app(settings: Settings | None = None) -> FastAPI:
    resolved = settings if settings is not None else Settings.from_env()
    engine = build_engine(resolved)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        _verify_writable(resolved.data_dir)
        try:
            yield
        finally:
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
            if not admin_auth.is_loopback(request):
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


def _verify_writable(data_dir: Path) -> None:
    descriptor, name = tempfile.mkstemp(dir=data_dir, prefix=".write-probe-")
    try:
        os.close(descriptor)
    finally:
        os.unlink(name)
