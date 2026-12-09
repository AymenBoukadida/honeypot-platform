from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from fastapi import FastAPI

from honeypot.decoys.http.emitter import HttpEventEmitter
from honeypot.decoys.http.routes import register_routes
from honeypot.ingest.spool import EventSpool


@dataclass(frozen=True, slots=True)
class DecoySettings:
    spool: EventSpool
    content_root: Path
    rendered_root: Path | None = None
    service_token: str = "decoy"
    max_upload_bytes: int = 10 * 1024 * 1024
    max_body_bytes: int = 1024 * 1024
    server_header: str = "nginx/1.24.0"


def create_http_decoy(settings: DecoySettings) -> FastAPI:
    """Create the HTTP decoy application.

    The app holds the emitter on ``app.state.emitter`` so tests and the
    process entry point can inspect captured events.
    """
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.state.settings = settings
    app.state.emitter = HttpEventEmitter(spool=settings.spool)
    register_routes(
        app,
        app.state.emitter,
        settings.content_root,
        settings.max_upload_bytes,
        settings.max_body_bytes,
        settings.server_header,
        settings.rendered_root,
    )
    return app
