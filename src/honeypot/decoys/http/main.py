"""Container entry point for the HTTP decoy.

The decoy spools events locally and a background thread drains the spool to
the collector. A collector outage never changes a decoy response and never
loses a spooled event: accepted files are deleted, failed ones stay queued.
"""

from __future__ import annotations

import os
import threading
import time
from collections.abc import Mapping
from pathlib import Path

import uvicorn

from honeypot.decoys.http.app import DecoySettings, create_http_decoy
from honeypot.ingest.spool import EventSpool

DRAIN_INTERVAL_SECONDS = 2.0


def _env(source: Mapping[str, str], name: str, default: str) -> str:
    value = source.get(name)
    return value.strip() if value and value.strip() else default


def _drain_forever(spool: EventSpool, endpoint: str, token: str) -> None:
    while True:
        try:
            spool.drain(endpoint, token)
        except Exception:  # noqa: BLE001 - a drain loop must never die
            pass
        time.sleep(DRAIN_INTERVAL_SECONDS)


def build_app(environ: Mapping[str, str] | None = None):
    source = dict(os.environ) if environ is None else dict(environ)
    content_root = Path(_env(source, "HP_DECOY_CONTENT_DIR", "/content"))
    rendered_value = _env(source, "HP_DECOY_RENDERED_DIR", "")
    spool = EventSpool(data_dir=Path(_env(source, "HP_SPOOL_DIR", "/spool")))
    app = create_http_decoy(
        DecoySettings(
            spool=spool,
            content_root=content_root,
            rendered_root=Path(rendered_value) if rendered_value else None,
            server_header=_env(source, "HP_DECOY_SERVER_HEADER", "nginx/1.24.0"),
        )
    )
    app.state.spool = spool
    return app, spool, source


def main() -> int:
    app, spool, source = build_app()
    token = _env(source, "HP_SERVICE_TOKEN", "")
    if token:
        endpoint = _env(
            source, "HP_COLLECTOR_URL", "http://app:8000/internal/v1/events"
        )
        threading.Thread(
            target=_drain_forever,
            args=(spool, endpoint, token),
            daemon=True,
            name="spool-drain",
        ).start()

    port = int(_env(source, "HP_DECOY_PORT", "8080"))
    uvicorn.run(app, host="0.0.0.0", port=port, log_level="warning")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
