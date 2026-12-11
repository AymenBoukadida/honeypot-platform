"""Ship decoy telemetry to the collector.

Two sources are supported:

* a Cowrie JSON log file, tailed from a persisted byte offset;
* a spool directory written by a decoy process.

The shipper is deliberately best-effort: a transport failure keeps the
offset and retries on the next loop, so a collector restart never loses
events or blocks the decoy.
"""

from __future__ import annotations

import json
import logging
import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

import httpx

from honeypot.adapters.cowrie import parse_cowrie_line
from honeypot.ingest.spool import EventSpool

LOGGER = logging.getLogger(__name__)

DEFAULT_INTERVAL_SECONDS = 2.0
DEFAULT_MAX_LINES = 500
MAX_READ_BYTES = 2 * 1024 * 1024
HEARTBEAT_NAME = "shipper.heartbeat"


class _Response(Protocol):
    is_success: bool


class _Client(Protocol):
    def post(self, url: str, *, content: bytes, headers: dict[str, str]) -> _Response: ...


@dataclass(frozen=True, slots=True)
class ShipResult:
    sent: int
    offset: int
    status_code: int = 0


def ship_cowrie_log(
    log_path: Path,
    endpoint: str,
    token: str,
    *,
    offset: int = 0,
    client: _Client | None = None,
    max_lines: int = DEFAULT_MAX_LINES,
) -> ShipResult:
    """Send complete new lines from *log_path* starting at *offset*.

    Returns the offset of the first unsent byte line, so a non-2xx response
    or a transport failure retries the same event instead of skipping it.
    An invalid line is skipped, because it can never be delivered.
    """
    try:
        size = log_path.stat().st_size
        if offset < 0 or offset > size:
            offset = 0
        with log_path.open("rb") as handle:
            handle.seek(offset)
            chunk = handle.read(MAX_READ_BYTES)
    except OSError:
        return ShipResult(sent=0, offset=offset)

    # Only complete lines are delivered; the tail waits for the next pass.
    lines = chunk.split(b"\n")
    lines.pop()
    position = offset
    sent = 0
    sender = client if client is not None else httpx.Client(timeout=5.0)

    for raw in lines:
        if not raw.strip():
            position += len(raw) + 1
            continue
        if sent >= max_lines:
            break

        try:
            envelopes = parse_cowrie_line(raw.decode("utf-8", errors="replace"))
        except Exception:  # noqa: BLE001 - one malformed line must not stop the shipper
            position += len(raw) + 1
            continue
        if not envelopes:
            position += len(raw) + 1
            continue

        body = json.dumps(envelopes[0].model_dump(mode="json")).encode("utf-8")
        try:
            response = sender.post(
                endpoint,
                content=body,
                headers={"Authorization": f"Bearer {token}"},
            )
        except httpx.HTTPError:
            return ShipResult(sent=sent, offset=position)
        if not response.is_success:
            return ShipResult(
                sent=sent,
                offset=position,
                status_code=int(getattr(response, "status_code", 0) or 0),
            )
        sent += 1
        position += len(raw) + 1

    if sent >= max_lines:
        return ShipResult(sent=sent, offset=position)

    # `tail` is an unterminated line; leave it for the next pass.
    return ShipResult(sent=sent, offset=position)


def ship_spool(spool_dir: Path, endpoint: str, token: str) -> int:
    """Drain a decoy spool directory to the collector. Returns accepted count."""
    return EventSpool(data_dir=spool_dir).drain(endpoint, token)


def read_offset(state_path: Path | None) -> int:
    if state_path is None:
        return 0
    try:
        return max(0, int(state_path.read_text(encoding="utf-8").strip() or 0))
    except (OSError, ValueError):
        return 0


def write_offset(state_path: Path | None, offset: int) -> None:
    if state_path is None:
        return
    try:
        state_path.parent.mkdir(parents=True, exist_ok=True)
        temporary = state_path.with_suffix(".tmp")
        temporary.write_text(str(offset), encoding="utf-8")
        os.replace(temporary, state_path)
    except OSError:
        pass


def _env(environ: dict[str, str], name: str, default: str) -> str:
    value = environ.get(name)
    return value.strip() if value and value.strip() else default


def run_forever(
    environ: dict[str, str] | None = None,
    *,
    sleep: Any = time.sleep,
    client: _Client | None = None,
) -> int:
    """Continuously ship every configured source until interrupted."""
    source = dict(os.environ) if environ is None else dict(environ)
    endpoint = _env(source, "HP_COLLECTOR_URL", "http://app:8000/internal/v1/events")
    try:
        interval = float(_env(source, "HP_SHIP_INTERVAL", str(DEFAULT_INTERVAL_SECONDS)))
    except ValueError:
        interval = DEFAULT_INTERVAL_SECONDS
    state_path = Path(_env(source, "HP_SHIP_STATE", "/state/cowrie.offset"))
    log_path = Path(_env(source, "HP_COWRIE_LOG", "/var/log/cowrie/cowrie.json"))
    cowrie_token = _env(source, "HP_COWRIE_TOKEN", "")
    spool_dir = _env(source, "HP_SPOOL_DIR", "")
    spool_token = _env(source, "HP_SPOOL_TOKEN", "")

    offset = read_offset(state_path)
    heartbeat = state_path.with_name(HEARTBEAT_NAME)
    last_status: int | None = None

    while True:
        if cowrie_token and log_path.exists():
            result = ship_cowrie_log(
                log_path, endpoint, cowrie_token, offset=offset, client=client
            )
            if result.offset != offset:
                offset = result.offset
                write_offset(state_path, offset)
            status = result.status_code
            if status and status != last_status:
                LOGGER.warning(
                    "shipper: collector rejected event with status %s", status
                )
            last_status = status or None
        if spool_dir and spool_token:
            ship_spool(Path(spool_dir), endpoint, spool_token)

        try:
            heartbeat.write_text(str(int(time.time())), encoding="utf-8")
        except OSError:
            pass

        sleep(interval)


def main() -> int:
    try:
        return run_forever()
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
