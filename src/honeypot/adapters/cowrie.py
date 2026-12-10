from __future__ import annotations

import hashlib
import json
from datetime import datetime, UTC
from pathlib import Path
from typing import Any

from honeypot.schemas import ServiceEventEnvelope


def parse_cowrie_line(line: str) -> list[ServiceEventEnvelope]:
    """Parse a single Cowrie JSON event line into a list of ServiceEventEnvelopes.

    Unknown event types are ignored (return empty list).
    The Cowrie session ID (from session or event data) is preserved as
    the local session_key in the normalized output.
    """
    try:
        event = json.loads(line)
    except (json.JSONDecodeError, TypeError):
        return []

    eventid = event.get("eventid", "")
    normalized = dict(event)

    # Remove internal Cowrie fields from normalized output
    normalized.pop("eventid", None)
    normalized.pop("timestamp", None)

    # Determine event type and map to normalized event_type
    etype = eventid  # fallback to eventid

    if eventid.startswith("cowrie.login."):
        etype = "auth_failed" if eventid.endswith(".failed") else "auth_succeeded"
    elif eventid.startswith("cowrie.command.input"):
        etype = "command_input"
    elif eventid.startswith("cowrie.session.file_download") or eventid.startswith(
        "cowrie.file.download"
    ):
        etype = "file_download"
    elif eventid.startswith("cowrie.session.file_upload") or eventid.startswith(
        "cowrie.file.upload"
    ):
        etype = "file_upload"
    elif eventid in ("cowrie.session.connect", "cowrie.connection.connect"):
        etype = "connect"
    elif eventid in ("cowrie.session.closed", "cowrie.connection.disconnect"):
        etype = "disconnect"
    elif eventid.startswith("cowrie.unknown"):
        return []
    else:
        # Unknown event type: still return an envelope but with the raw eventid
        etype = eventid

    # Cowrie writes the session as a plain string; older fixtures nest it.
    raw_session = event.get("session")
    if isinstance(raw_session, dict):
        raw_session = raw_session.get("id")
    session_id = (
        raw_session
        or event.get("sessionid")
        or event.get("source_ip")
    )

    # Extract source IP
    source_ip = event.get("src_ip") or event.get("src_addr") or event.get("source_ip")

    # Extract username
    username = event.get("username") or event.get("user")

    # Build the envelope, preserving unknown fields in normalized JSON
    # Use uid when present and non-empty; otherwise derive a stable unique
    # id from the raw line so that duplicate eventids don't collide.
    uid = event.get("uid")
    if uid:
        ingestion_id = uid
    else:
        ingestion_id = "cowrie-" + hashlib.sha256(line.encode("utf-8")).hexdigest()

    envelope = ServiceEventEnvelope(
        ingestion_id=ingestion_id,
        event_type=etype,
        occurred_at=_parse_occurred_at(event),
        session_id=session_id,
        source_ip=source_ip,
        source_port=event.get("src_port"),
        destination_port=event.get("dst_port") or event.get("dest_port"),
        username=username,
        normalized=normalized,
        raw=event,
    )

    return [envelope]


def _parse_occurred_at(event: dict[str, Any]) -> datetime:
    """Parse the timestamp from a Cowrie event into a timezone-aware datetime."""
    ts = event.get("timestamp") or event.get("event_timestamp")
    if ts is None:
        return datetime.now(UTC)
    # Cowrie timestamps are ISO format floats or ISO strings
    try:
        if isinstance(ts, (int, float)):
            return datetime.fromtimestamp(ts, tz=UTC)
        parsed = datetime.fromisoformat(ts)
        if parsed.tzinfo is None:
            return parsed.replace(tzinfo=UTC)
        return parsed.astimezone(UTC)
    except (ValueError, OSError):
        return datetime.now(UTC)
