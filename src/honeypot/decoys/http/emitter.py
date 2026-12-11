from __future__ import annotations

import ipaddress
import json
import logging
from collections import deque
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from fastapi.requests import Request

from honeypot.ingest.spool import EventSpool
from honeypot.schemas import ServiceEventEnvelope

LOGGER = logging.getLogger(__name__)


def _resolve_client_ip(request: Request) -> str | None:
    # The decoy has no published port: every request arrives through the edge
    # proxy, which rewrites X-Forwarded-For to the real client address. Prefer
    # that value so the timeline records the attacker, not the proxy.
    forwarded = request.headers.get("x-forwarded-for", "")
    for candidate in forwarded.split(","):
        value = candidate.strip()
        if not value:
            continue
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            continue

    client = request.client
    if client is None:
        return None
    try:
        return str(ipaddress.ip_address(client.host))
    except ValueError:
        return None


class HttpEventEmitter:
    """Builds decoy events, keeps them for inspection, and spools them."""

    def __init__(self, spool: EventSpool | None = None, keep: int = 512):
        # Bounded: the decoy is Internet-facing and must not grow per request.
        self.events: deque[ServiceEventEnvelope] = deque(maxlen=max(1, keep))
        self.spool = spool

    def emit(self, event_type: str, request: Request, **fields: Any) -> ServiceEventEnvelope:
        client = request.client
        raw_username = fields.get("username")
        envelope = ServiceEventEnvelope(
            ingestion_id=uuid4().hex,
            event_type=event_type,
            occurred_at=datetime.now(UTC),
            source_ip=_resolve_client_ip(request),
            source_port=client.port if client is not None else None,
            username=raw_username[:256] if isinstance(raw_username, str) else None,
            normalized=fields,
        )
        self.events.append(envelope)
        if self.spool is not None:
            try:
                payload = json.dumps(envelope.model_dump(mode="json")).encode()
                self.spool.append(payload)
            except OSError:
                # Spool failure must never change the decoy response, but the
                # loss must stay visible to the operator.
                record = getattr(self.spool, "record_dropped", None)
                if callable(record):
                    record(1)
                LOGGER.warning("decoy: spool write failed, event lost")
        return envelope
