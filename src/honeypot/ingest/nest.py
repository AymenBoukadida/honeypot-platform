"""Ingestion of hosted Canarytokens (Nest) callbacks."""

from __future__ import annotations

import hashlib
import hmac
import json
import time
import zlib
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Mapping

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request, Response
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session as OrmSession

from honeypot.alerts import rules as alert_rules
from honeypot.alerts.notify import configured_channels, deliver_alert_by_id
from honeypot.ingest.spool import EventSpool
from honeypot.models import CanaryHit, CanaryToken, RawPayload, new_id, utc_now
from honeypot.security import hash_service_token
from honeypot.settings import Settings

MAX_CALLBACK_BYTES = 256 * 1024
CALLBACK_LIMIT_PER_SOURCE = 240
CALLBACK_LIMIT_GLOBAL = 2000
RATE_WINDOW_SECONDS = 60.0
RATE_MAX_SOURCES = 4096

HIT = "hit"
PROVIDER_NOTICE = "provider_notice"
VALIDATION = "validation"
TRIGGERABLE_STATES = frozenset({"planted", "active"})


class CallbackError(ValueError):
    """Raised when a callback payload fails validation."""


class DurableWriteError(RuntimeError):
    """Raised when neither the database write nor the spool append succeeded."""


@dataclass(frozen=True, slots=True)
class CallbackResult:
    status: str  # "stored" | "spooled" | "duplicate"
    kind: str
    alert_id: str | None = None


class _RateLimiter:
    """Bounded in-memory sliding-window limiter."""

    def __init__(
        self,
        per_source: int = CALLBACK_LIMIT_PER_SOURCE,
        global_limit: int = CALLBACK_LIMIT_GLOBAL,
        window: float = RATE_WINDOW_SECONDS,
    ) -> None:
        self.per_source = per_source
        self.global_limit = global_limit
        self.window = window
        self._sources: dict[str, list[float]] = {}
        self._global: list[float] = []

    def allow(self, source: str) -> bool:
        now = time.monotonic()
        self._global = [stamp for stamp in self._global if now - stamp < self.window]
        if len(self._global) >= self.global_limit:
            return False

        source_window = self._sources.get(source, [])
        source_window = [stamp for stamp in source_window if now - stamp < self.window]
        if len(source_window) >= self.per_source:
            self._sources[source] = source_window
            return False

        self._global.append(now)
        source_window.append(now)
        self._sources[source] = source_window
        if len(self._sources) > RATE_MAX_SOURCES:
            self._sources.pop(next(iter(self._sources)))
        return True

    def reset(self) -> None:
        self._sources.clear()
        self._global.clear()


def sanitize_payload(payload: Mapping[str, Any]) -> dict[str, Any]:
    """Return a copy of the payload with every manage_url entry removed."""
    sanitized: dict[str, Any] = {}
    for key, value in payload.items():
        if key == "manage_url":
            continue
        if isinstance(value, Mapping):
            sanitized[key] = sanitize_payload(value)
        elif isinstance(value, list):
            sanitized[key] = [
                sanitize_payload(item) if isinstance(item, Mapping) else item
                for item in value
            ]
        else:
            sanitized[key] = value
    return sanitized


def _canonical(payload: Mapping[str, Any]) -> bytes:
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), default=str
    ).encode("utf-8")


def _parse_provider_time(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed
    return parsed.astimezone(UTC).replace(tzinfo=None)


def _require_text(payload: Mapping[str, Any], field: str) -> str:
    value = payload.get(field)
    if not isinstance(value, str) or not value.strip():
        raise CallbackError(f"{field} is required")
    return value.strip()


def classify(
    payload: Mapping[str, Any], token: CanaryToken | None
) -> str:
    additional = payload.get("additional_data")
    additional = additional if isinstance(additional, Mapping) else {}
    if additional.get("validation") is True or payload.get("channel") == "validation":
        return VALIDATION
    if payload.get("channel") == "token_exposed":
        return PROVIDER_NOTICE
    if token is not None:
        return HIT
    return PROVIDER_NOTICE


def _store(
    session: OrmSession,
    payload: Mapping[str, Any],
    sanitized: Mapping[str, Any],
    token: CanaryToken | None,
    kind: str,
    received_at: datetime,
    dedupe_key: str,
) -> CallbackResult:
    provider_token = _require_text(payload, "token")
    memo = _require_text(payload, "memo")

    raw_bytes = _canonical(sanitized)
    hit = CanaryHit(
        id=new_id(),
        token_id=token.id if token is not None else None,
        kind=kind,
        provider_token_sha256=hash_service_token(provider_token),
        memo=memo[:128],
        token_type=token.token_type if token is not None else _optional_text(payload.get("token_type")),
        channel=_optional_text(payload.get("channel")),
        provider_time=_parse_provider_time(payload.get("time")),
        received_at=received_at,
        source_ip=_optional_text(payload.get("src_ip"), 45),
        source_data=_as_dict(sanitized.get("src_data")),
        additional_data=_as_dict(sanitized.get("additional_data")),
        dedupe_key=dedupe_key,
        created_at=received_at,
    )
    raw_payload = RawPayload(
        id=new_id(),
        owner_kind="nest_callback",
        owner_id=hit.id,
        encoding="zlib",
        sha256=hashlib.sha256(raw_bytes).hexdigest(),
        original_size=len(raw_bytes),
        body=zlib.compress(raw_bytes),
    )
    hit.raw_payload_id = raw_payload.id

    with session.begin_nested():
        session.add(raw_payload)
        session.flush()
        session.add(hit)
        if kind == HIT and token is not None:
            token.hit_count += 1
            token.last_hit_at = received_at
            session.add(token)
        if token is not None and token.state in TRIGGERABLE_STATES:
            token.state = "triggered"
            token.triggered_at = received_at
            token.updated_at = received_at
            session.add(token)
        session.flush()

        alert_id: str | None = None
        if kind == HIT:
            draft = alert_rules.evaluate_alert(token=token)
            if draft is not None:
                recorded, created = alert_rules.record_alert_outcome(session, draft)
                if created:
                    alert_id = recorded.id
                session.flush()

    return CallbackResult(status="stored", kind=kind, alert_id=alert_id)


def ingest_nest_callback(
    session: OrmSession,
    secret: str,
    payload: dict,
    received_at: datetime,
    spool: EventSpool,
) -> CallbackResult:
    """Record one Nest callback. The caller owns the transaction."""
    if not secret or not secret.strip():
        raise CallbackError("invalid secret")
    if not isinstance(payload, Mapping):
        raise CallbackError("payload must be an object")

    provider_token = _require_text(payload, "token")
    memo = _require_text(payload, "memo")
    sanitized = sanitize_payload(payload)

    # The operator publishes CanaryToken.memo into the provider registration,
    # so the callback memo must be compared with that column. The material
    # check keeps two tokens that share a memo from being confused.
    token = session.scalar(
        select(CanaryToken).where(
            CanaryToken.memo == memo,
            CanaryToken.material == provider_token,
            CanaryToken.state != "retired",
        )
    )
    if token is None and len(provider_token) >= 8:
        # Composite materials (credential files, configs) embed the provider
        # token value inside a larger block. The memo is unique per token, so
        # a substring match within that token's material is safe.
        candidate = session.scalar(
            select(CanaryToken).where(
                CanaryToken.memo == memo,
                CanaryToken.state != "retired",
            )
        )
        if candidate is not None and provider_token in candidate.material:
            token = candidate
    kind = classify(payload, token)

    dedupe_key = hashlib.sha256(
        _canonical(
            {
                "token": provider_token,
                "memo": memo,
                "time": payload.get("time"),
                "payload": sanitized,
            }
        )
    ).hexdigest()

    existing = session.scalar(
        select(CanaryHit).where(CanaryHit.dedupe_key == dedupe_key)
    )
    if existing is not None:
        return CallbackResult(status="duplicate", kind=existing.kind)

    try:
        return _store(
            session, payload, sanitized, token, kind, received_at, dedupe_key
        )
    except SQLAlchemyError:
        try:
            spool.append(_canonical(sanitized))
        except Exception as exc:  # noqa: BLE001 - surfaced as a durable failure
            raise DurableWriteError("database and spool both failed") from exc
        return CallbackResult(status="spooled", kind=kind)


def _optional_text(value: Any, limit: int = 32) -> str | None:
    if isinstance(value, str) and value.strip():
        return value.strip()[:limit]
    return None


def _as_dict(value: Any) -> dict[str, Any]:
    return dict(value) if isinstance(value, Mapping) else {}


async def _read_bounded_body(request: Request, limit: int) -> bytes:
    declared = request.headers.get("content-length")
    if declared is not None:
        try:
            if int(declared) > limit:
                raise HTTPException(status_code=413, detail="payload too large")
        except ValueError:
            raise HTTPException(status_code=413, detail="payload too large")

    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > limit:
            raise HTTPException(status_code=413, detail="payload too large")
        chunks.append(chunk)
    return b"".join(chunks)


def build_router(settings: Settings, session_dependency) -> APIRouter:
    router = APIRouter()
    limiter = _RateLimiter()

    @router.post("/hooks/nest/{secret}")
    async def nest_callback(
        request: Request,
        secret: str,
        background: BackgroundTasks,
        session: OrmSession = Depends(session_dependency),
    ) -> Response:
        if not hmac.compare_digest(secret, settings.nest_webhook_secret):
            return Response(status_code=401)

        body = await _read_bounded_body(request, MAX_CALLBACK_BYTES)
        try:
            payload = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return Response(status_code=422)
        if not isinstance(payload, dict):
            return Response(status_code=422)

        # The edge proxy is the only peer, so key the limiter on the token
        # identity when the payload carries one. Otherwise a single provider
        # burst would exhaust one shared per-source bucket.
        source = request.client.host if request.client else "unknown"
        memo = payload.get("memo")
        key = f"{source}:{memo}" if isinstance(memo, str) and memo else source
        if not limiter.allow(key):
            return Response(status_code=429)

        handler = getattr(
            request.app.state, "nest_callback_handler", ingest_nest_callback
        )
        spool = request.app.state.spool
        received_at = utc_now()

        try:
            result = handler(
                session=session,
                secret=secret,
                payload=payload,
                received_at=received_at,
                spool=spool,
            )
            session.commit()
        except CallbackError:
            session.rollback()
            return Response(status_code=422)
        except DurableWriteError:
            session.rollback()
            return Response(status_code=503)
        except SQLAlchemyError:
            session.rollback()
            try:
                spool.append(_canonical(sanitize_payload(payload)))
            except Exception:
                return Response(status_code=503)
            return Response(status_code=204)

        alert_id = getattr(result, "alert_id", None)
        if alert_id:
            channels = configured_channels(settings)
            if channels:
                background.add_task(
                    _deliver_after_commit,
                    request.app.state.engine,
                    alert_id,
                    channels,
                )

        return Response(status_code=204)

    return router


def _deliver_after_commit(engine, alert_id: str, channels) -> None:
    """Deliver in a fresh session so a closed request session is harmless."""
    from sqlalchemy.orm import Session as OrmSession
    from sqlalchemy.exc import SQLAlchemyError

    with OrmSession(engine) as session:
        try:
            deliver_alert_by_id(session, alert_id, channels)
            session.commit()
        except SQLAlchemyError:
            session.rollback()
