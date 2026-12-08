from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session as SessionType

from honeypot.models import Artifact, CanaryHit, CanaryToken, Event

DEFAULT_LIMIT = 200
MAX_LIMIT = 500
KIND_PRIORITY = {"artifact_download": 0, "canary_hit": 1, "service_event": 2}


@dataclass(frozen=True, slots=True)
class TimelineItem:
    occurred_at: datetime
    kind: str
    relationship: str
    summary: str
    event_id: str | None = None
    session_id: str | None = None
    token_id: str | None = None
    artifact_id: str | None = None
    source_ip: str | None = None
    hit_id: str | None = None


@dataclass(frozen=True, slots=True)
class TimelinePage:
    items: list[TimelineItem]


def build_timeline(
    session: SessionType,
    filters: dict[str, Any] | None = None,
) -> TimelinePage:
    """Correlate service events, artifact downloads and canary hits.

    Explicit identifiers are resolved first: token to artifact, artifact to a
    download event on the same service instance, event to session. Source IP is
    only used to label a heuristic session link on a canary hit, never to merge
    two identities. The function is read-only.
    """
    filters = dict(filters or {})
    limit = _limit(filters.get("limit"))
    since = _as_datetime(filters.get("since"))
    until = _as_datetime(filters.get("until"))
    source_ip = _as_text(filters.get("source_ip"))
    session_filter = _as_text(filters.get("session_id"))
    service_filter = _as_text(filters.get("service_instance_id"))

    token = _token(session, filters.get("token_id"))
    if filters.get("token_id") is not None and token is None:
        return TimelinePage(items=[])

    artifact = _artifact(session, filters.get("artifact_id"))
    if filters.get("artifact_id") is not None and artifact is None:
        return TimelinePage(items=[])

    if token is not None:
        service_filter = token.service_instance_id
        artifact = _artifact(session, token.artifact_id)
    elif artifact is not None:
        service_filter = artifact.service_instance_id

    events = _events(
        session,
        service_instance_id=service_filter,
        session_id=session_filter,
        source_ip=source_ip,
        since=since,
        until=until,
        downloads_only=token is not None or artifact is not None,
        limit=limit,
    )

    items: list[TimelineItem] = []
    download_events: list[Event] = []
    artifact_cache: dict[tuple[str, str], Artifact | None] = {}

    for event in events:
        name = _normalized_name(event)
        matched = artifact if artifact is not None else _artifact_for(
            session, event.service_instance_id, name, artifact_cache
        )
        if (
            event.event_type == "download_attempt"
            and matched is not None
            and name == matched.display_name
        ):
            download_events.append(event)
            items.append(
                TimelineItem(
                    occurred_at=event.occurred_at,
                    kind="artifact_download",
                    relationship="observed",
                    summary=f"Artifact download: {matched.display_name}",
                    event_id=event.id,
                    session_id=event.session_id,
                    token_id=token.id if token is not None else None,
                    artifact_id=matched.id,
                    source_ip=event.source_ip,
                )
            )
        else:
            items.append(
                TimelineItem(
                    occurred_at=event.occurred_at,
                    kind="service_event",
                    relationship="observed",
                    summary=f"Service event: {event.event_type}",
                    event_id=event.id,
                    session_id=event.session_id,
                    source_ip=event.source_ip,
                )
            )

    for hit in _hits(
        session,
        token=token,
        artifact=artifact,
        source_ip=source_ip,
        since=since,
        until=until,
        limit=limit,
    ):
        occurred_at = hit.provider_time or hit.received_at
        session_id, heuristic = _heuristic_session(hit, download_events)
        summary = _canary_hit_summary(hit)
        if heuristic:
            summary = f"{summary} (session by source IP)"
        items.append(
            TimelineItem(
                occurred_at=occurred_at,
                kind="canary_hit",
                relationship="linked_token",
                summary=summary,
                session_id=session_id,
                token_id=hit.token_id,
                artifact_id=_token_artifact(session, hit.token_id)
                or (artifact.id if artifact is not None else None),
                source_ip=hit.source_ip,
                hit_id=hit.id,
            )
        )

    items.sort(key=lambda item: (item.occurred_at, KIND_PRIORITY.get(item.kind, 99)))
    return TimelinePage(items=items[-limit:])


def _limit(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        return DEFAULT_LIMIT
    return max(1, min(value, MAX_LIMIT))


def _as_datetime(value: Any) -> datetime | None:
    return value if isinstance(value, datetime) else None


def _as_text(value: Any) -> str | None:
    return value if isinstance(value, str) and value else None


def _token(session: SessionType, token_id: Any) -> CanaryToken | None:
    return session.get(CanaryToken, token_id) if isinstance(token_id, str) else None


def _artifact(session: SessionType, artifact_id: Any) -> Artifact | None:
    return session.get(Artifact, artifact_id) if isinstance(artifact_id, str) else None


def _token_artifact(session: SessionType, token_id: str | None) -> str | None:
    if token_id is None:
        return None
    token = session.get(CanaryToken, token_id)
    return token.artifact_id if token is not None else None


def _artifact_for(
    session: SessionType,
    service_instance_id: str,
    name: str | None,
    cache: dict[tuple[str, str], Artifact | None],
) -> Artifact | None:
    if not name:
        return None
    key = (service_instance_id, name)
    if key not in cache:
        cache[key] = session.scalar(
            select(Artifact).where(
                Artifact.service_instance_id == service_instance_id,
                Artifact.display_name == name,
            )
        )
    return cache[key]


def _normalized_name(event: Event) -> str | None:
    normalized = event.normalized if isinstance(event.normalized, dict) else {}
    name = normalized.get("name")
    return name[:256] if isinstance(name, str) else None


def _events(
    session: SessionType,
    *,
    service_instance_id: str | None,
    session_id: str | None,
    source_ip: str | None,
    since: datetime | None,
    until: datetime | None,
    downloads_only: bool,
    limit: int,
) -> list[Event]:
    query = session.query(Event)
    if service_instance_id is not None:
        query = query.filter(Event.service_instance_id == service_instance_id)
    if session_id is not None:
        query = query.filter(Event.session_id == session_id)
    if source_ip is not None:
        query = query.filter(Event.source_ip == source_ip)
    if since is not None:
        query = query.filter(Event.occurred_at >= since)
    if until is not None:
        query = query.filter(Event.occurred_at <= until)
    if downloads_only:
        query = query.filter(Event.event_type == "download_attempt")
    return (
        query.order_by(Event.occurred_at.desc(), Event.id.desc()).limit(limit).all()
    )


def _hits(
    session: SessionType,
    *,
    token: CanaryToken | None,
    artifact: Artifact | None,
    source_ip: str | None,
    since: datetime | None,
    until: datetime | None,
    limit: int,
) -> list[CanaryHit]:
    query = session.query(CanaryHit).filter(
        CanaryHit.kind.in_(("hit", "validation"))
    )
    if token is not None:
        query = query.filter(CanaryHit.token_id == token.id)
    elif artifact is not None:
        token_ids = select(CanaryToken.id).where(CanaryToken.artifact_id == artifact.id)
        query = query.filter(CanaryHit.token_id.in_(token_ids))
    if source_ip is not None:
        query = query.filter(CanaryHit.source_ip == source_ip)
    occurred = func.coalesce(CanaryHit.provider_time, CanaryHit.received_at)
    if since is not None:
        query = query.filter(occurred >= since)
    if until is not None:
        query = query.filter(occurred <= until)
    return (
        query.order_by(occurred.desc(), CanaryHit.id.desc()).limit(limit).all()
    )


def _heuristic_session(
    hit: CanaryHit, download_events: list[Event]
) -> tuple[str | None, bool]:
    """Return a session only when exactly one download shares the hit's source IP."""
    if not hit.source_ip:
        return None, False
    matching = [
        event for event in download_events if event.source_ip == hit.source_ip
    ]
    if len(matching) != 1 or matching[0].session_id is None:
        return None, False
    return matching[0].session_id, True


def _canary_hit_summary(hit: CanaryHit) -> str:
    parts = ["canary self-test" if hit.kind == "validation" else "canary hit"]
    if hit.channel is not None:
        parts.append(f"channel={hit.channel}")
    if hit.source_ip is not None:
        parts.append(f"src_ip={hit.source_ip}")
    if hit.provider_time is not None:
        parts.append(f"provider_time={hit.provider_time.isoformat()}")
    return " ".join(parts)
