"""Evidence export.

Writes a self-contained directory of JSON/CSV evidence. The bundle never
contains token material, callback management URLs, or artifact filesystem
paths. Long values are truncated; sensitive values are replaced with
``[REDACTED]`` but the key is kept so the operator sees what was removed.
"""

from __future__ import annotations

import csv
import json
import os
import shutil
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session as OrmSession

from honeypot.artifacts import ArtifactStore
from honeypot.models import (
    Alert,
    Artifact,
    CanaryHit,
    CanaryToken,
    Event,
)
from honeypot.models import Session as SessionRecord

REDACTED = "[REDACTED]"
REDACT_KEYS = frozenset(
    {
        "password",
        "passwd",
        "secret",
        "token",
        "authorization",
        "cookie",
        "set-cookie",
        "manage_url",
        "material",
    }
)
MAX_EVENT_CHARS = 2000
MAX_ITEMS = 5000
FILE_NAMES = (
    "manifest.json",
    "events.json",
    "events.csv",
    "sessions.json",
    "tokens.json",
    "artifacts.json",
    "alerts.json",
    "hits.json",
)


@dataclass(frozen=True, slots=True)
class ExportManifest:
    directory: Path
    files: list[str]
    counts: dict[str, int]
    truncated: bool
    redacted_fields: list[str]
    filters: dict[str, Any]


@dataclass(slots=True)
class _Redaction:
    keys: set[str]

    def hit(self, key: str) -> None:
        self.keys.add(key)


def export_evidence(
    session: OrmSession,
    destination: Path,
    filters: dict[str, Any] | None = None,
    *,
    data_dir: Path | None = None,
    store: ArtifactStore | None = None,
    limit: int = MAX_ITEMS,
) -> ExportManifest:
    """Export filtered evidence into *destination*.

    Raises ``ValueError`` when the destination overlaps the data directory.
    """
    destination = Path(destination)
    active_filters = _clean_filters(filters)
    if data_dir is not None:
        _reject_overlap(destination, Path(data_dir))

    cap = max(1, min(int(limit), MAX_ITEMS))
    redaction = _Redaction(keys=set())
    truncated = False

    events, more = _fetch(session, _event_statement(active_filters), cap)
    truncated = truncated or more
    hits, more = _fetch(session, _hit_statement(active_filters), cap)
    truncated = truncated or more
    sessions, more = _fetch(session, _session_statement(active_filters), cap)
    truncated = truncated or more
    tokens, more = _fetch(session, _token_statement(active_filters), cap)
    truncated = truncated or more
    artifacts, more = _fetch(session, _artifact_statement(active_filters), cap)
    truncated = truncated or more
    alerts, more = _fetch(session, _alert_statement(active_filters), cap)
    truncated = truncated or more

    event_records = [_event_record(event, redaction) for event in events]
    hit_records = [_hit_record(hit, redaction) for hit in hits]
    session_records = _session_records(session, sessions, redaction)
    token_records = [_token_record(token, redaction) for token in tokens]
    artifact_records = [
        _artifact_record(artifact, store, redaction) for artifact in artifacts
    ]
    alert_records = [_alert_record(alert, redaction) for alert in alerts]

    payloads: dict[str, Any] = {
        "events.json": {"events": event_records},
        "sessions.json": {"sessions": session_records},
        "tokens.json": {"tokens": token_records},
        "artifacts.json": {"artifacts": artifact_records},
        "alerts.json": {"alerts": alert_records},
        "hits.json": {"hits": hit_records},
    }
    counts = {
        "events": len(event_records),
        "sessions": len(session_records),
        "tokens": len(token_records),
        "artifacts": len(artifact_records),
        "alerts": len(alert_records),
        "hits": len(hit_records),
    }
    manifest = ExportManifest(
        directory=destination,
        files=list(FILE_NAMES),
        counts=counts,
        truncated=truncated,
        redacted_fields=sorted(redaction.keys),
        filters=active_filters,
    )

    _write_bundle(destination, payloads, event_records, manifest)
    return manifest


# -- queries ---------------------------------------------------------------


def _clean_filters(filters: dict[str, Any] | None) -> dict[str, Any]:
    if not filters:
        return {}
    allowed = {"since", "until", "source_ip", "session_id", "service_instance_id", "token_id"}
    return {key: value for key, value in filters.items() if key in allowed}


def _fetch(session: OrmSession, statement: Any, limit: int) -> tuple[list[Any], bool]:
    rows = list(session.scalars(statement.limit(limit + 1)).all())
    if len(rows) > limit:
        return rows[:limit], True
    return rows, False


def _event_statement(filters: dict[str, Any]) -> Any:
    statement = select(Event)
    if filters.get("since") is not None:
        statement = statement.where(Event.occurred_at >= filters["since"])
    if filters.get("until") is not None:
        statement = statement.where(Event.occurred_at <= filters["until"])
    if isinstance(filters.get("source_ip"), str):
        statement = statement.where(Event.source_ip == filters["source_ip"])
    if isinstance(filters.get("session_id"), str):
        statement = statement.where(Event.session_id == filters["session_id"])
    if isinstance(filters.get("service_instance_id"), str):
        statement = statement.where(
            Event.service_instance_id == filters["service_instance_id"]
        )
    return statement.order_by(Event.occurred_at.asc())


def _hit_statement(filters: dict[str, Any]) -> Any:
    statement = select(CanaryHit)
    token_id = filters.get("token_id")
    if isinstance(token_id, str):
        statement = statement.where(CanaryHit.token_id == token_id)
    if filters.get("since") is not None:
        occurred = func.coalesce(CanaryHit.provider_time, CanaryHit.received_at)
        statement = statement.where(occurred >= filters["since"])
    if filters.get("until") is not None:
        occurred = func.coalesce(CanaryHit.provider_time, CanaryHit.received_at)
        statement = statement.where(occurred <= filters["until"])
    if isinstance(filters.get("source_ip"), str):
        statement = statement.where(CanaryHit.source_ip == filters["source_ip"])
    return statement.order_by(CanaryHit.received_at.asc())


def _session_statement(filters: dict[str, Any]) -> Any:
    statement = select(SessionRecord)
    if isinstance(filters.get("session_id"), str):
        statement = statement.where(SessionRecord.id == filters["session_id"])
    if isinstance(filters.get("source_ip"), str):
        statement = statement.where(SessionRecord.source_ip == filters["source_ip"])
    if isinstance(filters.get("service_instance_id"), str):
        statement = statement.where(
            SessionRecord.service_instance_id == filters["service_instance_id"]
        )
    if filters.get("since") is not None:
        statement = statement.where(SessionRecord.started_at >= filters["since"])
    if filters.get("until") is not None:
        statement = statement.where(SessionRecord.started_at <= filters["until"])
    return statement.order_by(SessionRecord.started_at.asc())


def _token_statement(filters: dict[str, Any]) -> Any:
    statement = select(CanaryToken)
    if isinstance(filters.get("token_id"), str):
        statement = statement.where(CanaryToken.id == filters["token_id"])
    if isinstance(filters.get("service_instance_id"), str):
        statement = statement.where(
            CanaryToken.service_instance_id == filters["service_instance_id"]
        )
    return statement.order_by(CanaryToken.created_at.asc())


def _artifact_statement(filters: dict[str, Any]) -> Any:
    statement = select(Artifact)
    if isinstance(filters.get("service_instance_id"), str):
        statement = statement.where(
            Artifact.service_instance_id == filters["service_instance_id"]
        )
    return statement.order_by(Artifact.created_at.asc())


def _alert_statement(filters: dict[str, Any]) -> Any:
    statement = select(Alert)
    if isinstance(filters.get("session_id"), str):
        statement = statement.where(Alert.session_id == filters["session_id"])
    if isinstance(filters.get("source_ip"), str):
        statement = statement.where(Alert.source_ip == filters["source_ip"])
    if isinstance(filters.get("token_id"), str):
        statement = statement.where(Alert.token_id == filters["token_id"])
    if filters.get("since") is not None:
        statement = statement.where(Alert.created_at >= filters["since"])
    if filters.get("until") is not None:
        statement = statement.where(Alert.created_at <= filters["until"])
    return statement.order_by(Alert.created_at.asc())


# -- records ---------------------------------------------------------------


def _event_record(event: Event, redaction: _Redaction) -> dict[str, Any]:
    record: dict[str, Any] = {
        "id": event.id,
        "event_type": event.event_type,
        "occurred_at": _iso(event.occurred_at),
        "received_at": _iso(event.received_at),
        "source_ip": event.source_ip,
        "username": event.username,
        "session_id": event.session_id,
        "service_instance_id": event.service_instance_id,
    }
    normalized = event.normalized if isinstance(event.normalized, dict) else {}
    for key, value in normalized.items():
        record[key] = value

    record, record_redacted = _redact_value(record, redaction)
    record, record_truncated = _truncate_value(record)
    record["redacted"] = record_redacted
    record["truncated"] = record_truncated
    return record


def _hit_record(hit: CanaryHit, redaction: _Redaction) -> dict[str, Any]:
    record: dict[str, Any] = {
        "id": hit.id,
        "token_id": hit.token_id,
        "kind": hit.kind,
        "channel": hit.channel,
        "provider_time": _iso(hit.provider_time),
        "received_at": _iso(hit.received_at),
        "source_ip": hit.source_ip,
        "memo": hit.memo,
        "token_type": hit.token_type,
        "source_data": hit.source_data or {},
        "additional_data": hit.additional_data or {},
    }
    record, record_redacted = _redact_value(record, redaction)
    record, record_truncated = _truncate_value(record)
    record["redacted"] = record_redacted
    record["truncated"] = record_truncated
    return record


def _session_records(
    session: OrmSession, sessions: list[SessionRecord], redaction: _Redaction
) -> list[dict[str, Any]]:
    counts: dict[str, int] = {}
    if sessions:
        rows = session.execute(
            select(Event.session_id, func.count(Event.id))
            .where(Event.session_id.in_([item.id for item in sessions]))
            .group_by(Event.session_id)
        ).all()
        counts = {session_id: count for session_id, count in rows}

    records = []
    for item in sessions:
        record: dict[str, Any] = {
            "id": item.id,
            "service_instance_id": item.service_instance_id,
            "external_id": item.external_id,
            "protocol": item.protocol,
            "source_ip": item.source_ip,
            "source_port": item.source_port,
            "destination_port": item.destination_port,
            "started_at": _iso(item.started_at),
            "ended_at": _iso(item.ended_at),
            "event_count": counts.get(item.id, 0),
            "parser_metadata": item.parser_metadata or {},
        }
        record, _ = _redact_value(record, redaction)
        record, _ = _truncate_value(record)
        records.append(record)
    return records


def _token_record(token: CanaryToken, redaction: _Redaction) -> dict[str, Any]:
    record: dict[str, Any] = {
        "token_id": token.id,
        "service_instance_id": token.service_instance_id,
        "artifact_id": token.artifact_id,
        "token_type": token.token_type,
        "state": token.state,
        "memo": token.memo,
        "created_at": _iso(token.created_at),
        "planted_at": _iso(token.planted_at),
        "triggered_at": _iso(token.triggered_at),
        "hit_count": token.hit_count,
        "last_hit_at": _iso(token.last_hit_at),
    }
    record, _ = _redact_value(record, redaction)
    record, _ = _truncate_value(record)
    return record


def _artifact_record(
    artifact: Artifact, store: ArtifactStore | None, redaction: _Redaction
) -> dict[str, Any]:
    stored = False
    if store is not None:
        try:
            stored = store.quarantine_path(artifact.quarantine_id).is_file()
        except Exception:  # noqa: BLE001 - invalid stored id means "not stored"
            stored = False
    record: dict[str, Any] = {
        "id": artifact.id,
        "service_instance_id": artifact.service_instance_id,
        "display_name": artifact.display_name,
        "template_name": artifact.template_name,
        "sha256": artifact.content_sha256,
        "size": artifact.size,
        "stored": stored,
    }
    record, _ = _redact_value(record, redaction)
    record, _ = _truncate_value(record)
    return record


def _alert_record(alert: Alert, redaction: _Redaction) -> dict[str, Any]:
    record: dict[str, Any] = {
        "id": alert.id,
        "rule_id": alert.rule_id,
        "severity": alert.severity,
        "title": alert.title,
        "reason": alert.reason,
        "token_id": alert.token_id,
        "event_id": alert.event_id,
        "session_id": alert.session_id,
        "source_ip": alert.source_ip,
        "details": alert.details or {},
        "state": alert.state,
        "delivery_state": alert.delivery_state or {},
        "created_at": _iso(alert.created_at),
        "updated_at": _iso(alert.updated_at),
        "acknowledged_at": _iso(alert.acknowledged_at),
    }
    record, _ = _redact_value(record, redaction)
    record, _ = _truncate_value(record)
    return record


# -- value transforms ------------------------------------------------------


def _iso(value: Any) -> str | None:
    return value.isoformat() if hasattr(value, "isoformat") else None


def _json_safe(value: Any) -> Any:
    if isinstance(value, dict):
        return {key: _json_safe(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe(item) for item in value]
    if hasattr(value, "isoformat"):
        return value.isoformat()
    return value


def _redact_value(value: Any, redaction: _Redaction) -> tuple[Any, bool]:
    if isinstance(value, dict):
        result: dict[str, Any] = {}
        applied = False
        for key, item in value.items():
            lowered = key.lower() if isinstance(key, str) else ""
            if lowered in REDACT_KEYS:
                redaction.hit(lowered)
                result[key] = REDACTED
                applied = True
                continue
            redacted, child = _redact_value(item, redaction)
            result[key] = redacted
            applied = applied or child
        return result, applied
    if isinstance(value, list):
        items = []
        applied = False
        for item in value:
            redacted, child = _redact_value(item, redaction)
            items.append(redacted)
            applied = applied or child
        return items, applied
    return value, False


def _truncate_value(value: Any) -> tuple[Any, bool]:
    if isinstance(value, str):
        if len(value) > MAX_EVENT_CHARS:
            return value[:MAX_EVENT_CHARS], True
        return value, False
    if isinstance(value, dict):
        result: dict[str, Any] = {}
        truncated = False
        for key, item in value.items():
            result[key], child = _truncate_value(item)
            truncated = truncated or child
        return result, truncated
    if isinstance(value, list):
        items = []
        truncated = False
        for item in value:
            result, child = _truncate_value(item)
            items.append(result)
            truncated = truncated or child
        return items, truncated
    return value, False


# -- writing ---------------------------------------------------------------


def _reject_overlap(destination: Path, data_dir: Path) -> None:
    target = destination.resolve()
    root = data_dir.resolve()
    if target == root or target.is_relative_to(root) or root.is_relative_to(target):
        raise ValueError(
            "destination must not overlap the honeypot data directory"
        )


def _write_bundle(
    destination: Path,
    payloads: dict[str, Any],
    events: list[dict[str, Any]],
    manifest: ExportManifest,
) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    temp_dir = Path(
        tempfile.mkdtemp(prefix=".honeypot-export-", dir=str(destination.parent))
    )
    try:
        os.chmod(temp_dir, 0o700)
        for name, payload in payloads.items():
            _write_json(temp_dir / name, payload)
        _write_csv(temp_dir / "events.csv", events)
        _write_json(
            temp_dir / "manifest.json",
            {
                "directory": str(destination),
                "files": manifest.files,
                "counts": manifest.counts,
                "truncated": manifest.truncated,
                "redacted_fields": manifest.redacted_fields,
                "filters": _json_safe(manifest.filters),
            },
        )
        if destination.exists():
            shutil.rmtree(destination)
        os.replace(temp_dir, destination)
    except BaseException:
        shutil.rmtree(temp_dir, ignore_errors=True)
        raise


def _write_json(path: Path, payload: Any) -> None:
    with path.open("w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, ensure_ascii=False)
    os.chmod(path, 0o600)


def _write_csv(path: Path, records: list[dict[str, Any]]) -> None:
    fieldnames: list[str] = []
    for record in records:
        for key in record:
            if key not in fieldnames:
                fieldnames.append(key)
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames or ["id"])
        writer.writeheader()
        for record in records:
            writer.writerow(
                {key: _csv_value(record.get(key)) for key in fieldnames}
            )
    os.chmod(path, 0o600)


def _csv_value(value: Any) -> Any:
    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False)
    return "" if value is None else value
