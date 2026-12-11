"""Retention and quota enforcement for stored telemetry.

Definitions (deployments, services, artifacts, token registrations) are never
pruned. Only telemetry ages out: events, canary hits, raw payloads, orphaned
sessions, acknowledged alerts, and quarantined artifact files.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, replace
from datetime import datetime, timedelta
from pathlib import Path

from sqlalchemy import select, update
from sqlalchemy.orm import Session as OrmSession

from honeypot.alerts import ops
from honeypot.artifacts import ArtifactStore
from honeypot.models import (
    Alert,
    Artifact,
    CanaryHit,
    Event,
    RawPayload,
    RetentionRun,
)
from honeypot.models import Session as SessionRecord
from honeypot.settings import Settings

BATCH_SIZE = 200


@dataclass(frozen=True, slots=True)
class PruneReport:
    deleted_events: int
    deleted_sessions: int
    deleted_hits: int
    deleted_raw_payloads: int
    deleted_alerts: int
    deleted_files: int
    freed_bytes: int
    reason: str
    operational_alert_id: str | None = None


class RetentionService:
    """Prune aged telemetry and enforce storage budgets.

    Every method flushes but never commits: the caller owns the transaction.
    """

    def __init__(
        self, session: OrmSession, store: ArtifactStore, settings: Settings
    ) -> None:
        self.session = session
        self.store = store
        self.settings = settings

    def database_bytes(self) -> int:
        """Return the on-disk database size, including the WAL file."""
        database = Path(self.settings.database_path)
        total = 0
        for suffix in ("", "-wal"):
            candidate = database.with_name(database.name + suffix)
            if candidate.exists():
                total += candidate.stat().st_size
        return total

    def prune(self, now: datetime) -> PruneReport:
        cutoff = now - timedelta(days=max(1, self.settings.retention_days))

        deleted_alerts = self._delete_aged_alerts(cutoff)
        deleted_events, deleted_event_payloads = self._delete_aged_events(cutoff)
        deleted_hits, deleted_hit_payloads = self._delete_aged_hits(cutoff)
        deleted_sessions = self._delete_orphan_sessions(cutoff)
        deleted_payloads = self._delete_orphan_payloads()
        self.session.flush()

        reason = "age" if any(
            (
                deleted_alerts,
                deleted_events,
                deleted_hits,
                deleted_sessions,
                deleted_payloads,
            )
        ) else "none"

        freed_bytes = 0
        deleted_files = 0

        budget_counts = self._enforce_database_budget()
        if budget_counts is not None:
            extra_events, extra_hits, extra_payloads = budget_counts
            deleted_events += extra_events
            deleted_hits += extra_hits
            deleted_payloads += extra_payloads
            reason = "budget" if reason == "none" else reason

        quota_files, quota_bytes = self._enforce_artifact_quota()
        if quota_files:
            deleted_files += quota_files
            freed_bytes += quota_bytes
            reason = "quota" if reason == "none" else reason

        freed_bytes += deleted_event_payloads + deleted_hit_payloads

        report = PruneReport(
            deleted_events=deleted_events,
            deleted_sessions=deleted_sessions,
            deleted_hits=deleted_hits,
            deleted_raw_payloads=deleted_payloads,
            deleted_alerts=deleted_alerts,
            deleted_files=deleted_files,
            freed_bytes=freed_bytes,
            reason=reason,
        )
        self.session.add(
            RetentionRun(
                ran_at=now,
                reason=report.reason,
                deleted=asdict(report),
                freed_bytes=report.freed_bytes,
            )
        )

        alert_id: str | None = None
        if report.reason in {"budget", "quota"}:
            outcome = ops.raise_operational(
                self.session,
                "quota_reached",
                f"Storage {report.reason} limit reached and pruned",
                details=asdict(report),
                observed_at=now,
            )
            if outcome is not None and outcome[1]:
                alert_id = outcome[0].id

        self.session.flush()
        return replace(report, operational_alert_id=alert_id)

    # -- age-based pruning -------------------------------------------------

    def _delete_aged_alerts(self, cutoff: datetime) -> int:
        alerts = self.session.scalars(
            select(Alert).where(
                Alert.state == "acknowledged",
                Alert.created_at < cutoff,
            )
        ).all()
        for alert in alerts:
            self.session.delete(alert)
        return len(alerts)

    def _delete_aged_events(self, cutoff: datetime) -> tuple[int, int]:
        events = self.session.scalars(
            select(Event).where(Event.occurred_at < cutoff)
        ).all()
        if not events:
            return 0, 0
        payload_ids = {event.raw_payload_id for event in events if event.raw_payload_id}
        self._clear_alert_references(event_ids=[e.id for e in events])
        freed = self._payload_bytes(payload_ids)
        for event in events:
            self.session.delete(event)
        return len(events), freed

    def _delete_aged_hits(self, cutoff: datetime) -> tuple[int, int]:
        hits = self.session.scalars(
            select(CanaryHit).where(CanaryHit.received_at < cutoff)
        ).all()
        if not hits:
            return 0, 0
        payload_ids = {hit.raw_payload_id for hit in hits if hit.raw_payload_id}
        freed = self._payload_bytes(payload_ids)
        for hit in hits:
            self.session.delete(hit)
        return len(hits), freed

    def _delete_orphan_sessions(self, cutoff: datetime) -> int:
        session_ids = select(Event.session_id).where(Event.session_id.isnot(None))
        orphans = self.session.scalars(
            select(SessionRecord).where(
                SessionRecord.started_at < cutoff,
                SessionRecord.id.not_in(session_ids),
            )
        ).all()
        if not orphans:
            return 0
        self.session.execute(
            update(Alert)
            .where(Alert.session_id.in_([orphan.id for orphan in orphans]))
            .values(session_id=None)
        )
        for orphan in orphans:
            self.session.delete(orphan)
        return len(orphans)

    def _delete_orphan_payloads(self) -> int:
        referenced = self._referenced_payload_ids()
        orphan_ids = [
            payload_id
            for payload_id in self.session.scalars(select(RawPayload.id)).all()
            if payload_id not in referenced
        ]
        for payload_id in orphan_ids:
            payload = self.session.get(RawPayload, payload_id)
            if payload is not None:
                self.session.delete(payload)
        return len(orphan_ids)

    # -- budget enforcement ------------------------------------------------

    def _enforce_database_budget(self) -> tuple[int, int, int] | None:
        budget = self.settings.database_budget_bytes
        if self.database_bytes() <= budget:
            return None

        deleted_events = 0
        deleted_hits = 0
        deleted_payloads = 0

        while self._effective_bytes() > budget:
            events = self.session.scalars(
                select(Event).order_by(Event.occurred_at.asc()).limit(BATCH_SIZE)
            ).all()
            if events:
                self._clear_alert_references(event_ids=[e.id for e in events])
                for event in events:
                    self.session.delete(event)
                self.session.flush()
                deleted_events += len(events)
                continue

            hits = self.session.scalars(
                select(CanaryHit)
                .order_by(CanaryHit.received_at.asc())
                .limit(BATCH_SIZE)
            ).all()
            if hits:
                for hit in hits:
                    self.session.delete(hit)
                self.session.flush()
                deleted_hits += len(hits)
                continue

            orphan_ids = self._orphan_payload_ids()
            if orphan_ids:
                for payload_id in orphan_ids[:BATCH_SIZE]:
                    payload = self.session.get(RawPayload, payload_id)
                    if payload is not None:
                        self.session.delete(payload)
                        deleted_payloads += 1
                self.session.flush()
                continue

            break

        return deleted_events, deleted_hits, deleted_payloads

    def _effective_bytes(self) -> int:
        """On-disk bytes minus SQLite free pages, i.e. live data size."""
        free = 0
        try:
            connection = self.session.connection()
            page_size = connection.exec_driver_sql("PRAGMA page_size").scalar()
            free_pages = connection.exec_driver_sql(
                "PRAGMA freelist_count"
            ).scalar()
            if page_size is not None and free_pages is not None:
                free = int(page_size) * int(free_pages)
        except Exception:  # noqa: BLE001 - non-SQLite backend has no freelist
            free = 0
        return max(0, self.database_bytes() - free)

    # -- artifact quota ----------------------------------------------------

    def _enforce_artifact_quota(self) -> tuple[int, int]:
        quota = self.settings.artifact_quota_bytes
        referenced = {
            value
            for value in self.session.scalars(
                select(Artifact.quarantine_id).where(
                    Artifact.quarantine_id.isnot(None)
                )
            ).all()
            if value
        }
        before = self.store.total_bytes()
        deleted = 0
        while self.store.total_bytes() > quota:
            if self.store.delete_oldest(1, exclude=referenced) == 0:
                break
            deleted += 1
        if deleted == 0:
            return 0, 0
        return deleted, max(0, before - self.store.total_bytes())

    # -- helpers -----------------------------------------------------------

    def _referenced_payload_ids(self) -> set[str]:
        referenced: set[str] = set()
        referenced.update(
            payload_id
            for payload_id in self.session.scalars(
                select(Event.raw_payload_id).where(Event.raw_payload_id.isnot(None))
            ).all()
            if payload_id is not None
        )
        referenced.update(
            payload_id
            for payload_id in self.session.scalars(
                select(CanaryHit.raw_payload_id).where(
                    CanaryHit.raw_payload_id.isnot(None)
                )
            ).all()
            if payload_id is not None
        )
        return referenced

    def _orphan_payload_ids(self) -> list[str]:
        referenced = self._referenced_payload_ids()
        return [
            payload_id
            for payload_id in self.session.scalars(select(RawPayload.id)).all()
            if payload_id not in referenced
        ]

    def _clear_alert_references(self, *, event_ids: list[str]) -> None:
        if not event_ids:
            return
        self.session.execute(
            update(Alert)
            .where(Alert.event_id.in_(event_ids))
            .values(event_id=None)
        )

    def _payload_bytes(self, payload_ids: set[str]) -> int:
        if not payload_ids:
            return 0
        total = 0
        for payload in self.session.scalars(
            select(RawPayload).where(RawPayload.id.in_(payload_ids))
        ).all():
            total += int(payload.original_size or 0)
        return total
