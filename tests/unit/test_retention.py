"""Retention, quota, and budget enforcement tests."""

from __future__ import annotations

import io
import os
from dataclasses import replace
from datetime import timedelta

from sqlalchemy import select

from honeypot.models import Alert, CanaryHit, Event, RawPayload, RetentionRun
from honeypot.retention import PruneReport, RetentionService


def _service(world, settings):
    return RetentionService(world["session"], world["store"], settings)


def test_age_prune_keeps_definitions_and_aggregates(retention_world):
    world = retention_world
    service = _service(world, world["settings"])

    report = service.prune(now=world["now"])

    assert isinstance(report, PruneReport)
    assert report.reason == "age"
    assert report.deleted_events == 1
    assert report.deleted_hits == 1

    remaining = world["session"].scalars(select(Event)).all()
    assert [event.id for event in remaining] == [world["new_event"].id]
    assert world["session"].get(type(world["old_event"]), world["old_event"].id) is None
    assert world["session"].get(CanaryHit, world["old_hit"].id) is None

    # Definitions survive untouched, including the aggregate counters.
    token = world["session"].get(type(world["token"]), world["token"].id)
    assert token is not None
    assert token.hit_count == 1
    assert world["session"].get(type(world["artifact"]), world["artifact"].id) is not None
    assert world["session"].get(type(world["service"]), world["service"].id) is not None


def test_acknowledged_alerts_pruned_open_alerts_kept(retention_world):
    world = retention_world
    session = world["session"]
    old = world["now"] - timedelta(days=40)

    open_alert = Alert(
        rule_id="canary_triggered",
        severity="high",
        title="open",
        reason="open",
        details={},
        state="open",
        delivery_state={},
        created_at=old,
        updated_at=old,
    )
    closed_alert = Alert(
        rule_id="canary_triggered",
        severity="high",
        title="closed",
        reason="closed",
        details={},
        state="acknowledged",
        delivery_state={},
        created_at=old,
        updated_at=old,
        acknowledged_at=old,
    )
    session.add_all([open_alert, closed_alert])
    session.flush()

    report = _service(world, world["settings"]).prune(now=world["now"])

    assert report.deleted_alerts == 1
    assert session.get(Alert, open_alert.id) is not None
    assert session.get(Alert, closed_alert.id) is None


def test_alert_references_are_cleared_before_event_delete(retention_world):
    world = retention_world
    session = world["session"]
    alert = Alert(
        rule_id="token_artifact_access",
        severity="medium",
        title="download",
        reason="download",
        event_id=world["old_event"].id,
        details={},
        state="open",
        delivery_state={},
        created_at=world["now"],
        updated_at=world["now"],
    )
    session.add(alert)
    session.flush()

    _service(world, world["settings"]).prune(now=world["now"])

    stored = session.get(Alert, alert.id)
    assert stored is not None
    assert stored.event_id is None


def test_referenced_payloads_survive_and_orphans_go(retention_world):
    world = retention_world
    orphan = RawPayload(
        owner_kind="event",
        owner_id="gone",
        encoding="gzip",
        sha256="d" * 64,
        original_size=4,
        body=b"orph",
    )
    world["session"].add(orphan)
    world["session"].flush()

    report = _service(world, world["settings"]).prune(now=world["now"])

    assert report.deleted_raw_payloads == 2  # aged event payload + orphan
    assert world["session"].get(RawPayload, world["old_payload"].id) is None
    assert world["session"].get(RawPayload, orphan.id) is None


def test_retention_run_recorded_once(retention_world):
    world = retention_world
    _service(world, world["settings"]).prune(now=world["now"])

    runs = world["session"].scalars(select(RetentionRun)).all()
    assert len(runs) == 1
    assert runs[0].reason == "age"
    assert runs[0].deleted["deleted_events"] == 1
    assert runs[0].ran_at == world["now"]


def test_noop_prune_records_none_reason(retention_world):
    world = retention_world
    service = _service(world, world["settings"])
    service.prune(now=world["now"])  # consume the aged rows first

    report = service.prune(now=world["now"])

    assert report.reason == "none"
    assert report.deleted_events == 0
    assert report.deleted_hits == 0


def test_database_budget_deletes_oldest_first(retention_world):
    world = retention_world
    session = world["session"]
    now = world["now"]

    # Add a page-sized backlog so SQLite can actually release pages.
    base = now - timedelta(days=10)
    events = []
    for index in range(400):
        payload = "y" * 1500
        event = Event(
            service_instance_id=world["service"].id,
            ingestion_id=f"budget-{index}",
            event_type="request",
            occurred_at=base + timedelta(minutes=index),
            received_at=base + timedelta(minutes=index),
            source_ip="203.0.113.5",
            normalized={"payload": payload},
        )
        session.add(event)
        events.append(event)
    session.flush()

    service = RetentionService(session, world["store"], world["settings"])
    live = service._effective_bytes()
    budget_settings = replace(world["settings"], database_budget_bytes=live // 2)
    service = RetentionService(session, world["store"], budget_settings)

    report = service.prune(now=now)

    assert report.reason in {"age", "budget"}
    assert report.deleted_events > 0
    survivors = session.scalars(select(Event).order_by(Event.occurred_at.asc())).all()
    assert world["new_event"].id in {event.id for event in survivors}
    assert session.get(Event, world["old_event"].id) is None
    assert session.get(Event, events[0].id) is None
    assert session.get(Event, events[-1].id) is not None


def test_artifact_quota_deletes_oldest_files(retention_world):
    world = retention_world
    store = world["store"]

    oldest = store.store(io.BytesIO(b"a" * 100), "oldest.bin")
    os.utime(store.quarantine_path(oldest.artifact_id), (1_000_000, 1_000_000))
    middle = store.store(io.BytesIO(b"b" * 100), "middle.bin")
    os.utime(store.quarantine_path(middle.artifact_id), (2_000_000, 2_000_000))
    newest = store.store(io.BytesIO(b"c" * 100), "newest.bin")
    os.utime(store.quarantine_path(newest.artifact_id), (3_000_000, 3_000_000))

    before = store.total_bytes()
    quota = before - 150  # forces two deletions
    settings = replace(
        world["settings"], artifact_quota_bytes=quota, retention_days=3650
    )

    report = RetentionService(world["session"], store, settings).prune(
        now=world["now"]
    )

    assert report.reason == "quota"
    assert report.deleted_files == 2
    assert report.freed_bytes == 200
    assert not store.quarantine_path(oldest.artifact_id).exists()
    assert not store.quarantine_path(middle.artifact_id).exists()
    assert store.quarantine_path(newest.artifact_id).exists()
