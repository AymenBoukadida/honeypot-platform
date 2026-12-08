"""Timeline correlation tests for Task 9."""

from datetime import datetime, timezone

import pytest

from honeypot.models import (
    Event,
    CanaryToken,
    Artifact,
    CanaryHit,
    Session,
    ServiceInstance,
    Deployment,
    new_id,
    utc_now,
)
from honeypot.timeline import build_timeline, TimelineItem, TimelinePage


def test_token_hit_links_to_artifact_and_download_event(db_session, planted_token, download_event, canary_hit):
    timeline: TimelinePage = build_timeline(db_session, filters={"token_id": planted_token.id})
    assert timeline.items[0].kind == "artifact_download"
    assert timeline.items[1].kind == "canary_hit"
    assert timeline.items[1].artifact_id == planted_token.artifact_id


def test_callback_from_different_ip_is_not_merged(db_session, planted_token, download_event, canary_hit):
    timeline: TimelinePage = build_timeline(db_session, filters={"token_id": planted_token.id})
    assert timeline.items[-1].relationship == "linked_token"
    assert timeline.items[-1].session_id is None  # different IP -> session_id=None


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture(scope="function")
def db_session():
    """Provide an in-memory DB session for each test."""
    from sqlalchemy import create_engine
    from sqlalchemy.orm import Session as Sess

    engine = create_engine("sqlite+pysqlite:///:memory:")
    from honeypot.models import Base
    Base.metadata.create_all(engine)

    with Sess(engine) as session:
        yield session
        session.rollback()


@pytest.fixture
def planted_token(db_session):
    """Create a canary token planted in the DB."""
    from honeypot.models import new_id, utc_now

    si_id = new_id()
    art_id = new_id()
    dep_id = new_id()
    token_id = new_id()

    dep = Deployment(id=dep_id, name="test-dep", created_at=utc_now())
    db_session.add(dep)

    si = ServiceInstance(
        id=si_id,
        deployment_id=dep_id,
        name="test-si",
        service_type="http",
        token_hash="hash",
        created_at=utc_now(),
    )
    db_session.add(si)

    art = Artifact(
        id=art_id,
        service_instance_id=si_id,
        template_name="test",
        content_template="test",
        display_name="test-file.bin",
        version=1,
        content_sha256="a" * 64,
        size=100,
        quarantine_id=new_id(),
        created_at=utc_now(),
        updated_at=utc_now(),
    )
    db_session.add(art)

    token = CanaryToken(
        id=token_id,
        deployment_id=dep_id,
        service_instance_id=si_id,
        artifact_id=art_id,
        public_registration_id="reg-test-001",
        token_type="web",
        state="triggered",
        memo="hp_test_artifact",
        material="secret-material",
        created_at=utc_now(),
        updated_at=utc_now(),
        planted_at=utc_now(),
        triggered_at=utc_now(),
    )
    db_session.add(token)
    db_session.flush()

    return token


@pytest.fixture
def download_event(db_session, planted_token):
    """Create a download event matching the token's artifact."""
    from honeypot.models import utc_now

    ev = Event(
        service_instance_id=planted_token.service_instance_id,
        session_id=new_id(),
        ingestion_id="ingest-001",
        event_type="download_attempt",
        occurred_at=datetime(2026, 1, 15, 10, 30, 0, tzinfo=timezone.utc).replace(
            tzinfo=None
        ),
        received_at=utc_now(),
        source_ip="10.0.0.1",
        username=None,
        normalized={"name": "test-file.bin"},
        raw_payload_id=None,
    )
    db_session.add(ev)
    db_session.flush()
    return ev


@pytest.fixture
def canary_hit(db_session, planted_token):
    """Create a canary hit for the planted token."""
    from honeypot.models import utc_now

    hit = CanaryHit(
        token_id=planted_token.id,
        kind="hit",
        provider_token_sha256="a" * 64,
        memo="test-memo",
        token_type="web",
        channel="web",
        provider_time=datetime(2026, 1, 15, 10, 35, 0, tzinfo=timezone.utc).replace(
            tzinfo=None
        ),
        received_at=utc_now(),
        source_ip="10.0.0.2",
        source_data={},
        additional_data={},
        raw_payload_id=None,
        dedupe_key="dedup-test",
        created_at=utc_now(),
    )
    db_session.add(hit)
    db_session.flush()
    return hit

def test_session_filter_and_limit(db_session, planted_token, download_event):
    page = build_timeline(
        db_session, filters={"session_id": download_event.session_id}
    )
    assert [item.event_id for item in page.items] == [download_event.id]
    assert len(build_timeline(db_session, filters={"limit": 0}).items) == 1
    assert len(build_timeline(db_session, filters={"limit": 10_000}).items) == 1


def test_unknown_token_returns_empty(db_session):
    page = build_timeline(db_session, filters={"token_id": "does-not-exist"})
    assert page.items == []


def test_unknown_filter_key_is_ignored(db_session, planted_token, download_event):
    page = build_timeline(
        db_session,
        filters={"token_id": planted_token.id, "bogus": "ignored"},
    )
    assert [item.kind for item in page.items] == ["artifact_download"]
