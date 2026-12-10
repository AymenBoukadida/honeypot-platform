"""Alert rule tests for Task 9."""

from datetime import datetime, timezone

import pytest

from honeypot.models import Event, CanaryToken, Artifact
from honeypot.alerts.rules import (
    acknowledge_alert,
    evaluate_alert,
    record_alert,
)


def test_real_canary_hit_creates_high_alert(planted_token):
    """A triggered canary token (not a self-test) creates a high-severity alert."""
    alert = evaluate_alert(token=planted_token)
    assert alert is not None
    assert alert.severity == "high"
    assert alert.rule_id == "canary_triggered"


def test_provider_test_does_not_alert(provider_test_token):
    """A provider test token (labeled selftest_) does NOT create an alert."""
    assert evaluate_alert(token=provider_test_token) is None


def test_record_alert_dedupes(alert_session, planted_token):
    """Repeating a draft with the same dedupe key returns the stored alert once."""
    draft = evaluate_alert(token=planted_token)
    first = record_alert(alert_session, draft)
    second = record_alert(alert_session, draft)
    assert first.id == second.id
    assert alert_session.query(type(first)).count() == 1


def test_acknowledge_is_idempotent_and_unknown_raises(alert_session, planted_token):
    alert = record_alert(alert_session, evaluate_alert(token=planted_token))
    acked = acknowledge_alert(alert_session, alert.id)
    assert acked.state == "acknowledged"
    assert acked.acknowledged_at is not None
    again = acknowledge_alert(alert_session, alert.id)
    assert again.state == "acknowledged"
    with pytest.raises(LookupError):
        acknowledge_alert(alert_session, "missing")


def test_repeated_auth_threshold(event_for_alert):
    assert evaluate_alert(event=event_for_alert, recent_auth_attempts=4) is None
    draft = evaluate_alert(event=event_for_alert, recent_auth_attempts=5)
    assert draft is not None
    assert draft.rule_id == "repeated_auth_attempts"
    assert draft.severity == "low"
    assert "count" not in draft.dedupe_key


def test_operational_rules(event_for_alert):
    event_for_alert.event_type = "quota_reached"
    draft = evaluate_alert(event=event_for_alert)
    assert draft is not None
    assert draft.rule_id == "storage_quota_reached"
    assert draft.severity == "operational"


def test_drafts_never_carry_material_or_manage_url(planted_token, event_for_alert):
    event_for_alert.event_type = "download_attempt"
    draft = evaluate_alert(event=event_for_alert, token=planted_token)
    assert draft is not None
    blob = f"{draft.title} {draft.reason} {draft.details}"
    assert "secret-material" not in blob
    assert "manage" not in blob


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def planted_token(tmp_path):
    """A normal triggered canary token (not a self-test)."""
    from honeypot.models import new_id, utc_now

    token = CanaryToken(
        id=new_id(),
        deployment_id=new_id(),
        service_instance_id=new_id(),
        artifact_id=new_id(),
        public_registration_id="reg-planted",
        token_type="web",
        state="triggered",
        memo="hp_deploy_artifact",  # not starting with selftest_, no "synthetic"
        material="secret-material",
        created_at=utc_now(),
        updated_at=utc_now(),
        planted_at=utc_now(),
        triggered_at=utc_now(),
    )
    return token


@pytest.fixture
def provider_test_token(tmp_path):
    """A provider test token (labeled selftest_, excluded from alerts)."""
    from honeypot.models import new_id, utc_now

    token = CanaryToken(
        id=new_id(),
        deployment_id=new_id(),
        service_instance_id=new_id(),
        artifact_id=new_id(),
        public_registration_id="reg-provider-test",
        token_type="web",
        state="triggered",
        memo="selftest_run_001",  # starts with selftest_ -> excluded
        material="secret-material",
        created_at=utc_now(),
        updated_at=utc_now(),
        planted_at=utc_now(),
        triggered_at=utc_now(),
    )
    return token

@pytest.fixture
def alert_session(tmp_path):
    from sqlalchemy import create_engine
    from sqlalchemy.orm import Session as Sess

    from honeypot.models import Base

    engine = create_engine(f"sqlite+pysqlite:///{tmp_path}/alerts.db")
    Base.metadata.create_all(engine)
    with Sess(engine) as session:
        yield session


@pytest.fixture
def event_for_alert(alert_session):
    from honeypot.models import Event, new_id, utc_now

    event = Event(
        id=new_id(),
        service_instance_id=new_id(),
        session_id=None,
        ingestion_id=new_id(),
        event_type="login_attempt",
        occurred_at=utc_now(),
        received_at=utc_now(),
        source_ip="198.51.100.7",
        username="root",
        normalized={},
    )
    alert_session.add(event)
    alert_session.flush()
    return event


def test_record_alert_outcome_reports_creation(alert_session, planted_token):
    from honeypot.alerts.rules import record_alert_outcome

    draft = evaluate_alert(token=planted_token)
    first, first_created = record_alert_outcome(alert_session, draft)
    second, second_created = record_alert_outcome(alert_session, draft)

    assert first_created is True
    assert second_created is False
    assert first.id == second.id
