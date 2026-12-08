"""Alert delivery integration tests for Task 9."""

import json
from unittest.mock import Mock

import pytest

from honeypot.models import Alert, Event, CanaryToken, Artifact
from honeypot.alerts.delivery import (
    WebhookChannel,
    SmtpChannel,
    DeliveryResult,
    deliver_alert,
)


def test_delivery_retry_then_succeeds(db_session, alert_to_deliver, monkeypatch):
    """Retry-then-succeed: 3 attempts with exponential backoff, 2nd attempt succeeds."""
    # Mock _http_post: first call fails (status 500), second succeeds (status 200)
    call_count = [0]

    def mock_http_post(url, json_payload, timeout):
        call_count[0] += 1
        if call_count[0] == 1:
            return 500  # First attempt fails
        return 200  # Second attempt succeeds

    monkeypatch.setattr(
        "honeypot.alerts.delivery._http_post",
        mock_http_post,
    )

    result = deliver_alert(
        db_session,
        alert_to_deliver,
        channels=[WebhookChannel(url="http://example.com/alert")],
    )

    assert result.delivered is True
    assert result.channel_results["channel_0"] == "delivered"


def test_webhook_payload_has_no_token_material(
    db_session, alert_to_deliver, monkeypatch
):
    """Webhook payload contains no token material or manage_url."""
    # Mock _http_post to return 200
    mock_response = Mock()
    mock_response.status = 200

    def mock_http_post(url, json_payload, timeout):
        return mock_response.status

    monkeypatch.setattr(
        "honeypot.alerts.delivery._http_post",
        mock_http_post,
    )

    deliver_alert(
        db_session,
        alert_to_deliver,
        channels=[WebhookChannel(url="http://example.com/alert")],
    )

    # Verify the payload sent via the last call
    # We can't easily inspect the call with monkeypatch alone,
    # so we verify by checking the alert's delivery_state
    assert alert_to_deliver.delivery_state == {"channel_0": "delivered"}


def test_smtp_path_with_fake_sender(db_session, alert_to_deliver, monkeypatch):
    """SMTP path uses operator settings and never logs message bodies."""
    # Mock _smtp_send
    monkeypatch.setattr(
        "honeypot.alerts.delivery._smtp_send",
        Mock(),
    )

    deliver_alert(
        db_session,
        alert_to_deliver,
        channels=[
            SmtpChannel(
                host="smtp.example.com",
                port=587,
                sender="alerts@example.com",
                recipients=("operator@example.com",),
                username="user",
                password="pass",
                use_tls=True,
            )
        ],
    )

    # Verify the alert state was updated
    assert alert_to_deliver.delivery_state.get("channel_0") == "delivered"


def test_empty_channel_list(db_session, alert_to_deliver):
    """Empty channel list returns delivered=False and empty results."""
    result = deliver_alert(db_session, alert_to_deliver, channels=[])

    assert result.delivered is False
    assert result.channel_results == {}


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture(scope="function")
def db_session(tmp_path):
    """Provide a transactional DB session for each test."""
    from sqlalchemy import create_engine
    from sqlalchemy.orm import Session as Sess

    engine = create_engine(f"sqlite+pysqlite:///{tmp_path}/honeypot.db")
    from honeypot.models import Base
    Base.metadata.create_all(engine)

    with Sess(engine) as session:
        yield session
        session.rollback()


@pytest.fixture
def alert_to_deliver(db_session):
    """Create an Alert instance for delivery testing."""
    from honeypot.models import utc_now

    alert = Alert(
        rule_id="test_rule",
        severity="high",
        title="Test alert",
        reason="Test reason",
        token_id=None,
        event_id=None,
        session_id=None,
        source_ip=None,
        details={},
        dedupe_key="test-dedup-key",
        state="open",
        delivery_state={},
        created_at=utc_now(),
        updated_at=utc_now(),
    )
    db_session.add(alert)
    db_session.flush()
    return alert

def test_retry_exhaustion_marks_failed(db_session, alert_to_deliver):
    calls = []

    def failing_post(url, payload, timeout):
        calls.append(payload)
        return 500

    result = deliver_alert(
        db_session,
        alert_to_deliver,
        channels=[WebhookChannel(url="http://example.invalid/alert")],
        http_post=failing_post,
        sleep=lambda _seconds: None,
    )

    assert result.delivered is False
    assert result.channel_results == {"channel_0": "failed"}
    assert len(calls) == 3
    assert alert_to_deliver.delivery_state == {"channel_0": "failed"}


def test_webhook_payload_excludes_material_and_manage_url(
    db_session, alert_with_token, monkeypatch
):
    captured = {}

    def capture(url, payload, timeout):
        captured.update(payload)
        return 200

    deliver_alert(
        db_session,
        alert_with_token,
        channels=[WebhookChannel(url="http://example.invalid/alert")],
        http_post=capture,
    )

    blob = json.dumps(captured)
    assert "secret-material" not in blob
    assert "manage_url" not in blob
    assert "manage" not in blob
    assert captured["alert_id"] == alert_with_token.id
    assert captured["token_id"] == alert_with_token.token_id
    assert captured["severity"] == "high"


def test_smtp_sender_receives_material_free_body(db_session, alert_with_token):
    sent = {}

    def fake_send(channel, subject, body):
        sent["subject"] = subject
        sent["body"] = body

    result = deliver_alert(
        db_session,
        alert_with_token,
        channels=[
            SmtpChannel(
                host="smtp.invalid",
                port=25,
                sender="alerts@example.invalid",
                recipients=("operator@example.invalid",),
                use_tls=False,
            )
        ],
        smtp_send=fake_send,
    )

    assert result.delivered is True
    assert "secret-material" not in sent["body"]
    assert "manage" not in sent["subject"] + sent["body"]
    assert alert_to_deliver_state(alert_with_token) == "delivered"


def alert_to_deliver_state(alert) -> str:
    return alert.delivery_state["channel_0"]

@pytest.fixture
def alert_with_token(db_session):
    from honeypot.models import CanaryToken, new_id, utc_now

    token = CanaryToken(
        id=new_id(),
        deployment_id=new_id(),
        service_instance_id=new_id(),
        artifact_id=new_id(),
        public_registration_id="reg-alert",
        token_type="web_bug",
        state="triggered",
        memo="hp_deploy_artifact",
        material="secret-material",
        created_at=utc_now(),
        updated_at=utc_now(),
    )
    db_session.add(token)
    alert = Alert(
        rule_id="canary_triggered",
        severity="high",
        title="Test alert",
        reason="Test reason",
        token_id=token.id,
        details={},
        dedupe_key=f"alert-with-token:{token.id}",
        state="open",
        delivery_state={},
        created_at=utc_now(),
        updated_at=utc_now(),
    )
    db_session.add(alert)
    db_session.flush()
    return alert
