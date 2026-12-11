from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session as SessionType

from honeypot.models import Alert, CanaryToken, Event, utc_now

HIGH = "high"
MEDIUM = "medium"
LOW = "low"
OPERATIONAL = "operational"
SELF_TEST_PREFIX = "selftest_"

OPERATIONAL_RULES = {
    "ingestion_failure": ("ingestion_failure", "Ingestion failure"),
    "service_unhealthy": ("service_unhealthy", "Service unhealthy"),
    "quota_reached": ("storage_quota_reached", "Storage quota reached"),
    "webhook_delivery_failed": (
        "webhook_delivery_failed",
        "Webhook delivery failed",
    ),
}


@dataclass(frozen=True, slots=True)
class AlertDraft:
    rule_id: str
    severity: str
    title: str
    reason: str
    token_id: str | None = None
    event_id: str | None = None
    session_id: str | None = None
    source_ip: str | None = None
    dedupe_key: str | None = None
    details: dict[str, Any] = field(default_factory=dict)


def _is_self_test(token: CanaryToken) -> bool:
    memo = (token.memo or "").strip().lower()
    return memo.startswith(SELF_TEST_PREFIX) or "synthetic" in memo


def _hour_bucket(value: Any) -> str:
    """Return a stable per-hour bucket so repeats do not storm the operator."""
    moment = value if isinstance(value, datetime) else utc_now()
    return moment.strftime("%Y%m%d%H")


def evaluate_alert(
    event: Event | None = None,
    token: CanaryToken | None = None,
    *,
    recent_auth_attempts: int = 0,
    is_new_session: bool = False,
) -> AlertDraft | None:
    """Return the first matching alert draft, or None.

    Drafts never contain token material, provider tokens, or management URLs.
    """
    if token is not None and token.state == "triggered" and not _is_self_test(token):
        return AlertDraft(
            rule_id="canary_triggered",
            severity=HIGH,
            title="Canary token triggered",
            reason=f"Canary token {token.id} was triggered",
            token_id=token.id,
            source_ip=None,
            dedupe_key=(
                f"canary_triggered:{token.id}:{_hour_bucket(utc_now())}"
            ),
        )

    if (
        event is not None
        and token is not None
        and event.event_type == "download_attempt"
    ):
        return AlertDraft(
            rule_id="token_artifact_access",
            severity=MEDIUM,
            title="Token-bearing artifact accessed",
            reason=(
                f"Artifact {token.artifact_id} requested on service "
                f"{event.service_instance_id}"
            ),
            token_id=token.id,
            event_id=event.id,
            session_id=event.session_id,
            source_ip=event.source_ip,
            dedupe_key=(
                "token_artifact_access:"
                f"{token.id}:{event.service_instance_id}:"
                f"{event.session_id or event.source_ip or 'unknown'}:"
                f"{_hour_bucket(event.occurred_at)}"
            ),
        )

    if event is not None and event.event_type == "login_attempt" and recent_auth_attempts >= 5:
        return AlertDraft(
            rule_id="repeated_auth_attempts",
            severity=LOW,
            title="Repeated authentication attempts",
            reason=f"{recent_auth_attempts} login attempts in the recent window",
            event_id=event.id,
            session_id=event.session_id,
            source_ip=event.source_ip,
            dedupe_key=(
                f"repeated_auth_attempts:{event.session_id or event.source_ip}"
            ),
        )

    if is_new_session:
        return AlertDraft(
            rule_id="new_service_session",
            severity=LOW,
            title="New service session",
            reason="A new service session started",
            event_id=event.id if event is not None else None,
            session_id=event.session_id if event is not None else None,
            source_ip=event.source_ip if event is not None else None,
            dedupe_key=(
                f"new_service_session:{event.session_id}"
                if event is not None and event.session_id
                else None
            ),
        )

    if event is not None and event.event_type in OPERATIONAL_RULES:
        rule_id, title = OPERATIONAL_RULES[event.event_type]
        return AlertDraft(
            rule_id=rule_id,
            severity=OPERATIONAL,
            title=title,
            reason=f"Operational condition observed: {event.event_type}",
            event_id=event.id,
            session_id=event.session_id,
            source_ip=event.source_ip,
            details=dict(event.normalized or {}),
            dedupe_key=f"{rule_id}:{_hour_bucket(event.occurred_at)}",
        )

    return None


def record_alert(session: SessionType, draft: AlertDraft) -> Alert:
    """Persist an alert, returning the existing row when the dedupe key matches.

    The caller owns the transaction; this only flushes.
    """
    alert, _created = record_alert_outcome(session, draft)
    return alert


def record_alert_outcome(
    session: SessionType, draft: AlertDraft
) -> tuple[Alert, bool]:
    """Persist an alert and report whether this call created it.

    Callers that deliver notifications must use the flag: a deduped draft
    returns the stored row but must not be delivered again.
    """
    if draft.dedupe_key is not None:
        existing = session.scalar(
            select(Alert).where(Alert.dedupe_key == draft.dedupe_key)
        )
        if existing is not None:
            return existing, False

    alert = Alert(
        rule_id=draft.rule_id,
        severity=draft.severity,
        title=draft.title,
        reason=draft.reason,
        token_id=draft.token_id,
        event_id=draft.event_id,
        session_id=draft.session_id,
        source_ip=draft.source_ip,
        details=draft.details,
        state="open",
        delivery_state={},
        dedupe_key=draft.dedupe_key,
    )
    session.add(alert)
    session.flush()
    return alert, True


def acknowledge_alert(session: SessionType, alert_id: str) -> Alert:
    """Mark an alert acknowledged. Repeated calls are idempotent."""
    alert = session.get(Alert, alert_id)
    if alert is None:
        raise LookupError(f"alert not found: {alert_id}")
    if alert.state != "acknowledged":
        alert.state = "acknowledged"
        alert.acknowledged_at = utc_now()
        alert.updated_at = utc_now()
        session.flush()
    return alert
