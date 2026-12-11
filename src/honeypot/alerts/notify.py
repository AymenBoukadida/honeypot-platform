"""Alert notification channels sourced from the environment.

Delivery is best effort and never blocks ingestion: routes hand it to a
background task after the database transaction is committed.
"""

from __future__ import annotations

from collections.abc import Sequence

from sqlalchemy.orm import Session as OrmSession

from honeypot.alerts import ops
from honeypot.alerts.delivery import (
    SmtpChannel,
    WebhookChannel,
    deliver_alert,
)
from honeypot.models import Alert
from honeypot.settings import Settings

Channel = WebhookChannel | SmtpChannel


def configured_channels(settings: Settings) -> list[Channel]:
    """Return the channels the operator configured; empty means none."""
    channels: list[Channel] = []
    if settings.alert_webhook_url:
        channels.append(WebhookChannel(url=settings.alert_webhook_url))
    if settings.smtp_host and settings.smtp_sender and settings.smtp_recipients:
        channels.append(
            SmtpChannel(
                host=settings.smtp_host,
                port=settings.smtp_port,
                sender=settings.smtp_sender,
                recipients=tuple(settings.smtp_recipients),
                username=settings.smtp_username or None,
                password=settings.smtp_password or None,
            )
        )
    return channels


def deliver_alert_by_id(
    session: OrmSession, alert_id: str, channels: Sequence[Channel]
) -> None:
    """Deliver one persisted alert. The caller owns the transaction."""
    alert = session.get(Alert, alert_id)
    if alert is None:
        return
    result = deliver_alert(session, alert, channels)
    if result.delivered or not channels:
        return
    if alert.rule_id == "webhook_delivery_failed":
        # Never recurse: the failure of this alert is recorded, not re-alerted.
        return
    ops.raise_operational(
        session,
        "webhook_delivery_failed",
        f"Alert {alert.id} could not be delivered to any channel",
        details={
            "alert_id": alert.id,
            "rule_id": alert.rule_id,
            "channel_results": result.channel_results,
        },
    )
