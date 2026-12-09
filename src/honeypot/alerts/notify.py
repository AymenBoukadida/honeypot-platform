"""Alert notification channels sourced from the environment.

Delivery is best effort and never blocks ingestion: routes hand it to a
background task after the database transaction is committed.
"""

from __future__ import annotations

from collections.abc import Sequence

from sqlalchemy.orm import Session as OrmSession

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
    deliver_alert(session, alert, channels)
