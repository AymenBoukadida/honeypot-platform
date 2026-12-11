from __future__ import annotations

import json
import smtplib
import time
import urllib.request
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any

from honeypot.models import Alert, utc_now

HttpPost = Callable[[str, dict[str, Any], float], int]
SmtpSend = Callable[["SmtpChannel", str, str], None]
Sleeper = Callable[[float], None]

ATTEMPTS = 3
BACKOFF_SECONDS = (0.5, 1.0)


@dataclass(frozen=True, slots=True)
class WebhookChannel:
    url: str
    timeout: float = 5.0


@dataclass(frozen=True, slots=True)
class SmtpChannel:
    host: str
    port: int
    sender: str
    recipients: tuple[str, ...]
    username: str | None = None
    password: str | None = None
    use_tls: bool = True


@dataclass(frozen=True, slots=True)
class DeliveryResult:
    alert_id: str
    channel_results: dict[str, str]
    delivered: bool


def _http_post(url: str, json_payload: dict[str, Any], timeout: float) -> int:
    # urllib also accepts file: and custom schemes; a webhook must not.
    if urllib.parse.urlparse(url).scheme not in {"http", "https"}:
        return 0
    data = json.dumps(json_payload, separators=(",", ":")).encode("utf-8")
    request = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        # The scheme is restricted to http/https above.
        with urllib.request.urlopen(  # nosec B310
            request, timeout=timeout
        ) as response:
            return int(response.status)
    except Exception:  # noqa: BLE001 - any transport error is a failed delivery
        return 0


def _smtp_send(channel: SmtpChannel, subject: str, body: str) -> None:
    from email.message import EmailMessage

    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = channel.sender
    message["To"] = ", ".join(channel.recipients)
    message.set_content(body)

    smtp = smtplib.SMTP(channel.host, channel.port)
    try:
        if channel.use_tls:
            smtp.starttls()
        if channel.username and channel.password:
            smtp.login(channel.username, channel.password)
        smtp.send_message(message)
    finally:
        smtp.quit()


def deliver_alert(
    session: Any,
    alert: Alert,
    channels: Sequence[WebhookChannel | SmtpChannel],
    *,
    http_post: HttpPost | None = None,
    smtp_send: SmtpSend | None = None,
    sleep: Sleeper | None = None,
) -> DeliveryResult:
    """Deliver an alert through the given channels.

    Each channel gets up to three attempts with bounded exponential backoff.
    Delivery state is recorded on the alert; the caller owns the transaction.
    """
    post = http_post or _http_post
    send_mail = smtp_send or _smtp_send
    wait = sleep or time.sleep

    if not channels:
        return DeliveryResult(alert_id=alert.id, channel_results={}, delivered=False)

    channel_results: dict[str, str] = {}
    delivered_any = False

    for index, channel in enumerate(channels):
        label = f"channel_{index}"
        outcome = "failed"

        for attempt in range(ATTEMPTS):
            try:
                if isinstance(channel, WebhookChannel):
                    status = post(channel.url, _webhook_payload(alert), channel.timeout)
                    if 200 <= status < 300:
                        outcome = "delivered"
                else:
                    send_mail(channel, _subject(alert), _body(alert))
                    outcome = "delivered"
            except Exception:  # noqa: BLE001 - one failed attempt, never retried forever
                outcome = "failed"

            if outcome == "delivered":
                break
            if attempt < ATTEMPTS - 1:
                wait(BACKOFF_SECONDS[attempt])

        channel_results[label] = outcome
        if outcome == "delivered":
            delivered_any = True

    alert.delivery_state = channel_results
    alert.updated_at = utc_now()
    return DeliveryResult(
        alert_id=alert.id,
        channel_results=channel_results,
        delivered=delivered_any,
    )


def _subject(alert: Alert) -> str:
    return f"[{alert.severity}] {alert.title}"


def _body(alert: Alert) -> str:
    lines = [
        f"Rule: {alert.rule_id}",
        f"Severity: {alert.severity}",
        f"Title: {alert.title}",
        f"Reason: {alert.reason}",
        f"Alert: {alert.id}",
    ]
    if alert.source_ip:
        lines.append(f"Source IP: {alert.source_ip}")
    if alert.session_id:
        lines.append(f"Session: {alert.session_id}")
    if alert.token_id:
        lines.append(f"Token: {alert.token_id}")
    if alert.event_id:
        lines.append(f"Event: {alert.event_id}")
    lines.append(f"Created: {alert.created_at.isoformat()}")
    return "\n".join(lines)


def _webhook_payload(alert: Alert) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "alert_id": alert.id,
        "rule_id": alert.rule_id,
        "severity": alert.severity,
        "title": alert.title,
        "reason": alert.reason,
        "created_at": alert.created_at.isoformat(),
    }
    if alert.source_ip:
        payload["source_ip"] = alert.source_ip
    if alert.token_id:
        payload["token_id"] = alert.token_id
    if alert.event_id:
        payload["event_id"] = alert.event_id
    if alert.session_id:
        payload["session_id"] = alert.session_id
    return payload
