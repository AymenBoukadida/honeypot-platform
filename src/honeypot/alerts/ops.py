"""Operational alerts raised by the platform itself.

The ingestion path can only raise alerts from events. Some conditions happen
outside that path (storage quota, failed delivery, a stalled spool). This
module gives those call sites the same persistence and dedupe semantics.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy.orm import Session as SessionType

from honeypot.alerts import rules
from honeypot.models import Alert, utc_now


def operational_draft(
    event_type: str,
    reason: str,
    details: dict[str, Any] | None = None,
    *,
    observed_at: datetime | None = None,
) -> rules.AlertDraft | None:
    """Build an operational alert draft, bucketed to one per hour."""
    entry = rules.OPERATIONAL_RULES.get(event_type)
    if entry is None:
        return None
    rule_id, title = entry
    moment = observed_at or utc_now()
    return rules.AlertDraft(
        rule_id=rule_id,
        severity=rules.OPERATIONAL,
        title=title,
        reason=reason,
        details=dict(details or {}),
        dedupe_key=f"{rule_id}:{moment.strftime('%Y%m%d%H')}",
    )


def raise_operational(
    session: SessionType,
    event_type: str,
    reason: str,
    details: dict[str, Any] | None = None,
    *,
    observed_at: datetime | None = None,
) -> tuple[Alert, bool] | None:
    """Persist an operational alert. The caller owns the transaction."""
    draft = operational_draft(
        event_type, reason, details, observed_at=observed_at
    )
    if draft is None:
        return None
    return rules.record_alert_outcome(session, draft)
