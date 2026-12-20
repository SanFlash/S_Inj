"""Bounded, retry-aware notification delivery for Slack and SMTP."""
from __future__ import annotations

import json
import os
import smtplib
import ssl
import urllib.request
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from urllib.parse import urlparse

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from api.database import NotificationDelivery, NotificationPreference, SecurityAlert


def _send_slack(webhook: str, alert: SecurityAlert) -> None:
    parsed = urlparse(webhook)
    if parsed.scheme != "https" or parsed.hostname != "hooks.slack.com":
        raise ValueError("SLACK_WEBHOOK_URL must be an HTTPS Slack incoming webhook URL")
    payload = json.dumps({"text": f"[SQLGuard {alert.severity.upper()}] {alert.code}: {alert.message}"}).encode()
    request = urllib.request.Request(webhook, data=payload, headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(request, timeout=8) as response:
        if response.status < 200 or response.status >= 300:
            raise RuntimeError(f"Slack returned HTTP {response.status}")


def _send_email(recipient: str, alert: SecurityAlert) -> None:
    host = os.getenv("SMTP_HOST", "").strip()
    if not host:
        raise ValueError("SMTP_HOST is not configured")
    port = int(os.getenv("SMTP_PORT", "587"))
    sender = os.getenv("SMTP_FROM", "").strip()
    if not sender:
        raise ValueError("SMTP_FROM is not configured")
    message = EmailMessage()
    message["Subject"] = f"SQLGuard {alert.severity.upper()}: {alert.code}"
    message["From"] = sender
    message["To"] = recipient
    message.set_content(f"{alert.message}\n\nAlert status: {alert.status}\nOccurrences: {alert.occurrences}")
    username = os.getenv("SMTP_USERNAME", "")
    password = os.getenv("SMTP_PASSWORD", "")
    with smtplib.SMTP(host, port, timeout=8) as server:
        server.starttls(context=ssl.create_default_context())
        if username:
            server.login(username, password)
        server.send_message(message)


def dispatch_pending(db: Session, *, limit: int = 20) -> dict:
    if not 1 <= limit <= 50:
        raise ValueError("limit must be between 1 and 50")
    now = datetime.now(timezone.utc)
    rows = db.scalars(
        select(NotificationDelivery)
        .where(
            NotificationDelivery.status == "queued",
            or_(NotificationDelivery.next_attempt_at.is_(None), NotificationDelivery.next_attempt_at <= now),
        )
        .order_by(NotificationDelivery.created_at.asc())
        .limit(limit)
        .with_for_update(skip_locked=True)
    ).all()
    sent = failed = retried = 0
    for delivery in rows:
        delivery.attempts += 1
        delivery.updated_at = now
        try:
            alert = db.scalar(select(SecurityAlert).where(
                SecurityAlert.id == delivery.alert_id,
                SecurityAlert.workspace_id == delivery.workspace_id,
            ))
            preference = db.scalar(select(NotificationPreference).where(
                NotificationPreference.workspace_id == delivery.workspace_id,
            ))
            if alert is None or preference is None:
                raise ValueError("Alert or workspace notification preferences no longer exist")
            if delivery.channel == "slack" and preference.slack_enabled:
                _send_slack(os.getenv("SLACK_WEBHOOK_URL", ""), alert)
            elif delivery.channel == "email" and preference.email_enabled and preference.email_recipient:
                _send_email(preference.email_recipient, alert)
            else:
                raise ValueError("Notification channel is no longer enabled or configured")
            delivery.status = "sent"
            delivery.sent_at = now
            delivery.next_attempt_at = None
            delivery.last_error = None
            sent += 1
        except Exception as exc:
            delivery.last_error = str(exc)[:500]
            if delivery.attempts >= delivery.max_attempts:
                delivery.status = "failed"
                delivery.next_attempt_at = None
                failed += 1
            else:
                # 1, 2, 4, 8... minute backoff, capped at one hour.
                delay_minutes = min(60, 2 ** (delivery.attempts - 1))
                delivery.status = "queued"
                delivery.next_attempt_at = now + timedelta(minutes=delay_minutes)
                retried += 1
    db.commit()
    return {"processed": len(rows), "sent": sent, "retried": retried, "failed": failed}
