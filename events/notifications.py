import hashlib
import hmac
import json
import logging
import smtplib

import requests
from celery import shared_task
from django.conf import settings
from django.core.mail import send_mail

from events.models import Alert, NotificationLog

logger = logging.getLogger(__name__)


def _alert_link(alert):
    return f"{settings.SITE_URL.rstrip('/')}/alerts/{alert.pk}/"


def _record_attempt(alert, channel, error=None):
    status = NotificationLog.Status.FAILED if error else NotificationLog.Status.SENT
    return NotificationLog.objects.create(
        alert=alert,
        channel=channel,
        status=status,
        error=str(error)[:500] if error else "",
    )


def _already_sent(alert, channel):
    return alert.notification_logs.filter(
        channel=channel,
        status=NotificationLog.Status.SENT,
    ).exists()


def _email_body(alert):
    return "\n".join(
        [
            f"Rule: {alert.rule_id} - {alert.rule_title}",
            f"Severity: {alert.get_severity_display()}",
            f"Group key: {alert.group_key}",
            f"Summary: {alert.summary}",
            f"First event time: {alert.first_event_time.isoformat()}",
            f"Last event time: {alert.last_event_time.isoformat()}",
            f"Link: {_alert_link(alert)}",
        ]
    )


def _webhook_body(alert):
    return {
        "alert_id": alert.pk,
        "rule_id": alert.rule_id,
        "title": alert.rule_title,
        "severity": alert.get_severity_display(),
        "summary": alert.summary,
        "group_key": alert.group_key,
        "technique": alert.attack_technique,
        "first_event_time": alert.first_event_time.isoformat(),
        "last_event_time": alert.last_event_time.isoformat(),
        "link": _alert_link(alert),
    }


def _send_email(alert):
    recipients = [
        address.strip() for address in settings.NOTIFY_EMAIL_TO if address.strip()
    ]
    if not recipients or _already_sent(alert, NotificationLog.Channel.EMAIL):
        return None

    try:
        sent_count = send_mail(
            subject=f"GridWatch alert: {alert.rule_id} {alert.rule_title}",
            message=_email_body(alert),
            from_email=settings.DEFAULT_FROM_EMAIL,
            recipient_list=recipients,
            fail_silently=False,
        )
        if not sent_count:
            raise smtplib.SMTPException("The email backend did not send the alert.")
    except Exception as exc:
        _record_attempt(alert, NotificationLog.Channel.EMAIL, exc)
        logger.exception("Could not send alert %s by email", alert.pk)
        return exc
    _record_attempt(alert, NotificationLog.Channel.EMAIL)
    return None


def _send_webhook(alert):
    url = settings.WEBHOOK_URL
    if not url.startswith(("http://", "https://")):
        return None
    if _already_sent(alert, NotificationLog.Channel.WEBHOOK):
        return None

    body = json.dumps(
        _webhook_body(alert),
        ensure_ascii=True,
        separators=(",", ":"),
    ).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    if settings.WEBHOOK_SECRET:
        signature = hmac.new(
            settings.WEBHOOK_SECRET.encode("utf-8"),
            body,
            hashlib.sha256,
        ).hexdigest()
        headers["X-GridWatch-Signature"] = f"sha256={signature}"

    try:
        response = requests.post(url, data=body, headers=headers, timeout=5)
        response.raise_for_status()
    except Exception as exc:
        _record_attempt(alert, NotificationLog.Channel.WEBHOOK, exc)
        logger.exception("Could not send alert %s by webhook", alert.pk)
        return exc
    _record_attempt(alert, NotificationLog.Channel.WEBHOOK)
    return None


@shared_task(
    autoretry_for=(requests.RequestException, smtplib.SMTPException, OSError),
    retry_backoff=True,
    max_retries=3,
)
def notify_alert(alert_id):
    try:
        alert = Alert.objects.get(pk=alert_id)
    except Alert.DoesNotExist:
        logger.warning("Cannot notify about missing alert %s", alert_id)
        return

    if alert.severity < settings.NOTIFY_MIN_SEVERITY:
        return

    failures = [
        failure
        for failure in (_send_email(alert), _send_webhook(alert))
        if failure is not None
    ]
    if failures:
        raise failures[0]
