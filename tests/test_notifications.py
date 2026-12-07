import hashlib
import hmac
import json
from datetime import timedelta
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
import requests
from celery.exceptions import Retry
from django.core import mail
from django.db import transaction
from django.test import override_settings
from django.utils import timezone

from events.detection.alerts import persist_detection
from events.detection.engine import DetectionEngine
from events.models import Alert, Event, NotificationLog, Source, SourceType
from events.notifications import notify_alert
from tests.detection.utils import build_rule


@pytest.fixture
def notification_alert(db):
    now = timezone.now()
    return Alert.objects.create(
        rule_id="LNX-001",
        rule_title="Repeated failed logins",
        severity=Alert.Severity.HIGH,
        attack_technique="T1110",
        group_key="src_ip=192.0.2.10",
        summary="Several failed logins were detected.",
        first_event_time=now - timedelta(minutes=2),
        last_event_time=now,
        event_count=4,
    )


@pytest.mark.django_db
def test_notification_is_skipped_below_minimum_severity(
    notification_alert,
    monkeypatch,
):
    notification_alert.severity = Alert.Severity.MEDIUM
    notification_alert.save(update_fields=["severity"])
    email = Mock()
    webhook = Mock()
    monkeypatch.setattr("events.notifications.send_mail", email)
    monkeypatch.setattr("events.notifications.requests.post", webhook)

    with override_settings(
        NOTIFY_MIN_SEVERITY=Alert.Severity.HIGH,
        NOTIFY_EMAIL_TO=["alerts@example.test"],
        WEBHOOK_URL="https://example.test/hook",
    ):
        notify_alert.run(notification_alert.pk)

    assert not email.called
    assert not webhook.called
    assert not NotificationLog.objects.exists()


@pytest.mark.django_db
def test_email_contains_alert_link_without_raw_event_text(notification_alert):
    source = Source.objects.create(
        name="notification-source",
        source_type=SourceType.LINUX_AUTH,
        token_hash="c" * 64,
    )
    event = Event.objects.create(
        event_time=notification_alert.first_event_time,
        domain=Event.Domain.IT,
        source=source,
        source_type=source.source_type,
        host_or_device="lab-host",
        category="authentication",
        action="login_failed",
        raw="RAW_EVENT_SECRET should never be in notification content",
    )
    notification_alert.events.add(event)

    with override_settings(
        EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend",
        NOTIFY_EMAIL_TO=["alerts@example.test"],
        SITE_URL="https://gridwatch.example.test/",
        WEBHOOK_URL="",
    ):
        notify_alert.run(notification_alert.pk)

    assert len(mail.outbox) == 1
    message = mail.outbox[0].body
    expected_link = f"https://gridwatch.example.test/alerts/{notification_alert.pk}"
    assert expected_link in message
    assert notification_alert.rule_id in message
    assert "RAW_EVENT_SECRET" not in message
    email_log = NotificationLog.objects.get(channel=NotificationLog.Channel.EMAIL)
    assert email_log.status == NotificationLog.Status.SENT


@pytest.mark.django_db
def test_webhook_payload_and_signature_are_correct(notification_alert, monkeypatch):
    post = Mock()
    monkeypatch.setattr("events.notifications.requests.post", post)
    post.return_value = Mock()
    post.return_value.raise_for_status.return_value = None
    secret = "local-test-secret"

    with override_settings(
        NOTIFY_EMAIL_TO=[],
        WEBHOOK_URL="https://example.test/hook",
        WEBHOOK_SECRET=secret,
        SITE_URL="http://localhost:8000",
    ):
        notify_alert.run(notification_alert.pk)

    call = post.call_args
    body = call.kwargs["data"]
    headers = call.kwargs["headers"]
    payload = json.loads(body)
    expected_signature = hmac.new(
        secret.encode("utf-8"),
        body,
        hashlib.sha256,
    ).hexdigest()

    assert payload == {
        "alert_id": notification_alert.pk,
        "rule_id": "LNX-001",
        "title": "Repeated failed logins",
        "severity": "High",
        "summary": "Several failed logins were detected.",
        "group_key": "src_ip=192.0.2.10",
        "technique": "T1110",
        "first_event_time": notification_alert.first_event_time.isoformat(),
        "last_event_time": notification_alert.last_event_time.isoformat(),
        "link": f"http://localhost:8000/alerts/{notification_alert.pk}/",
    }
    assert headers["X-GridWatch-Signature"] == f"sha256={expected_signature}"
    assert call.kwargs["timeout"] == 5
    webhook_log = NotificationLog.objects.get(channel=NotificationLog.Channel.WEBHOOK)
    assert webhook_log.status == NotificationLog.Status.SENT


@pytest.mark.django_db
def test_failing_webhook_logs_each_attempt_and_retries(notification_alert, monkeypatch):
    post = Mock(side_effect=requests.ConnectionError("connection failed"))
    retry = Mock(side_effect=Retry())
    monkeypatch.setattr("events.notifications.requests.post", post)
    monkeypatch.setattr(notify_alert, "retry", retry)

    with (
        override_settings(
            NOTIFY_EMAIL_TO=[],
            WEBHOOK_URL="https://example.test/hook",
        ),
        pytest.raises(Retry),
    ):
        notify_alert.run(notification_alert.pk)

    post.assert_called_once()
    retry.assert_called_once()
    assert retry.call_args.kwargs["exc"].args == ("connection failed",)
    assert notify_alert.max_retries == 3
    assert (
        NotificationLog.objects.filter(
            channel=NotificationLog.Channel.WEBHOOK,
            status=NotificationLog.Status.FAILED,
            error="connection failed",
        ).count()
        == 1
    )


@pytest.mark.django_db
def test_invalid_webhook_scheme_is_ignored(notification_alert, monkeypatch):
    post = Mock()
    monkeypatch.setattr("events.notifications.requests.post", post)

    with override_settings(
        NOTIFY_EMAIL_TO=[],
        WEBHOOK_URL="file:///tmp/alert.json",
    ):
        notify_alert.run(notification_alert.pk)

    post.assert_not_called()
    assert not NotificationLog.objects.exists()


@pytest.mark.django_db(transaction=True)
def test_suppression_update_does_not_notify(monkeypatch, tmp_path):
    source = Source.objects.create(
        name="notification-detection-source",
        source_type=SourceType.LINUX_AUTH,
        token_hash="d" * 64,
    )
    now = timezone.now().replace(microsecond=0)
    event = Event.objects.create(
        event_time=now,
        domain=Event.Domain.IT,
        source=source,
        source_type=source.source_type,
        host_or_device="lab-host",
        category="authentication",
        action="login_failed",
        raw="failed login",
        src_ip="192.0.2.5",
    )
    later_event = Event.objects.create(
        event_time=now + timedelta(seconds=1),
        domain=Event.Domain.IT,
        source=source,
        source_type=source.source_type,
        host_or_device="lab-host",
        category="authentication",
        action="login_failed",
        raw="another failed login",
        src_ip="192.0.2.5",
    )
    rule = build_rule(tmp_path, "threshold", threshold_count=1, suppress="10m")
    detection = DetectionEngine([rule]).evaluate(event)[0]
    later_detection = DetectionEngine([rule]).evaluate(later_event)[0]
    cursor = Mock()
    cursor.__enter__ = Mock(return_value=cursor)
    cursor.__exit__ = Mock(return_value=False)
    monkeypatch.setattr(
        "events.detection.alerts.connection",
        SimpleNamespace(cursor=lambda: cursor),
    )
    delayed = Mock()
    monkeypatch.setattr("events.notifications.notify_alert.delay", delayed)

    with transaction.atomic():
        alert = persist_detection(detection)
        assert not delayed.called

    with transaction.atomic():
        updated_alert = persist_detection(later_detection)

    assert updated_alert.pk == alert.pk
    delayed.assert_called_once_with(alert.pk)
