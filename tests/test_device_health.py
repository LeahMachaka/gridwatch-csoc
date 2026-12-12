import hashlib
import json
from datetime import datetime, timedelta, timezone

import pytest
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from django.urls import reverse

from config.celery import app
from events.dashboard_charts import render_sparkline
from events.device_health import check_devices
from events.models import Alert, Device, Event, Source, SourceType
from events.sensors import process_sensor_message, validate_sensor_payload
from events.tasks import check_device_health

NOW = datetime(2026, 12, 8, 14, 0, tzinfo=timezone.utc)
DEVICE_ID = "health-sensor-01"
MESSAGE = {
    "device_id": DEVICE_ID,
    "boot": 7,
    "seq": 12,
    "type": "heartbeat",
    "battery_pct": 81,
    "readings": {"tilt_deg": 2.5},
}


def create_device(*, last_seen=None, is_active=True, gateway_ip=None):
    source = Source.objects.create(
        name=f"device:{DEVICE_ID}",
        source_type=SourceType.SENSOR,
        token_hash=hashlib.sha256(b"device-secret-token").hexdigest(),
    )
    device = Device.objects.create(
        source=source,
        device_id=DEVICE_ID,
        name="North gate",
        site="north",
        location="gate",
        device_type=Device.DeviceType.TILT_MOTION,
        gateway_host="gateway-01",
        gateway_ip=gateway_ip,
        heartbeat_interval_seconds=60,
        last_seen=last_seen,
        is_active=is_active,
    )
    return source, device


def test_sparkline_renders_empty_state_and_escapes_label():
    svg = render_sparkline([], label='<script>alert("x")</script>')

    assert "<svg" in svg
    assert "No readings available" in svg
    assert "<script>" not in svg
    assert "&lt;script&gt;" in svg


@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize("age_seconds", [179, 180])
def test_devices_below_or_at_silence_threshold_are_unchanged(
    settings,
    age_seconds,
):
    settings.DEVICE_MISSED_HEARTBEATS = 3
    _, device = create_device(last_seen=NOW - timedelta(seconds=age_seconds))

    assert check_devices(NOW) == []

    device.refresh_from_db()
    assert device.status == Device.Status.HEALTHY
    assert device.silent_since is None
    assert Event.objects.count() == 0


@pytest.mark.django_db(transaction=True)
def test_device_just_above_threshold_creates_missed_heartbeat_event(settings):
    settings.DEVICE_MISSED_HEARTBEATS = 3
    source, device = create_device(last_seen=NOW - timedelta(seconds=181))

    events = check_devices(NOW)

    assert len(events) == 1
    event = events[0]
    device.refresh_from_db()
    assert device.status == Device.Status.SILENT
    assert device.silent_since == NOW
    assert event.source == source
    assert event.domain == Event.Domain.PHYSICAL
    assert event.source_type == SourceType.SENSOR
    assert event.host_or_device == DEVICE_ID
    assert event.category == "device_health"
    assert event.action == "heartbeat_missed"
    assert event.outcome == Event.Outcome.FAILURE
    assert event.severity == 4
    assert event.event_time == NOW
    assert event.raw == (
        f"heartbeat_missed device={DEVICE_ID} "
        f"last_seen={(NOW - timedelta(seconds=181)).isoformat()} "
        "expected_interval=60s"
    )
    assert event.extra == {
        "device_id": DEVICE_ID,
        "gateway_host": "gateway-01",
        "site": "north",
        "location": "gate",
        "missed_for_seconds": 181,
        "last_seen": (NOW - timedelta(seconds=181)).isoformat(),
    }


@pytest.mark.django_db(transaction=True)
def test_missed_heartbeat_event_includes_registered_gateway_ip(settings):
    settings.DEVICE_MISSED_HEARTBEATS = 3
    _, device = create_device(
        last_seen=NOW - timedelta(seconds=181),
        gateway_ip="198.51.100.10",
    )

    event = check_devices(NOW)[0]

    assert event.extra["gateway_ip"] == "198.51.100.10"


@pytest.mark.django_db(transaction=True)
def test_repeated_health_checks_create_only_one_event(settings):
    settings.DEVICE_MISSED_HEARTBEATS = 3
    _, device = create_device(last_seen=NOW - timedelta(seconds=181))

    assert len(check_devices(NOW)) == 1
    assert check_devices(NOW + timedelta(seconds=30)) == []

    device.refresh_from_db()
    assert device.status == Device.Status.SILENT
    assert Event.objects.filter(action="heartbeat_missed").count() == 1


@pytest.mark.django_db(transaction=True)
def test_never_seen_and_inactive_devices_are_skipped():
    _, never_seen = create_device()
    inactive_source = Source.objects.create(
        name="device:inactive-sensor",
        source_type=SourceType.SENSOR,
        token_hash=hashlib.sha256(b"inactive-device-token").hexdigest(),
    )
    inactive = Device.objects.create(
        source=inactive_source,
        device_id="inactive-sensor",
        gateway_host="gateway-01",
        last_seen=NOW - timedelta(days=1),
        is_active=False,
    )

    assert check_devices(NOW) == []

    never_seen.refresh_from_db()
    inactive.refresh_from_db()
    assert never_seen.status == Device.Status.HEALTHY
    assert inactive.status == Device.Status.HEALTHY
    assert Event.objects.count() == 0


@pytest.mark.django_db(transaction=True)
def test_real_message_recovers_device_and_silence_can_trigger_again(settings):
    settings.DEVICE_MISSED_HEARTBEATS = 3
    source, device = create_device(last_seen=NOW - timedelta(seconds=181))
    check_devices(NOW)
    device.refresh_from_db()
    assert device.status == Device.Status.SILENT

    received_at = NOW + timedelta(seconds=1)
    raw = json.dumps(MESSAGE)
    process_sensor_message(
        source,
        raw,
        validate_sensor_payload(MESSAGE),
        received_at,
    )

    device.refresh_from_db()
    recovery_event = Event.objects.get(action="heartbeat")
    assert device.status == Device.Status.HEALTHY
    assert device.last_seen == received_at
    assert recovery_event.extra["recovered"] is True

    later = received_at + timedelta(seconds=181)
    missed_events = check_devices(later)

    assert len(missed_events) == 1
    device.refresh_from_db()
    assert device.status == Device.Status.SILENT
    assert Event.objects.filter(action="heartbeat_missed").count() == 2


@pytest.mark.django_db(transaction=True)
def test_replayed_message_does_not_recover_silent_device(settings):
    settings.DEVICE_MISSED_HEARTBEATS = 3
    source, device = create_device(last_seen=NOW - timedelta(hours=1))
    device.last_boot = MESSAGE["boot"]
    device.last_seq = MESSAGE["seq"]
    device.status = Device.Status.SILENT
    device.silent_since = NOW - timedelta(minutes=5)
    device.save(
        update_fields=["last_boot", "last_seq", "status", "silent_since"]
    )

    process_sensor_message(
        source,
        json.dumps(MESSAGE),
        validate_sensor_payload(MESSAGE),
        NOW,
    )

    device.refresh_from_db()
    event = Event.objects.get(action="heartbeat")
    assert device.status == Device.Status.SILENT
    assert device.last_seen == NOW - timedelta(hours=1)
    assert event.extra["seq_anomaly"] == "replay"
    assert "recovered" not in event.extra
    assert check_devices(NOW + timedelta(days=1)) == []
    assert Event.objects.filter(action="heartbeat_missed").count() == 0


@pytest.mark.django_db
def test_health_task_is_scheduled_every_30_seconds():
    scheduled = app.conf.beat_schedule["check-device-health-every-30-seconds"]

    assert scheduled["task"] == "events.tasks.check_device_health"
    assert scheduled["schedule"] == 30.0


@pytest.mark.django_db
def test_dashboard_shows_silent_device_count(client):
    user = get_user_model().objects.create_user(username="silent-device-viewer")
    user.groups.add(Group.objects.get(name="Viewer"))
    client.force_login(user)
    _, device = create_device()
    device.status = Device.Status.SILENT
    device.save(update_fields=["status"])

    response = client.get(reverse("dashboard"))

    assert response.status_code == 200
    assert response.context["summary"]["silent_devices"] == 1
    assert b"Silent devices" in response.content


@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize("role", ["Viewer", "Analyst", "Admin"])
def test_device_pages_render_with_and_without_devices_and_hide_secrets(
    client,
    role,
):
    user = get_user_model().objects.create_user(
        username=f"device-page-{role.lower()}"
    )
    user.groups.add(Group.objects.get(name=role))
    client.force_login(user)

    empty_list = client.get(reverse("device-list"))
    assert empty_list.status_code == 200
    assert b"No devices registered." in empty_list.content

    device_url = reverse("device-detail", kwargs={"device_id": DEVICE_ID})
    assert client.get(device_url).status_code == 404

    source, device = create_device(gateway_ip="198.51.100.10")
    device.site = "<script>alert('site')</script>"
    device.save(update_fields=["site", "gateway_ip"])
    Event.objects.create(
        event_time=NOW,
        domain=Event.Domain.PHYSICAL,
        source=source,
        source_type=SourceType.SENSOR,
        host_or_device=DEVICE_ID,
        category="device_health",
        action="heartbeat",
        outcome=Event.Outcome.UNKNOWN,
        raw="heartbeat",
        extra={"type": "heartbeat", "boot": 7, "seq": 12},
    )
    Alert.objects.create(
        rule_id="SENSOR-001",
        rule_title="Sensor alert",
        severity=Alert.Severity.MEDIUM,
        group_key=f"host_or_device={DEVICE_ID}",
        summary="Sensor requires review",
        first_event_time=NOW,
        last_event_time=NOW,
        event_count=1,
    )

    device_list = client.get(reverse("device-list"))
    detail = client.get(device_url)

    assert device_list.status_code == 200
    assert detail.status_code == 200
    assert b"Devices" in device_list.content
    assert b"health-sensor-01" in device_list.content
    assert b"Open alerts" in device_list.content
    assert device_list.context["devices"][0].open_alert_count == 1
    assert detail.context["open_alert_count"] == 1
    assert b"never reported" in device_list.content
    assert b"Battery" in detail.content
    assert b"Expected heartbeat interval" in detail.content
    assert b"Gateway IP" in detail.content
    assert b"198.51.100.10" in detail.content
    assert b"Baseline ranges" in detail.content
    assert b"Recent events" in detail.content
    assert b"Recent alerts" in detail.content
    assert b"No readings available" in detail.content
    assert (
        f'href="{reverse("events:detail", args=[Event.objects.get().pk])}"'.encode()
        in detail.content
    )
    assert b"&lt;script&gt;" in detail.content
    assert b"<script>" not in detail.content
    assert b"device-secret-token" not in device_list.content
    assert b"device-secret-token" not in detail.content
    assert source.token_hash.encode("utf-8") not in device_list.content
    assert source.token_hash.encode("utf-8") not in detail.content


@pytest.mark.django_db
def test_health_task_passes_current_time_to_device_check(monkeypatch):
    expected = []
    observed = []
    monkeypatch.setattr("events.tasks.timezone.now", lambda: NOW)
    monkeypatch.setattr(
        "events.tasks.check_devices",
        lambda now: observed.append(now) or expected,
    )

    assert check_device_health() == 0
    assert observed == [NOW]
