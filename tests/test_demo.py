import ipaddress
from datetime import datetime, timedelta, timezone
from io import StringIO
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from django.core.management import call_command
from django.core.management.base import CommandError
from django.utils import timezone as django_timezone

from events.models import Alert, Case, Device, Event, Source, SourceType

REPLAY_LOG_DIR = Path(__file__).parent / "replay" / "logs"
GENERATED_LOGS = (
    "benign_linux.log",
    "benign_web.log",
    "new_user.log",
    "password_spraying.log",
    "sqli.log",
    "ssh_bruteforce.log",
    "success_after_failures.log",
    "sudo_failures.log",
    "traversal.log",
    "web_scan.log",
)


@pytest.fixture
def sqlite_advisory_lock_stub(monkeypatch):
    cursor = Mock()
    cursor.__enter__ = Mock(return_value=cursor)
    cursor.__exit__ = Mock(return_value=False)
    monkeypatch.setattr(
        "events.detection.alerts.connection",
        SimpleNamespace(cursor=lambda: cursor),
    )


@pytest.mark.django_db
def test_synthetic_log_script_preserves_all_committed_log_bytes():
    before = {
        path.name: path.read_bytes()
        for path in REPLAY_LOG_DIR.iterdir()
        if path.is_file()
    }

    from scripts.generate_synthetic_logs import main

    main()

    after = {
        path.name: path.read_bytes()
        for path in REPLAY_LOG_DIR.iterdir()
        if path.is_file()
    }
    assert after == before
    assert set(GENERATED_LOGS) <= after.keys()


@pytest.mark.django_db
def test_seed_demo_creates_expected_demo_alerts_and_marks_events(
    sqlite_advisory_lock_stub,
    monkeypatch,
):
    notify = Mock()
    monkeypatch.setattr("events.notifications.notify_alert.delay", notify)

    call_command("seed_demo", days=3, stdout=StringIO())

    assert set(
        Source.objects.filter(name__in=["demo-linux", "demo-web"]).values_list(
            "name", "source_type"
        )
    ) == {
        ("demo-linux", SourceType.LINUX_AUTH),
        ("demo-web", SourceType.WEB_ACCESS),
    }
    expected_rules = {
        "LNX-001",
        "LNX-002",
        "LNX-003",
        "LNX-004",
        "LNX-005",
        "WEB-001",
        "WEB-002",
        "WEB-003",
    }
    assert expected_rules <= set(Alert.objects.values_list("rule_id", flat=True))
    demo_events = Event.objects.filter(source__name__in=["demo-linux", "demo-web"])
    assert demo_events.exists()
    assert all(event.extra.get("demo") is True for event in demo_events)
    assert all(event.extra.get("synthetic") is True for event in demo_events)
    documentation_networks = (
        ipaddress.ip_network("203.0.113.0/24"),
        ipaddress.ip_network("198.51.100.0/24"),
    )
    assert all(
        any(
            ipaddress.ip_address(address) in network
            for network in documentation_networks
        )
        for address in demo_events.exclude(src_ip__isnull=True).values_list(
            "src_ip",
            flat=True,
        )
    )
    assert all(
        event.host_or_device == "NetworkSec-Lab"
        for event in demo_events.only("host_or_device")
    )
    assert not notify.called


@pytest.mark.django_db
def test_seed_demo_reset_removes_only_demo_data(
    sqlite_advisory_lock_stub,
):
    call_command("seed_demo", with_sensors=True, days=1, stdout=StringIO())
    old_demo_event_ids = set(
        Event.objects.filter(
            source__name__in=[
                "demo-linux",
                "demo-web",
                "demo-firewall",
                "device:demo-node-01",
                "device:demo-node-02",
                "device:demo-node-03",
            ]
        ).values_list("pk", flat=True)
    )
    old_demo_alert_ids = set(
        Alert.objects.filter(
            events__source__name__in=[
                "demo-linux",
                "demo-web",
                "demo-firewall",
                "device:demo-node-01",
                "device:demo-node-02",
                "device:demo-node-03",
            ]
        ).values_list("pk", flat=True)
    )
    demo_source = Source.objects.get(name="demo-linux")
    demo_alert = Alert.objects.filter(events__source=demo_source).first()
    old_sensor_devices = {
        device.device_id: device.pk
        for device in Device.objects.filter(device_id__startswith="demo-node-")
    }
    old_sensor_source_ids = set(
        Source.objects.filter(name__startswith="device:demo-node-").values_list(
            "pk", flat=True
        )
    )
    demo_case = Case.objects.create(
        title="Demo linked case",
        severity=Alert.Severity.HIGH,
    )
    demo_case.alerts.add(demo_alert)

    external_source = Source.objects.create(
        name="external-source",
        source_type=SourceType.LINUX_AUTH,
        token_hash="f" * 64,
    )
    external_event = Event.objects.create(
        event_time=datetime(2026, 12, 7, tzinfo=timezone.utc),
        source=external_source,
        source_type=SourceType.LINUX_AUTH,
        domain=Event.Domain.IT,
        host_or_device="external-host",
        category="authentication",
        action="login_failed",
        outcome=Event.Outcome.FAILURE,
        src_ip="192.0.2.10",
        raw="external activity",
    )
    external_alert = Alert.objects.create(
        rule_id="EXTERNAL-001",
        rule_title="External alert",
        severity=Alert.Severity.HIGH,
        group_key="src_ip=192.0.2.10",
        summary="External alert summary",
        first_event_time=external_event.event_time,
        last_event_time=external_event.event_time,
        event_count=1,
    )
    external_alert.events.add(external_event)
    mixed_case = Case.objects.create(
        title="Mixed case",
        severity=Alert.Severity.HIGH,
    )
    mixed_case.alerts.add(demo_alert, external_alert)
    unrelated_case = Case.objects.create(
        title="Unrelated case",
        severity=Alert.Severity.MEDIUM,
    )

    call_command(
        "seed_demo",
        reset=True,
        yes=True,
        with_sensors=True,
        days=1,
        stdout=StringIO(),
    )

    new_demo_event_ids = set(
        Event.objects.filter(
            source__name__in=[
                "demo-linux",
                "demo-web",
                "demo-firewall",
                "device:demo-node-01",
                "device:demo-node-02",
                "device:demo-node-03",
            ]
        ).values_list("pk", flat=True)
    )
    new_demo_alert_ids = set(
        Alert.objects.filter(
            events__source__name__in=[
                "demo-linux",
                "demo-web",
                "demo-firewall",
                "device:demo-node-01",
                "device:demo-node-02",
                "device:demo-node-03",
            ]
        ).values_list("pk", flat=True)
    )
    assert new_demo_event_ids
    assert new_demo_event_ids.isdisjoint(old_demo_event_ids)
    assert new_demo_alert_ids.isdisjoint(old_demo_alert_ids)
    assert not Case.objects.filter(pk=demo_case.pk).exists()
    assert Case.objects.filter(pk=mixed_case.pk).exists()
    assert list(mixed_case.alerts.values_list("pk", flat=True)) == [external_alert.pk]
    assert Case.objects.filter(pk=unrelated_case.pk).exists()
    assert Event.objects.filter(pk=external_event.pk).exists()
    assert Alert.objects.filter(pk=external_alert.pk).exists()
    assert Source.objects.filter(pk=external_source.pk).exists()
    for device in Device.objects.filter(device_id__in=old_sensor_devices):
        assert device.pk != old_sensor_devices[device.device_id]
    assert old_sensor_source_ids.isdisjoint(
        Source.objects.filter(name__startswith="device:demo-node-").values_list(
            "pk", flat=True
        )
    )


@pytest.mark.django_db
def test_seed_demo_with_sensors_creates_marked_physical_alerts_and_no_notifications(
    sqlite_advisory_lock_stub,
    monkeypatch,
):
    notify = Mock()
    monkeypatch.setattr("events.notifications.notify_alert.delay", notify)
    monkeypatch.setattr(
        "events.management.commands.seed_demo.secrets.token_urlsafe",
        lambda size: "DEMO_SECRET_TOKEN",
    )
    output = StringIO()
    seed_started_at = django_timezone.now()

    call_command("seed_demo", with_sensors=True, stdout=output)

    expected_rules = {"PHY-001", "PHY-002", "PHY-003", "PHY-005", "XDM-001"}
    expected_rules.add("XDM-002")
    assert expected_rules <= set(Alert.objects.values_list("rule_id", flat=True))
    devices = list(
        Device.objects.filter(device_id__startswith="demo-node-").order_by("device_id")
    )
    assert [device.device_id for device in devices] == [
        "demo-node-01",
        "demo-node-02",
        "demo-node-03",
    ]
    for device in devices:
        assert device.site == "Demo Site"
        assert device.location == "Demo Rack"
        assert device.device_type == Device.DeviceType.TILT_MOTION
        assert device.gateway_host == "NetworkSec-Lab"
        assert device.gateway_ip == (
            "198.51.100.10" if device.device_id == "demo-node-03" else None
        )
        assert device.heartbeat_interval_seconds == 60
        assert device.baseline == {"tilt_deg": {"min": -10, "max": 15}}
        assert device.source.source_type == SourceType.SENSOR

    sensor_events = list(
        Event.objects.filter(source__device__in=devices).order_by("event_time", "pk")
    )
    assert sensor_events
    assert all(event.extra.get("demo") is True for event in sensor_events)
    assert all(event.extra.get("synthetic") is True for event in sensor_events)
    assert all(
        seed_started_at - timedelta(hours=72, seconds=5)
        <= event.event_time
        <= django_timezone.now()
        and event.host_or_device.startswith("demo-node-")
        for event in sensor_events
    )
    assert min(event.event_time for event in sensor_events) <= (
        seed_started_at - timedelta(hours=60)
    )
    assert max(event.event_time for event in sensor_events) >= (
        seed_started_at - timedelta(hours=12)
    )
    node_two_events = [
        event for event in sensor_events if event.host_or_device == "demo-node-02"
    ]
    assert any(event.extra.get("seq_anomaly") == "replay" for event in node_two_events)
    assert any(event.extra.get("seq_anomaly") == "gap" for event in node_two_events)
    assert any(
        event.action == "heartbeat_missed"
        and event.host_or_device == "demo-node-03"
        for event in sensor_events
    )
    xdm_alert = Alert.objects.get(rule_id="XDM-002")
    xdm_events = list(xdm_alert.events.order_by("event_time"))
    assert len(xdm_events) == 16
    assert all(event.extra.get("synthetic") is True for event in xdm_events)
    firewall_events = [event for event in xdm_events if event.source_type == "firewall"]
    assert len(firewall_events) == 15
    assert all(
        event.action == "blocked" and event.dst_ip == "198.51.100.10"
        for event in firewall_events
    )
    silent_event = xdm_events[-1]
    assert silent_event.action == "heartbeat_missed"
    assert silent_event.host_or_device == "demo-node-03"
    assert silent_event.extra["gateway_ip"] == "198.51.100.10"
    assert silent_event.event_time - firewall_events[0].event_time < timedelta(
        minutes=10
    )
    node_one_tamper_times = sorted(
        event.event_time
        for event in sensor_events
        if event.host_or_device == "demo-node-01" and event.action == "tamper"
    )
    assert len(node_one_tamper_times) == 4
    assert node_one_tamper_times[2] - node_one_tamper_times[0] == timedelta(
        minutes=4
    )
    login_event = Event.objects.get(
        source__name="demo-linux",
        user="demouser",
        action="login_success",
    )
    assert login_event.event_time - node_one_tamper_times[-1] == timedelta(
        minutes=4
    )

    documentation_networks = (
        ipaddress.ip_network("203.0.113.0/24"),
        ipaddress.ip_network("198.51.100.0/24"),
    )
    demo_events = Event.objects.filter(
        source__name__in=[
            "demo-linux",
            "demo-web",
            "device:demo-node-01",
            "device:demo-node-02",
            "device:demo-node-03",
        ]
    )
    for address in demo_events.exclude(src_ip__isnull=True).values_list(
        "src_ip", flat=True
    ):
        assert any(
            ipaddress.ip_address(address) in network
            for network in documentation_networks
        )
    for address in demo_events.exclude(dst_ip__isnull=True).values_list(
        "dst_ip", flat=True
    ):
        assert any(
            ipaddress.ip_address(address) in network
            for network in documentation_networks
        )

    assert "DEMO_SECRET_TOKEN" not in output.getvalue()
    assert "token" not in output.getvalue().lower()
    assert not notify.called


@pytest.mark.django_db
def test_seed_demo_with_sensors_is_idempotent_and_does_not_print_tokens(
    sqlite_advisory_lock_stub,
):
    first_output = StringIO()
    call_command("seed_demo", with_sensors=True, stdout=first_output)
    source_ids = list(
        Source.objects.filter(name__startswith="device:demo-node-").values_list(
            "pk", flat=True
        )
    )
    first_event_count = Event.objects.filter(source_id__in=source_ids).count()
    total_event_count = Event.objects.count()
    total_alert_count = Alert.objects.count()
    first_alerts = list(
        Alert.objects.filter(events__source_id__in=source_ids)
        .distinct()
        .order_by("rule_id", "group_key")
        .values_list("rule_id", "group_key", "event_count")
    )
    second_output = StringIO()

    call_command("seed_demo", with_sensors=True, stdout=second_output)

    assert Device.objects.filter(device_id__startswith="demo-node-").count() == 3
    assert Event.objects.filter(source_id__in=source_ids).count() == first_event_count
    assert Event.objects.count() == total_event_count
    assert Alert.objects.count() == total_alert_count
    assert list(
        Alert.objects.filter(events__source_id__in=source_ids)
        .distinct()
        .order_by("rule_id", "group_key")
        .values_list("rule_id", "group_key", "event_count")
    ) == first_alerts
    assert "Token:" not in first_output.getvalue()
    assert "Token:" not in second_output.getvalue()


@pytest.mark.django_db
def test_seed_demo_reset_requires_confirmation(monkeypatch, sqlite_advisory_lock_stub):
    call_command("seed_demo", with_sensors=True, stdout=StringIO())
    event_count = Event.objects.count()
    monkeypatch.setattr("builtins.input", lambda prompt: "n")

    with pytest.raises(CommandError, match="cancelled"):
        call_command("seed_demo", reset=True, with_sensors=True, stdout=StringIO())

    assert Event.objects.count() == event_count
    assert Device.objects.filter(device_id__startswith="demo-node-").count() == 3
