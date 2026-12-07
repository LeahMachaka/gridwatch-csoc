import ipaddress
from datetime import datetime, timezone
from io import StringIO
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from django.core.management import call_command

from events.models import Alert, Case, Event, Source, SourceType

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
    call_command("seed_demo", days=1, stdout=StringIO())
    old_demo_event_ids = set(
        Event.objects.filter(source__name__in=["demo-linux", "demo-web"]).values_list(
            "pk",
            flat=True,
        )
    )
    old_demo_alert_ids = set(
        Alert.objects.filter(
            events__source__name__in=["demo-linux", "demo-web"]
        ).values_list("pk", flat=True)
    )
    demo_source = Source.objects.get(name="demo-linux")
    demo_alert = Alert.objects.filter(events__source=demo_source).first()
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

    call_command("seed_demo", reset=True, yes=True, days=1, stdout=StringIO())

    new_demo_event_ids = set(
        Event.objects.filter(source__name__in=["demo-linux", "demo-web"]).values_list(
            "pk",
            flat=True,
        )
    )
    new_demo_alert_ids = set(
        Alert.objects.filter(
            events__source__name__in=["demo-linux", "demo-web"]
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
