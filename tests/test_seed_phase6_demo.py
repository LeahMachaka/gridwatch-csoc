import ipaddress
from datetime import datetime, timezone

import pytest
from django.core.management import call_command

from events.management.commands.seed_phase6_demo import DEMO_SOURCE_NAMES
from events.models import Alert, Case, Event, Source, SourceType


@pytest.mark.django_db(transaction=True)
def test_phase6_demo_creates_expected_alerts_and_is_idempotent():
    call_command("seed_phase6_demo")

    actual = set(
        Alert.objects.values_list("rule_id", "group_key")
    )
    assert actual == {
        ("BASE-001", "user=alice"),
        ("BASE-002", "user=alice,src_ip=198.51.100.99"),
        ("BASE-003", "extra.source_type=web_access"),
        ("SYS-001", "host_or_device=demo-collector"),
    }

    event_count = Event.objects.count()
    alert_count = Alert.objects.count()
    call_command("seed_phase6_demo")

    assert Event.objects.count() == event_count
    assert Alert.objects.count() == alert_count


@pytest.mark.django_db(transaction=True)
def test_phase6_demo_reset_removes_only_demo_data():
    call_command("seed_phase6_demo")
    unrelated_source = Source.objects.create(
        name="unrelated-source",
        source_type=SourceType.LINUX_AUTH,
        token_hash="0" * 64,
    )
    unrelated_event = Event.objects.create(
        event_time=datetime(2026, 1, 15, 12, tzinfo=timezone.utc),
        domain=Event.Domain.IT,
        source=unrelated_source,
        source_type=SourceType.LINUX_AUTH,
        host_or_device="unrelated",
        category="system",
        action="test",
        outcome=Event.Outcome.UNKNOWN,
        severity=1,
        raw="unrelated",
        extra={},
    )
    unrelated_alert = Alert.objects.create(
        rule_id="UNRELATED",
        rule_title="Unrelated",
        severity=Alert.Severity.LOW,
        group_key="host_or_device=unrelated",
        summary="Unrelated",
        first_event_time=unrelated_event.event_time,
        last_event_time=unrelated_event.event_time,
        event_count=1,
    )
    unrelated_alert.events.add(unrelated_event)
    unrelated_case = Case.objects.create(
        title="Unrelated case",
        severity=Alert.Severity.LOW,
        status=Case.Status.OPEN,
        outcome="",
    )
    unrelated_case.alerts.add(unrelated_alert)

    call_command("seed_phase6_demo", reset=True)

    assert not Source.objects.filter(name__in=DEMO_SOURCE_NAMES).exists()
    assert not Event.objects.filter(source__name__in=DEMO_SOURCE_NAMES).exists()
    assert not Alert.objects.filter(
        rule_id__in=("BASE-001", "BASE-002", "BASE-003", "SYS-001")
    ).exists()
    assert Source.objects.filter(pk=unrelated_source.pk).exists()
    assert Event.objects.filter(pk=unrelated_event.pk).exists()
    assert Alert.objects.filter(pk=unrelated_alert.pk).exists()
    assert Case.objects.filter(pk=unrelated_case.pk).exists()


@pytest.mark.django_db(transaction=True)
def test_phase6_demo_uses_only_documentation_addresses():
    call_command("seed_phase6_demo")
    allowed = (
        ipaddress.ip_network("203.0.113.0/24"),
        ipaddress.ip_network("198.51.100.0/24"),
    )

    addresses = {
        str(value)
        for value in Event.objects.filter(
            source__name__in=DEMO_SOURCE_NAMES,
            src_ip__isnull=False,
        ).values_list("src_ip", flat=True)
    }
    assert addresses
    assert all(
        any(ipaddress.ip_address(address) in network for network in allowed)
        for address in addresses
    )
