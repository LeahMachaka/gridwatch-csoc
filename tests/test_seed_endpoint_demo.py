import hashlib
import ipaddress
import re
from io import StringIO

import pytest
from django.core.management import call_command
from django.utils import timezone

from events.management.commands import seed_endpoint_demo
from events.models import Alert, Case, Event, Source, SourceType

DOCUMENTATION_NETWORKS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)
IP_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def _create_alert(source, rule_id, group_key):
    event = Event.objects.create(
        event_time=timezone.now(),
        domain=Event.Domain.IT,
        source=source,
        source_type=source.source_type,
        host_or_device="unrelated-host",
        category="test",
        action="test",
        outcome=Event.Outcome.UNKNOWN,
        raw="test",
        extra={},
    )
    alert = Alert.objects.create(
        rule_id=rule_id,
        rule_title="Test",
        severity=Alert.Severity.LOW,
        attack_technique="",
        group_key=group_key,
        summary="Test",
        first_event_time=event.event_time,
        last_event_time=event.event_time,
        event_count=1,
    )
    alert.events.add(event)
    return alert


@pytest.mark.django_db(transaction=True)
def test_expected_alerts_are_created_and_run_is_idempotent(monkeypatch):
    monkeypatch.setattr(
        seed_endpoint_demo.secrets,
        "token_urlsafe",
        lambda size: "known-token",
    )

    call_command("seed_endpoint_demo")
    first_alerts = set(
        Alert.objects.values_list("rule_id", "group_key")
    )
    first_event_count = Event.objects.filter(
        source__name__in=seed_endpoint_demo.DEMO_SOURCES
    ).count()

    call_command("seed_endpoint_demo")

    expected_rule_ids = {
        "WIN-001",
        "WIN-002",
        "WIN-003",
        "WIN-005",
        "WIN-007",
        "WIN-008",
        "FW-001",
    }
    assert expected_rule_ids <= {rule_id for rule_id, _ in first_alerts}
    assert Event.objects.filter(
        source__name__in=seed_endpoint_demo.DEMO_SOURCES
    ).count() == first_event_count
    assert set(
        Alert.objects.values_list("rule_id", "group_key")
    ) == first_alerts


@pytest.mark.django_db(transaction=True)
def test_reset_removes_only_demo_data():
    call_command("seed_endpoint_demo")
    demo_alert = Alert.objects.filter(rule_id="FW-001").first()
    demo_case = Case.objects.create(
        title="Demo case",
        severity=Alert.Severity.LOW,
    )
    demo_case.alerts.add(demo_alert)

    unrelated_source = Source.objects.create(
        name="unrelated-source",
        source_type=SourceType.LINUX_AUTH,
        token_hash="1" * 64,
    )
    unrelated_alert = _create_alert(
        unrelated_source,
        "LNX-001",
        "unrelated",
    )
    unrelated_case = Case.objects.create(
        title="Unrelated case",
        severity=Alert.Severity.LOW,
    )
    unrelated_case.alerts.add(unrelated_alert)

    call_command("seed_endpoint_demo", reset=True)

    assert not Source.objects.filter(
        name__in=seed_endpoint_demo.DEMO_SOURCES
    ).exists()
    assert not Event.objects.filter(
        source__name__in=seed_endpoint_demo.DEMO_SOURCES
    ).exists()
    assert not Alert.objects.filter(
        events__source__name__in=seed_endpoint_demo.DEMO_SOURCES
    ).exists()
    assert not Case.objects.filter(pk=demo_case.pk).exists()
    assert Source.objects.filter(pk=unrelated_source.pk).exists()
    assert Alert.objects.filter(pk=unrelated_alert.pk).exists()
    assert Case.objects.filter(pk=unrelated_case.pk).exists()


@pytest.mark.django_db(transaction=True)
def test_only_documentation_addresses_and_no_tokens_are_printed(monkeypatch):
    token = "never-print-this-token"
    monkeypatch.setattr(
        seed_endpoint_demo.secrets,
        "token_urlsafe",
        lambda size: token,
    )
    output = StringIO()

    call_command("seed_endpoint_demo", stdout=output)

    assert token not in output.getvalue()
    for source in Source.objects.filter(
        name__in=seed_endpoint_demo.DEMO_SOURCES
    ):
        assert source.token_hash == hashlib.sha256(
            token.encode("utf-8")
        ).hexdigest()

    for event in Event.objects.filter(
        source__name__in=seed_endpoint_demo.DEMO_SOURCES
    ):
        for address in (event.src_ip, event.dst_ip):
            if address:
                assert any(
                    ipaddress.ip_address(address) in network
                    for network in DOCUMENTATION_NETWORKS
                )
        for address in IP_PATTERN.findall(event.raw):
            assert any(
                ipaddress.ip_address(address) in network
                for network in DOCUMENTATION_NETWORKS
            )
