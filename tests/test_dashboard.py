from datetime import timedelta

import pytest
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from django.urls import reverse
from django.utils import timezone

from events.dashboard_charts import render_bar_chart
from events.models import Alert, Case, Event, Source, SourceType


def make_alert(**overrides):
    now = timezone.now()
    values = {
        "rule_id": "LNX-001",
        "rule_title": "SSH brute force",
        "severity": Alert.Severity.HIGH,
        "group_key": "src_ip=192.0.2.10",
        "summary": "Repeated failures",
        "first_event_time": now - timedelta(minutes=3),
        "last_event_time": now,
        "event_count": 5,
    }
    values.update(overrides)
    return Alert.objects.create(**values)


@pytest.mark.django_db
@pytest.mark.parametrize("role", ["Viewer", "Analyst", "Admin"])
def test_dashboard_loads_for_each_role(client, role):
    user = get_user_model().objects.create_user(username=f"{role.lower()}-dashboard")
    user.groups.add(Group.objects.get(name=role))
    client.force_login(user)

    response = client.get(reverse("dashboard"))

    assert response.status_code == 200
    assert b"Dashboard" in response.content


@pytest.mark.django_db
def test_anonymous_dashboard_redirects_to_login(client):
    response = client.get(reverse("dashboard"))

    assert response.status_code == 302
    assert response.url.startswith(reverse("login"))


@pytest.mark.django_db
def test_root_redirects_to_dashboard(client):
    response = client.get("/")

    assert response.status_code == 302
    assert response.url == reverse("dashboard")


@pytest.mark.django_db
def test_dashboard_counts_and_breakdowns_match_records(client):
    viewer = get_user_model().objects.create_user(username="dashboard-viewer")
    viewer.groups.add(Group.objects.get(name="Viewer"))
    client.force_login(viewer)

    now = timezone.now().replace(microsecond=0)
    make_alert(
        rule_id="LNX-001",
        status=Alert.Status.NEW,
        severity=Alert.Severity.CRITICAL,
        created_at=now - timedelta(hours=1),
    )
    make_alert(
        rule_id="LNX-001",
        status=Alert.Status.INVESTIGATING,
        severity=Alert.Severity.HIGH,
        created_at=now - timedelta(days=2),
    )
    make_alert(
        rule_id="WEB-002",
        status=Alert.Status.FALSE_POSITIVE,
        severity=Alert.Severity.LOW,
        created_at=now - timedelta(hours=3),
    )
    Case.objects.create(title="Open", severity=Alert.Severity.HIGH)
    Case.objects.create(
        title="Closed",
        severity=Alert.Severity.MEDIUM,
        status=Case.Status.CLOSED,
    )
    source = Source.objects.create(
        name="dashboard-events",
        source_type=SourceType.LINUX_AUTH,
        token_hash="dashboard-token-hash-must-not-leak",
    )
    recent_failed = Event.objects.create(
        event_time=now,
        domain=Event.Domain.IT,
        source=source,
        source_type=source.source_type,
        host_or_device="host-one",
        category="authentication",
        action="login_failed",
        outcome=Event.Outcome.FAILURE,
        src_ip="192.0.2.20",
        raw="failure",
    )
    other_failed = Event.objects.create(
        event_time=now - timedelta(minutes=4),
        domain=Event.Domain.IT,
        source=source,
        source_type=source.source_type,
        host_or_device="host-one",
        category="authentication",
        action="login_failed",
        outcome=Event.Outcome.FAILURE,
        src_ip="192.0.2.20",
        raw="failure",
    )
    old_event = Event.objects.create(
        event_time=now - timedelta(days=1),
        domain=Event.Domain.IT,
        source=source,
        source_type=source.source_type,
        host_or_device="host-two",
        category="authentication",
        action="login_failed",
        outcome=Event.Outcome.FAILURE,
        src_ip="192.0.2.21",
        raw="failure",
    )
    Event.objects.filter(pk=old_event.pk).update(ingest_time=now - timedelta(hours=25))

    response = client.get(reverse("dashboard"))
    summary = response.context["summary"]

    assert summary == {
        "open_alerts": 2,
        "critical_high_open": 2,
        "created_last_24_hours": 3,
        "silent_devices": 0,
        "open_cases": 1,
        "events_last_24_hours": 2,
    }
    assert response.context["top_rules"] == [
        {"rule_id": "LNX-001", "alert_count": 2},
        {"rule_id": "WEB-002", "alert_count": 1},
    ]
    assert response.context["top_failed_sources"] == [
        {"src_ip": "192.0.2.20", "event_count": 2}
    ]
    assert len(response.context["recent_alerts"]) == 3
    assert len(response.context["daily_alerts"]) == 7
    assert recent_failed.pk and other_failed.pk
    assert b"dashboard-token-hash-must-not-leak" not in response.content


@pytest.mark.django_db
def test_dashboard_chart_has_seven_bars_including_empty_days(client):
    user = get_user_model().objects.create_user(username="chart-viewer")
    user.groups.add(Group.objects.get(name="Viewer"))
    client.force_login(user)
    make_alert(created_at=timezone.now())

    response = client.get(reverse("dashboard"))
    chart = response.context["daily_chart_svg"]

    assert len(response.context["daily_alerts"]) == 7
    assert sum(item["count"] == 0 for item in response.context["daily_alerts"]) == 6
    assert chart.count('class="chart-bar"') == 7
    assert chart.count(">0</text>") >= 1


def test_chart_helper_escapes_dynamic_labels():
    chart = render_bar_chart(
        [{"label": '<script>alert("x")</script> & "test"', "value": 2}],
        horizontal=True,
    )

    assert "<script>" not in chart
    assert "&lt;script&gt;" in chart
    assert "&amp;" in chart
    assert 'fill="var(--chart-primary)"' in chart


@pytest.mark.django_db
def test_empty_dashboard_renders_zero_counts_and_charts(client):
    user = get_user_model().objects.create_user(username="empty-dashboard-viewer")
    user.groups.add(Group.objects.get(name="Viewer"))
    client.force_login(user)

    response = client.get(reverse("dashboard"))

    assert response.status_code == 200
    assert all(value == 0 for value in response.context["summary"].values())
    assert len(response.context["daily_alerts"]) == 7
    assert response.context["daily_chart_svg"].count('class="chart-bar"') == 7
    assert b"No alerts recorded." in response.content
    assert b"No sources configured." in response.content


@pytest.mark.django_db
def test_dashboard_labels_stale_sources_and_never_renders_token_hash(client):
    user = get_user_model().objects.create_user(username="source-dashboard-viewer")
    user.groups.add(Group.objects.get(name="Viewer"))
    client.force_login(user)
    now = timezone.now()
    Source.objects.create(
        name="stale-source",
        source_type=SourceType.LINUX_AUTH,
        token_hash="stale-secret-token-hash",
        last_seen=now - timedelta(minutes=20),
    )
    Source.objects.create(
        name="fresh-source",
        source_type=SourceType.WEB_ACCESS,
        token_hash="fresh-secret-token-hash",
        last_seen=now - timedelta(minutes=5),
    )
    Source.objects.create(
        name="never-seen-source",
        source_type=SourceType.SENSOR,
        token_hash="never-secret-token-hash",
    )

    response = client.get(reverse("dashboard"))

    sources = {source.name: source for source in response.context["sources"]}
    assert sources["stale-source"].is_stale
    assert not sources["fresh-source"].is_stale
    assert sources["never-seen-source"].is_stale
    assert response.content.count(b"Stale") == 2
    assert b"Fresh" in response.content
    assert b"stale-secret-token-hash" not in response.content
    assert b"fresh-secret-token-hash" not in response.content
    assert b"never-secret-token-hash" not in response.content
