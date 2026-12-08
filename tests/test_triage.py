from datetime import timedelta

import pytest
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from django.core.exceptions import ValidationError
from django.urls import reverse
from django.utils import timezone

from events.audit import ALERT_STATUS_CHANGED
from events.models import Alert, AuditLog, Event, Source, SourceType
from events.triage import assign_alert, change_alert_status


def test_alert_routes_are_at_site_root():
    assert reverse("alert-list") == "/alerts/"
    assert reverse("alert-detail", args=[1]) == "/alerts/1/"
    assert reverse("alert-status", args=[1]) == "/alerts/1/status/"
    assert reverse("alert-assign", args=[1]) == "/alerts/1/assign/"


def create_alert(**overrides):
    now = timezone.now()
    values = {
        "rule_id": "LNX-001",
        "rule_title": "SSH alert",
        "severity": Alert.Severity.HIGH,
        "attack_technique": "T1110.001",
        "group_key": "src_ip=192.0.2.1",
        "status": Alert.Status.NEW,
        "summary": "Repeated failed logins",
        "first_event_time": now - timedelta(minutes=3),
        "last_event_time": now,
        "event_count": 5,
    }
    values.update(overrides)
    return Alert.objects.create(**values)


@pytest.mark.django_db
@pytest.mark.parametrize(
    ("old_status", "new_status", "note", "closed"),
    [
        (Alert.Status.NEW, Alert.Status.INVESTIGATING, "", False),
        (Alert.Status.NEW, Alert.Status.FALSE_POSITIVE, "Reviewed", True),
        (Alert.Status.NEW, Alert.Status.TRUE_POSITIVE, "Confirmed", True),
        (
            Alert.Status.INVESTIGATING,
            Alert.Status.FALSE_POSITIVE,
            "Benign activity",
            True,
        ),
        (
            Alert.Status.INVESTIGATING,
            Alert.Status.TRUE_POSITIVE,
            "Confirmed activity",
            True,
        ),
        (
            Alert.Status.FALSE_POSITIVE,
            Alert.Status.INVESTIGATING,
            "Reopened for review",
            False,
        ),
        (
            Alert.Status.TRUE_POSITIVE,
            Alert.Status.INVESTIGATING,
            "Reopened for review",
            False,
        ),
    ],
)
def test_allowed_alert_status_transitions(old_status, new_status, note, closed):
    alert = create_alert(
        status=old_status,
        closed_at=timezone.now() if old_status in {
            Alert.Status.FALSE_POSITIVE,
            Alert.Status.TRUE_POSITIVE,
        } else None,
        resolution_note="Previous note" if old_status in {
            Alert.Status.FALSE_POSITIVE,
            Alert.Status.TRUE_POSITIVE,
        } else "",
    )
    user = get_user_model().objects.create_user(username="triage-actor")

    change_alert_status(alert, new_status, user, note)

    alert.refresh_from_db()
    assert alert.status == new_status
    assert (alert.closed_at is not None) is closed
    assert alert.resolution_note == (
        note.strip()
        if closed
        else (
            "Previous note"
            if old_status
            in {Alert.Status.FALSE_POSITIVE, Alert.Status.TRUE_POSITIVE}
            else ""
        )
    )


@pytest.mark.django_db
@pytest.mark.parametrize(
    ("old_status", "new_status"),
    [
        (Alert.Status.NEW, Alert.Status.NEW),
        (Alert.Status.INVESTIGATING, Alert.Status.NEW),
        (Alert.Status.FALSE_POSITIVE, Alert.Status.TRUE_POSITIVE),
        (Alert.Status.TRUE_POSITIVE, Alert.Status.FALSE_POSITIVE),
    ],
)
def test_illegal_alert_status_transitions_raise(old_status, new_status):
    alert = create_alert(status=old_status)

    with pytest.raises(ValidationError):
        change_alert_status(alert, new_status, None, "A note")


@pytest.mark.django_db
@pytest.mark.parametrize(
    ("old_status", "new_status"),
    [
        (Alert.Status.NEW, Alert.Status.FALSE_POSITIVE),
        (Alert.Status.INVESTIGATING, Alert.Status.TRUE_POSITIVE),
        (Alert.Status.FALSE_POSITIVE, Alert.Status.INVESTIGATING),
        (Alert.Status.TRUE_POSITIVE, Alert.Status.INVESTIGATING),
    ],
)
def test_closing_or_reopening_requires_a_non_empty_note(old_status, new_status):
    alert = create_alert(status=old_status)

    with pytest.raises(ValidationError, match="note is required"):
        change_alert_status(alert, new_status, None, "   ")

    alert.refresh_from_db()
    assert alert.status == old_status


@pytest.mark.django_db
def test_transition_note_cannot_exceed_2000_characters():
    alert = create_alert()

    with pytest.raises(ValidationError, match="2000 characters"):
        change_alert_status(
            alert,
            Alert.Status.TRUE_POSITIVE,
            None,
            "x" * 2001,
        )


@pytest.mark.django_db
def test_assign_alert_changes_assignee():
    alert = create_alert()
    user = get_user_model().objects.create_user(username="assignee-user")

    assign_alert(alert, user, user)

    alert.refresh_from_db()
    assert alert.assigned_to == user


@pytest.mark.django_db
def test_viewer_can_read_alerts_but_cannot_post_triage(client):
    viewer = get_user_model().objects.create_user(username="triage-viewer")
    viewer.groups.add(Group.objects.get(name="Viewer"))
    alert = create_alert()
    client.force_login(viewer)

    assert client.get(reverse("alert-list")).status_code == 200
    assert client.get(
        reverse("alert-detail", args=[alert.pk])
    ).status_code == 200
    status_response = client.post(
        reverse("alert-status", args=[alert.pk]),
        {"status": Alert.Status.INVESTIGATING},
    )
    assign_response = client.post(
        reverse("alert-assign", args=[alert.pk]),
        {"assignee": ""},
    )

    alert.refresh_from_db()
    assert status_response.status_code == 403
    assert assign_response.status_code == 403
    assert alert.status == Alert.Status.NEW
    assert alert.assigned_to is None


@pytest.mark.django_db
def test_analyst_can_change_status_and_audit_is_written(client):
    analyst = get_user_model().objects.create_user(username="triage-analyst")
    analyst.groups.add(Group.objects.get(name="Analyst"))
    alert = create_alert()
    client.force_login(analyst)

    response = client.post(
        reverse("alert-status", args=[alert.pk]),
        {"status": Alert.Status.INVESTIGATING, "note": ""},
    )

    alert.refresh_from_db()
    entry = AuditLog.objects.get(action=ALERT_STATUS_CHANGED)
    assert response.status_code == 302
    assert alert.status == Alert.Status.INVESTIGATING
    assert entry.actor == analyst
    assert entry.object_id == str(alert.pk)
    assert entry.detail == {
        "old_status": Alert.Status.NEW,
        "new_status": Alert.Status.INVESTIGATING,
        "note": "",
    }


@pytest.mark.django_db
def test_analyst_can_assign_alert_and_assignment_is_audited(client):
    analyst = get_user_model().objects.create_user(username="assign-analyst")
    analyst.groups.add(Group.objects.get(name="Analyst"))
    assignee = get_user_model().objects.create_user(username="new-assignee")
    alert = create_alert()
    client.force_login(analyst)

    response = client.post(
        reverse("alert-assign", args=[alert.pk]),
        {"assignee": str(assignee.pk)},
    )

    alert.refresh_from_db()
    entry = AuditLog.objects.get(action="ALERT_ASSIGNED")
    assert response.status_code == 302
    assert alert.assigned_to == assignee
    assert entry.actor == analyst
    assert entry.object_id == str(alert.pk)
    assert entry.detail == {"old_assignee_id": None, "assignee_id": assignee.pk}


@pytest.mark.django_db
def test_alert_list_filters_status_severity_rule_and_assignee(client):
    analyst = get_user_model().objects.create_user(username="filter-assignee")
    viewer = get_user_model().objects.create_user(username="filter-viewer")
    viewer.groups.add(Group.objects.get(name="Viewer"))
    client.force_login(viewer)
    matching = create_alert(
        rule_id="WEB-002",
        severity=Alert.Severity.CRITICAL,
        status=Alert.Status.INVESTIGATING,
        assigned_to=analyst,
    )
    create_alert(
        rule_id="LNX-004",
        severity=Alert.Severity.MEDIUM,
        status=Alert.Status.NEW,
    )
    create_alert(
        rule_id="WEB-002",
        severity=Alert.Severity.CRITICAL,
        status=Alert.Status.TRUE_POSITIVE,
        assigned_to=analyst,
    )

    response = client.get(
        reverse("alert-list"),
        {
            "status": Alert.Status.INVESTIGATING,
            "severity": str(Alert.Severity.CRITICAL),
            "rule_id": "WEB",
            "assignee": str(analyst.pk),
            "range": "all",
        },
    )

    assert response.status_code == 200
    assert list(response.context["alerts"]) == [matching]


@pytest.mark.django_db
@pytest.mark.parametrize(
    ("technique", "expected_url"),
    [
        ("T1110.001", "https://attack.mitre.org/techniques/T1110/001/"),
        ("T1190", "https://attack.mitre.org/techniques/T1190/"),
    ],
)
def test_alert_detail_builds_mitre_url(client, technique, expected_url):
    viewer = get_user_model().objects.create_user(username="mitre-viewer")
    viewer.groups.add(Group.objects.get(name="Viewer"))
    alert = create_alert(attack_technique=technique)
    client.force_login(viewer)

    response = client.get(reverse("alert-detail", args=[alert.pk]))

    assert response.status_code == 200
    assert expected_url.encode() in response.content


@pytest.mark.django_db
def test_alert_detail_escapes_event_log_and_resolution_note(client):
    viewer = get_user_model().objects.create_user(username="escape-viewer")
    viewer.groups.add(Group.objects.get(name="Viewer"))
    source = Source.objects.create(
        name="triage-source",
        source_type=SourceType.LINUX_AUTH,
        token_hash="a" * 64,
    )
    event = Event.objects.create(
        event_time=timezone.now(),
        domain=Event.Domain.IT,
        source=source,
        source_type=SourceType.LINUX_AUTH,
        host_or_device="lab",
        category="authentication",
        action="login_failed",
        raw="<script>alert(1)</script>",
    )
    alert = create_alert(
        resolution_note="<script>alert(2)</script>",
    )
    alert.events.add(event)
    client.force_login(viewer)

    response = client.get(reverse("alert-detail", args=[alert.pk]))

    assert response.status_code == 200
    assert b"&lt;script&gt;alert(1)&lt;/script&gt;" in response.content
    assert b"&lt;script&gt;alert(2)&lt;/script&gt;" in response.content
    assert b"<script>" not in response.content
