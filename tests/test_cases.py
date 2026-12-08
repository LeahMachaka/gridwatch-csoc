from datetime import timedelta

import pytest
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from django.core.exceptions import ValidationError
from django.urls import reverse
from django.utils import timezone

from events.audit import (
    CASE_ALERT_LINKED,
    CASE_ASSIGNED,
    CASE_CLOSED,
    CASE_CREATED,
    CASE_NOTE_ADDED,
    CASE_STATUS_CHANGED,
)
from events.cases import (
    add_note,
    assign_case,
    change_case_status,
    close_case,
    create_case_from_alert,
    link_alert,
)
from events.models import (
    Alert,
    AuditLog,
    Case,
    CaseActivity,
    CaseNote,
    Event,
    Source,
    SourceType,
)


def create_alert(**overrides):
    now = timezone.now()
    values = {
        "rule_id": "LNX-001",
        "rule_title": "SSH alert",
        "severity": Alert.Severity.HIGH,
        "group_key": "source=192.0.2.1",
        "status": Alert.Status.NEW,
        "summary": "Repeated failed logins",
        "first_event_time": now - timedelta(minutes=3),
        "last_event_time": now,
        "event_count": 5,
    }
    values.update(overrides)
    return Alert.objects.create(**values)


def create_case(**overrides):
    values = {
        "title": "Investigation",
        "severity": Alert.Severity.HIGH,
    }
    values.update(overrides)
    return Case.objects.create(**values)


def create_event(source, event_time, raw):
    return Event.objects.create(
        event_time=event_time,
        domain=Event.Domain.IT,
        source=source,
        source_type=SourceType.LINUX_AUTH,
        host_or_device="lab-host",
        category="authentication",
        action="login_failed",
        raw=raw,
    )


@pytest.mark.django_db
def test_create_case_from_alert_links_alert_and_starts_investigation():
    user = get_user_model().objects.create_user(username="case-creator")
    alert = create_alert()

    case = create_case_from_alert(alert, user)

    alert.refresh_from_db()
    assert case.title == "SSH alert: source=192.0.2.1"
    assert case.severity == alert.severity
    assert case.owner == user
    assert case.created_by == user
    assert list(case.alerts.all()) == [alert]
    assert alert.status == Alert.Status.INVESTIGATING
    assert case.activities.count() == 2
    assert set(
        AuditLog.objects.filter(object_id=str(case.pk)).values_list(
            "action",
            flat=True,
        )
    ) == {CASE_CREATED, CASE_ALERT_LINKED}


@pytest.mark.django_db
def test_link_alert_refuses_duplicates_and_closed_cases():
    user = get_user_model().objects.create_user(username="case-linker")
    case = create_case()
    alert = create_alert()
    link_alert(case, alert, user)

    with pytest.raises(ValidationError, match="already linked"):
        link_alert(case, alert, user)

    closed_case = create_case(status=Case.Status.CLOSED)
    with pytest.raises(ValidationError, match="closed case"):
        link_alert(closed_case, create_alert(), user)


@pytest.mark.django_db
def test_case_notes_append_and_cannot_be_edited_or_deleted():
    user = get_user_model().objects.create_user(username="case-note-author")
    case = create_case()

    note = add_note(case, user, "First update")

    assert note.body == "First update"
    assert note.author == user
    with pytest.raises(RuntimeError, match="cannot be updated"):
        note.save()
    with pytest.raises(RuntimeError, match="cannot be deleted"):
        note.delete()
    with pytest.raises(RuntimeError, match="cannot be updated"):
        CaseNote.objects.filter(pk=note.pk).update(body="Changed")
    with pytest.raises(RuntimeError, match="cannot be deleted"):
        CaseNote.objects.filter(pk=note.pk).delete()
    assert CaseNote.objects.filter(pk=note.pk).exists()
    assert case.activities.get().kind == CaseActivity.Kind.NOTE
    assert AuditLog.objects.filter(
        action=CASE_NOTE_ADDED,
        object_id=str(case.pk),
    ).exists()


@pytest.mark.django_db
def test_case_closing_requires_outcome_and_summary_and_cannot_repeat():
    user = get_user_model().objects.create_user(username="case-closer")
    case = create_case()

    for outcome, summary in (
        ("", "Summary"),
        (Case.Outcome.TRUE_POSITIVE, "   "),
        ("invalid", "Summary"),
        (Case.Outcome.TRUE_POSITIVE, "x" * 3001),
    ):
        with pytest.raises(ValidationError):
            close_case(case, user, outcome, summary)

    close_case(case, user, Case.Outcome.TRUE_POSITIVE, "Confirmed")
    case.refresh_from_db()
    assert case.status == Case.Status.CLOSED
    assert case.outcome == Case.Outcome.TRUE_POSITIVE
    assert case.closing_summary == "Confirmed"
    assert case.closed_at is not None
    with pytest.raises(ValidationError, match="already closed"):
        close_case(case, user, Case.Outcome.TRUE_POSITIVE, "Again")
    assert case.activities.get().kind == CaseActivity.Kind.CLOSED
    assert AuditLog.objects.filter(
        action=CASE_CLOSED,
        object_id=str(case.pk),
    ).exists()


@pytest.mark.django_db
def test_case_activity_and_audit_are_created_for_each_service_action():
    user = get_user_model().objects.create_user(username="case-service-user")
    alert = create_alert()
    case = create_case_from_alert(alert, user)
    other_alert = create_alert(rule_id="WEB-002")
    link_alert(case, other_alert, user)
    add_note(case, user, "Investigated")
    change_case_status(case, Case.Status.IN_PROGRESS, user)
    assign_case(case, user, user)
    close_case(case, user, Case.Outcome.BENIGN, "Resolved")

    assert {
        activity.kind
        for activity in case.activities.all()
    } == {
        CaseActivity.Kind.CREATED,
        CaseActivity.Kind.ALERT_LINKED,
        CaseActivity.Kind.NOTE,
        CaseActivity.Kind.STATUS_CHANGE,
        CaseActivity.Kind.ASSIGNED,
        CaseActivity.Kind.CLOSED,
    }
    assert {
        entry.action
        for entry in AuditLog.objects.filter(object_id=str(case.pk))
    } >= {
        CASE_CREATED,
        CASE_ALERT_LINKED,
        CASE_NOTE_ADDED,
        CASE_STATUS_CHANGED,
        CASE_ASSIGNED,
        CASE_CLOSED,
    }


@pytest.mark.django_db
def test_case_activity_is_append_only():
    case = create_case()
    activity = CaseActivity.objects.create(
        case=case,
        kind=CaseActivity.Kind.CREATED,
        detail="Created",
    )

    with pytest.raises(RuntimeError, match="cannot be updated"):
        activity.save()
    with pytest.raises(RuntimeError, match="cannot be deleted"):
        activity.delete()
    with pytest.raises(RuntimeError, match="cannot be updated"):
        CaseActivity.objects.filter(pk=activity.pk).update(detail="Changed")
    with pytest.raises(RuntimeError, match="cannot be deleted"):
        CaseActivity.objects.filter(pk=activity.pk).delete()


@pytest.mark.django_db
def test_case_evidence_timeline_is_sorted_and_deduplicated(client):
    viewer = get_user_model().objects.create_user(username="timeline-viewer")
    viewer.groups.add(Group.objects.get(name="Viewer"))
    source = Source.objects.create(
        name="case-timeline-source",
        source_type=SourceType.LINUX_AUTH,
        token_hash="a" * 64,
    )
    current_time = timezone.now()
    earlier = create_event(source, current_time - timedelta(minutes=2), "earlier")
    later = create_event(source, current_time, "later")
    first_alert = create_alert()
    first_alert.events.add(later, earlier)
    second_alert = create_alert(rule_id="WEB-002")
    second_alert.events.add(earlier)
    case = create_case()
    case.alerts.add(first_alert, second_alert)
    client.force_login(viewer)

    response = client.get(reverse("case-detail", args=[case.pk]))

    assert response.status_code == 200
    assert list(response.context["evidence_timeline"]) == [earlier, later]


@pytest.mark.django_db
def test_viewer_can_read_case_but_all_case_posts_are_forbidden(client):
    viewer = get_user_model().objects.create_user(username="case-viewer")
    viewer.groups.add(Group.objects.get(name="Viewer"))
    case = create_case()
    alert = create_alert()
    client.force_login(viewer)
    assert client.get(reverse("case-list")).status_code == 200
    assert client.get(reverse("case-detail", args=[case.pk])).status_code == 200

    post_urls = [
        reverse("case-note", args=[case.pk]),
        reverse("case-status", args=[case.pk]),
        reverse("case-assign", args=[case.pk]),
        reverse("case-close", args=[case.pk]),
        reverse("alert-promote", args=[alert.pk]),
    ]
    for url in post_urls:
        assert client.post(url, {"action": "create"}).status_code == 403

    case.refresh_from_db()
    alert.refresh_from_db()
    assert case.status == Case.Status.OPEN
    assert case.notes.count() == 0
    assert case.owner is None
    assert alert.status == Alert.Status.NEW


@pytest.mark.django_db
def test_case_note_html_is_escaped(client):
    analyst = get_user_model().objects.create_user(username="html-note-analyst")
    analyst.groups.add(Group.objects.get(name="Analyst"))
    case = create_case()
    client.force_login(analyst)

    response = client.post(
        reverse("case-note", args=[case.pk]),
        {"body": "<b>html</b> <script>alert(1)</script>"},
    )

    assert response.status_code == 302
    detail = client.get(reverse("case-detail", args=[case.pk]))
    assert b"&lt;b&gt;html&lt;/b&gt;" in detail.content
    assert b"&lt;script&gt;alert(1)&lt;/script&gt;" in detail.content
    assert b"<script>" not in detail.content
