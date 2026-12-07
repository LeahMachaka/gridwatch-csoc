from types import SimpleNamespace

from django.core.exceptions import ValidationError
from django.db import transaction
from django.utils import timezone

from events.audit import (
    CASE_ALERT_LINKED,
    CASE_ASSIGNED,
    CASE_CLOSED,
    CASE_CREATED,
    CASE_NOTE_ADDED,
    CASE_STATUS_CHANGED,
    audit_log,
)
from events.models import Alert, Case, CaseActivity, CaseNote
from events.triage import change_alert_status


def _record(case, user, kind, description, action, **detail):
    CaseActivity.objects.create(
        case=case,
        actor=user,
        kind=kind,
        detail=description,
    )
    request = SimpleNamespace(user=user, META={})
    audit_log(request, action, obj=case, **detail)


@transaction.atomic
def create_case_from_alert(alert, user):
    alert = Alert.objects.select_for_update().get(pk=alert.pk)
    case = Case.objects.create(
        title=f"{alert.rule_title}: {alert.group_key}"[:200],
        severity=alert.severity,
        owner=user,
        created_by=user,
    )
    case.alerts.add(alert)
    CaseActivity.objects.create(
        case=case,
        actor=user,
        kind=CaseActivity.Kind.CREATED,
        detail="Case created from alert.",
    )
    _record(
        case,
        user,
        CaseActivity.Kind.ALERT_LINKED,
        f"Linked alert {alert.pk}.",
        CASE_ALERT_LINKED,
        alert_id=alert.pk,
    )
    audit_log(
        SimpleNamespace(user=user, META={}),
        CASE_CREATED,
        obj=case,
        alert_id=alert.pk,
    )
    if alert.status == Alert.Status.NEW:
        change_alert_status(
            alert,
            Alert.Status.INVESTIGATING,
            user,
            "",
        )
    return case


@transaction.atomic
def link_alert(case, alert, user):
    case = Case.objects.select_for_update().get(pk=case.pk)
    alert = Alert.objects.select_for_update().get(pk=alert.pk)
    if case.status == Case.Status.CLOSED:
        raise ValidationError("Alerts cannot be linked to a closed case.")
    if case.alerts.filter(pk=alert.pk).exists():
        raise ValidationError("This alert is already linked to the case.")

    case.alerts.add(alert)
    _record(
        case,
        user,
        CaseActivity.Kind.ALERT_LINKED,
        f"Linked alert {alert.pk}.",
        CASE_ALERT_LINKED,
        alert_id=alert.pk,
    )
    return case


@transaction.atomic
def add_note(case, user, body):
    case = Case.objects.select_for_update().get(pk=case.pk)
    if case.status == Case.Status.CLOSED:
        raise ValidationError("Notes cannot be added to a closed case.")
    body = body.strip() if isinstance(body, str) else ""
    if not body:
        raise ValidationError("A note cannot be empty.")
    if len(body) > 5000:
        raise ValidationError("A note cannot exceed 5000 characters.")

    note = CaseNote.objects.create(case=case, author=user, body=body)
    _record(
        case,
        user,
        CaseActivity.Kind.NOTE,
        "Investigation note added.",
        CASE_NOTE_ADDED,
        note_id=note.pk,
    )
    return note


@transaction.atomic
def change_case_status(case, new_status, user):
    case = Case.objects.select_for_update().get(pk=case.pk)
    if new_status not in {Case.Status.OPEN, Case.Status.IN_PROGRESS}:
        raise ValidationError("Use the close action to close a case.")
    if case.status == Case.Status.CLOSED:
        raise ValidationError("A closed case cannot change status.")
    if case.status == new_status:
        raise ValidationError("The case already has that status.")

    old_status = case.status
    case.status = new_status
    case.save(update_fields=["status", "updated_at"])
    _record(
        case,
        user,
        CaseActivity.Kind.STATUS_CHANGE,
        f"Status changed from {old_status} to {new_status}.",
        CASE_STATUS_CHANGED,
        old_status=old_status,
        new_status=new_status,
    )
    return case


@transaction.atomic
def assign_case(case, assignee, user):
    case = Case.objects.select_for_update().get(pk=case.pk)
    old_owner_id = case.owner_id
    case.owner = assignee
    case.save(update_fields=["owner", "updated_at"])
    _record(
        case,
        user,
        CaseActivity.Kind.ASSIGNED,
        "Case owner changed.",
        CASE_ASSIGNED,
        old_owner_id=old_owner_id,
        owner_id=assignee.pk if assignee else None,
    )
    return case


@transaction.atomic
def close_case(case, user, outcome, summary):
    case = Case.objects.select_for_update().get(pk=case.pk)
    if case.status == Case.Status.CLOSED:
        raise ValidationError("This case is already closed.")
    if outcome not in Case.Outcome.values:
        raise ValidationError("Select a valid case outcome.")
    summary = summary.strip() if isinstance(summary, str) else ""
    if not summary:
        raise ValidationError("A closing summary is required.")
    if len(summary) > 3000:
        raise ValidationError("A closing summary cannot exceed 3000 characters.")

    old_status = case.status
    case.status = Case.Status.CLOSED
    case.outcome = outcome
    case.closing_summary = summary
    case.closed_at = timezone.now()
    case.save(
        update_fields=[
            "status",
            "outcome",
            "closing_summary",
            "closed_at",
            "updated_at",
        ]
    )
    _record(
        case,
        user,
        CaseActivity.Kind.CLOSED,
        f"Case closed with outcome {outcome}.",
        CASE_CLOSED,
        old_status=old_status,
        new_status=Case.Status.CLOSED,
        outcome=outcome,
        summary=summary,
    )
    return case
