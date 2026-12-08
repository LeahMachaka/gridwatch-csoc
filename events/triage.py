from django.core.exceptions import ValidationError
from django.db import transaction
from django.utils import timezone

from events.models import Alert

_ALLOWED_TRANSITIONS = {
    Alert.Status.NEW: {
        Alert.Status.INVESTIGATING,
        Alert.Status.FALSE_POSITIVE,
        Alert.Status.TRUE_POSITIVE,
    },
    Alert.Status.INVESTIGATING: {
        Alert.Status.FALSE_POSITIVE,
        Alert.Status.TRUE_POSITIVE,
    },
    Alert.Status.FALSE_POSITIVE: {Alert.Status.INVESTIGATING},
    Alert.Status.TRUE_POSITIVE: {Alert.Status.INVESTIGATING},
}
_CLOSED_STATUSES = {
    Alert.Status.FALSE_POSITIVE,
    Alert.Status.TRUE_POSITIVE,
}


@transaction.atomic
def change_alert_status(alert, new_status, user, note):
    Alert.objects.select_for_update().get(pk=alert.pk)
    alert.refresh_from_db()
    if new_status not in Alert.Status.values:
        raise ValidationError("Select a valid alert status.")
    if new_status not in _ALLOWED_TRANSITIONS.get(alert.status, set()):
        raise ValidationError(
            f"Cannot change alert status from {alert.status} to {new_status}."
        )

    note = note.strip() if isinstance(note, str) else ""
    requires_note = new_status in _CLOSED_STATUSES or (
        alert.status in _CLOSED_STATUSES
        and new_status == Alert.Status.INVESTIGATING
    )
    if requires_note and not note:
        raise ValidationError("A note is required to close or reopen an alert.")
    if len(note) > 2000:
        raise ValidationError("The note cannot exceed 2000 characters.")

    old_status = alert.status
    alert.status = new_status
    if new_status in _CLOSED_STATUSES:
        alert.closed_at = timezone.now()
        alert.resolution_note = note
    elif old_status in _CLOSED_STATUSES:
        alert.closed_at = None
    alert.save(update_fields=["status", "closed_at", "resolution_note", "updated_at"])
    return alert


@transaction.atomic
def assign_alert(alert, assignee, user):
    Alert.objects.select_for_update().get(pk=alert.pk)
    alert.refresh_from_db()
    alert.assigned_to = assignee
    alert.save(update_fields=["assigned_to", "updated_at"])
    return alert
