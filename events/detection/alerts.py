import hashlib
from datetime import timedelta

from django.db import connection, transaction
from django.db.models import F

from events.detection.engine import Detection
from events.models import Alert, Event

_SEVERITY_VALUES = {
    "low": Alert.Severity.LOW,
    "medium": Alert.Severity.MEDIUM,
    "high": Alert.Severity.HIGH,
    "critical": Alert.Severity.CRITICAL,
}


def _lock_id(rule_id: str, group_key: str) -> int:
    digest = hashlib.blake2b(
        f"{rule_id}\0{group_key}".encode("utf-8"),
        digest_size=8,
    ).digest()
    return int.from_bytes(digest, byteorder="big", signed=True)


def _link_evidence(alert: Alert, detection: Detection, *, limit: int) -> None:
    event_ids = list(detection.evidence_event_ids)
    triggering_id = detection.triggering_event.pk
    if triggering_id not in event_ids:
        event_ids.append(triggering_id)
    related_id = detection.triggering_event.extra.get("related_event_id")
    if related_id is not None and related_id not in event_ids:
        event_ids.append(related_id)

    evidence = list(
        Event.objects.filter(pk__in=event_ids)
        .order_by("event_time", "pk")
        .values_list("pk", flat=True)[:limit]
    )
    if triggering_id not in evidence:
        evidence = [*evidence[: limit - 1], triggering_id]
    alert.events.add(*evidence[:limit])


def _summary(detection: Detection) -> str:
    return detection.summary.strip()


def persist_detection(detection: Detection) -> Alert:
    rule = detection.rule
    event = detection.triggering_event
    severity = _SEVERITY_VALUES[rule.severity]
    technique = rule.attack.technique_id if rule.attack else ""
    lock_id = _lock_id(rule.id, detection.group_key)
    suppression_start = event.event_time - timedelta(seconds=rule.suppress_seconds)
    suppression_end = event.event_time + timedelta(seconds=rule.suppress_seconds)

    with transaction.atomic():
        with connection.cursor() as cursor:
            cursor.execute("SELECT pg_advisory_xact_lock(%s)", [lock_id])

        alert = (
            Alert.objects.filter(
                rule_id=rule.id,
                group_key=detection.group_key,
                last_event_time__gte=suppression_start,
                last_event_time__lte=suppression_end,
            )
            .order_by("-last_event_time", "-pk")
            .first()
        )
        if alert is not None:
            alert.last_event_time = max(alert.last_event_time, event.event_time)
            alert.event_count = F("event_count") + 1
            alert.rule_title = rule.title
            alert.severity = severity
            alert.attack_technique = technique
            alert.summary = _summary(detection)
            alert.save(
                update_fields=[
                    "last_event_time",
                    "event_count",
                    "rule_title",
                    "severity",
                    "attack_technique",
                    "summary",
                    "updated_at",
                ]
            )
            alert.refresh_from_db(fields=["event_count"])
            _link_evidence(alert, detection, limit=200)
            if alert.events.count() > 200:
                keep_ids = list(
                    alert.events.order_by("-event_time", "-pk").values_list(
                        "pk", flat=True
                    )[:200]
                )
                alert.events.remove(
                    *alert.events.exclude(pk__in=keep_ids).values_list("pk", flat=True)
                )
            return alert

        alert = Alert.objects.create(
            rule_id=rule.id,
            rule_title=rule.title,
            severity=severity,
            attack_technique=technique,
            group_key=detection.group_key,
            summary=_summary(detection),
            first_event_time=event.event_time,
            last_event_time=event.event_time,
            event_count=detection.event_count,
        )
        _link_evidence(alert, detection, limit=100)
        if not event.extra.get("demo"):
            alert_id = alert.pk
            from events.notifications import notify_alert

            transaction.on_commit(lambda: notify_alert.delay(alert_id))
        return alert
