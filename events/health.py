from datetime import datetime, timedelta
from datetime import timezone as datetime_timezone

import redis
from django.conf import settings
from django.db import connection, transaction
from django.db.models import Count, Max
from django.db.models.functions import TruncHour

from events.baselines import get_internal_source
from events.detection.rules import load_rules
from events.models import BaselineProfile, Event, Source, SourceType

UTC = datetime_timezone.utc
HEALTH_PREFIX = "gw:health:"
LAST_PING_KEY = f"{HEALTH_PREFIX}last_ping"
LAST_LAG_KEY = f"{HEALTH_PREFIX}last_lag"
LAGS_KEY = f"{HEALTH_PREFIX}lags"
RETENTION_PURGE_KEY = f"{HEALTH_PREFIX}retention_purge"


def _iso(value):
    return value.astimezone(UTC).isoformat()


def _parse_datetime(value):
    if isinstance(value, datetime):
        parsed = value
    else:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _queue_evaluation(event):
    event_id = event.pk

    def queue():
        from events.tasks import evaluate_events

        evaluate_events.delay([event_id])

    transaction.on_commit(queue)


def _create_internal_event(*, now, action, host_or_device, extra, raw):
    event = Event.objects.create(
        event_time=now,
        domain=Event.Domain.IT,
        source=get_internal_source(),
        source_type=SourceType.INTERNAL,
        host_or_device=host_or_device,
        category="system",
        action=action,
        outcome=Event.Outcome.FAILURE,
        severity=4,
        raw=raw,
        extra=extra,
    )
    _queue_evaluation(event)
    return event


def check_sources(now):
    created = []
    sources = Source.objects.filter(
        is_active=True,
        silent_after_seconds__isnull=False,
        last_seen__isnull=False,
    ).exclude(source_type__in=(SourceType.INTERNAL, SourceType.SENSOR))

    for source in sources.order_by("pk"):
        if source.health_status == "silent":
            if (
                source.silent_since is not None
                and source.last_seen > source.silent_since
            ):
                source.health_status = "healthy"
                source.silent_since = None
                source.save(update_fields=["health_status", "silent_since"])
            continue

        silent_after = timedelta(seconds=source.silent_after_seconds)
        if now - source.last_seen <= silent_after:
            continue

        source.health_status = "silent"
        source.silent_since = now
        source.save(update_fields=["health_status", "silent_since"])
        silent_for = int((now - source.last_seen).total_seconds())
        created.append(
            _create_internal_event(
                now=now,
                action="collector_silent",
                host_or_device=source.name,
                extra={
                    "source_type": source.source_type,
                    "last_seen": _iso(source.last_seen),
                    "silent_for_seconds": silent_for,
                },
                raw=(
                    "self-health: source "
                    f"{source.name} has not reported for {silent_for} seconds"
                ),
            )
        )
    return len(created)


def _recent_internal_event(action, now):
    return Event.objects.filter(
        source_type=SourceType.INTERNAL,
        action=action,
        event_time__gte=now - timedelta(minutes=10),
    ).exists()


def check_queue(depth, now):
    if depth < settings.QUEUE_BACKLOG_THRESHOLD:
        return 0
    if _recent_internal_event("queue_backlog", now):
        return 0

    _create_internal_event(
        now=now,
        action="queue_backlog",
        host_or_device="gridwatch",
        extra={
            "depth": depth,
            "threshold": settings.QUEUE_BACKLOG_THRESHOLD,
        },
        raw=f"self-health: queue depth {depth} exceeds threshold",
    )
    return 1


def record_worker_lag(lag_seconds, now):
    if lag_seconds < settings.WORKER_LAG_SECONDS:
        return 0
    if _recent_internal_event("worker_lag", now):
        return 0

    _create_internal_event(
        now=now,
        action="worker_lag",
        host_or_device="gridwatch",
        extra={"lag_seconds": lag_seconds},
        raw=f"self-health: worker lag is {lag_seconds} seconds",
    )
    return 1


def _redis_value(client, key):
    value = client.get(key)
    if isinstance(value, bytes):
        value = value.decode("utf-8")
    return value


def snapshot(now):
    database_ok = True
    try:
        connection.ensure_connection()
    except Exception:
        database_ok = False

    redis_ok = True
    queue_depth = None
    worker_ping_age = None
    worker_lag = None
    retention_purge = None
    redis_client = None
    try:
        redis_client = redis.Redis.from_url(settings.REDIS_URL)
        redis_client.ping()
        queue_depth = int(redis_client.llen("celery"))
        ping_value = _redis_value(redis_client, LAST_PING_KEY)
        lag_value = _redis_value(redis_client, LAST_LAG_KEY)
        retention_value = _redis_value(redis_client, RETENTION_PURGE_KEY)
        if ping_value is not None:
            worker_ping_age = max(
                0,
                (now - _parse_datetime(ping_value)).total_seconds(),
            )
        if lag_value is not None:
            worker_lag = float(lag_value)
        if retention_value is not None:
            retention_purge = _parse_datetime(retention_value)
    except Exception:
        redis_ok = False
        queue_depth = None
    finally:
        if redis_client is not None:
            try:
                redis_client.close()
            except Exception:
                redis_ok = False

    ingest_5m = 0
    ingest_60m = 0
    ingest_1440m = 0
    sources = []
    rule_count = 0
    baseline_update = None
    hourly_events = []
    if database_ok:
        ingest_5m = Event.objects.filter(
            event_time__gte=now - timedelta(minutes=5),
            event_time__lte=now,
        ).count()
        ingest_60m = Event.objects.filter(
            event_time__gte=now - timedelta(minutes=60),
            event_time__lte=now,
        ).count()
        ingest_1440m = Event.objects.filter(
            event_time__gte=now - timedelta(minutes=1440),
            event_time__lte=now,
        ).count()
        sources = [
            {
                "name": source.name,
                "type": source.source_type,
                "active": source.is_active,
                "last_seen": source.last_seen,
                "status": source.health_status,
                "monitored": source.silent_after_seconds is not None,
            }
            for source in Source.objects.order_by("name")
        ]
        rule_count = len(load_rules(settings.RULES_DIR))
        baseline_update = BaselineProfile.objects.aggregate(
            value=Max("computed_at")
        )["value"]
        hourly_counts = {
            row["hour"]: row["count"]
            for row in (
                Event.objects.filter(
                    event_time__gte=now - timedelta(hours=24),
                    event_time__lte=now,
                )
                .annotate(hour=TruncHour("event_time"))
                .values("hour")
                .annotate(count=Count("pk"))
            )
        }
        for index in range(24):
            hour = (now - timedelta(hours=23 - index)).replace(
                minute=0,
                second=0,
                microsecond=0,
            )
            hourly_events.append(
                {"label": hour.strftime("%H:%M"), "value": hourly_counts.get(hour, 0)}
            )

    return {
        "database_ok": database_ok,
        "redis_ok": redis_ok,
        "worker_ping_age": worker_ping_age,
        "worker_lag": worker_lag,
        "queue_depth": queue_depth,
        "ingest_5m": ingest_5m,
        "ingest_60m": ingest_60m,
        "ingest_1440m": ingest_1440m,
        "sources": sources,
        "rule_count": rule_count,
        "baseline_update": baseline_update,
        "retention_purge": retention_purge,
        "hourly_events": hourly_events,
    }
