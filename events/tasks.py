import logging
from datetime import datetime

from celery import shared_task
from django.conf import settings
from django.utils import timezone

from events.baselines import (
    check_volume,
    scan_new_logins,
    update_login_profiles,
)
from events.detection.alerts import persist_detection
from events.detection.engine import get_engine
from events.device_health import check_devices
from events.health import (
    LAGS_KEY,
    LAST_LAG_KEY,
    LAST_PING_KEY,
    RETENTION_PURGE_KEY,
    check_queue,
    check_sources,
    record_worker_lag,
)
from events.models import Event, Source
from events.parsers import generic, get_parser
from events.retention import purge_old_events

logger = logging.getLogger(__name__)


@shared_task
def purge_events() -> int:
    deleted = purge_old_events(settings.EVENT_RETENTION_DAYS)
    import redis

    client = redis.Redis.from_url(settings.REDIS_URL)
    try:
        client.set(RETENTION_PURGE_KEY, timezone.now().isoformat())
    finally:
        client.close()
    return deleted


@shared_task
def check_device_health() -> int:
    return len(check_devices(timezone.now()))


@shared_task
def update_baselines() -> int:
    return update_login_profiles(timezone.now())


@shared_task
def scan_logins() -> int:
    return scan_new_logins()


@shared_task
def check_volume_task() -> int:
    return check_volume(timezone.now())


@shared_task
def health_ping(sent_at) -> dict:
    now = timezone.now()
    if sent_at is None:
        lag_seconds = 0.0
    else:
        from events.health import _parse_datetime

        lag_seconds = max(
            0.0,
            (now - _parse_datetime(sent_at)).total_seconds(),
        )

    import redis

    client = redis.Redis.from_url(settings.REDIS_URL)
    depth = 0
    try:
        client.set(LAST_PING_KEY, now.isoformat())
        client.set(LAST_LAG_KEY, str(lag_seconds))
        client.lpush(LAGS_KEY, str(lag_seconds))
        client.ltrim(LAGS_KEY, 0, 9)
        depth = int(client.llen("celery"))
    finally:
        client.close()

    check_queue(depth, now)
    record_worker_lag(lag_seconds, now)
    check_sources(now)
    return {
        "lag_seconds": lag_seconds,
        "queue_depth": depth,
    }


@shared_task
def process_raw_events(source_id: int, records: list[dict]) -> None:
    try:
        source = Source.objects.get(pk=source_id)
    except Source.DoesNotExist:
        logger.warning("Cannot process events for missing source %s", source_id)
        return

    events = []
    for record in records:
        raw = record["message"]
        record_host = record.get("host")
        parser = get_parser(source.source_type)

        try:
            parsed = parser(raw, record_host)
        except Exception:
            parsed = None

        if parsed is None:
            logger.warning(
                "Parser failed for source %s; using generic parser",
                source.name,
            )
            parsed = generic.parse(raw, record_host)

        values = {
            **generic.parse(raw, record_host),
            **parsed,
        }
        meta = record.get("meta")
        if not isinstance(meta, dict):
            meta = {}

        timestamp = record.get("timestamp")
        record_time = (
            datetime.fromisoformat(timestamp) if timestamp is not None else None
        )
        event_time = record_time or values.get("event_time") or timezone.now()
        host_or_device = record_host or values.get("host_or_device") or "unknown"

        events.append(
            Event(
                event_time=event_time,
                domain=(
                    Event.Domain.PHYSICAL
                    if source.source_type == "sensor"
                    else Event.Domain.IT
                ),
                source=source,
                source_type=source.source_type,
                host_or_device=host_or_device,
                category=values["category"],
                action=values["action"],
                outcome=values.get("outcome", Event.Outcome.UNKNOWN),
                user=values.get("user"),
                src_ip=values.get("src_ip"),
                dst_ip=values.get("dst_ip"),
                severity=values.get("severity", 0),
                raw=raw,
                extra={
                    **values.get("extra", {}),
                    **record.get("extra", {}),
                    **meta,
                },
            )
        )

    created_events = Event.objects.bulk_create(events)
    event_ids = [event.pk for event in created_events if event.pk is not None]
    if event_ids:
        evaluate_events.delay(event_ids)


@shared_task
def evaluate_events(event_ids: list[int]) -> None:
    engine = get_engine()
    events = Event.objects.filter(pk__in=event_ids).order_by("event_time", "pk")
    for event in events:
        try:
            for detection in engine.evaluate(event):
                persist_detection(detection)
        except Exception:
            logger.exception(
                "Detection evaluation failed for event id %s",
                event.pk,
            )
