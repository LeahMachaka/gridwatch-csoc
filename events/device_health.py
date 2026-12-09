from datetime import datetime

from django.conf import settings
from django.db import transaction

from events.models import Device, Event, SourceType


def check_devices(now: datetime) -> list[Event]:
    device_ids = Device.objects.filter(
        is_active=True,
        status=Device.Status.HEALTHY,
        last_seen__isnull=False,
    ).values_list("pk", flat=True)
    created_events = []

    with transaction.atomic():
        for device_id in device_ids:
            device = (
                Device.objects.select_for_update()
                .select_related("source")
                .filter(pk=device_id)
                .first()
            )
            if (
                device is None
                or not device.is_active
                or device.status != Device.Status.HEALTHY
                or device.last_seen is None
            ):
                continue

            elapsed = now - device.last_seen
            expected_seconds = (
                device.heartbeat_interval_seconds
                * settings.DEVICE_MISSED_HEARTBEATS
            )
            if elapsed.total_seconds() <= expected_seconds:
                continue

            missed_for_seconds = int(elapsed.total_seconds())
            device.status = Device.Status.SILENT
            device.silent_since = now
            device.save(update_fields=["status", "silent_since"])

            last_seen = device.last_seen.isoformat()
            extra = {
                "device_id": device.device_id,
                "gateway_host": device.gateway_host,
                "site": device.site,
                "location": device.location,
                "missed_for_seconds": missed_for_seconds,
                "last_seen": last_seen,
            }
            if device.gateway_ip is not None:
                extra["gateway_ip"] = device.gateway_ip

            created_events.append(
                Event.objects.create(
                    event_time=now,
                    domain=Event.Domain.PHYSICAL,
                    source=device.source,
                    source_type=SourceType.SENSOR,
                    host_or_device=device.device_id,
                    category="device_health",
                    action="heartbeat_missed",
                    outcome=Event.Outcome.FAILURE,
                    severity=4,
                    raw=(
                        f"heartbeat_missed device={device.device_id} "
                        f"last_seen={last_seen} "
                        f"expected_interval={device.heartbeat_interval_seconds}s"
                    ),
                    extra=extra,
                )
            )

        if created_events:
            event_ids = [event.pk for event in created_events]
            from events.tasks import evaluate_events

            transaction.on_commit(lambda: evaluate_events.delay(event_ids))

    return created_events
