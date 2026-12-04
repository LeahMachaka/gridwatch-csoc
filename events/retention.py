import logging
from datetime import timedelta

from django.utils import timezone

from events.models import Event

logger = logging.getLogger(__name__)


def purge_old_events(days, batch_size=5000, dry_run=False):
    if days <= 0:
        raise ValueError("Retention days must be greater than zero.")
    if batch_size <= 0:
        raise ValueError("Batch size must be greater than zero.")

    cutoff = timezone.now() - timedelta(days=days)
    old_events = Event.objects.filter(event_time__lt=cutoff)

    if dry_run:
        deleted_count = old_events.count()
    else:
        deleted_count = 0
        while event_ids := list(
            old_events.order_by("pk").values_list("pk", flat=True)[:batch_size]
        ):
            Event.objects.filter(pk__in=event_ids).delete()
            deleted_count += len(event_ids)

    logger.info(
        "Event retention purge %s %s events older than %s days",
        "would delete" if dry_run else "deleted",
        deleted_count,
        days,
    )
    return deleted_count
