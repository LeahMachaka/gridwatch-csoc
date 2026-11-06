import logging

from events.models import Source

logger = logging.getLogger(__name__)


def enqueue_raw_events(source: Source, records: list[dict]) -> None:
    # This will hand records to a Celery task in the next step.
    logger.info("Received %d raw events from source %s", len(records), source.name)
