from events.models import Source
from events.tasks import process_raw_events


def enqueue_raw_events(source: Source, records: list[dict]) -> None:
    json_safe_records = [
        {
            **record,
            "timestamp": (
                record["timestamp"].isoformat()
                if record.get("timestamp") is not None
                else None
            ),
        }
        for record in records
    ]
    process_raw_events.delay(source.id, json_safe_records)
