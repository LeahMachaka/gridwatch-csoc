import json
import re
from datetime import datetime, timezone

from django.conf import settings
from django.db import transaction

from events.models import Source
from events.tasks import process_raw_events

_COMPACT_JSON_OPTIONS = {
    "allow_nan": False,
    "separators": (",", ":"),
    "sort_keys": True,
}
_OFFSET_SUFFIX = re.compile(r"^(?P<time>.+)\s+(?P<offset>[+-]\d{4})$")
_MISSING = object()


def _record_value(record, *keys):
    for key in keys:
        if key in record:
            return record[key]

    system = record.get("System")
    if isinstance(system, dict):
        for key in keys:
            if key in system:
                return system[key]
    return _MISSING


def _event_id(value):
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.isdigit():
        return int(value)
    return None


def _allowed_events():
    configured = settings.WINDOWS_ALLOWED_EVENTS
    if isinstance(configured, str):
        return {item.strip() for item in configured.split(",") if item.strip()}
    return {str(item).strip() for item in configured if str(item).strip()}


def _parse_time_created(value):
    if not isinstance(value, str) or not value.strip():
        return None

    candidate = value.strip()
    if candidate.endswith("Z"):
        candidate = f"{candidate[:-1]}+00:00"
    else:
        suffix_match = _OFFSET_SUFFIX.fullmatch(candidate)
        if suffix_match is not None:
            candidate = (
                f"{suffix_match.group('time')}"
                f"{suffix_match.group('offset')}"
            )

    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError:
        try:
            parsed = datetime.strptime(candidate, "%Y-%m-%d %H:%M:%S")
        except ValueError:
            return None

    if parsed.tzinfo is None or parsed.utcoffset() is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _utc_isoformat(value):
    if value.tzinfo is None or value.utcoffset() is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _time_created_value(record):
    value = _record_value(record, "TimeCreated", "time_created")
    if isinstance(value, dict):
        value = value.get("@SystemTime", value.get("SystemTime"))
    return value


def ingest_structured_records(
    source: Source,
    records: list[dict],
    received_at: datetime,
) -> dict[str, int]:
    counts = {"accepted": 0, "ignored": 0, "rejected": 0}
    allowed = _allowed_events()
    queued_records = []

    for record in records:
        if not isinstance(record, dict):
            counts["rejected"] += 1
            continue

        try:
            message = json.dumps(record, **_COMPACT_JSON_OPTIONS)
            message_size = len(message.encode("utf-8"))
        except (TypeError, ValueError, UnicodeEncodeError):
            counts["rejected"] += 1
            continue

        if message_size > settings.STRUCTURED_MAX_EVENT_BYTES:
            counts["rejected"] += 1
            continue

        channel = _record_value(record, "Channel", "channel")
        event_id = _event_id(_record_value(record, "EventID", "event_id"))
        if not isinstance(channel, str) or event_id is None:
            counts["ignored"] += 1
            continue
        if f"{channel}:{event_id}" not in allowed:
            counts["ignored"] += 1
            continue

        computer = _record_value(record, "Computer", "computer")
        if computer is not _MISSING and computer is not None and not isinstance(
            computer, str
        ):
            counts["rejected"] += 1
            continue

        event_time = _parse_time_created(_time_created_value(record))
        queued_records.append(
            {
                "message": message,
                "host": computer if computer is not _MISSING else None,
                "timestamp": _utc_isoformat(event_time or received_at),
            }
        )
        counts["accepted"] += 1

    if queued_records:
        transaction.on_commit(
            lambda: process_raw_events.delay(source.pk, queued_records)
        )
    return counts
