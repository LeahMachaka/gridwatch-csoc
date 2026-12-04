from datetime import datetime, timezone

import pytest

from events.ingest import enqueue_raw_events
from events.models import Event, Source, SourceType
from events.parsers import PARSERS


@pytest.fixture
def source(db):
    return Source.objects.create(
        name="pipeline-source",
        source_type=SourceType.LINUX_AUTH,
        token_hash="a" * 64,
    )


@pytest.mark.django_db
def test_unknown_line_is_saved_with_generic_fields_and_record_host(source):
    raw = "unrecognized input exactly as received"

    enqueue_raw_events(source, [{"message": raw, "host": "server-01"}])

    event = Event.objects.get()
    assert event.action == "unparsed"
    assert event.raw == raw
    assert event.host_or_device == "server-01"
    assert event.domain == Event.Domain.IT


@pytest.mark.django_db
def test_sensor_source_uses_physical_domain(source):
    source.source_type = SourceType.SENSOR
    source.save(update_fields=["source_type"])

    enqueue_raw_events(source, [{"message": "sensor event"}])

    assert Event.objects.get().domain == Event.Domain.PHYSICAL


@pytest.mark.django_db
def test_record_timestamp_is_used_as_event_time(source):
    event_time = datetime(2026, 11, 6, 14, 30, tzinfo=timezone.utc)

    enqueue_raw_events(
        source,
        [{"message": "timestamped event", "timestamp": event_time}],
    )

    assert Event.objects.get().event_time == event_time


@pytest.mark.django_db
def test_registered_parser_is_used(monkeypatch, source):
    def fake_parser(raw, host):
        return {
            "category": "authentication",
            "action": "custom_login",
            "outcome": Event.Outcome.SUCCESS,
            "severity": 4,
        }

    monkeypatch.setitem(PARSERS, SourceType.LINUX_AUTH, fake_parser)

    enqueue_raw_events(source, [{"message": "parsed input"}])

    event = Event.objects.get()
    assert event.category == "authentication"
    assert event.action == "custom_login"
    assert event.outcome == Event.Outcome.SUCCESS
    assert event.severity == 4


@pytest.mark.django_db
def test_parser_returning_none_falls_back_to_generic(monkeypatch, source):
    monkeypatch.setitem(PARSERS, SourceType.LINUX_AUTH, lambda raw, host: None)

    enqueue_raw_events(source, [{"message": "unparsed input"}])

    event = Event.objects.get()
    assert event.category == "system"
    assert event.action == "unparsed"
    assert event.outcome == Event.Outcome.UNKNOWN


@pytest.mark.django_db
def test_parser_exception_falls_back_and_saves_the_full_batch(
    caplog,
    monkeypatch,
    source,
):
    raw_messages = ["private raw line one", "private raw line two"]

    def failing_parser(raw, host):
        raise ValueError(f"Could not parse: {raw}")

    monkeypatch.setitem(PARSERS, SourceType.LINUX_AUTH, failing_parser)

    enqueue_raw_events(source, [{"message": raw} for raw in raw_messages])

    events = list(Event.objects.order_by("raw"))
    assert len(events) == 2
    assert [event.action for event in events] == ["unparsed", "unparsed"]
    assert [event.raw for event in events] == raw_messages
    assert all(raw not in caplog.text for raw in raw_messages)
