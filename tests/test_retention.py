import logging
from datetime import timedelta

import pytest
from django.core.management import call_command
from django.core.management.base import CommandError
from django.utils import timezone

from events.models import Event, Source, SourceType
from events.retention import purge_old_events


@pytest.fixture
def retention_source(db):
    return Source.objects.create(
        name="retention-source",
        source_type=SourceType.LINUX_AUTH,
        token_hash="a" * 64,
    )


def create_event(source, event_time):
    return Event.objects.create(
        event_time=event_time,
        domain=Event.Domain.IT,
        source=source,
        source_type=source.source_type,
        host_or_device="server-01",
        category="system",
        action="unparsed",
        raw="retention test event",
    )


@pytest.mark.django_db
def test_purge_deletes_old_events_and_keeps_recent_events(retention_source):
    old_event = create_event(
        retention_source,
        timezone.now() - timedelta(days=31),
    )
    recent_event = create_event(
        retention_source,
        timezone.now() - timedelta(days=29),
    )

    deleted_count = purge_old_events(days=30)

    assert deleted_count == 1
    assert not Event.objects.filter(pk=old_event.pk).exists()
    assert Event.objects.filter(pk=recent_event.pk).exists()


@pytest.mark.django_db
def test_dry_run_reports_count_without_deleting_events(
    caplog,
    retention_source,
):
    old_events = [
        create_event(
            retention_source,
            timezone.now() - timedelta(days=31),
        )
        for _ in range(3)
    ]

    with caplog.at_level(logging.INFO, logger="events.retention"):
        deleted_count = purge_old_events(days=30, dry_run=True)

    assert deleted_count == 3
    assert Event.objects.filter(pk__in=[event.pk for event in old_events]).count() == 3
    assert "would delete 3 events" in caplog.text


@pytest.mark.django_db
def test_purge_deletes_events_in_batches(retention_source, monkeypatch):
    old_events = [
        create_event(
            retention_source,
            timezone.now() - timedelta(days=31),
        )
        for _ in range(5)
    ]
    batch_sizes = []

    class TrackingQuerySet:
        def __init__(self, queryset):
            self.queryset = queryset

        def delete(self):
            batch_sizes.append(self.queryset.count())
            return self.queryset.delete()

    class TrackingManager:
        def __init__(self, manager):
            self.manager = manager

        def filter(self, **kwargs):
            queryset = self.manager.filter(**kwargs)
            if "pk__in" in kwargs:
                return TrackingQuerySet(queryset)
            return queryset

    monkeypatch.setattr(Event, "objects", TrackingManager(Event.objects))

    deleted_count = purge_old_events(days=30, batch_size=2)

    assert deleted_count == len(old_events)
    assert batch_sizes == [2, 2, 1]
    assert Event.objects.filter().count() == 0


@pytest.mark.django_db
@pytest.mark.parametrize("days", [0, -1])
def test_purge_rejects_nonpositive_days(days):
    with pytest.raises(ValueError, match="greater than zero"):
        purge_old_events(days=days)


@pytest.mark.django_db
@pytest.mark.parametrize("days", [0, -1])
def test_management_command_rejects_nonpositive_days(days):
    with pytest.raises(CommandError, match="greater than zero"):
        call_command("purge_events", days=days)
