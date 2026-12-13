from datetime import datetime, timedelta, timezone

import pytest
from django.conf import settings

from events.baselines import (
    check_volume,
    scan_new_logins,
    update_login_profiles,
)
from events.detection.alerts import persist_detection
from events.detection.engine import Detection
from events.detection.rules import load_rules
from events.models import (
    BaselineProfile,
    Event,
    ScanCheckpoint,
    Source,
    SourceType,
)

NOW = datetime(2026, 12, 8, 12, 7, tzinfo=timezone.utc)


def _source(name, source_type):
    return Source.objects.create(
        name=name,
        source_type=source_type,
        token_hash="0" * 64,
    )


def _event(
    source,
    *,
    event_time,
    source_type=None,
    action="login_success",
    outcome=Event.Outcome.SUCCESS,
    user="alice",
    src_ip="192.0.2.1",
    extra=None,
):
    return Event.objects.create(
        event_time=event_time,
        domain=Event.Domain.IT,
        source=source,
        source_type=source_type or source.source_type,
        host_or_device="WIN-LAB01",
        category="authentication",
        action=action,
        outcome=outcome,
        user=user,
        src_ip=src_ip,
        severity=1,
        raw="test event",
        extra=extra or {},
    )


def _profile(user="alice", *, logins=20, days=3, hours=None, ips=None):
    if hours is None:
        hours = [0] * 24
        hours[12] = logins
    return BaselineProfile.objects.create(
        kind="login_user",
        entity=f"user={user}",
        data={
            "hours": hours,
            "ips": ips or {"192.0.2.1": logins},
            "logins": logins,
            "days": days,
            "window_start": (NOW - timedelta(days=14)).isoformat(),
            "window_end": NOW.isoformat(),
        },
        sample_count=logins,
        computed_at=NOW,
    )


@pytest.mark.django_db
def test_profile_building_filters_and_windows_human_logons():
    linux = _source("linux", SourceType.LINUX_AUTH)
    windows = _source("windows", SourceType.WINDOWS_SECURITY)
    web = _source("web", SourceType.WEB_ACCESS)

    _event(
        linux,
        event_time=NOW - timedelta(days=1, hours=3),
        src_ip="192.0.2.1",
    )
    _event(
        windows,
        event_time=NOW - timedelta(days=2, hours=4),
        src_ip="192.0.2.2",
        extra={"human_logon": True},
    )
    _event(
        windows,
        event_time=NOW - timedelta(days=3),
        src_ip="192.0.2.3",
        extra={"human_logon": False},
    )
    _event(
        linux,
        event_time=NOW - timedelta(days=4),
        action="login_failed",
        outcome=Event.Outcome.FAILURE,
    )
    _event(
        web,
        event_time=NOW - timedelta(days=5),
        source_type=SourceType.WEB_ACCESS,
    )

    assert update_login_profiles(NOW) == 1
    profile = BaselineProfile.objects.get(kind="login_user", entity="user=alice")
    assert profile.sample_count == 2
    assert profile.data["logins"] == 2
    assert profile.data["days"] == 2
    assert profile.data["ips"] == {
        "192.0.2.1": 1,
        "192.0.2.2": 1,
    }
    assert profile.data["hours"][9] == 1
    assert profile.data["hours"][8] == 1
    assert profile.data["window_end"] == NOW.isoformat()


@pytest.mark.django_db
def test_maturity_thresholds_produce_nothing():
    linux = _source("linux", SourceType.LINUX_AUTH)
    _profile(user="too-few", logins=19, days=3)
    _profile(user="too-few-days", logins=20, days=2)
    _event(
        linux,
        event_time=NOW - timedelta(minutes=1),
        user="too-few",
        src_ip="192.0.2.99",
    )
    _event(
        linux,
        event_time=NOW - timedelta(minutes=2),
        user="too-few-days",
        src_ip="192.0.2.99",
    )

    assert scan_new_logins() == 0
    assert not Event.objects.filter(source_type=SourceType.INTERNAL).exists()


@pytest.mark.django_db
def test_unusual_hour_and_new_address_deviations_and_checkpoint():
    linux = _source("linux", SourceType.LINUX_AUTH)
    hours = [0] * 24
    hours[3] = 1
    hours[12] = 50
    _profile(logins=51, hours=hours, ips={"192.0.2.1": 51})
    unusual = _event(
        linux,
        event_time=NOW.replace(hour=3),
        src_ip="192.0.2.99",
    )
    usual = _event(
        linux,
        event_time=NOW.replace(hour=12),
        src_ip="192.0.2.1",
    )

    assert scan_new_logins() == 2
    deviations = Event.objects.filter(source_type=SourceType.INTERNAL)
    assert set(deviations.values_list("action", flat=True)) == {
        "login_unusual_hour",
        "login_new_source_ip",
    }
    assert deviations.filter(extra__related_event_id=unusual.pk).count() == 2
    assert not deviations.filter(extra__related_event_id=usual.pk).exists()
    checkpoint = ScanCheckpoint.objects.get(name="login_scan")
    assert checkpoint.last_id == usual.pk

    assert scan_new_logins() == 0
    assert deviations.count() == 2


@pytest.mark.django_db
def test_known_address_does_not_fire():
    linux = _source("linux", SourceType.LINUX_AUTH)
    _profile(logins=20, ips={"192.0.2.1": 20})
    _event(
        linux,
        event_time=NOW.replace(hour=12),
        src_ip="192.0.2.1",
    )
    _event(
        linux,
        event_time=NOW.replace(hour=12, minute=1),
        src_ip="192.0.2.99",
    )

    assert scan_new_logins() == 1
    assert Event.objects.filter(
        source_type=SourceType.INTERNAL,
        action="login_new_source_ip",
    ).count() == 1


def _volume_events(source, source_type, starts, count):
    events = []
    for start in starts:
        for offset in range(count):
            events.append(
                Event(
                    event_time=start + timedelta(seconds=offset),
                    domain=Event.Domain.IT,
                    source=source,
                    source_type=source_type,
                    host_or_device="gridwatch",
                    category="system",
                    action="sample",
                    outcome=Event.Outcome.UNKNOWN,
                    severity=1,
                    raw="test",
                    extra={},
                )
            )
    Event.objects.bulk_create(events)


@pytest.mark.django_db
def test_volume_spike_drop_flat_sparse_and_internal_exclusion():
    bucket = timedelta(minutes=5)
    last_complete_start = NOW.replace(
        minute=(NOW.minute // 5) * 5,
        second=0,
        microsecond=0,
    ) - bucket
    history_start = last_complete_start - 288 * bucket
    history_starts = [history_start + index * bucket for index in range(145)]

    linux = _source("linux", SourceType.LINUX_AUTH)
    web = _source("web", SourceType.WEB_ACCESS)
    firewall = _source("firewall", SourceType.FIREWALL)
    sysmon = _source("sysmon", SourceType.SYSMON)
    _volume_events(linux, SourceType.LINUX_AUTH, history_starts[:24], 1)
    _volume_events(web, SourceType.WEB_ACCESS, history_starts, 5)
    _volume_events(firewall, SourceType.FIREWALL, history_starts, 1)
    _volume_events(sysmon, SourceType.SYSMON, history_starts[:23], 1)

    _volume_events(
        linux,
        SourceType.LINUX_AUTH,
        [last_complete_start],
        100,
    )
    _volume_events(
        firewall,
        SourceType.FIREWALL,
        [last_complete_start],
        1,
    )

    internal = _source("internal", SourceType.INTERNAL)
    _volume_events(
        internal,
        SourceType.INTERNAL,
        [last_complete_start],
        100,
    )

    assert check_volume(NOW) == 2
    assert Event.objects.filter(
        source_type=SourceType.INTERNAL,
        action="volume_spike",
        extra__source_type=SourceType.LINUX_AUTH,
    ).exists()
    assert Event.objects.filter(
        source_type=SourceType.INTERNAL,
        action="volume_drop",
        extra__source_type=SourceType.WEB_ACCESS,
    ).exists()
    assert not Event.objects.filter(
        source_type=SourceType.INTERNAL,
        action="volume_spike",
        extra__source_type=SourceType.FIREWALL,
    ).exists()
    assert not Event.objects.filter(
        source_type=SourceType.INTERNAL,
        action="volume_drop",
        extra__source_type=SourceType.SYSMON,
    ).exists()


@pytest.mark.django_db
def test_alert_links_related_login_event():
    linux = _source("linux", SourceType.LINUX_AUTH)
    login = _event(
        linux,
        event_time=NOW - timedelta(minutes=1),
    )
    internal = _source("internal", SourceType.INTERNAL)
    deviation = _event(
        internal,
        event_time=NOW,
        source_type=SourceType.INTERNAL,
        action="login_unusual_hour",
        outcome=Event.Outcome.UNKNOWN,
        extra={"demo": True, "related_event_id": login.pk},
    )
    rule = next(
        rule for rule in load_rules(settings.RULES_DIR) if rule.id == "BASE-001"
    )
    detection = Detection(
        rule=rule,
        group_key="user=alice",
        triggering_event=deviation,
        summary="Baseline deviation.",
    )

    alert = persist_detection(detection)

    assert alert.events.filter(pk=login.pk).exists()
