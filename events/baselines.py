import hashlib
import secrets
from collections import Counter
from datetime import datetime, timedelta
from datetime import timezone as datetime_timezone
from statistics import median

from django.conf import settings
from django.db import transaction
from django.db.models import Count, F, Func, Q, Value
from django.db.models.fields import DateTimeField, DurationField

from events.models import (
    BaselineProfile,
    Event,
    ScanCheckpoint,
    Source,
    SourceType,
)

LOGIN_KIND = "login_user"
LOGIN_CHECKPOINT = "login_scan"
UTC = datetime_timezone.utc
EPOCH = datetime(1970, 1, 1, tzinfo=UTC)


def get_internal_source():
    token_hash = hashlib.sha256(secrets.token_bytes(32)).hexdigest()
    source, created = Source.objects.get_or_create(
        name="gridwatch-internal",
        defaults={
            "source_type": SourceType.INTERNAL,
            "token_hash": token_hash,
            "is_active": False,
        },
    )
    if not created:
        update_fields = []
        if source.source_type != SourceType.INTERNAL:
            source.source_type = SourceType.INTERNAL
            update_fields.append("source_type")
        if source.is_active:
            source.is_active = False
            update_fields.append("is_active")
        if update_fields:
            source.save(update_fields=update_fields)
    return source


def _login_filter():
    return (
        Q(action="login_success", outcome=Event.Outcome.SUCCESS)
        & Q(user__isnull=False)
        & ~Q(user="")
        & (
            Q(source_type=SourceType.LINUX_AUTH)
            | (
                Q(source_type=SourceType.WINDOWS_SECURITY)
                & Q(extra__human_logon=True)
            )
        )
    )


def _utc_hour(event_time):
    return event_time.astimezone(UTC).hour


def _utc_date(event_time):
    return event_time.astimezone(UTC).date()


def _iso(value):
    return value.astimezone(UTC).isoformat()


def update_login_profiles(now):
    window_start = now - timedelta(days=settings.BASELINE_WINDOW_DAYS)
    events = (
        Event.objects.filter(_login_filter())
        .filter(event_time__gte=window_start, event_time__lt=now)
        .order_by("event_time", "pk")
    )

    profiles = {}
    for event in events:
        profile = profiles.setdefault(
            event.user,
            {
                "hours": [0] * 24,
                "ips": Counter(),
                "dates": set(),
                "logins": 0,
            },
        )
        profile["hours"][_utc_hour(event.event_time)] += 1
        if event.src_ip is not None:
            profile["ips"][str(event.src_ip)] += 1
        profile["dates"].add(_utc_date(event.event_time))
        profile["logins"] += 1

    for user, profile in profiles.items():
        top_ips = sorted(
            profile["ips"].items(),
            key=lambda item: (-item[1], item[0]),
        )[:50]
        data = {
            "hours": profile["hours"],
            "ips": dict(top_ips),
            "logins": profile["logins"],
            "days": len(profile["dates"]),
            "window_start": _iso(window_start),
            "window_end": _iso(now),
        }
        BaselineProfile.objects.update_or_create(
            kind=LOGIN_KIND,
            entity=f"user={user}",
            defaults={
                "data": data,
                "sample_count": profile["logins"],
                "computed_at": now,
            },
        )
    return len(profiles)


def _mature_profile(profile):
    data = profile.data
    logins = data.get("logins", 0)
    days = data.get("days", 0)
    if isinstance(days, list):
        days = len(days)
    return (
        logins >= settings.BASELINE_MIN_LOGINS
        and days >= settings.BASELINE_MIN_DAYS
    )


def _deviation_exists(action, related_event_id):
    return Event.objects.filter(
        source_type=SourceType.INTERNAL,
        action=action,
        extra__related_event_id=related_event_id,
    ).exists()


def _create_deviation(login, action, raw, extra):
    if _deviation_exists(action, login.pk):
        return None
    return Event.objects.create(
        event_time=login.event_time,
        domain=Event.Domain.IT,
        source=get_internal_source(),
        source_type=SourceType.INTERNAL,
        host_or_device=login.host_or_device,
        category="system",
        action=action,
        outcome=Event.Outcome.UNKNOWN,
        user=login.user,
        src_ip=login.src_ip,
        severity=3,
        raw=raw,
        extra=extra,
    )


def scan_new_logins():
    created = []
    with transaction.atomic():
        checkpoint, _ = ScanCheckpoint.objects.get_or_create(
            name=LOGIN_CHECKPOINT,
            defaults={"last_id": 0},
        )
        checkpoint = ScanCheckpoint.objects.select_for_update().get(
            pk=checkpoint.pk
        )
        events = list(
            Event.objects.filter(_login_filter(), id__gt=checkpoint.last_id)
            .order_by("id")[:2000]
        )
        for login in events:
            try:
                profile = BaselineProfile.objects.get(
                    kind=LOGIN_KIND,
                    entity=f"user={login.user}",
                )
            except BaselineProfile.DoesNotExist:
                continue
            if not _mature_profile(profile):
                continue

            data = profile.data
            hours = data.get("hours", [0] * 24)
            logins = data.get("logins", 0)
            days = data.get("days", 0)
            if isinstance(days, list):
                days = len(days)
            hour = _utc_hour(login.event_time)
            hour_count = hours[hour] if hour < len(hours) else 0
            share = hour_count / logins if logins else 0
            if (
                share < settings.BASELINE_RARE_HOUR_FRACTION
                and hour_count <= 2
            ):
                deviation = _create_deviation(
                    login,
                    "login_unusual_hour",
                    (
                        "baseline deviation: "
                        f"user={login.user} hour={hour} usual_share={share:.2f}"
                    ),
                    {
                        "related_event_id": login.pk,
                        "kind": LOGIN_KIND,
                        "hour": hour,
                        "profile_logins": logins,
                        "profile_days": days,
                    },
                )
                if deviation is not None:
                    created.append(deviation)

            if login.src_ip is not None:
                ips = data.get("ips", {})
                if str(login.src_ip) not in ips:
                    deviation = _create_deviation(
                        login,
                        "login_new_source_ip",
                        (
                            "baseline deviation: "
                            f"user={login.user} src_ip={login.src_ip}"
                        ),
                        {
                            "related_event_id": login.pk,
                            "kind": LOGIN_KIND,
                            "hour": hour,
                            "profile_logins": logins,
                            "profile_days": days,
                        },
                    )
                    if deviation is not None:
                        created.append(deviation)

        if events:
            checkpoint.last_id = events[-1].pk
            checkpoint.save(update_fields=["last_id"])

    if created:
        event_ids = [event.pk for event in created]

        def queue_evaluation():
            from events.tasks import evaluate_events

            evaluate_events.delay(event_ids)

        transaction.on_commit(queue_evaluation)
    return len(created)


def _floor_bucket(value, bucket_delta):
    seconds = int(bucket_delta.total_seconds())
    timestamp = int(value.timestamp())
    return datetime.fromtimestamp(
        timestamp - timestamp % seconds,
        tz=UTC,
    )


def _bucket_counts(source_type, history_start, last_complete_end, bucket_delta):
    rows = (
        Event.objects.filter(
            source_type=source_type,
            event_time__gte=history_start,
            event_time__lt=last_complete_end,
        )
        .annotate(
            bucket=Func(
                Value(bucket_delta, output_field=DurationField()),
                F("event_time"),
                Value(EPOCH, output_field=DateTimeField()),
                function="date_bin",
                output_field=DateTimeField(),
            )
        )
        .values("bucket")
        .annotate(count=Count("pk"))
    )
    counts = {}
    for row in rows:
        bucket = row["bucket"]
        if bucket.tzinfo is None:
            bucket = bucket.replace(tzinfo=UTC)
        counts[bucket] = row["count"]
    return counts


def _volume_deviation(
    source_type,
    action,
    bucket_start,
    count,
    median_value,
    threshold,
):
    raw = (
        "baseline deviation: "
        f"source_type={source_type} action={action} count={count} "
        f"median={median_value:.2f} "
        f"threshold={threshold:.2f}"
    )
    return Event.objects.create(
        event_time=bucket_start + timedelta(
            minutes=settings.BASELINE_VOLUME_BUCKET_MINUTES
        ),
        domain=Event.Domain.IT,
        source=get_internal_source(),
        source_type=SourceType.INTERNAL,
        host_or_device="gridwatch",
        category="system",
        action=action,
        outcome=Event.Outcome.UNKNOWN,
        severity=3,
        raw=raw,
        extra={
            "source_type": source_type,
            "bucket_start": _iso(bucket_start),
            "count": count,
            "median": median_value,
            "threshold": threshold,
        },
    )


def check_volume(now):
    bucket_delta = timedelta(
        minutes=settings.BASELINE_VOLUME_BUCKET_MINUTES
    )
    now = now.astimezone(UTC)
    last_complete_start = _floor_bucket(now, bucket_delta) - bucket_delta
    last_complete_end = last_complete_start + bucket_delta
    history_start = last_complete_start - 288 * bucket_delta

    source_types = list(
        Event.objects.filter(
            event_time__gte=now - timedelta(hours=24),
            event_time__lt=now,
        )
        .exclude(source_type=SourceType.INTERNAL)
        .values_list("source_type", flat=True)
        .distinct()
        .order_by("source_type")
    )

    created = []
    for source_type in source_types:
        counts = _bucket_counts(
            source_type,
            history_start,
            last_complete_end,
            bucket_delta,
        )
        history = [
            counts.get(history_start + index * bucket_delta, 0)
            for index in range(288)
        ]
        if sum(count > 0 for count in history) < 24:
            continue

        median_value = float(median(history))
        mad = float(median(abs(value - median_value) for value in history))
        scaled_mad = 1.4826 * mad
        spike_threshold = max(
            median_value
            + settings.BASELINE_VOLUME_SIGMA * max(scaled_mad, 1),
            settings.BASELINE_VOLUME_MIN_COUNT,
        )
        last_count = counts.get(last_complete_start, 0)

        action = None
        threshold = None
        if last_count > spike_threshold:
            action = "volume_spike"
            threshold = spike_threshold
        elif (
            last_count == 0
            and median_value >= settings.BASELINE_VOLUME_MIN_MEDIAN_FOR_DROP
        ):
            action = "volume_drop"
            threshold = settings.BASELINE_VOLUME_MIN_MEDIAN_FOR_DROP

        if action is None:
            continue
        if Event.objects.filter(
            source_type=SourceType.INTERNAL,
            action=action,
            extra__source_type=source_type,
            extra__bucket_start=_iso(last_complete_start),
        ).exists():
            continue

        created.append(
            _volume_deviation(
                source_type,
                action,
                last_complete_start,
                last_count,
                median_value,
                threshold,
            )
        )

    if created:
        event_ids = [event.pk for event in created]

        def queue_evaluation():
            from events.tasks import evaluate_events

            evaluate_events.delay(event_ids)

        transaction.on_commit(queue_evaluation)
    return len(created)
