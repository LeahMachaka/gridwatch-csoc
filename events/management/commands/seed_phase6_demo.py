import hashlib
import secrets
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from django.core.management.base import BaseCommand, CommandError
from django.db import transaction

from events.baselines import (
    check_volume,
    scan_new_logins,
    update_login_profiles,
)
from events.detection import state
from events.detection.engine import reset_engine
from events.detection.state import MemoryWindowStore
from events.health import check_sources
from events.models import Alert, Case, Event, Source, SourceType
from events.tasks import evaluate_events, process_raw_events

HOST = "NetworkSec-Lab"
PROFILE_NOW = datetime(2026, 1, 15, 12, 0, tzinfo=timezone.utc)
VOLUME_START = datetime(2026, 1, 15, 12, 0, tzinfo=timezone.utc)
VOLUME_NOW = datetime(2026, 1, 16, 12, 7, tzinfo=timezone.utc)
SOURCE_CHECK_NOW = VOLUME_NOW
DEMO_SOURCE_NAMES = (
    "demo-baseline-linux",
    "demo-baseline-web",
    "demo-collector",
)


def _timestamp(value):
    return value.isoformat(timespec="seconds").replace("+00:00", "Z")


def _login_record(value, user, src_ip):
    timestamp = _timestamp(value)
    return {
        "message": (
            f"{timestamp} {HOST} sshd[100]: Accepted password for {user} "
            f"from {src_ip} port 5000 ssh2"
        ),
        "host": HOST,
        "timestamp": timestamp,
        "extra": {"demo": True},
    }


def _web_record(value, index):
    timestamp = _timestamp(value)
    access_time = value.strftime("%d/%b/%Y:%H:%M:%S +0000")
    return {
        "message": (
            f"{timestamp} {HOST} 203.0.113.60 - - [{access_time}] "
            f'"GET /phase6/{index} HTTP/1.1" 200 128 "-" '
            '"GridWatch-Phase6/1.0"'
        ),
        "host": HOST,
        "timestamp": timestamp,
        "extra": {"demo": True},
    }


class Command(BaseCommand):
    help = "Seed phase 6 baseline and self-health demo activity."

    def add_arguments(self, parser):
        parser.add_argument(
            "--reset",
            action="store_true",
            help="Remove only phase 6 demo data.",
        )

    def handle(self, *args, **options):
        if options["reset"]:
            counts = self._reset_demo_data()
            self.stdout.write(
                "Removed phase 6 demo data: "
                f"alerts={counts[0]}, events={counts[1]}, "
                f"cases={counts[2]}, sources={counts[3]}."
            )
            return

        sources = self._ensure_sources()
        if Event.objects.filter(source__in=sources.values()).exists():
            self.stdout.write("Phase 6 demo data already exists.")
            return

        previous_store = state._store_override
        memory_store = MemoryWindowStore()
        state._store_override = memory_store
        reset_engine()
        event_ids = []
        try:
            with (
                patch(
                    "django.db.transaction.on_commit",
                    side_effect=lambda callback: callback(),
                ),
                patch(
                    "events.tasks.evaluate_events.delay",
                    side_effect=lambda ids: event_ids.extend(ids),
                ),
                patch("events.notifications.notify_alert.delay"),
            ):
                self._seed_pipeline(sources)
                if event_ids:
                    evaluate_events.run(list(dict.fromkeys(event_ids)))
        finally:
            memory_store.clear()
            state._store_override = previous_store
            reset_engine()

        self.stdout.write("Seeded phase 6 demo activity.")

    def _ensure_sources(self):
        source_specs = {
            "demo-baseline-linux": {
                "source_type": SourceType.LINUX_AUTH,
                "silent_after_seconds": None,
            },
            "demo-baseline-web": {
                "source_type": SourceType.WEB_ACCESS,
                "silent_after_seconds": None,
            },
            "demo-collector": {
                "source_type": SourceType.LINUX_AUTH,
                "silent_after_seconds": 600,
            },
        }
        sources = {}
        for name, spec in source_specs.items():
            token_hash = hashlib.sha256(secrets.token_bytes(32)).hexdigest()
            source, _ = Source.objects.get_or_create(
                name=name,
                defaults={
                    "source_type": spec["source_type"],
                    "token_hash": token_hash,
                },
            )
            if source.source_type != spec["source_type"]:
                raise CommandError(
                    f"Existing source {name!r} has the wrong source type."
                )

            source.is_active = True
            source.silent_after_seconds = spec["silent_after_seconds"]
            source.health_status = "healthy"
            source.silent_since = None
            if name == "demo-collector":
                source.last_seen = SOURCE_CHECK_NOW - timedelta(hours=2)
            source.save(
                update_fields=[
                    "is_active",
                    "silent_after_seconds",
                    "health_status",
                    "silent_since",
                    "last_seen",
                ]
            )
            sources[name] = source
        return sources

    def _seed_pipeline(self, sources):
        linux_source = sources["demo-baseline-linux"]
        web_source = sources["demo-baseline-web"]

        login_records = []
        history_start = PROFILE_NOW - timedelta(days=14)
        for day in range(14):
            day_start = history_start + timedelta(days=day)
            if day_start.weekday() >= 5:
                continue
            for hour in (9, 11, 13, 15):
                login_time = day_start.replace(hour=hour)
                if login_time < history_start:
                    continue
                login_records.append(
                    _login_record(login_time, "alice", "203.0.113.10")
                )
                login_records.append(
                    _login_record(login_time, "bob", "203.0.113.11")
                )

        self._process_records(linux_source, login_records)
        update_login_profiles(PROFILE_NOW)

        off_hours = _login_record(
            datetime(2026, 1, 15, 3, 10, tzinfo=timezone.utc),
            "alice",
            "198.51.100.99",
        )
        self._process_records(linux_source, [off_hours])

        web_records = []
        for bucket in range(288):
            bucket_start = VOLUME_START + timedelta(minutes=5 * bucket)
            for request in range(5):
                web_records.append(
                    _web_record(
                        bucket_start + timedelta(seconds=request),
                        bucket * 5 + request,
                    )
                )
        burst_start = VOLUME_START + timedelta(minutes=5 * 288)
        for request in range(400):
            web_records.append(
                _web_record(
                    burst_start + timedelta(seconds=request),
                    1440 + request,
                )
            )
        self._process_records(web_source, web_records)

        internal_before = set(
            Event.objects.filter(source__name="gridwatch-internal").values_list(
                "pk",
                flat=True,
            )
        )
        scan_new_logins()
        check_volume(VOLUME_NOW)
        check_sources(SOURCE_CHECK_NOW)

        internal_after = set(
            Event.objects.filter(source__name="gridwatch-internal").values_list(
                "pk",
                flat=True,
            )
        )
        for event in Event.objects.filter(pk__in=internal_after - internal_before):
            event.extra = {**event.extra, "demo": True}
            event.save(update_fields=["extra"])

    @staticmethod
    def _process_records(source, records):
        for offset in range(0, len(records), 50):
            process_raw_events.run(
                source.pk,
                records[offset : offset + 50],
            )

    @staticmethod
    def _reset_demo_data():
        demo_source_ids = list(
            Source.objects.filter(name__in=DEMO_SOURCE_NAMES).values_list(
                "pk",
                flat=True,
            )
        )
        demo_event_ids = set(
            Event.objects.filter(source_id__in=demo_source_ids).values_list(
                "pk",
                flat=True,
            )
        )
        demo_event_ids.update(
            Event.objects.filter(
                source__name="gridwatch-internal",
                extra__demo=True,
            ).values_list("pk", flat=True)
        )
        if not demo_event_ids:
            source_count = len(demo_source_ids)
            with transaction.atomic():
                Source.objects.filter(pk__in=demo_source_ids).delete()
            return 0, 0, 0, source_count

        candidate_alerts = Alert.objects.filter(
            events__pk__in=demo_event_ids
        ).distinct()
        demo_alert_ids = [
            alert.pk
            for alert in candidate_alerts
            if not alert.events.exclude(pk__in=demo_event_ids).exists()
        ]
        candidate_cases = Case.objects.filter(
            alerts__pk__in=demo_alert_ids
        ).distinct()
        demo_case_ids = []
        for case in candidate_cases:
            linked_alert_ids = set(case.alerts.values_list("pk", flat=True))
            if linked_alert_ids and linked_alert_ids <= set(demo_alert_ids):
                demo_case_ids.append(case.pk)

        event_count = len(demo_event_ids)
        alert_count = len(demo_alert_ids)
        case_count = len(demo_case_ids)
        source_count = len(demo_source_ids)
        with transaction.atomic():
            Case.objects.filter(pk__in=demo_case_ids).delete()
            Alert.objects.filter(pk__in=demo_alert_ids).delete()
            Event.objects.filter(pk__in=demo_event_ids).delete()
            Source.objects.filter(pk__in=demo_source_ids).delete()
        return alert_count, event_count, case_count, source_count
