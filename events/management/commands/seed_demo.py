import hashlib
import secrets
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from django.core.management.base import BaseCommand, CommandError
from django.db import transaction
from django.utils import timezone as django_timezone

from events.demo_logs import HOST, build_scenarios
from events.detection import state
from events.detection.engine import reset_engine
from events.detection.state import MemoryWindowStore
from events.models import Alert, Case, Event, Source, SourceType
from events.tasks import evaluate_events, process_raw_events

_DEMO_SOURCES = {
    "demo-linux": SourceType.LINUX_AUTH,
    "demo-web": SourceType.WEB_ACCESS,
}
_ATTACK_SCENARIOS = (
    "ssh_bruteforce",
    "password_spraying",
    "success_after_failures",
    "sudo_failures",
    "new_user",
    "web_scan",
    "sqli",
    "traversal",
)


class Command(BaseCommand):
    help = "Seed the database with synthetic demo events and alerts."

    def add_arguments(self, parser):
        parser.add_argument("--reset", action="store_true")
        parser.add_argument("--yes", action="store_true")
        parser.add_argument("--days", type=int, default=3)

    def handle(self, *args, **options):
        days = options["days"]
        if days < 1:
            raise CommandError("--days must be at least 1.")
        if options["reset"] and not options["yes"]:
            self.stdout.write(
                self.style.WARNING(
                    "This removes demo events, alerts, and cases from the database."
                )
            )
            confirmation = input("Continue? [y/N] ").strip().lower()
            if confirmation not in {"y", "yes"}:
                raise CommandError("Demo reset cancelled.")

        sources = self._ensure_sources()
        if options["reset"]:
            self._reset_demo_data(sources.values())

        self._seed_events(sources, days)
        self.stdout.write(
            self.style.SUCCESS(f"Seeded demo activity across the last {days} day(s).")
        )

    def _ensure_sources(self):
        sources = {}
        for name, source_type in _DEMO_SOURCES.items():
            token = secrets.token_urlsafe(32)
            source, created = Source.objects.get_or_create(
                name=name,
                defaults={
                    "source_type": source_type,
                    "token_hash": hashlib.sha256(token.encode("utf-8")).hexdigest(),
                },
            )
            if source.source_type != source_type:
                raise CommandError(
                    f"Existing source {name!r} has the wrong source type."
                )
            sources[source_type] = source
        return sources

    def _reset_demo_data(self, sources):
        source_ids = [source.pk for source in sources]
        if not source_ids:
            return

        candidate_alerts = Alert.objects.filter(
            events__source_id__in=source_ids
        ).distinct()
        demo_alert_ids = [
            alert.pk
            for alert in candidate_alerts
            if not alert.events.exclude(source_id__in=source_ids).exists()
        ]
        demo_alert_id_set = set(demo_alert_ids)
        candidate_cases = Case.objects.filter(alerts__pk__in=demo_alert_ids).distinct()
        demo_case_ids = []
        for case in candidate_cases:
            linked_alert_ids = set(case.alerts.values_list("pk", flat=True))
            if linked_alert_ids and linked_alert_ids <= demo_alert_id_set:
                demo_case_ids.append(case.pk)

        with transaction.atomic():
            Case.objects.filter(pk__in=demo_case_ids).delete()
            Alert.objects.filter(pk__in=demo_alert_ids).delete()
            Event.objects.filter(source_id__in=source_ids).delete()

    def _seed_events(self, sources, days):
        now = django_timezone.now().astimezone(timezone.utc)
        span_seconds = days * 24 * 60 * 60
        scenario_count = len(_ATTACK_SCENARIOS) + 2
        base_start = now - timedelta(days=days)
        scheduled = []
        for index, scenario_id in enumerate(
            (*_ATTACK_SCENARIOS, "benign_linux", "benign_web")
        ):
            offset = int(span_seconds * (index + 0.5) / scenario_count)
            scenario_base = base_start + timedelta(seconds=offset)
            scenario = build_scenarios(scenario_base)[scenario_id]
            source = sources[scenario["source_type"]]
            scheduled.extend(
                (self._line_time(line), source, line) for line in scenario["lines"]
            )
        scheduled.sort(key=lambda item: item[0])

        previous_store = state._store_override
        memory_store = MemoryWindowStore()
        state._store_override = memory_store
        reset_engine()
        event_ids = []
        try:
            with patch(
                "events.tasks.evaluate_events.delay",
                side_effect=lambda ids: event_ids.extend(ids),
            ):
                for _, source, line in scheduled:
                    process_raw_events.run(
                        source.pk,
                        [
                            {
                                "message": line,
                                "host": HOST,
                                "extra": {"demo": True},
                            }
                        ],
                    )
            if event_ids:
                evaluate_events.run(event_ids)
        finally:
            memory_store.clear()
            state._store_override = previous_store
            reset_engine()

    @staticmethod
    def _line_time(line):
        timestamp = line.split(" ", 1)[0]
        return datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
