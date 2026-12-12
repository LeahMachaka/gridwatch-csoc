import hashlib
import secrets
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from django.core.management.base import BaseCommand, CommandError
from django.db import transaction
from django.utils import timezone as django_timezone

from events.detection import state
from events.detection.engine import reset_engine
from events.detection.state import MemoryWindowStore
from events.models import Alert, Case, Event, Source, SourceType
from events.structured import ingest_structured_records
from events.tasks import evaluate_events, process_raw_events
from scripts.generate_endpoint_scenarios import (
    BASE_TIME,
    _logon_data,
    _windows_entry,
    build_scenarios,
)

DEMO_SOURCES = {
    "demo-win": SourceType.WINDOWS_SECURITY,
    "demo-sysmon": SourceType.SYSMON,
    "demo-fw": SourceType.FIREWALL,
}
HOST = "WIN-LAB01"


def _parse_datetime(value):
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _format_timestamp(value, original):
    formatted = value.isoformat()
    if original.endswith("Z"):
        formatted = formatted.replace("+00:00", "Z")
    return formatted


def _rewrite_line_timestamp(line, shifted):
    timestamp, separator, rest = line.partition(" ")
    if not separator:
        raise CommandError("A demo firewall line has no timestamp.")
    return f"{_format_timestamp(shifted, timestamp)} {rest}"


def _replace_dpt(line, port):
    prefix, separator, _ = line.rpartition("DPT=")
    if not separator:
        raise CommandError("A demo firewall line lacks DPT.")
    return f"{prefix}DPT={port}"


def _source_type(entry):
    return entry.get("source")


def _entry_timestamp(entry):
    if "recv" in entry:
        return _parse_datetime(entry["recv"])
    line = entry.get("line")
    if line is None:
        raise CommandError("A demo entry has no timestamp.")
    return _parse_datetime(line.partition(" ")[0])


def _shift_entry(entry, scenario_start):
    original = _entry_timestamp(entry)
    shifted = scenario_start + (original - BASE_TIME)
    repeat = entry.get("repeat", 1)
    if isinstance(repeat, bool) or not isinstance(repeat, int) or repeat < 1:
        raise CommandError("A demo entry has an invalid repeat value.")

    source_type = _source_type(entry)
    if source_type in {SourceType.WINDOWS_SECURITY, SourceType.SYSMON}:
        record = dict(entry["record"])
        record["TimeCreated"] = _format_timestamp(
            shifted,
            entry["record"]["TimeCreated"],
        )
        return [
            (source_type, record, shifted)
            for _ in range(repeat)
        ]

    if source_type != SourceType.FIREWALL:
        raise CommandError(f"Unsupported demo source: {source_type}")

    line = _rewrite_line_timestamp(entry["line"], shifted)
    ports = entry.get("ports")
    if ports is None:
        lines = [line]
    else:
        lines = [_replace_dpt(line, port) for port in ports]
    return [
        (source_type, current_line, shifted)
        for current_line in lines
        for _ in range(repeat)
    ]


class Command(BaseCommand):
    help = "Seed synthetic endpoint demo activity."

    def add_arguments(self, parser):
        parser.add_argument(
            "--reset",
            action="store_true",
            help="Remove only endpoint demo data.",
        )

    def handle(self, *args, **options):
        if options["reset"]:
            counts = self._reset_demo_data()
            self.stdout.write(
                "Removed endpoint demo data: "
                f"alerts={counts[0]}, events={counts[1]}, "
                f"cases={counts[2]}, sources={counts[3]}."
            )
            return

        sources = self._ensure_sources()
        if Event.objects.filter(source__in=sources.values()).exists():
            self.stdout.write("Endpoint demo data already exists.")
            return

        actions = self._build_actions()
        previous_store = state._store_override
        memory_store = MemoryWindowStore()
        state._store_override = memory_store
        reset_engine()
        try:
            self._process_actions(actions, sources)
        finally:
            memory_store.clear()
            state._store_override = previous_store
            reset_engine()

        self.stdout.write("Seeded endpoint demo activity across the last 72 hours.")

    def _ensure_sources(self):
        sources = {}
        for name, source_type in DEMO_SOURCES.items():
            token = secrets.token_urlsafe(32)
            token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
            source, _ = Source.objects.get_or_create(
                name=name,
                defaults={
                    "source_type": source_type,
                    "token_hash": token_hash,
                },
            )
            if source.source_type != source_type:
                raise CommandError(
                    f"Existing source {name!r} has the wrong source type."
                )
            sources[source_type] = source
        return sources

    def _build_actions(self):
        scenarios = build_scenarios()
        now = django_timezone.now().astimezone(timezone.utc)
        base_start = now - timedelta(hours=72)
        starts = {
            "win_benign": base_start + timedelta(hours=2),
            "win_bruteforce": base_start + timedelta(hours=10),
            "win_spraying": base_start + timedelta(hours=20),
            "win_success_after_failures": base_start + timedelta(hours=30),
            "win_scheduled_task": base_start + timedelta(hours=40),
            "win_persistence": base_start + timedelta(hours=50),
            "win_encoded_powershell": base_start + timedelta(hours=60),
            "fw_port_scan": base_start + timedelta(hours=68),
            "fw_benign": base_start + timedelta(hours=4),
        }

        benign_entries = scenarios["win_benign"][1]
        benign_entries.append(
            _windows_entry(
                5,
                4624,
                _logon_data("labadmin", 2, "203.0.113.65"),
            )
        )

        success_entries = scenarios["win_success_after_failures"][1]
        for entry in success_entries:
            entry["record"]["EventData"]["TargetUserName"] = "labuser"

        actions = []
        for scenario_name, scenario_start in starts.items():
            entries = scenarios[scenario_name][1]
            for entry in entries:
                actions.extend(_shift_entry(entry, scenario_start))
        actions.sort(key=lambda item: item[2])
        return actions

    def _process_actions(self, actions, sources):
        event_ids = []

        def process_demo_records(source_id, records):
            process_raw_events.run(source_id, records)

        with (
            patch(
                "django.db.transaction.on_commit",
                side_effect=lambda callback: callback(),
            ),
            patch(
                "events.structured.process_raw_events.delay",
                side_effect=process_demo_records,
            ),
            patch(
                "events.tasks.evaluate_events.delay",
                side_effect=lambda ids: event_ids.extend(ids),
            ),
            patch("events.notifications.notify_alert.delay"),
        ):
            for source_type, payload, received_at in actions:
                source = sources[source_type]
                if source_type in {
                    SourceType.WINDOWS_SECURITY,
                    SourceType.SYSMON,
                }:
                    ingest_structured_records(
                        source,
                        [payload],
                        received_at,
                    )
                else:
                    process_raw_events.run(
                        source.pk,
                        [
                            {
                                "message": payload,
                                "host": HOST,
                                "timestamp": received_at.isoformat(),
                                "extra": {"demo": True},
                            }
                        ],
                    )

            if event_ids:
                evaluate_events.run(event_ids)

    @staticmethod
    def _reset_demo_data():
        source_ids = list(
            Source.objects.filter(name__in=DEMO_SOURCES).values_list(
                "pk",
                flat=True,
            )
        )
        if not source_ids:
            return 0, 0, 0, 0

        candidate_alerts = Alert.objects.filter(
            events__source_id__in=source_ids
        ).distinct()
        demo_alert_ids = [
            alert.pk
            for alert in candidate_alerts
            if not alert.events.exclude(source_id__in=source_ids).exists()
        ]
        demo_alert_id_set = set(demo_alert_ids)
        candidate_cases = Case.objects.filter(
            alerts__pk__in=demo_alert_ids
        ).distinct()
        demo_case_ids = []
        for case in candidate_cases:
            linked_alert_ids = set(case.alerts.values_list("pk", flat=True))
            if linked_alert_ids and linked_alert_ids <= demo_alert_id_set:
                demo_case_ids.append(case.pk)

        alert_count = len(demo_alert_ids)
        event_count = Event.objects.filter(source_id__in=source_ids).count()
        case_count = len(demo_case_ids)
        source_count = len(source_ids)
        with transaction.atomic():
            Case.objects.filter(pk__in=demo_case_ids).delete()
            Alert.objects.filter(pk__in=demo_alert_ids).delete()
            Event.objects.filter(source_id__in=source_ids).delete()
            Source.objects.filter(pk__in=source_ids).delete()
        return alert_count, event_count, case_count, source_count
