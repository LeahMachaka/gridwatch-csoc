import json
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError

from events.detection.engine import DetectionEngine
from events.detection.rules import RuleValidationError, load_rules
from events.detection.state import MemoryWindowStore
from events.models import SourceType
from events.parsers import generic, get_parser
from events.structured import ingest_structured_records


class Command(BaseCommand):
    help = "Replay a log file through the detection rules without database writes."

    def add_arguments(self, parser):
        parser.add_argument("path", type=Path)
        parser.add_argument(
            "--source-type",
            required=True,
            choices=[value for value, _ in SourceType.choices],
        )
        parser.add_argument("--host", required=True)

    def handle(self, *args, **options):
        path = options["path"]
        source_type = options["source_type"]
        host = options["host"]
        if not path.is_file():
            raise CommandError(f"Log file does not exist: {path}")

        try:
            rules = load_rules(settings.RULES_DIR)
        except RuleValidationError as exc:
            raise CommandError(str(exc)) from exc

        engine = DetectionEngine(rules, MemoryWindowStore())
        parser = get_parser(source_type)
        grouped = defaultdict(list)

        try:
            with path.open(encoding="utf-8") as log_file:
                if source_type in {
                    SourceType.WINDOWS_SECURITY,
                    SourceType.SYSMON,
                }:
                    self._replay_structured(
                        log_file,
                        source_type,
                        parser,
                        engine,
                        grouped,
                    )
                else:
                    for event_id, raw in enumerate(log_file, start=1):
                        raw = raw.rstrip("\r\n")
                        parsed = parser(raw, host)
                        if parsed is None:
                            continue
                        event = SimpleNamespace(
                            pk=event_id,
                            source_type=source_type,
                            host_or_device=parsed.get("host_or_device", host),
                            event_time=parsed["event_time"],
                            category=parsed["category"],
                            action=parsed["action"],
                            outcome=parsed.get("outcome", "unknown"),
                            user=parsed.get("user"),
                            src_ip=parsed.get("src_ip"),
                            dst_ip=parsed.get("dst_ip"),
                            severity=parsed.get("severity", 0),
                            raw=raw,
                            extra=parsed.get("extra", {}),
                        )
                        self._evaluate_event(engine, grouped, event)
        except (OSError, UnicodeError) as exc:
            raise CommandError(f"Could not read log file {path}: {exc}") from exc

        if not grouped:
            self.stdout.write("No detections.")
            return

        self.stdout.write(
            "Rule ID  Group key  Count  First event time  Last event time"
        )
        for (rule_id, group_key), event_times in sorted(grouped.items()):
            ordered_times = sorted(event_times)
            self.stdout.write(
                f"{rule_id}  {group_key}  {len(event_times)}  "
                f"{ordered_times[0].isoformat()}  {ordered_times[-1].isoformat()}"
            )

    def _replay_structured(self, log_file, source_type, parser, engine, grouped):
        records = []
        for line_number, line in enumerate(log_file, start=1):
            try:
                record = json.loads(line)
            except json.JSONDecodeError as exc:
                raise CommandError(
                    f"Invalid JSON on line {line_number}."
                ) from exc
            records.append(record)

        queued_records = []

        def capture_records(source_id, records):
            queued_records.extend(records)

        source = SimpleNamespace(pk=0)
        with (
            patch(
                "events.structured.transaction.on_commit",
                side_effect=lambda callback: callback(),
            ),
            patch(
                "events.structured.process_raw_events.delay",
                side_effect=capture_records,
            ),
        ):
            ingest_structured_records(
                source,
                records,
                datetime.now(timezone.utc),
            )

        for event_id, record in enumerate(queued_records, start=1):
            raw = record["message"]
            parsed = parser(raw, record.get("host"))
            if parsed is None:
                parsed = generic.parse(raw, record.get("host"))
            event_time = datetime.fromisoformat(record["timestamp"])
            event = SimpleNamespace(
                pk=event_id,
                source_type=source_type,
                host_or_device=(
                    record.get("host")
                    or parsed.get("host_or_device")
                    or "unknown"
                ),
                event_time=event_time,
                category=parsed["category"],
                action=parsed["action"],
                outcome=parsed.get("outcome", "unknown"),
                user=parsed.get("user"),
                src_ip=parsed.get("src_ip"),
                dst_ip=parsed.get("dst_ip"),
                severity=parsed.get("severity", 0),
                raw=raw,
                extra=parsed.get("extra", {}),
            )
            self._evaluate_event(engine, grouped, event)

    @staticmethod
    def _evaluate_event(engine, grouped, event):
        for detection in engine.evaluate(event):
            grouped[(detection.rule.id, detection.group_key)].append(
                event.event_time
            )
