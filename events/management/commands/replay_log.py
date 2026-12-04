from collections import defaultdict
from pathlib import Path
from types import SimpleNamespace

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError

from events.detection.engine import DetectionEngine
from events.detection.rules import RuleValidationError, load_rules
from events.detection.state import MemoryWindowStore
from events.models import SourceType
from events.parsers import get_parser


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
                    for detection in engine.evaluate(event):
                        grouped[(detection.rule.id, detection.group_key)].append(
                            event.event_time
                        )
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
