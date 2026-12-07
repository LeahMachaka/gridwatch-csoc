import re
from pathlib import Path

from django.core.management.base import BaseCommand, CommandError
from django.utils import timezone
from django.utils.dateparse import parse_datetime

from events.management.commands._time_options import parse_duration
from events.models import Event, SourceType


class Command(BaseCommand):
    help = "Export stored raw event log lines to a UTF-8 text file."

    def add_arguments(self, parser):
        parser.add_argument(
            "--source-type",
            required=True,
            choices=[value for value, _ in SourceType.choices],
        )
        parser.add_argument("--since", help="Only include events in this duration.")
        parser.add_argument(
            "--until",
            help="Only include events at or before this ISO 8601 timestamp.",
        )
        parser.add_argument("--host", help="Filter by event host or device.")
        parser.add_argument("--grep", help="Regular expression applied to raw text.")
        parser.add_argument("--limit", type=int, default=2000)
        parser.add_argument("--out", required=True, type=Path)
        parser.add_argument("--force", action="store_true")

    def handle(self, *args, **options):
        output_path = options["out"]
        if output_path.exists() and not options["force"]:
            raise CommandError(
                f"Output file already exists: {output_path}. Use --force to overwrite."
            )
        if options["limit"] <= 0:
            raise CommandError("--limit must be greater than zero.")

        queryset = Event.objects.filter(source_type=options["source_type"])
        if options["since"]:
            duration = parse_duration(options["since"], "--since")
            queryset = queryset.filter(event_time__gte=timezone.now() - duration)
        if options["until"]:
            until = parse_datetime(options["until"])
            if until is None or timezone.is_naive(until):
                raise CommandError(
                    "--until must be an ISO 8601 timestamp with a timezone."
                )
            queryset = queryset.filter(event_time__lte=until)
        if options["host"]:
            queryset = queryset.filter(host_or_device=options["host"])

        grep = None
        if options["grep"]:
            try:
                grep = re.compile(options["grep"])
            except re.error as exc:
                raise CommandError(f"Invalid --grep regular expression: {exc}") from exc

        if output_path.exists() and output_path.is_dir():
            raise CommandError(f"Output path is a directory: {output_path}")
        try:
            output_path.parent.mkdir(parents=True, exist_ok=True)
            written = 0
            with output_path.open("w", encoding="utf-8", newline="\n") as output:
                events = queryset.order_by("event_time", "pk").iterator()
                for event in events:
                    if grep is not None and grep.search(event.raw) is None:
                        continue
                    output.write(event.raw.replace("\r", "\\r").replace("\n", "\\n"))
                    output.write("\n")
                    written += 1
                    if written >= options["limit"]:
                        break
        except (OSError, UnicodeError) as exc:
            raise CommandError(
                f"Could not write output file {output_path}: {exc}"
            ) from exc

        self.stdout.write(f"Wrote {written} lines to {output_path}.")
