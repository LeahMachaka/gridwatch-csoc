import csv
import io

from django.core.management.base import BaseCommand
from django.utils import timezone

from events.management.commands._time_options import parse_duration
from events.models import Alert

_HEADERS = (
    "id",
    "rule_id",
    "group_key",
    "severity",
    "status",
    "event_count",
    "first_event_time",
    "created_at",
    "seconds_to_created_at",
)


def _row(alert: Alert) -> tuple[str, ...]:
    seconds = (alert.created_at - alert.first_event_time).total_seconds()
    return (
        str(alert.pk),
        alert.rule_id,
        alert.group_key,
        alert.get_severity_display(),
        alert.get_status_display(),
        str(alert.event_count),
        alert.first_event_time.isoformat(),
        alert.created_at.isoformat(),
        f"{seconds:g}",
    )


class Command(BaseCommand):
    help = "Print a report of detection alerts."

    def add_arguments(self, parser):
        parser.add_argument("--since", help="Limit alerts to a relative duration.")
        parser.add_argument("--rule", help="Limit alerts to this rule ID.")
        parser.add_argument("--csv", action="store_true", help="Write CSV output.")

    def handle(self, *args, **options):
        queryset = Alert.objects.all().order_by("created_at", "pk")
        if options["since"]:
            duration = parse_duration(options["since"], "--since")
            queryset = queryset.filter(created_at__gte=timezone.now() - duration)
        if options["rule"]:
            queryset = queryset.filter(rule_id=options["rule"])

        rows = [_row(alert) for alert in queryset.iterator()]
        if options["csv"]:
            output = io.StringIO(newline="")
            writer = csv.writer(output)
            writer.writerow(_HEADERS)
            writer.writerows(rows)
            self.stdout.write(output.getvalue(), ending="")
            return

        widths = [
            max(len(header), *(len(row[index]) for row in rows))
            if rows
            else len(header)
            for index, header in enumerate(_HEADERS)
        ]
        self.stdout.write(
            "  ".join(
                header.ljust(widths[index])
                for index, header in enumerate(_HEADERS)
            )
        )
        self.stdout.write("  ".join("-" * width for width in widths))
        for row in rows:
            self.stdout.write(
                "  ".join(value.ljust(widths[index]) for index, value in enumerate(row))
            )
