from django.conf import settings
from django.core.management.base import BaseCommand, CommandError

from events.retention import purge_old_events


class Command(BaseCommand):
    help = "Delete events older than the configured retention period."

    def add_arguments(self, parser):
        parser.add_argument(
            "--days",
            type=int,
            default=settings.EVENT_RETENTION_DAYS,
            help="Delete events older than this many days.",
        )
        parser.add_argument(
            "--dry-run",
            action="store_true",
            help="Report how many events would be deleted without deleting them.",
        )

    def handle(self, *args, **options):
        days = options["days"]
        if days <= 0:
            raise CommandError("--days must be greater than zero.")

        deleted_count = purge_old_events(days, dry_run=options["dry_run"])
        message = (
            f"{deleted_count} events would be deleted."
            if options["dry_run"]
            else f"Deleted {deleted_count} events."
        )
        self.stdout.write(message)
