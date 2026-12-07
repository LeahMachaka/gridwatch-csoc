import redis
from django.conf import settings
from django.core.management.base import BaseCommand, CommandError

from events.detection.state import RedisWindowStore
from events.models import Alert


class Command(BaseCommand):
    help = "Delete detection window state from Redis."

    def add_arguments(self, parser):
        parser.add_argument(
            "--alerts",
            action="store_true",
            help="Also delete every alert after confirmation.",
        )
        parser.add_argument(
            "--yes",
            action="store_true",
            help="Skip the confirmation before deleting alerts.",
        )

    def handle(self, *args, **options):
        client = redis.Redis.from_url(settings.REDIS_URL)
        prefix = RedisWindowStore.prefix
        deleted_keys = 0
        batch = []
        for key in client.scan_iter(match=f"{prefix}*"):
            batch.append(key)
            if len(batch) == 500:
                deleted_keys += client.delete(*batch)
                batch.clear()
        if batch:
            deleted_keys += client.delete(*batch)

        self.stdout.write(f"Deleted {deleted_keys} detection state keys.")
        if options["alerts"]:
            if not options["yes"]:
                self.stdout.write("This will permanently delete every alert.")
                try:
                    confirmation = input("Continue? [y/N]: ")
                except EOFError as exc:
                    raise CommandError("Confirmation was not provided.") from exc
                if confirmation.strip().lower() not in {"y", "yes"}:
                    self.stdout.write("Alert deletion cancelled.")
                    return

            alert_count = Alert.objects.count()
            Alert.objects.all().delete()
            self.stdout.write(f"Deleted {alert_count} alert records.")
