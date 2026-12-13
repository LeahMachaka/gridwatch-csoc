import hashlib
import secrets

from django.core.management.base import BaseCommand, CommandError

from events.models import Source, SourceType

REPLAY_PREFIX = "replay-live-"


class Command(BaseCommand):
    help = "Set source silence monitoring."

    def add_arguments(self, parser):
        parser.add_argument("name")
        parser.add_argument(
            "--minutes",
            type=int,
            required=True,
            help="Silence threshold in minutes; 0 disables monitoring.",
        )

    def handle(self, *args, **options):
        minutes = options["minutes"]
        if minutes < 0:
            raise CommandError("--minutes must be zero or greater.")
        try:
            source = Source.objects.get(name=options["name"])
        except Source.DoesNotExist as exc:
            name = options["name"]
            source_type = (
                name[len(REPLAY_PREFIX):]
                if name.startswith(REPLAY_PREFIX)
                else None
            )
            valid_types = {value for value, _ in SourceType.choices}
            if source_type not in valid_types:
                raise CommandError("Source not found.") from exc
            source = Source.objects.create(
                name=name,
                source_type=source_type,
                token_hash=hashlib.sha256(secrets.token_bytes(32)).hexdigest(),
            )

        source.silent_after_seconds = minutes * 60 if minutes else None
        source.health_status = "healthy"
        source.silent_since = None
        source.save(
            update_fields=[
                "silent_after_seconds",
                "health_status",
                "silent_since",
            ]
        )
        self.stdout.write(
            f"Monitoring updated for {source.name}: "
            f"silent_after_seconds={source.silent_after_seconds}."
        )
