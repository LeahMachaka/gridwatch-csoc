import hashlib
import secrets

from django.core.management.base import BaseCommand, CommandError

from events.models import Source, SourceType


class Command(BaseCommand):
    help = "Create an ingest source and display its token once."

    def add_arguments(self, parser):
        parser.add_argument("name")
        parser.add_argument(
            "source_type",
            choices=[value for value, _ in SourceType.choices],
        )

    def handle(self, *args, **options):
        name = options["name"]
        source_type = options["source_type"]
        if Source.objects.filter(name=name).exists():
            raise CommandError(f"A source named {name!r} already exists.")

        token = secrets.token_urlsafe(32)
        Source.objects.create(
            name=name,
            source_type=source_type,
            token_hash=hashlib.sha256(token.encode("utf-8")).hexdigest(),
        )
        self.stdout.write(
            self.style.WARNING(
                f"Source created. Token: {token}. It cannot be shown again."
            )
        )
