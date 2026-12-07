from django.conf import settings
from django.core.management.base import BaseCommand, CommandError

from events.detection.rules import RuleValidationError, load_rules


class Command(BaseCommand):
    help = "Validate detection rules and list their metadata."

    def handle(self, *args, **options):
        try:
            rules = load_rules(settings.RULES_DIR)
        except RuleValidationError as exc:
            raise CommandError(str(exc)) from exc

        headers = ("ID", "Title", "Type", "Severity", "Technique", "Enabled")
        rows = [
            (
                rule.id,
                rule.title,
                rule.type,
                rule.severity,
                rule.attack.technique_id if rule.attack else "-",
                "yes" if rule.enabled else "no",
            )
            for rule in rules
        ]
        widths = [
            max(len(header), *(len(row[index]) for row in rows))
            if rows
            else len(header)
            for index, header in enumerate(headers)
        ]
        self.stdout.write(
            "  ".join(
                header.ljust(widths[index]) for index, header in enumerate(headers)
            )
        )
        self.stdout.write("  ".join("-" * width for width in widths))
        for row in rows:
            self.stdout.write(
                "  ".join(value.ljust(widths[index]) for index, value in enumerate(row))
            )
