import re
import subprocess
import sys
from pathlib import Path

import yaml
from django.apps import apps
from django.conf import settings
from django.core.management.base import BaseCommand, CommandError

from events.detection.rules import RuleValidationError, load_rules

_TEST_COUNT_RE = re.compile(r"(?m)^(\d+) tests? collected")


def count_rules():
    try:
        rules = load_rules(settings.RULES_DIR)
    except RuleValidationError as exc:
        raise CommandError(str(exc)) from exc

    folder_counts = {}
    rules_dir = Path(settings.RULES_DIR)
    for path in rules_dir.rglob("*"):
        if path.is_file() and path.suffix.lower() in {".yml", ".yaml"}:
            folder = path.relative_to(rules_dir).parts[0]
            folder_counts[folder] = folder_counts.get(folder, 0) + 1

    return {
        "folder_counts": dict(sorted(folder_counts.items())),
        "total": len(rules),
        "techniques": {
            rule.attack.technique_id
            for rule in rules
            if rule.attack is not None
        },
        "tactics": {
            rule.attack.tactic
            for rule in rules
            if rule.attack is not None
        },
        "custom": sum(rule.attack is None for rule in rules),
    }


def count_replay_scenarios():
    scenario_dir = Path(settings.BASE_DIR) / "tests" / "replay" / "scenarios"
    counts = {"line_based": 0, "mixed": 0}
    for path in scenario_dir.glob("*.yml"):
        with path.open(encoding="utf-8") as scenario_file:
            scenario = yaml.safe_load(scenario_file)
        if isinstance(scenario, dict) and scenario.get("format") == "mixed":
            counts["mixed"] += 1
        else:
            counts["line_based"] += 1
    return counts


def count_tests():
    result = subprocess.run(
        [sys.executable, "-m", "pytest", "--collect-only", "-q"],
        cwd=settings.BASE_DIR,
        capture_output=True,
        text=True,
        check=False,
    )
    output = result.stdout + result.stderr
    match = _TEST_COUNT_RE.search(output)
    if result.returncode != 0:
        raise CommandError(
            "pytest collection failed."
        )
    if match is None:
        raise CommandError(
            "Could not read the pytest collection count."
        )
    return int(match.group(1))


def count_management_commands():
    command_dir = (
        Path(settings.BASE_DIR)
        / "events"
        / "management"
        / "commands"
    )
    return sum(
        path.is_file()
        and path.suffix == ".py"
        and path.name != "__init__.py"
        and not path.name.startswith("_")
        for path in command_dir.iterdir()
    )


def count_models():
    return len(list(apps.get_app_config("events").get_models()))


def count_migrations():
    migration_dir = Path(settings.BASE_DIR) / "events" / "migrations"
    return sum(
        path.is_file()
        and path.suffix == ".py"
        and path.name != "__init__.py"
        for path in migration_dir.iterdir()
    )


def _python_files(directory):
    return [
        path
        for path in directory.rglob("*.py")
        if "__pycache__" not in path.parts
        and ".git" not in path.parts
        and "captures" not in path.parts
    ]


def count_python_files():
    return len(_python_files(Path(settings.BASE_DIR)))


def count_python_lines():
    event_dir = Path(settings.BASE_DIR) / "events"
    return sum(
        len(path.read_text(encoding="utf-8").splitlines())
        for path in _python_files(event_dir)
    )


def count_celery_tasks():
    from config.celery import app

    return len(app.conf.beat_schedule)


def count_source_types():
    source_model = apps.get_model("events", "Source")
    return len(source_model._meta.get_field("source_type").choices)


def _rows(stats):
    rows = []
    for folder, count in stats["rules"]["folder_counts"].items():
        rows.append((f"Rules: {folder}", count))
    rows.extend(
        [
            ("Rules: total", stats["rules"]["total"]),
            ("ATT&CK techniques", len(stats["rules"]["techniques"])),
            ("ATT&CK tactics", len(stats["rules"]["tactics"])),
            ("Custom rules", stats["rules"]["custom"]),
            ("Replay: line based", stats["replay"]["line_based"]),
            ("Replay: mixed", stats["replay"]["mixed"]),
            ("Source types", stats["source_types"]),
            ("Tests", stats["tests"]),
            ("Management commands", stats["management_commands"]),
            ("Models", stats["models"]),
            ("Migrations", stats["migrations"]),
            ("Python source files", stats["python_files"]),
            ("Python lines in events", stats["python_lines"]),
            ("Celery periodic tasks", stats["celery_tasks"]),
        ]
    )
    return rows


def _plain_table(rows):
    metric_width = max(len(row[0]) for row in rows)
    lines = [
        f"{'Metric'.ljust(metric_width)}  Count",
        f"{'-' * metric_width}  -----",
    ]
    lines.extend(
        f"{metric.ljust(metric_width)}  {count}"
        for metric, count in rows
    )
    return "\n".join(lines)


def _markdown_table(rows):
    lines = ["| Metric | Count |", "|---|---:|"]
    lines.extend(f"| {metric} | {count} |" for metric, count in rows)
    return "\n".join(lines)


class Command(BaseCommand):
    help = "Print verifiable project statistics."

    def add_arguments(self, parser):
        parser.add_argument(
            "--markdown",
            action="store_true",
            help="Print one Markdown table.",
        )
        parser.add_argument(
            "--skip-tests",
            action="store_true",
            help="Do not collect pytest tests.",
        )

    def handle(self, *args, **options):
        rules = count_rules()
        replay = count_replay_scenarios()
        tests = "skipped" if options["skip_tests"] else count_tests()
        stats = {
            "rules": rules,
            "replay": replay,
            "source_types": count_source_types(),
            "tests": tests,
            "management_commands": count_management_commands(),
            "models": count_models(),
            "migrations": count_migrations(),
            "python_files": count_python_files(),
            "python_lines": count_python_lines(),
            "celery_tasks": count_celery_tasks(),
        }
        rows = _rows(stats)
        output = _markdown_table(rows) if options["markdown"] else _plain_table(rows)
        self.stdout.write(output)
