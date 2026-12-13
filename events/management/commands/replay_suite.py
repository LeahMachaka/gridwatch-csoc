import json
import re
from datetime import datetime
from datetime import timezone as datetime_timezone
from io import StringIO
from pathlib import Path

import yaml
from django.conf import settings
from django.core.management import call_command
from django.core.management.base import BaseCommand, CommandError
from django.utils import timezone
from requests.exceptions import RequestException

from events.management.commands import replay_live
from events.models import Alert

START_MARKER = "<!-- replay-suite:start -->"
END_MARKER = "<!-- replay-suite:end -->"
TABLE_HEADERS = (
    "Scenario",
    "Source types",
    "Expected rule(s)",
    "Detected (Y/N)",
    "Time to detect (s)",
    "Unexpected alerts",
    "Events posted",
    "Notes",
)
REPLAY_RESULT_RE = re.compile(
    r"^(?P<rule>[^|]+) \| (?P<group>[^|]+) \| "
    r"(?P<found>yes|no) \| (?P<seconds>-|\d+(?:\.\d+)?)$"
)
EVENTS_POSTED_RE = re.compile(r"^Events posted: (?P<count>\d+)$")


def _utc_timestamp():
    return (
        datetime.now(datetime_timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )


def _resolve_path(value):
    path = Path(value)
    if not path.is_absolute():
        path = Path(settings.BASE_DIR) / path
    return path


def _write_text(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _scenario_names(value):
    if value is None:
        scenario_dir = Path(settings.BASE_DIR) / "tests" / "replay" / "scenarios"
        return sorted(
            path.stem
            for path in scenario_dir.glob("*.yml")
            if path.stem.startswith(("win_", "fw_"))
        )

    names = [name.strip() for name in value.split(",") if name.strip()]
    if not names:
        raise CommandError("--scenarios must contain at least one name.")
    for name in names:
        if Path(name).name != name:
            raise CommandError("Scenario names cannot contain paths.")
    return list(dict.fromkeys(names))


def _load_scenario(name):
    scenario_path = (
        Path(settings.BASE_DIR)
        / "tests"
        / "replay"
        / "scenarios"
        / f"{name}.yml"
    )
    if not scenario_path.is_file():
        raise CommandError(f"Scenario not found: {name}")
    with scenario_path.open(encoding="utf-8") as scenario_file:
        scenario = yaml.safe_load(scenario_file)
    if not isinstance(scenario, dict):
        raise CommandError(f"Scenario is invalid: {name}")
    return scenario


def _source_types(scenario):
    if scenario.get("format") == "mixed":
        log_path = (
            Path(settings.BASE_DIR)
            / "tests"
            / "replay"
            / "logs"
            / scenario["log"]
        )
        source_types = set()
        for line in log_path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            entry = json.loads(line)
            source_type = entry.get("source")
            if source_type:
                source_types.add(source_type)
        return sorted(source_types)

    source_type = scenario.get("source_type")
    return [source_type] if source_type else []


def _expected_pairs(scenario):
    expected = scenario.get("expect_alerts", [])
    if not isinstance(expected, list):
        raise CommandError("Scenario expect_alerts is invalid.")

    pairs = set()
    for item in expected:
        if not isinstance(item, dict):
            raise CommandError("Scenario expect_alerts is invalid.")
        rule_id = item.get("rule_id")
        group_key = item.get("group_key")
        if not rule_id or not group_key:
            raise CommandError("Scenario expect_alerts is invalid.")
        pairs.add((rule_id, group_key))
    return pairs


def _parse_replay_output(text):
    found = {}
    timings = {}
    events_posted = None
    for line in text.splitlines():
        match = REPLAY_RESULT_RE.match(line)
        if match:
            pair = (match.group("rule"), match.group("group"))
            found[pair] = match.group("found") == "yes"
            if match.group("seconds") != "-":
                timings[pair] = float(match.group("seconds"))
            continue

        match = EVENTS_POSTED_RE.match(line)
        if match:
            events_posted = int(match.group("count"))
    return found, timings, events_posted


def _query_replay_alerts(run_started):
    alerts = Alert.objects.filter(
        created_at__gte=run_started,
        events__source__name__startswith=replay_live.REPLAY_PREFIX,
    ).distinct()
    return {
        (alert.rule_id, alert.group_key)
        for alert in alerts
    }


def _failure_result(name, source_types=None, expected_rules=None):
    return {
        "scenario": name,
        "source_types": source_types or [],
        "expected_rules": expected_rules or [],
        "detected": False,
        "time_to_detect": None,
        "unexpected_alerts": [],
        "events_posted": None,
        "notes": "Replay failed.",
        "failed": True,
    }


def _run_scenario(name, wait):
    try:
        scenario = _load_scenario(name)
        source_types = _source_types(scenario)
        expected_pairs = _expected_pairs(scenario)
    except (
        CommandError,
        OSError,
        KeyError,
        TypeError,
        ValueError,
        json.JSONDecodeError,
        yaml.YAMLError,
    ):
        return _failure_result(name)

    expected_rules = sorted({rule_id for rule_id, _ in expected_pairs})
    run_started = timezone.now()
    output = StringIO()
    failed = False
    try:
        call_command(
            "replay_live",
            name,
            wait=wait,
            keep=True,
            stdout=output,
        )
    except (CommandError, OSError, RequestException):
        failed = True

    alert_pairs = _query_replay_alerts(run_started)
    replay_live._delete_replay_data(created_at=run_started)
    found, timings, events_posted = _parse_replay_output(output.getvalue())

    unexpected_pairs = alert_pairs - expected_pairs
    unexpected_rules = sorted({rule_id for rule_id, _ in unexpected_pairs})
    if expected_pairs:
        detected = not failed and all(found.get(pair) for pair in expected_pairs)
        time_to_detect = (
            max(timings[pair] for pair in expected_pairs if pair in timings)
            if any(pair in timings for pair in expected_pairs)
            else None
        )
    else:
        detected = not failed and not alert_pairs
        time_to_detect = None

    return {
        "scenario": name,
        "source_types": source_types,
        "expected_rules": expected_rules,
        "detected": detected,
        "time_to_detect": time_to_detect,
        "unexpected_alerts": unexpected_rules,
        "events_posted": events_posted,
        "notes": "Replay failed." if failed else "Synthetic replay completed.",
        "failed": failed or not detected,
    }


def _escape_markdown(value):
    return str(value).replace("|", "\\|")


def _render_table(results):
    lines = [
        "| " + " | ".join(TABLE_HEADERS) + " |",
        "| " + " | ".join("---" for _ in TABLE_HEADERS) + " |",
    ]
    for result in results:
        expected = (
            ", ".join(result["expected_rules"])
            if result["expected_rules"]
            else "no alerts expected"
        )
        source_types = ", ".join(result["source_types"]) or "N/A"
        unexpected = ", ".join(result["unexpected_alerts"]) or "none"
        time_to_detect = (
            f"{result['time_to_detect']:.3f}"
            if result["time_to_detect"] is not None
            else ""
        )
        events_posted = (
            str(result["events_posted"])
            if result["events_posted"] is not None
            else "N/A"
        )
        values = (
            result["scenario"],
            source_types,
            expected,
            "Y" if result["detected"] else "N",
            time_to_detect,
            unexpected,
            events_posted,
            result["notes"],
        )
        lines.append("| " + " | ".join(_escape_markdown(v) for v in values) + " |")
    return "\n".join(lines)


def _render_markdown(timestamp, table):
    return (
        "# Replay suite results\n\n"
        f"Generated at: `{timestamp}`\n\n"
        "This data is synthetic and replayed through the live pipeline.\n\n"
        f"{table}\n"
    )


def _update_results_content(text, table):
    start_count = text.count(START_MARKER)
    end_count = text.count(END_MARKER)
    if start_count == 1 and end_count == 1:
        start = text.index(START_MARKER) + len(START_MARKER)
        end = text.index(END_MARKER)
        return text[:start] + "\n" + table + "\n" + text[end:]
    if start_count or end_count:
        raise CommandError("Replay suite markers are incomplete.")

    section = (
        "\n\n## Windows and firewall results (generated)\n\n"
        "The table is generated by "
        "`python manage.py replay_suite --update-docs`.\n\n"
        "This data is synthetic, built from records and log lines shaped like "
        "real Windows events and real UFW output, and replayed through the live "
        "HTTP API, queue, worker and detection engine, so time to detect reflects "
        "the real pipeline but the data does not come from real machines.\n\n"
        f"{START_MARKER}\n{table}\n{END_MARKER}\n"
    )
    return text + section


class Command(BaseCommand):
    help = "Replay Windows and firewall scenarios through the live pipeline."

    def add_arguments(self, parser):
        parser.add_argument(
            "--scenarios",
            help="Comma-separated scenario names.",
        )
        parser.add_argument(
            "--wait",
            type=float,
            default=60,
            help="Seconds to wait for alerts.",
        )
        parser.add_argument(
            "--out",
            default="docs/generated/replay_suite.md",
            help="Markdown output path.",
        )
        parser.add_argument(
            "--json-out",
            default="docs/generated/replay_suite.json",
            help="JSON output path.",
        )
        parser.add_argument(
            "--update-docs",
            action="store_true",
            help="Update the generated results section.",
        )

    def handle(self, *args, **options):
        names = _scenario_names(options["scenarios"])
        results = [_run_scenario(name, options["wait"]) for name in names]
        timestamp = _utc_timestamp()
        table = _render_table(results)
        markdown = _render_markdown(timestamp, table)
        payload = {
            "generated_at": timestamp,
            "scenarios": results,
        }

        _write_text(_resolve_path(options["out"]), markdown)
        _write_text(
            _resolve_path(options["json_out"]),
            json.dumps(payload, indent=2, sort_keys=True) + "\n",
        )

        if options["update_docs"]:
            results_path = Path(settings.BASE_DIR) / "docs" / "results.md"
            text = results_path.read_text(encoding="utf-8")
            _write_text(results_path, _update_results_content(text, table))

        if any(result["failed"] for result in results):
            raise CommandError("One or more replay scenarios failed.")
