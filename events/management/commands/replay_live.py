import hashlib
import json
import re
import secrets
import time
from collections import Counter
from datetime import datetime, timedelta
from datetime import timezone as datetime_timezone
from pathlib import Path

import requests
import yaml
from django.conf import settings
from django.core.management import call_command
from django.core.management.base import BaseCommand, CommandError
from django.utils import timezone

from events.models import Alert, Event, Source, SourceType

LINE_SOURCE_TYPES = {
    SourceType.LINUX_AUTH,
    SourceType.WEB_ACCESS,
    SourceType.FIREWALL,
}
STRUCTURED_SOURCE_TYPES = {
    SourceType.WINDOWS_SECURITY,
    SourceType.SYSMON,
}
REPLAYABLE_SOURCE_TYPES = LINE_SOURCE_TYPES | STRUCTURED_SOURCE_TYPES
REPLAY_PREFIX = "replay-live-"
TIMESTAMP_PATTERN = re.compile(r"^(\S+)\s")


def _parse_datetime(value):
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=datetime_timezone.utc)
    return parsed


def _leading_timestamp(line):
    match = TIMESTAMP_PATTERN.match(line)
    if match is None:
        raise CommandError("A replay line does not start with an ISO timestamp.")
    try:
        return _parse_datetime(match.group(1))
    except ValueError as exc:
        raise CommandError("A replay line has an invalid ISO timestamp.") from exc


def _format_timestamp(value, original):
    formatted = value.isoformat()
    if original.endswith("Z"):
        formatted = formatted.replace("+00:00", "Z")
    return formatted


def _rewrite_leading_timestamp(line, shifted):
    match = TIMESTAMP_PATTERN.match(line)
    original = match.group(1)
    return f"{_format_timestamp(shifted, original)}{line[match.end(1):]}"


def _validate_repeat(entry):
    repeat = entry.get("repeat", 1)
    if isinstance(repeat, bool) or not isinstance(repeat, int) or repeat < 1:
        raise CommandError("A replay entry has an invalid repeat value.")
    return repeat


def _firewall_lines(entry):
    line = entry["line"]
    ports = entry.get("ports")
    if ports is None:
        return [line]
    if not isinstance(ports, list) or not ports:
        raise CommandError("A firewall replay entry has invalid ports.")

    lines = []
    for port in ports:
        if (
            isinstance(port, bool)
            or not isinstance(port, int)
            or not 1 <= port <= 65535
        ):
            raise CommandError("A firewall replay entry has an invalid port.")
        prefix, separator, _ = line.rpartition("DPT=")
        if not separator:
            raise CommandError("A firewall replay line lacks DPT.")
        lines.append(f"{prefix}DPT={port}")
    return lines


def _source_name(source_type):
    return f"{REPLAY_PREFIX}{source_type}"


def _delete_replay_data(created_at=None):
    alerts = Alert.objects.filter(
        events__source__name__startswith=REPLAY_PREFIX
    ).distinct()
    if created_at is not None:
        alerts = alerts.filter(created_at__gte=created_at)
    alert_count = alerts.count()
    alerts.delete()

    events = Event.objects.filter(source__name__startswith=REPLAY_PREFIX)
    event_count = events.count()
    events.delete()

    sources = Source.objects.filter(name__startswith=REPLAY_PREFIX)
    source_count = sources.count()
    sources.delete()
    return alert_count, event_count, source_count


class Command(BaseCommand):
    help = "Replay a scenario through the live ingestion pipeline."

    def add_arguments(self, parser):
        parser.add_argument("scenario")
        parser.add_argument(
            "--base-url",
            default="http://web:8000",
            help="Live GridWatch base URL.",
        )
        parser.add_argument(
            "--keep",
            action="store_true",
            help="Leave replay data in place.",
        )
        parser.add_argument(
            "--cleanup",
            action="store_true",
            help="Delete replay-live leftovers and exit.",
        )
        parser.add_argument(
            "--wait",
            type=float,
            default=60,
            help="Seconds to wait for alerts.",
        )

    def handle(self, *args, **options):
        if options["cleanup"]:
            counts = _delete_replay_data()
            self.stdout.write(
                "Deleted replay-live data: "
                f"alerts={counts[0]}, events={counts[1]}, sources={counts[2]}."
            )
            return

        scenario_name = options["scenario"]
        if Path(scenario_name).name != scenario_name:
            raise CommandError("Scenario must be a scenario name.")

        scenario_path = (
            Path(settings.BASE_DIR) / "tests" / "replay" / "scenarios"
            / f"{scenario_name}.yml"
        )
        if not scenario_path.is_file():
            raise CommandError(f"Scenario not found: {scenario_name}")

        with scenario_path.open(encoding="utf-8") as scenario_file:
            scenario = yaml.safe_load(scenario_file)
        records = self._load_records(scenario)
        if not records:
            raise CommandError("Scenario contains nothing replayable.")

        expected = {
            (item["rule_id"], item["group_key"])
            for item in scenario.get("expect_alerts", [])
        }
        source_types = {record[1] for record in records}
        sources = {}
        run_started = None
        cleanup_needed = False
        try:
            for source_type in sorted(source_types):
                token = secrets.token_urlsafe(32)
                token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
                source, _ = Source.objects.update_or_create(
                    name=_source_name(source_type),
                    defaults={
                        "source_type": source_type,
                        "token_hash": token_hash,
                        "is_active": True,
                    },
                )
                sources[source_type] = (source, token)
            cleanup_needed = True

            call_command("reset_detection_state", stdout=self.stdout)
            self.stdout.write("Cleared detection window state.")

            run_started = timezone.now()
            posted, status_counts = self._post_records(
                records,
                sources,
                options["base_url"],
            )

            alerts = self._poll_alerts(
                expected,
                run_started,
                options["wait"],
            )
            self._print_results(
                expected,
                alerts,
                posted,
                status_counts,
                run_started,
            )

            unexpected = {
                (alert.rule_id, alert.group_key)
                for alert in alerts
                if (alert.rule_id, alert.group_key) not in expected
            }
            missing = expected - {
                (alert.rule_id, alert.group_key)
                for alert in alerts
            }
            if missing or unexpected:
                raise CommandError(
                    "Expected alerts are missing or unexpected alerts were created."
                )
        finally:
            if not options["keep"] and cleanup_needed:
                _delete_replay_data(created_at=run_started)

    def _load_records(self, scenario):
        replay_dir = Path(settings.BASE_DIR) / "tests" / "replay"
        log_path = replay_dir / "logs" / scenario["log"]
        if not log_path.is_file():
            raise CommandError(f"Scenario log not found: {scenario['log']}")

        if scenario.get("format") == "mixed":
            entries = [
                json.loads(line)
                for line in log_path.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            return self._load_mixed_entries(entries)

        source_type = scenario.get("source_type")
        if source_type not in REPLAYABLE_SOURCE_TYPES:
            raise CommandError("Scenario source type is not replayable.")
        host = scenario.get("host")
        records = []
        for line in log_path.read_text(encoding="utf-8").splitlines():
            if not line:
                continue
            timestamp = _leading_timestamp(line)
            records.append((timestamp, source_type, line, host))
        return self._shift_records(records)

    def _load_mixed_entries(self, entries):
        records = []
        for entry in entries:
            if "health_check" in entry:
                self.stdout.write("Skipped health_check entry.")
                continue
            source_type = entry.get("source")
            if source_type == SourceType.SENSOR:
                self.stdout.write("Skipped sensor entry.")
                continue
            if source_type not in REPLAYABLE_SOURCE_TYPES:
                self.stdout.write(
                    f"Skipped unsupported source entry: {source_type or 'unknown'}."
                )
                continue

            repeat = _validate_repeat(entry)
            if source_type in LINE_SOURCE_TYPES:
                if source_type == SourceType.FIREWALL:
                    lines = _firewall_lines(entry)
                else:
                    lines = [entry["line"]]
                for line in lines:
                    timestamp = _leading_timestamp(line)
                    for _ in range(repeat):
                        records.append((timestamp, source_type, line, None))
            else:
                record = entry["record"]
                original = record.get("TimeCreated")
                if original is None:
                    original = entry["recv"]
                timestamp = _parse_datetime(original)
                for _ in range(repeat):
                    records.append((timestamp, source_type, record, None))

        return self._shift_records(records)

    def _shift_records(self, records):
        if not records:
            return []
        target_end = timezone.now() - timedelta(seconds=5)
        offset = target_end - max(record[0] for record in records)
        shifted = []
        for timestamp, source_type, payload, host in records:
            shifted_time = timestamp + offset
            if source_type in LINE_SOURCE_TYPES:
                line = _rewrite_leading_timestamp(payload, shifted_time)
                record = {
                    "message": line,
                    "timestamp": shifted_time.isoformat(),
                }
                if host is not None:
                    record["host"] = host
            else:
                record = dict(payload)
                original = payload.get("TimeCreated")
                if original is None:
                    original = shifted_time.isoformat()
                record["TimeCreated"] = _format_timestamp(
                    shifted_time,
                    original,
                )
            shifted.append((shifted_time, source_type, record))
        return sorted(shifted, key=lambda item: item[0])

    def _post_records(self, records, sources, base_url):
        url = f"{base_url.rstrip('/')}/api/ingest/"
        status_counts = Counter()
        posted = 0
        batches = []
        current_type = None
        current_batch = []
        for _, source_type, record in records:
            if current_type != source_type and current_batch:
                batches.append((current_type, current_batch))
                current_batch = []
            current_type = source_type
            current_batch.append(record)
            if len(current_batch) == 50:
                batches.append((source_type, current_batch))
                current_batch = []
        if current_batch:
            batches.append((current_type, current_batch))

        for source_type, batch in batches:
            source, token = sources[source_type]
            response = requests.post(
                url,
                json=batch,
                headers={"Authorization": f"Bearer {token}"},
                timeout=10,
            )
            status = response.status_code
            status_counts[status] += 1
            if status != 202:
                body = getattr(response, "text", "")
                body = body[:120].replace(token, "[REDACTED]")
                self.stdout.write(f"HTTP status {status}: {body}")
                self.stdout.write(
                    f"HTTP status counts: {self._format_status_counts(status_counts)}"
                )
                raise CommandError("Ingestion request failed.")
            posted += len(batch)
        return posted, status_counts

    def _poll_alerts(self, expected, run_started, wait):
        deadline = time.monotonic() + max(0, wait)
        alerts = []
        while True:
            alerts = list(
                Alert.objects.filter(created_at__gte=run_started).order_by(
                    "created_at",
                    "pk",
                )
            )
            found = {
                (alert.rule_id, alert.group_key)
                for alert in alerts
            }
            if expected and expected <= found:
                break
            if time.monotonic() >= deadline:
                break
            time.sleep(1)
        return alerts

    def _print_results(
        self,
        expected,
        alerts,
        posted,
        status_counts,
        run_started,
    ):
        alert_map = {}
        for alert in alerts:
            pair = (alert.rule_id, alert.group_key)
            alert_map.setdefault(pair, alert)

        self.stdout.write("rule_id | group_key | found | seconds_to_created_at")
        for rule_id, group_key in sorted(expected):
            alert = alert_map.get((rule_id, group_key))
            if alert is None:
                self.stdout.write(f"{rule_id} | {group_key} | no | -")
            else:
                seconds = max(
                    0,
                    (alert.created_at - run_started).total_seconds(),
                )
                self.stdout.write(
                    f"{rule_id} | {group_key} | yes | {seconds:.3f}"
                )

        self.stdout.write(f"Events posted: {posted}")
        self.stdout.write(
            f"HTTP status counts: {self._format_status_counts(status_counts)}"
        )
        self.stdout.write(
            "Data: synthetic scenario replayed through the live pipeline"
        )

    @staticmethod
    def _format_status_counts(status_counts):
        return ", ".join(
            f"{status}={count}"
            for status, count in sorted(status_counts.items())
        )
