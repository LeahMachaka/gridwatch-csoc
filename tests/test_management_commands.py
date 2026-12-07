import csv
import io
from datetime import timedelta

import pytest
from django.core.management import call_command
from django.core.management.base import CommandError
from django.utils import timezone

from events.models import Alert, Event, Source, SourceType


@pytest.fixture
def command_source(db):
    return Source.objects.create(
        name="management-command-source",
        source_type=SourceType.LINUX_AUTH,
        token_hash="a" * 64,
    )


def create_event(source, raw, event_time=None, **overrides):
    values = {
        "event_time": event_time or timezone.now(),
        "domain": Event.Domain.IT,
        "source": source,
        "source_type": source.source_type,
        "host_or_device": "NetworkSec-Lab",
        "category": "authentication",
        "action": "login_failed",
        "outcome": Event.Outcome.FAILURE,
        "user": "analyst",
        "src_ip": "203.0.113.10",
        "severity": 3,
        "raw": raw,
        "extra": {},
    }
    values.update(overrides)
    return Event.objects.create(**values)


def create_alert(source, event, **overrides):
    values = {
        "rule_id": "LNX-001",
        "rule_title": "SSH brute force",
        "severity": Alert.Severity.HIGH,
        "attack_technique": "T1110.001",
        "group_key": "src_ip=203.0.113.10,user=analyst",
        "status": Alert.Status.NEW,
        "summary": "Repeated login failures.",
        "first_event_time": event.event_time,
        "last_event_time": event.event_time,
        "event_count": 5,
    }
    values.update(overrides)
    return Alert.objects.create(**values)


@pytest.mark.django_db
def test_alert_report_table_and_filters(command_source):
    event_time = timezone.now() - timedelta(seconds=12)
    event = create_event(command_source, "failed login", event_time)
    create_alert(command_source, event)
    other_event = create_event(command_source, "other failure")
    create_alert(
        command_source,
        other_event,
        rule_id="LNX-004",
        group_key="user=analyst",
    )
    output = io.StringIO()

    call_command("alert_report", "--since=2h", "--rule=LNX-001", stdout=output)

    text = output.getvalue()
    assert "rule_id" in text
    assert "seconds_to_created_at" in text
    assert "LNX-001" in text
    assert "src_ip=203.0.113.10,user=analyst" in text
    assert "LNX-004" not in text
    assert "12" in text


@pytest.mark.django_db
def test_alert_report_csv_has_requested_columns(command_source):
    event = create_event(command_source, "failed login")
    create_alert(command_source, event)
    output = io.StringIO()

    call_command("alert_report", "--csv", stdout=output)

    rows = list(csv.reader(io.StringIO(output.getvalue())))
    assert rows[0] == [
        "id",
        "rule_id",
        "group_key",
        "severity",
        "status",
        "event_count",
        "first_event_time",
        "created_at",
        "seconds_to_created_at",
    ]
    assert rows[1][1:6] == [
        "LNX-001",
        "src_ip=203.0.113.10,user=analyst",
        "High",
        "New",
        "5",
    ]


def test_alert_report_rejects_bad_since():
    with pytest.raises(CommandError, match="positive duration"):
        call_command("alert_report", since="tomorrow")


class FakeRedis:
    def __init__(self, keys):
        self.keys = list(keys)
        self.deleted = []

    def scan_iter(self, *, match):
        prefix = match.removesuffix("*")
        if self.keys and isinstance(self.keys[0], bytes):
            prefix = prefix.encode()
        return iter(key for key in self.keys if key.startswith(prefix))

    def delete(self, *keys):
        self.deleted.extend(keys)
        return len(keys)


def test_reset_detection_state_deletes_only_detection_keys(monkeypatch):
    client = FakeRedis([b"gw:det:a", b"gw:det:b", b"other:key"])
    monkeypatch.setattr("redis.Redis.from_url", lambda url: client)

    call_command("reset_detection_state")

    assert client.deleted == [b"gw:det:a", b"gw:det:b"]


@pytest.mark.django_db
def test_reset_detection_state_confirms_before_deleting_alerts(
    monkeypatch, command_source
):
    event = create_event(command_source, "failed login")
    create_alert(command_source, event)
    client = FakeRedis([b"gw:det:one"])
    monkeypatch.setattr("redis.Redis.from_url", lambda url: client)
    monkeypatch.setattr("builtins.input", lambda prompt: "n")
    output = io.StringIO()

    call_command("reset_detection_state", "--alerts", stdout=output)

    assert Alert.objects.count() == 1
    assert "Alert deletion cancelled" in output.getvalue()
    assert client.deleted == [b"gw:det:one"]


@pytest.mark.django_db
def test_reset_detection_state_yes_deletes_alerts_and_redis_keys(
    monkeypatch, command_source
):
    event = create_event(command_source, "failed login")
    create_alert(command_source, event)
    client = FakeRedis([b"gw:det:one"])
    monkeypatch.setattr("redis.Redis.from_url", lambda url: client)

    call_command("reset_detection_state", "--alerts", "--yes")

    assert Alert.objects.count() == 0
    assert client.deleted == [b"gw:det:one"]


@pytest.mark.django_db
def test_export_raw_logs_filters_sorts_and_creates_parent_directory(
    tmp_path, command_source
):
    now = timezone.now()
    create_event(command_source, "user=bob failure", now)
    create_event(command_source, "user=alice failure", now - timedelta(minutes=1))
    create_event(command_source, "unrelated event", now - timedelta(minutes=2))
    output_path = tmp_path / "nested" / "capture.log"
    output = io.StringIO()

    call_command(
        "export_raw_logs",
        "--source-type=linux_auth",
        "--since=2h",
        "--host=NetworkSec-Lab",
        "--grep=user=",
        f"--out={output_path}",
        stdout=output,
    )

    assert output_path.read_text(encoding="utf-8").splitlines() == [
        "user=alice failure",
        "user=bob failure",
    ]
    assert "Wrote 2 lines" in output.getvalue()


@pytest.mark.django_db
def test_export_raw_logs_applies_until_limit_and_escapes_embedded_newlines(
    tmp_path, command_source
):
    now = timezone.now()
    create_event(command_source, "old line", now - timedelta(hours=2))
    create_event(command_source, "first\nsecond", now - timedelta(minutes=2))
    create_event(command_source, "later line", now - timedelta(minutes=1))
    output_path = tmp_path / "events.log"

    call_command(
        "export_raw_logs",
        "--source-type=linux_auth",
        "--since=3m",
        f"--until={(now - timedelta(minutes=1, seconds=30)).isoformat()}",
        "--limit=1",
        f"--out={output_path}",
    )

    assert output_path.read_text(encoding="utf-8") == "first\\nsecond\n"


@pytest.mark.django_db
def test_export_raw_logs_refuses_overwrite_unless_forced(tmp_path, command_source):
    output_path = tmp_path / "existing.log"
    output_path.write_text("keep this", encoding="utf-8")
    args = [
        "export_raw_logs",
        "--source-type=linux_auth",
        f"--out={output_path}",
    ]

    with pytest.raises(CommandError, match="already exists"):
        call_command(*args)
    assert output_path.read_text(encoding="utf-8") == "keep this"

    call_command(*args, force=True)
    assert output_path.read_text(encoding="utf-8") == ""


@pytest.mark.django_db
def test_export_raw_logs_rejects_bad_regex_and_limit(tmp_path):
    output_path = tmp_path / "events.log"
    with pytest.raises(CommandError, match="Invalid --grep"):
        call_command(
            "export_raw_logs",
            "--source-type=linux_auth",
            "--grep=[",
            f"--out={output_path}",
        )
    with pytest.raises(CommandError, match="greater than zero"):
        call_command(
            "export_raw_logs",
            "--source-type=linux_auth",
            "--limit=0",
            f"--out={output_path}",
        )
