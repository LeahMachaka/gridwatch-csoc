import json as json_module
from datetime import timedelta
from io import StringIO
from types import SimpleNamespace
from urllib.parse import urlsplit

import pytest
from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import Client
from django.utils import timezone

from events.management.commands import replay_live
from events.models import Alert, Event, Source, SourceType


class FakeRedis:
    def scan_iter(self, *, match):
        return iter(())

    def delete(self, *keys):
        return 0


def _mock_redis(monkeypatch):
    monkeypatch.setattr(
        "redis.Redis.from_url",
        lambda url: FakeRedis(),
    )


def _forward_post(monkeypatch, posted):
    client = Client()

    def post(url, *, headers, json, timeout):
        posted.append(json)
        response = client.post(
            urlsplit(url).path,
            data=json_module.dumps(json),
            content_type="application/json",
            HTTP_AUTHORIZATION=headers["Authorization"],
        )
        return SimpleNamespace(
            status_code=response.status_code,
            text=response.content.decode("utf-8"),
        )

    monkeypatch.setattr(replay_live.requests, "post", post)


def _create_alert(source, rule_id, group_key):
    event = Event.objects.create(
        event_time=timezone.now(),
        domain=Event.Domain.IT,
        source=source,
        source_type=source.source_type,
        host_or_device="replay-host",
        category="test",
        action="test",
        outcome=Event.Outcome.UNKNOWN,
        raw="test",
        extra={},
    )
    alert = Alert.objects.create(
        rule_id=rule_id,
        rule_title="Test",
        severity=Alert.Severity.LOW,
        attack_technique="",
        group_key=group_key,
        summary="Test",
        first_event_time=event.event_time,
        last_event_time=event.event_time,
        event_count=1,
    )
    alert.events.add(event)
    return alert


@pytest.mark.django_db(transaction=True)
def test_fw_port_scan_produces_fw_001(monkeypatch):
    _mock_redis(monkeypatch)
    posted = []
    _forward_post(monkeypatch, posted)
    output = StringIO()

    call_command(
        "replay_live",
        "fw_port_scan",
        base_url="http://testserver",
        wait=0,
        keep=True,
        stdout=output,
    )

    assert Alert.objects.filter(rule_id="FW-001").exists()
    assert "FW-001" in output.getvalue()
    assert "Data: synthetic scenario replayed through the live pipeline" in (
        output.getvalue()
    )
    assert len(posted) == 1
    assert len(posted[0]) == 25


@pytest.mark.django_db(transaction=True)
def test_timestamps_are_shifted_and_spacing_is_preserved(monkeypatch):
    _mock_redis(monkeypatch)
    posted = []
    _forward_post(monkeypatch, posted)
    before = timezone.now()

    call_command(
        "replay_live",
        "ssh_bruteforce",
        base_url="http://testserver",
        wait=0,
        keep=True,
    )

    after = timezone.now()
    records = [record for batch in posted for record in batch]
    timestamps = [
        replay_live._parse_datetime(record["timestamp"])
        for record in records
    ]
    assert timestamps[1] - timestamps[0] == timedelta(seconds=6)
    assert timestamps[-1] - timestamps[0] == timedelta(seconds=42)
    assert before - timedelta(seconds=6) <= timestamps[-1] <= after - timedelta(
        seconds=4
    )
    assert records[0]["message"].startswith(
        timestamps[0].isoformat()
    )


@pytest.mark.django_db(transaction=True)
def test_benign_scenario_passes_without_alerts(monkeypatch):
    _mock_redis(monkeypatch)
    posted = []
    _forward_post(monkeypatch, posted)
    output = StringIO()

    call_command(
        "replay_live",
        "benign_linux",
        base_url="http://testserver",
        wait=0,
        keep=True,
        stdout=output,
    )

    assert not Alert.objects.exists()
    assert "Data: synthetic scenario replayed through the live pipeline" in (
        output.getvalue()
    )


@pytest.mark.django_db
def test_bad_status_reports_body_without_token(monkeypatch):
    _mock_redis(monkeypatch)
    captured = {}

    def post(url, *, headers, json, timeout):
        token = headers["Authorization"].split()[1]
        captured["token"] = token
        return SimpleNamespace(
            status_code=400,
            text=f"bad token {token}",
        )

    monkeypatch.setattr(replay_live.requests, "post", post)
    output = StringIO()

    with pytest.raises(CommandError, match="Ingestion request failed"):
        call_command(
            "replay_live",
            "fw_port_scan",
            base_url="http://testserver",
            wait=0,
            stdout=output,
        )

    text = output.getvalue()
    assert "HTTP status 400" in text
    assert "bad token" in text
    assert captured["token"] not in text


@pytest.mark.django_db
def test_cleanup_removes_only_replay_live_data():
    replay_source = Source.objects.create(
        name="replay-live-linux_auth",
        source_type=SourceType.LINUX_AUTH,
        token_hash="0" * 64,
    )
    _create_alert(replay_source, "LNX-001", "replay")

    unrelated_source = Source.objects.create(
        name="other-source",
        source_type=SourceType.LINUX_AUTH,
        token_hash="1" * 64,
    )
    unrelated_alert = _create_alert(unrelated_source, "LNX-002", "other")
    output = StringIO()

    call_command(
        "replay_live",
        "fw_port_scan",
        cleanup=True,
        stdout=output,
    )

    assert not Source.objects.filter(name="replay-live-linux_auth").exists()
    assert not Alert.objects.filter(rule_id="LNX-001").exists()
    assert Source.objects.filter(pk=unrelated_source.pk).exists()
    assert Alert.objects.filter(pk=unrelated_alert.pk).exists()
    assert "alerts=1, events=1, sources=1" in output.getvalue()


@pytest.mark.django_db
def test_sensor_entries_are_skipped_with_note(monkeypatch):
    _mock_redis(monkeypatch)
    output = StringIO()

    with pytest.raises(CommandError, match="nothing replayable"):
        call_command(
            "replay_live",
            "sensor_baseline",
            base_url="http://testserver",
            wait=0,
            stdout=output,
        )

    assert "Skipped sensor entry." in output.getvalue()
