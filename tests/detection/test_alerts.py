from datetime import timedelta

import pytest
import yaml
from django.test import override_settings
from django.utils import timezone

from events.detection.alerts import persist_detection
from events.detection.engine import DetectionEngine, reset_engine
from events.detection.rules import load_rules
from events.models import Alert, Event, Source, SourceType
from events.tasks import evaluate_events, process_raw_events
from tests.detection.utils import build_rule, timestamp


@pytest.fixture
def alert_source(db):
    return Source.objects.create(
        name="detection-alert-source",
        source_type=SourceType.LINUX_AUTH,
        token_hash="b" * 64,
    )


def create_database_event(source, event_time, *, action="login_failed"):
    return Event.objects.create(
        event_time=event_time,
        domain=Event.Domain.IT,
        source=source,
        source_type=source.source_type,
        host_or_device="lab-linux-01",
        category="authentication",
        action=action,
        outcome=(
            Event.Outcome.FAILURE if action == "login_failed" else Event.Outcome.SUCCESS
        ),
        user="root",
        src_ip="203.0.113.50",
        severity=3,
        raw=f"{action} from 203.0.113.50",
    )


def write_threshold_rule(directory, rule_id="ALERT-001", suppress="10m"):
    rule = {
        "id": rule_id,
        "title": "Repeated failed logins",
        "description": "Detects repeated failed logins.",
        "severity": "high",
        "attack": {
            "technique_id": "T1110",
            "tactic": "credential-access",
            "name": "Brute Force",
        },
        "source_types": ["linux_auth"],
        "type": "threshold",
        "match": {"action": "login_failed"},
        "group_by": ["src_ip", "user"],
        "threshold": {"count": 2, "window": "5m"},
        "suppress": suppress,
        "false_positives": "Expected test failures.",
    }
    (directory / f"{rule_id}.yml").write_text(
        yaml.safe_dump(rule),
        encoding="utf-8",
    )


@pytest.mark.django_db
def test_persisting_same_detection_twice_keeps_one_alert(alert_source, tmp_path):
    rule = build_rule(tmp_path, "threshold", threshold_count=1)
    event = create_database_event(alert_source, timestamp(100))
    detection = DetectionEngine([rule]).evaluate(event)[0]

    first_alert = persist_detection(detection)
    second_alert = persist_detection(detection)

    assert Alert.objects.count() == 1
    assert first_alert.pk == second_alert.pk
    second_alert.refresh_from_db()
    assert second_alert.event_count == 2
    assert list(second_alert.events.values_list("pk", flat=True)) == [event.pk]


@pytest.mark.django_db
def test_second_burst_inside_suppression_updates_existing_alert(
    alert_source,
    memory_detection_store,
    tmp_path,
):
    rule = build_rule(tmp_path, "threshold", threshold_count=2, suppress="10m")
    engine = DetectionEngine([rule], memory_detection_store)

    engine.evaluate(create_database_event(alert_source, timestamp(100)))
    first_detection = engine.evaluate(
        create_database_event(alert_source, timestamp(101))
    )[0]
    alert = persist_detection(first_detection)
    memory_detection_store.clear()

    engine.evaluate(create_database_event(alert_source, timestamp(200)))
    second_detection = engine.evaluate(
        create_database_event(alert_source, timestamp(201))
    )[0]
    updated_alert = persist_detection(second_detection)

    assert Alert.objects.count() == 1
    assert updated_alert.pk == alert.pk
    updated_alert.refresh_from_db()
    assert updated_alert.event_count == 3
    assert updated_alert.first_event_time == timestamp(101)
    assert updated_alert.last_event_time == timestamp(201)
    assert updated_alert.events.count() == 4


@pytest.mark.django_db
def test_burst_after_suppression_creates_new_alert(alert_source, tmp_path):
    rule = build_rule(tmp_path, "threshold", threshold_count=1, suppress="10s")
    engine = DetectionEngine([rule])
    first_event = create_database_event(alert_source, timestamp(100))
    first_detection = engine.evaluate(first_event)[0]
    first_alert = persist_detection(first_detection)

    later_event = create_database_event(alert_source, timestamp(111))
    later_detection = engine.evaluate(later_event)[0]
    second_alert = persist_detection(later_detection)

    assert Alert.objects.count() == 2
    assert first_alert.pk != second_alert.pk


@pytest.mark.django_db
def test_process_raw_events_evaluates_and_persists_alert(
    alert_source,
    tmp_path,
):
    write_threshold_rule(tmp_path)
    reset_engine()
    now = timezone.now().replace(microsecond=0)
    records = [
        {
            "message": (
                f"{(now + timedelta(seconds=offset)).isoformat()} "
                "lab-linux-01 sshd[100]: Failed password for root "
                "from 203.0.113.50 port 54321 ssh2"
            ),
            "host": "lab-linux-01",
        }
        for offset in range(2)
    ]

    with override_settings(RULES_DIR=tmp_path):
        process_raw_events(alert_source.pk, records)

    alert = Alert.objects.get()
    assert alert.rule_id == "ALERT-001"
    assert alert.group_key == "src_ip=203.0.113.50,user=root"
    assert alert.severity == Alert.Severity.HIGH
    assert alert.attack_technique == "T1110"
    assert alert.event_count == 2
    assert alert.events.count() == 2
    reset_engine()


@pytest.mark.django_db
def test_cross_source_sequence_alert_links_sensor_and_server_events(
    tmp_path,
    monkeypatch,
):
    rule_data = {
        "id": "CROSS-ALERT-001",
        "title": "Tamper followed by gateway login",
        "description": "Correlates a device tamper with a gateway login.",
        "severity": "high",
        "source_types": ["sensor", "linux_auth"],
        "type": "sequence",
        "group_names": ["gateway"],
        "window": "5m",
        "steps": [
            {
                "name": "tamper",
                "count": 1,
                "match": {"action": "tamper"},
                "group_by": "extra.gateway_host",
                "source_types": ["sensor"],
            },
            {
                "name": "login",
                "match": {"action": "login_success"},
                "group_by": "host_or_device",
                "source_types": ["linux_auth"],
            },
        ],
        "false_positives": "Expected test events.",
    }
    (tmp_path / "cross-source.yml").write_text(
        yaml.safe_dump(rule_data),
        encoding="utf-8",
    )
    rule = load_rules(tmp_path)[0]
    sensor_source = Source.objects.create(
        name="cross-source-sensor",
        source_type=SourceType.SENSOR,
        token_hash="c" * 64,
    )
    server_source = Source.objects.create(
        name="cross-source-server",
        source_type=SourceType.LINUX_AUTH,
        token_hash="d" * 64,
    )
    tamper = Event.objects.create(
        event_time=timestamp(100),
        domain=Event.Domain.PHYSICAL,
        source=sensor_source,
        source_type=SourceType.SENSOR,
        host_or_device="sensor-01",
        category="tamper",
        action="tamper",
        outcome=Event.Outcome.UNKNOWN,
        raw="tamper",
        extra={"gateway_host": "gw-a"},
    )
    login = Event.objects.create(
        event_time=timestamp(101),
        domain=Event.Domain.IT,
        source=server_source,
        source_type=SourceType.LINUX_AUTH,
        host_or_device="gw-a",
        category="authentication",
        action="login_success",
        outcome=Event.Outcome.SUCCESS,
        raw="login success",
        extra={},
    )
    monkeypatch.setattr("events.notifications.notify_alert.delay", lambda pk: None)
    engine = DetectionEngine([rule])
    engine.evaluate(tamper)
    detection = engine.evaluate(login)[0]

    alert = persist_detection(detection)

    assert alert.group_key == "gateway=gw-a"
    assert set(alert.events.values_list("pk", flat=True)) == {
        tamper.pk,
        login.pk,
    }
    assert set(alert.events.values_list("source_type", flat=True)) == {
        SourceType.SENSOR,
        SourceType.LINUX_AUTH,
    }


@pytest.mark.django_db
def test_evaluate_task_continues_after_an_event_error(
    alert_source,
    monkeypatch,
    caplog,
):
    first_event = create_database_event(alert_source, timestamp(100))
    second_event = create_database_event(alert_source, timestamp(101))
    evaluated_ids = []

    class FailingEngine:
        def evaluate(self, event):
            evaluated_ids.append(event.pk)
            if event.pk == first_event.pk:
                raise RuntimeError("evaluation failed")
            return []

    monkeypatch.setattr("events.tasks.get_engine", lambda: FailingEngine())

    evaluate_events.run([second_event.pk, first_event.pk])

    assert evaluated_ids == [first_event.pk, second_event.pk]
    assert "Detection evaluation failed for event id" in caplog.text
