import json
import subprocess
import sys
from datetime import datetime, timedelta
from io import StringIO
from pathlib import Path
from unittest.mock import Mock

import pytest
import yaml
from django.conf import settings
from django.core.management import call_command

from events.baselines import check_volume, scan_new_logins, update_login_profiles
from events.detection.engine import get_engine, reset_engine
from events.detection.state import MemoryWindowStore
from events.device_health import check_devices
from events.health import check_queue, check_sources, record_worker_lag
from events.models import Alert, Device, Event, Source, SourceType
from events.sensors import process_sensor_message, validate_sensor_payload
from events.structured import ingest_structured_records
from events.tasks import process_raw_events

REPLAY_DIR = Path(__file__).parent / "replay"
SCENARIO_FILES = sorted((REPLAY_DIR / "scenarios").glob("*.yml"))
ENDPOINT_SCENARIO_NAMES = (
    "win_bruteforce",
    "win_spraying",
    "win_success_after_failures",
    "win_log_cleared",
    "win_scheduled_task",
    "win_persistence",
    "win_encoded_powershell",
    "win_certutil_download",
    "win_benign",
    "fw_port_scan",
    "fw_flood",
    "fw_benign",
)
BASELINE_SCENARIO_NAMES = (
    "base_unusual_hour",
    "base_new_ip",
    "base_immature",
    "base_benign",
    "base_volume_spike",
    "base_volume_drop",
)
HEALTH_SCENARIO_NAMES = (
    "health_source_silent",
    "health_queue_backlog",
    "health_worker_lag",
    "health_benign",
)


def load_scenario(path):
    with path.open(encoding="utf-8") as scenario_file:
        return yaml.safe_load(scenario_file)


def _scenario_datetime(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _create_mixed_devices(scenario, scenario_path):
    devices = {}
    for spec in scenario.get("devices", []):
        device_id = spec["device_id"]
        source = Source.objects.create(
            name=f"replay-{scenario_path.stem}-{device_id}",
            source_type=SourceType.SENSOR,
            token_hash="0" * 64,
        )
        device = Device.objects.create(
            source=source,
            device_id=device_id,
            gateway_host=spec["gateway_host"],
            gateway_ip=spec.get("gateway_ip"),
            site=spec["site"],
            location=spec["location"],
            heartbeat_interval_seconds=spec["heartbeat_interval_seconds"],
            baseline=spec.get("baseline", {}),
        )
        devices[device_id] = (device, source)
    return devices


def _create_mixed_sources(scenario, scenario_path):
    sources = {}
    for spec in scenario.get("sources", []):
        source = Source.objects.create(
            name=spec["name"],
            source_type=spec["source_type"],
            token_hash="0" * 64,
            silent_after_seconds=spec.get("silent_after_seconds"),
            last_seen=_scenario_datetime(spec["last_seen"]),
        )
        sources[source.source_type] = source
    return sources


def _process_mixed_scenario(scenario, scenario_path):
    devices = _create_mixed_devices(scenario, scenario_path)
    sources = _create_mixed_sources(scenario, scenario_path)

    def get_source(source_type):
        source = sources.get(source_type)
        if source is None:
            source = Source.objects.create(
                name=f"replay-{scenario_path.stem}-{source_type}",
                source_type=source_type,
                token_hash="0" * 64,
            )
            sources[source_type] = source
        return source

    log_path = REPLAY_DIR / "logs" / scenario["log"]
    for line in log_path.read_text(encoding="utf-8").splitlines():
        record = json.loads(line)
        if "source_check" in record:
            check_sources(_scenario_datetime(record["source_check"]))
        elif "queue_depth" in record:
            check_queue(
                record["queue_depth"],
                _scenario_datetime(record["at"]),
            )
        elif "worker_lag" in record:
            record_worker_lag(
                record["worker_lag"],
                _scenario_datetime(record["at"]),
            )
        elif "baseline_update" in record:
            update_login_profiles(_scenario_datetime(record["baseline_update"]))
        elif "baseline_scan" in record:
            scan_new_logins()
        elif "volume_check" in record:
            check_volume(_scenario_datetime(record["volume_check"]))
        elif "health_check" in record:
            check_devices(_scenario_datetime(record["health_check"]))
        elif record["source"] == "sensor":
            _, source = devices[record["device"]]
            body = record["body"]
            process_sensor_message(
                source,
                json.dumps(body, separators=(",", ":")),
                validate_sensor_payload(body),
                _scenario_datetime(record["recv"]),
            )
        elif record["source"] == "linux_auth":
            process_raw_events.delay(
                get_source(SourceType.LINUX_AUTH).pk,
                [{"message": record["line"]}],
            )
        elif record["source"] == "web_access":
            repeat = record.get("repeat", 1)
            if (
                isinstance(repeat, bool)
                or not isinstance(repeat, int)
                or repeat < 1
            ):
                raise AssertionError(f"Invalid web replay repeat: {record!r}")
            bucket_count = record.get("bucket_count", 1)
            bucket_minutes = record.get("bucket_minutes", 0)
            if (
                isinstance(bucket_count, bool)
                or not isinstance(bucket_count, int)
                or bucket_count < 1
                or isinstance(bucket_minutes, bool)
                or not isinstance(bucket_minutes, int)
                or bucket_minutes < 0
            ):
                raise AssertionError(
                    f"Invalid web replay bucket settings: {record!r}"
                )
            start = _scenario_datetime(record["line"].split(" ", 1)[0])
            messages = []
            for bucket in range(bucket_count):
                timestamp = start + timedelta(minutes=bucket * bucket_minutes)
                timestamp_text = timestamp.isoformat().replace("+00:00", "Z")
                line = record["line"].split(" ", 1)[1]
                messages.extend(
                    [{"message": f"{timestamp_text} {line}"}] * repeat
                )
            process_raw_events.delay(
                get_source(SourceType.WEB_ACCESS).pk,
                messages,
            )
        elif record["source"] in {"windows_security", "sysmon"}:
            source_type = SourceType(record["source"])
            repeat = record.get("repeat", 1)
            if (
                isinstance(repeat, bool)
                or not isinstance(repeat, int)
                or repeat < 1
            ):
                raise AssertionError(f"Invalid structured replay repeat: {record!r}")
            ingest_structured_records(
                get_source(source_type),
                [record["record"]] * repeat,
                _scenario_datetime(record["recv"]),
            )
        elif record["source"] == "firewall":
            repeat = record.get("repeat", 1)
            if (
                isinstance(repeat, bool)
                or not isinstance(repeat, int)
                or repeat < 1
            ):
                raise AssertionError(f"Invalid firewall replay repeat: {record!r}")
            line = record["line"]
            ports = record.get("ports")
            if ports is not None:
                if not isinstance(ports, list) or not ports:
                    raise AssertionError(f"Invalid firewall replay ports: {record!r}")
                messages = []
                for port in ports:
                    if (
                        isinstance(port, bool)
                        or not isinstance(port, int)
                        or not 1 <= port <= 65535
                    ):
                        raise AssertionError(
                            f"Invalid firewall replay port: {record!r}"
                        )
                    prefix, separator, _ = line.rpartition("DPT=")
                    if not separator:
                        raise AssertionError(
                            f"Firewall replay line lacks DPT: {record!r}"
                        )
                    messages.append(f"{prefix}DPT={port}")
            else:
                messages = [line]
            process_raw_events.delay(
                get_source(SourceType.FIREWALL).pk,
                [{"message": message} for message in messages for _ in range(repeat)],
            )
        else:
            raise AssertionError(f"Unknown mixed replay record: {record!r}")


def _run_scenario(scenario_path, scenario, monkeypatch):
    from events.detection import state

    store = MemoryWindowStore()
    monkeypatch.setattr(state, "_store_override", store)
    reset_engine()
    assert get_engine().rules
    settings.CELERY_TASK_ALWAYS_EAGER = True

    if scenario.get("format") == "mixed":
        _process_mixed_scenario(scenario, scenario_path)
    else:
        source = Source.objects.create(
            name=f"replay-{scenario_path.stem}",
            source_type=scenario["source_type"],
            token_hash="0" * 64,
        )
        log_path = REPLAY_DIR / "logs" / scenario["log"]
        lines = log_path.read_text(encoding="utf-8").splitlines()
        for offset in range(0, len(lines), 50):
            records = [
                {"message": line, "host": scenario["host"]}
                for line in lines[offset : offset + 50]
            ]
            process_raw_events.delay(source.pk, records)


@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize(
    "scenario_path",
    SCENARIO_FILES,
    ids=lambda path: path.stem,
)
def test_replay_scenario_matches_expected_alerts(
    scenario_path,
    monkeypatch,
    memory_detection_store,
):
    scenario = load_scenario(scenario_path)
    _run_scenario(scenario_path, scenario, monkeypatch)

    actual = set(
        Alert.objects.values_list("rule_id", "group_key")
    )
    expected = {
        (item["rule_id"], item["group_key"])
        for item in scenario["expect_alerts"]
    }
    assert actual == expected


def test_every_enabled_rule_is_covered_by_a_scenario():
    from events.detection.rules import load_rules

    expected_rule_ids = {
        item["rule_id"]
        for scenario_path in SCENARIO_FILES
        for item in load_scenario(scenario_path)["expect_alerts"]
    }
    enabled_rule_ids = {
        rule.id for rule in load_rules(settings.RULES_DIR) if rule.enabled
    }

    assert enabled_rule_ids <= expected_rule_ids


def test_sensor_scenario_generator_preserves_committed_files():
    generated_paths = []
    for scenario_path in SCENARIO_FILES:
        scenario = load_scenario(scenario_path)
        if scenario.get("format") == "mixed":
            generated_paths.extend(
                (scenario_path, REPLAY_DIR / "logs" / scenario["log"])
            )
    committed_bytes = [path.read_bytes() for path in generated_paths]

    project_root = REPLAY_DIR.parent.parent
    subprocess.run(
        [
            sys.executable,
            str(project_root / "scripts" / "generate_sensor_scenarios.py"),
        ],
        cwd=project_root,
        check=True,
    )

    assert [path.read_bytes() for path in generated_paths] == committed_bytes


def test_endpoint_scenario_generator_preserves_committed_files():
    generated_paths = [
        path
        for scenario_name in ENDPOINT_SCENARIO_NAMES
        for path in (
            REPLAY_DIR / "scenarios" / f"{scenario_name}.yml",
            REPLAY_DIR / "logs" / f"{scenario_name}.jsonl",
        )
    ]
    committed_bytes = [path.read_bytes() for path in generated_paths]

    project_root = REPLAY_DIR.parent.parent
    subprocess.run(
        [
            sys.executable,
            str(project_root / "scripts" / "generate_endpoint_scenarios.py"),
        ],
        cwd=project_root,
        check=True,
    )

    assert [path.read_bytes() for path in generated_paths] == committed_bytes


def test_baseline_scenario_generator_preserves_committed_files():
    generated_paths = [
        path
        for scenario_name in BASELINE_SCENARIO_NAMES
        for path in (
            REPLAY_DIR / "scenarios" / f"{scenario_name}.yml",
            REPLAY_DIR / "logs" / f"{scenario_name}.jsonl",
        )
    ]
    committed_bytes = [path.read_bytes() for path in generated_paths]

    project_root = REPLAY_DIR.parent.parent
    subprocess.run(
        [
            sys.executable,
            str(project_root / "scripts" / "generate_baseline_scenarios.py"),
        ],
        cwd=project_root,
        check=True,
    )

    assert [path.read_bytes() for path in generated_paths] == committed_bytes


def test_health_scenario_generator_preserves_committed_files():
    generated_paths = [
        path
        for scenario_name in HEALTH_SCENARIO_NAMES
        for path in (
            REPLAY_DIR / "scenarios" / f"{scenario_name}.yml",
            REPLAY_DIR / "logs" / f"{scenario_name}.jsonl",
        )
    ]
    committed_bytes = [path.read_bytes() for path in generated_paths]

    project_root = REPLAY_DIR.parent.parent
    subprocess.run(
        [
            sys.executable,
            str(project_root / "scripts" / "generate_health_scenarios.py"),
        ],
        cwd=project_root,
        check=True,
    )

    assert [path.read_bytes() for path in generated_paths] == committed_bytes


def test_replay_log_command_groups_detections_without_database_writes():
    output = StringIO()
    call_command(
        "replay_log",
        str(REPLAY_DIR / "logs" / "ssh_bruteforce.log"),
        source_type="linux_auth",
        host="NetworkSec-Lab",
        stdout=output,
    )

    text = output.getvalue()
    assert "LNX-001" in text
    assert "src_ip=203.0.113.10,user=alice" in text
    assert "  4  2026-01-15T12:00:24+00:00  2026-01-15T12:00:42+00:00" in text


def test_replay_log_uses_structured_ingestion_for_windows_records(
    tmp_path,
    monkeypatch,
    settings,
):
    from events.management.commands import replay_log

    settings.WINDOWS_ALLOWED_EVENTS = ["Security:4624"]
    record = {
        "Channel": "Security",
        "EventID": 4624,
        "Computer": "workstation-01",
        "EventData": {
            "TargetUserName": "analyst",
            "LogonType": "2",
        },
    }
    path = tmp_path / "windows-events.jsonl"
    path.write_text(json.dumps(record) + "\n", encoding="utf-8")
    ingest = Mock(wraps=replay_log.ingest_structured_records)
    monkeypatch.setattr(replay_log, "ingest_structured_records", ingest)
    output = StringIO()

    call_command(
        "replay_log",
        str(path),
        source_type="windows_security",
        host="unused-host",
        stdout=output,
    )

    ingest.assert_called_once()
    assert "No detections." in output.getvalue()


@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize(
    "scenario_path",
    [
        path
        for path in SCENARIO_FILES
        if not load_scenario(path)["expect_alerts"]
    ],
    ids=lambda path: path.stem,
)
def test_benign_scenarios_produce_no_alerts(
    scenario_path,
    monkeypatch,
    memory_detection_store,
):
    scenario = load_scenario(scenario_path)
    _run_scenario(scenario_path, scenario, monkeypatch)

    assert Alert.objects.count() == 0
    if scenario["name"] == "win_benign":
        source = Source.objects.get(
            name=f"replay-{scenario_path.stem}-windows_security"
        )
        assert Event.objects.filter(source=source).count() == 5
        assert not Event.objects.filter(
            source=source,
            raw__contains='"EventID":4672',
        ).exists()
        assert not Event.objects.filter(
            source=source,
            raw__contains='"EventID":4688',
        ).exists()
        assert not Event.objects.filter(
            source=source,
            raw__contains='"EventID":1100',
        ).exists()
