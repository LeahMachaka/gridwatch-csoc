import hashlib
import io
import json
from datetime import datetime, timedelta, timezone

import pytest
from django.core.exceptions import ValidationError
from django.core.management import call_command
from django.core.management.base import CommandError
from rest_framework.test import APIClient

from events.audit import DEVICE_CREATED
from events.management.commands import create_device
from events.models import AuditLog, Device, Event, Source, SourceType
from events.parsers.sensor import parse
from events.sensors import process_sensor_message, validate_sensor_payload

TOKEN = "known-sensor-token"
SENSOR_URL = "/api/sensor/ingest/"
GENERIC_URL = "/api/ingest/"
RECEIVED_AT = datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc)
GOOD_PAYLOAD = {
    "device_id": "sensor-01",
    "boot": 1,
    "seq": 1,
    "type": "event",
    "event": "tilt",
    "ts": "2026-12-08T12:00:00+00:00",
    "readings": {"angle": 4.5, "alarm": False},
    "battery_pct": 90,
    "rssi": -50,
    "fw": "1.2.3",
}


@pytest.fixture
def sensor_device():
    source = Source.objects.create(
        name="device:sensor-01",
        source_type=SourceType.SENSOR,
        token_hash=hashlib.sha256(TOKEN.encode("utf-8")).hexdigest(),
    )
    device = Device.objects.create(
        source=source,
        device_id="sensor-01",
        name="North gate",
        site="north",
        location="gate",
        device_type=Device.DeviceType.TILT_MOTION,
        gateway_host="gateway-01",
        baseline={"angle": {"min": 0, "max": 3}},
    )
    return source, device


@pytest.fixture
def api_client():
    return APIClient()


def _post_sensor(api_client, payload, token=TOKEN):
    return api_client.post(
        SENSOR_URL,
        json.dumps(payload).encode("utf-8"),
        content_type="application/json",
        HTTP_AUTHORIZATION=f"Bearer {token}",
    )


def _process(sensor_device, payload):
    source, _ = sensor_device
    cleaned = validate_sensor_payload(payload)
    process_sensor_message(
        source,
        json.dumps(payload),
        cleaned,
        RECEIVED_AT,
    )


@pytest.mark.parametrize(
    "overrides",
    [
        {"device_id": "UPPER"},
        {"boot": -1},
        {"boot": 4_294_967_296},
        {"boot": True},
        {"boot": 1.5},
        {"seq": -1},
        {"seq": 4_294_967_296},
        {"seq": False},
        {"seq": 1.5},
        {"type": "unknown"},
        {"type": "event", "event": "unknown"},
        {"ts": "2026-12-08T12:00:00"},
        {"ts": "not-a-timestamp"},
        {"readings": []},
        {"readings": {"Bad": 1}},
        {"readings": {"angle": "high"}},
        {"battery_pct": -1},
        {"battery_pct": 101},
        {"battery_pct": True},
        {"rssi": -128},
        {"rssi": 1},
        {"rssi": False},
        {"fw": ""},
        {"fw": "x" * 21},
        {"unexpected": True},
    ],
)
def test_sensor_payload_rejects_invalid_fields(overrides):
    payload = {**GOOD_PAYLOAD, **overrides}

    with pytest.raises(ValidationError):
        validate_sensor_payload(payload)


def test_sensor_payload_requires_core_fields_and_event():
    with pytest.raises(ValidationError):
        validate_sensor_payload([])
    for field in ("device_id", "boot", "seq", "type"):
        payload = {key: value for key, value in GOOD_PAYLOAD.items() if key != field}
        with pytest.raises(ValidationError):
            validate_sensor_payload(payload)
    with pytest.raises(ValidationError):
        validate_sensor_payload(
            {**GOOD_PAYLOAD, "type": "event", "event": None}
        )
    with pytest.raises(ValidationError):
        validate_sensor_payload(
            {key: value for key, value in GOOD_PAYLOAD.items() if key != "event"}
        )


def test_sensor_payload_accepts_valid_values_and_limits_readings():
    payload = {
        **GOOD_PAYLOAD,
        "readings": {
            "reading_1": 1,
            "reading_2": 1.5,
            "reading_3": True,
            "reading_4": 0,
            "reading_5": -2,
            "reading_6": 3,
            "reading_7": 4,
            "reading_8": 5,
            "reading_9": 6,
            "reading_10": 7,
        },
    }

    assert validate_sensor_payload(payload)["readings"] == payload["readings"]
    with pytest.raises(ValidationError):
        validate_sensor_payload(
            {**payload, "readings": {**payload["readings"], "reading_11": 8}}
        )


@pytest.mark.django_db(transaction=True)
def test_sensor_ingest_authenticates_device_and_queues_event(
    api_client,
    sensor_device,
):
    response = _post_sensor(api_client, GOOD_PAYLOAD)

    assert response.status_code == 202
    assert response.json() == {"accepted": 1}
    event = Event.objects.get()
    assert event.source == sensor_device[0]
    assert event.host_or_device == "sensor-01"
    assert event.action == "tilt"
    assert event.raw == json.dumps(GOOD_PAYLOAD)


@pytest.mark.django_db
def test_sensor_ingest_rejects_wrong_token_and_other_device_id(
    api_client,
    sensor_device,
):
    source, _ = sensor_device
    assert source.source_type == SourceType.SENSOR
    assert _post_sensor(api_client, GOOD_PAYLOAD, token="wrong").status_code == 401
    other_device = {**GOOD_PAYLOAD, "device_id": "sensor-02"}
    response = _post_sensor(api_client, other_device)

    assert response.status_code == 403
    assert response.json() == {
        "detail": "You do not have permission to perform this action."
    }
    assert Event.objects.count() == 0


@pytest.mark.django_db
def test_sensor_ingest_rejects_non_sensor_and_inactive_devices(api_client):
    token = "server-token"
    Source.objects.create(
        name="server-source",
        source_type=SourceType.LINUX_AUTH,
        token_hash=hashlib.sha256(token.encode("utf-8")).hexdigest(),
    )
    response = _post_sensor(api_client, GOOD_PAYLOAD, token=token)
    assert response.status_code == 403

    sensor_source = Source.objects.create(
        name="device:inactive",
        source_type=SourceType.SENSOR,
        token_hash=hashlib.sha256(b"inactive-token").hexdigest(),
    )
    Device.objects.create(
        source=sensor_source,
        device_id="inactive",
        gateway_host="gateway-01",
        is_active=False,
    )
    response = _post_sensor(api_client, GOOD_PAYLOAD, token="inactive-token")
    assert response.status_code == 403


@pytest.mark.django_db
def test_generic_ingest_rejects_sensor_source_and_client_meta(
    api_client,
    sensor_device,
):
    source, _ = sensor_device
    assert source.source_type == SourceType.SENSOR
    response = api_client.post(
        GENERIC_URL,
        {"events": [{"message": "{}", "meta": {"site": "spoofed"}}]},
        format="json",
        HTTP_AUTHORIZATION=f"Bearer {TOKEN}",
    )
    assert response.status_code == 403

    source = Source.objects.create(
        name="generic-meta-source",
        source_type=SourceType.LINUX_AUTH,
        token_hash=hashlib.sha256(b"generic-token").hexdigest(),
    )
    response = api_client.post(
        GENERIC_URL,
        {"events": [{"message": "{}", "meta": {"site": "spoofed"}}]},
        format="json",
        HTTP_AUTHORIZATION="Bearer generic-token",
    )
    assert response.status_code == 400
    assert Event.objects.filter(source=source).count() == 0


@pytest.mark.django_db
def test_sensor_ingest_rejects_oversize_body(api_client, sensor_device, settings):
    source, _ = sensor_device
    assert source.is_active
    settings.SENSOR_MAX_BODY_BYTES = 16
    response = api_client.post(
        SENSOR_URL,
        b" " * 17,
        content_type="application/json",
        HTTP_AUTHORIZATION=f"Bearer {TOKEN}",
    )

    assert response.status_code == 413


@pytest.mark.django_db(transaction=True)
def test_normal_sequence_creates_event_with_device_metadata(sensor_device):
    normal_payload = {**GOOD_PAYLOAD, "readings": {"angle": 2}}
    _process(sensor_device, normal_payload)

    source, device = sensor_device
    device.refresh_from_db()
    event = Event.objects.get()
    assert device.last_seen == RECEIVED_AT
    assert device.last_boot == 1
    assert device.last_seq == 1
    assert device.firmware == "1.2.3"
    assert device.last_battery_pct == 90
    assert device.last_rssi == -50
    assert event.source == source
    assert event.extra["site"] == "north"
    assert event.extra["gateway_host"] == "gateway-01"
    assert "gateway_ip" not in event.extra
    assert "seq_anomaly" not in event.extra
    assert "out_of_baseline" not in event.extra


@pytest.mark.django_db(transaction=True)
def test_sensor_event_includes_registered_gateway_ip(sensor_device):
    source, device = sensor_device
    device.gateway_ip = "198.51.100.10"
    device.save(update_fields=["gateway_ip"])

    process_sensor_message(
        source,
        json.dumps(GOOD_PAYLOAD),
        validate_sensor_payload(GOOD_PAYLOAD),
        RECEIVED_AT,
    )

    event = Event.objects.get()
    assert event.extra["gateway_ip"] == "198.51.100.10"


@pytest.mark.django_db(transaction=True)
def test_sensor_reading_outside_baseline_is_recorded(sensor_device):
    _process(sensor_device, GOOD_PAYLOAD)

    event = Event.objects.get()
    assert event.extra["out_of_baseline"] is True
    assert event.extra["baseline_violations"] == ["angle"]


@pytest.mark.django_db(transaction=True)
def test_sequence_gap_is_recorded(sensor_device):
    _, device = sensor_device
    device.last_boot = 1
    device.last_seq = 4
    device.save(update_fields=["last_boot", "last_seq"])

    _process(sensor_device, {**GOOD_PAYLOAD, "seq": 7})

    device.refresh_from_db()
    event = Event.objects.get()
    assert device.last_seq == 7
    assert event.extra["seq_anomaly"] == "gap"
    assert event.extra["seq_gap"] == 2


@pytest.mark.django_db(transaction=True)
def test_replay_does_not_update_last_seen_or_recover_silent_device(sensor_device):
    _, device = sensor_device
    previous_seen = RECEIVED_AT - timedelta(hours=1)
    silent_since = RECEIVED_AT - timedelta(minutes=5)
    device.last_boot = 1
    device.last_seq = 10
    device.last_seen = previous_seen
    device.status = Device.Status.SILENT
    device.silent_since = silent_since
    device.save(
        update_fields=[
            "last_boot",
            "last_seq",
            "last_seen",
            "status",
            "silent_since",
        ]
    )

    _process(sensor_device, {**GOOD_PAYLOAD, "seq": 10})

    device.refresh_from_db()
    event = Event.objects.get()
    assert device.last_seq == 10
    assert device.last_seen == previous_seen
    assert device.status == Device.Status.SILENT
    assert device.silent_since == silent_since
    assert event.extra["seq_anomaly"] == "replay"
    assert "recovered" not in event.extra


@pytest.mark.django_db(transaction=True)
def test_reboot_updates_boot_without_sequence_anomaly(sensor_device):
    _, device = sensor_device
    device.last_boot = 1
    device.last_seq = 100
    device.save(update_fields=["last_boot", "last_seq"])

    _process(sensor_device, {**GOOD_PAYLOAD, "boot": 2, "seq": 0})

    device.refresh_from_db()
    event = Event.objects.get()
    assert device.last_boot == 2
    assert device.last_seq == 0
    assert event.extra["boot_changed"] is True
    assert "seq_anomaly" not in event.extra


@pytest.mark.django_db(transaction=True)
def test_clock_drift_uses_received_time_and_records_device_timestamp(
    sensor_device,
    settings,
):
    settings.DEVICE_CLOCK_DRIFT_SECONDS = 120
    device_timestamp = RECEIVED_AT + timedelta(seconds=121)
    raw_timestamp = device_timestamp.isoformat()

    _process(sensor_device, {**GOOD_PAYLOAD, "ts": raw_timestamp})

    event = Event.objects.get()
    assert event.event_time == RECEIVED_AT
    assert event.extra["clock_drift_flag"] is True
    assert event.extra["clock_drift_seconds"] == 121
    assert event.extra["device_ts"] == raw_timestamp


@pytest.mark.django_db(transaction=True)
def test_acceptable_device_timestamp_is_event_time(sensor_device):
    device_timestamp = RECEIVED_AT + timedelta(seconds=30)

    _process(
        sensor_device,
        {**GOOD_PAYLOAD, "ts": device_timestamp.isoformat()},
    )

    event = Event.objects.get()
    assert event.event_time == device_timestamp
    assert "clock_drift_flag" not in event.extra


@pytest.mark.django_db(transaction=True)
def test_sensor_message_without_timestamp_uses_received_time(sensor_device):
    payload = {key: value for key, value in GOOD_PAYLOAD.items() if key != "ts"}

    _process(sensor_device, payload)

    assert Event.objects.get().event_time == RECEIVED_AT


@pytest.mark.django_db(transaction=True)
def test_sensor_message_recovers_silent_device(sensor_device):
    _, device = sensor_device
    device.status = Device.Status.SILENT
    device.silent_since = RECEIVED_AT - timedelta(minutes=10)
    device.save(update_fields=["status", "silent_since"])

    _process(sensor_device, GOOD_PAYLOAD)

    device.refresh_from_db()
    event = Event.objects.get()
    assert device.status == Device.Status.HEALTHY
    assert device.silent_since is None
    assert event.extra["recovered"] is True


@pytest.mark.django_db
def test_create_device_creates_source_hash_audit_and_token_file(
    tmp_path,
    monkeypatch,
):
    monkeypatch.setattr(create_device, "BASE_DIR", tmp_path)
    output = io.StringIO()
    call_command(
        "create_device",
        "--id=sensor-new",
        "--site=north",
        "--location=gate",
        "--type=tilt_motion",
        "--gateway-host=gateway-01",
        "--gateway-ip=198.51.100.10",
        "--heartbeat=90",
        '--baseline={"angle":{"min":0,"max":5}}',
        "--name=North gate",
        "--token-file=tokens/devices.json",
        stdout=output,
    )

    source = Source.objects.get(name="device:sensor-new")
    device = Device.objects.get(device_id="sensor-new")
    token_file = tmp_path / "tokens" / "devices.json"
    saved = json.loads(token_file.read_text(encoding="utf-8"))[0]
    assert source.source_type == SourceType.SENSOR
    assert source.token_hash == hashlib.sha256(
        saved["token"].encode("utf-8")
    ).hexdigest()
    assert source.token_hash != saved["token"]
    assert saved["device_id"] == device.device_id
    assert device.gateway_host == "gateway-01"
    assert device.gateway_ip == "198.51.100.10"
    assert device.heartbeat_interval_seconds == 90
    assert device.baseline == {"angle": {"min": 0, "max": 5}}
    assert "cannot be shown again" in output.getvalue()
    assert "must stay untracked" in output.getvalue()
    audit = AuditLog.objects.get(action=DEVICE_CREATED)
    assert audit.actor is None
    assert audit.object_id == str(device.pk)


@pytest.mark.django_db
def test_create_device_appends_to_existing_token_file(tmp_path, monkeypatch):
    monkeypatch.setattr(create_device, "BASE_DIR", tmp_path)
    token_file = tmp_path / "device-tokens.json"
    token_file.write_text(
        json.dumps([{"device_id": "existing", "token": "old-token"}]),
        encoding="utf-8",
    )

    call_command(
        "create_device",
        "--id=sensor-new",
        "--gateway-host=gateway-01",
        f"--token-file={token_file}",
    )

    entries = json.loads(token_file.read_text(encoding="utf-8"))
    assert [entry["device_id"] for entry in entries] == ["existing", "sensor-new"]


@pytest.mark.django_db
def test_create_device_rejects_invalid_gateway_ip():
    with pytest.raises(CommandError, match="valid IP address"):
        call_command(
            "create_device",
            "--id=sensor-new",
            "--gateway-host=gateway-01",
            "--gateway-ip=not-an-ip",
        )

    assert not Device.objects.filter(device_id="sensor-new").exists()


@pytest.mark.django_db
def test_create_device_refuses_duplicate_and_bad_baselines(tmp_path, monkeypatch):
    monkeypatch.setattr(create_device, "BASE_DIR", tmp_path)
    options = [
        "create_device",
        "--id=sensor-new",
        "--gateway-host=gateway-01",
    ]
    call_command(*options)
    with pytest.raises(CommandError, match="already exists"):
        call_command(*options)

    for baseline in (
        "[]",
        "not-json",
        '{"angle":{"min":5,"max":1}}',
        '{"angle":{"min":true,"max":2}}',
        '{"Bad":{"min":0,"max":2}}',
    ):
        with pytest.raises(CommandError):
            call_command(
                "create_device",
                "--id=sensor-other",
                "--gateway-host=gateway-01",
                f"--baseline={baseline}",
            )
        assert not Device.objects.filter(device_id="sensor-other").exists()


@pytest.mark.django_db
def test_create_device_refuses_token_file_outside_project(tmp_path, monkeypatch):
    monkeypatch.setattr(create_device, "BASE_DIR", tmp_path)
    with pytest.raises(CommandError, match="inside the project directory"):
        call_command(
            "create_device",
            "--id=sensor-new",
            "--gateway-host=gateway-01",
            f"--token-file={(tmp_path.parent / 'outside.json')}",
        )


@pytest.mark.parametrize(
    ("message_type", "event", "action", "category", "severity"),
    [
        ("heartbeat", None, "heartbeat", "device_health", 0),
        ("boot", None, "boot", "device_health", 0),
        ("event", "tilt", "tilt", "device_activity", 2),
        ("event", "motion", "motion", "device_activity", 2),
        ("event", "tamper", "tamper", "tamper", 6),
    ],
)
def test_sensor_parser_maps_actions(message_type, event, action, category, severity):
    payload = {
        "device_id": "sensor-01",
        "boot": 1,
        "seq": 2,
        "type": message_type,
    }
    if event is not None:
        payload["event"] = event

    parsed = parse(json.dumps(payload), None)

    assert parsed is not None
    assert parsed["host_or_device"] == "sensor-01"
    assert parsed["action"] == action
    assert parsed["category"] == category
    assert parsed["severity"] == severity
    assert parsed["outcome"] == "unknown"
    assert parsed["extra"]["boot"] == 1
    assert parsed["extra"]["seq"] == 2


@pytest.mark.parametrize("raw", ["{", "[]", "", None])
def test_sensor_parser_returns_none_for_invalid_json_or_shape(raw):
    assert parse(raw, None) is None
