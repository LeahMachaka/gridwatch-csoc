import math
import re
from datetime import datetime

from django.conf import settings
from django.core.exceptions import ValidationError
from django.db import transaction

from events.models import Device, Source
from events.tasks import process_raw_events

DEVICE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{2,63}$")
READING_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{0,31}$")
FIRMWARE_RE = re.compile(r"^[0-9A-Za-z._-]{1,20}$")
DEVICE_ID_MAX = 4_294_967_295
SENSOR_TYPES = {"heartbeat", "event", "boot"}
SENSOR_EVENTS = {"tilt", "motion", "tamper"}
SENSOR_FIELDS = {
    "device_id",
    "boot",
    "seq",
    "ts",
    "type",
    "event",
    "readings",
    "battery_pct",
    "rssi",
    "fw",
}


def _validation_error(field, message):
    raise ValidationError({field: [message]})


def _bounded_integer(data, field, minimum, maximum):
    value = data.get(field)
    if isinstance(value, bool) or not isinstance(value, int):
        _validation_error(field, "Must be an integer.")
    if not minimum <= value <= maximum:
        _validation_error(field, f"Must be between {minimum} and {maximum}.")
    return value


def validate_sensor_payload(data):
    if not isinstance(data, dict):
        raise ValidationError({"detail": ["Payload must be a JSON object."]})

    unknown = set(data) - SENSOR_FIELDS
    if unknown:
        _validation_error(
            "detail",
            f"Unknown field(s): {', '.join(sorted(map(str, unknown)))}.",
        )

    missing = {"device_id", "boot", "seq", "type"} - set(data)
    if missing:
        _validation_error(
            "detail",
            f"Missing required field(s): {', '.join(sorted(missing))}.",
        )

    device_id = data["device_id"]
    if not isinstance(device_id, str) or not DEVICE_ID_RE.fullmatch(device_id):
        _validation_error("device_id", "Invalid device ID.")

    boot = _bounded_integer(data, "boot", 0, DEVICE_ID_MAX)
    seq = _bounded_integer(data, "seq", 0, DEVICE_ID_MAX)

    message_type = data["type"]
    if not isinstance(message_type, str) or message_type not in SENSOR_TYPES:
        _validation_error("type", "Must be heartbeat, event, or boot.")

    cleaned = {
        "device_id": device_id,
        "boot": boot,
        "seq": seq,
        "type": message_type,
    }

    if "event" in data:
        event = data["event"]
        if not isinstance(event, str) or event not in SENSOR_EVENTS:
            _validation_error("event", "Must be tilt, motion, or tamper.")
        cleaned["event"] = event
    elif message_type == "event":
        _validation_error("event", "This field is required for event messages.")

    if "ts" in data:
        timestamp = data["ts"]
        if not isinstance(timestamp, str):
            _validation_error("ts", "Must be an ISO 8601 timestamp.")
        try:
            parsed_timestamp = datetime.fromisoformat(
                timestamp.replace("Z", "+00:00")
            )
        except ValueError:
            _validation_error("ts", "Must be an ISO 8601 timestamp.")
        if parsed_timestamp.tzinfo is None or parsed_timestamp.utcoffset() is None:
            _validation_error("ts", "Timestamp must include a timezone.")
        cleaned["ts"] = timestamp

    if "readings" in data:
        readings = data["readings"]
        if not isinstance(readings, dict):
            _validation_error("readings", "Must be an object.")
        if len(readings) > 10:
            _validation_error("readings", "Must contain at most 10 readings.")
        for name, value in readings.items():
            if not isinstance(name, str) or not READING_NAME_RE.fullmatch(name):
                _validation_error("readings", "Invalid reading name.")
            if isinstance(value, bool):
                continue
            if not isinstance(value, (int, float)):
                _validation_error("readings", "Reading values must be numeric.")
            if isinstance(value, float) and not math.isfinite(value):
                _validation_error("readings", "Reading values must be finite.")
        cleaned["readings"] = readings

    if "battery_pct" in data:
        cleaned["battery_pct"] = _bounded_integer(
            data, "battery_pct", 0, 100
        )

    if "rssi" in data:
        cleaned["rssi"] = _bounded_integer(data, "rssi", -127, 0)

    if "fw" in data:
        firmware = data["fw"]
        if not isinstance(firmware, str) or not FIRMWARE_RE.fullmatch(firmware):
            _validation_error("fw", "Invalid firmware version.")
        cleaned["fw"] = firmware

    return cleaned


def process_sensor_message(
    source: Source,
    raw_text: str,
    payload: dict,
    received_at: datetime,
) -> None:
    with transaction.atomic():
        device = Device.objects.select_for_update().get(source=source)
        meta = {
            "gateway_host": device.gateway_host,
            "site": device.site,
            "location": device.location,
            "device_type": device.device_type,
            "received_at": received_at.isoformat(),
        }
        if device.gateway_ip is not None:
            meta["gateway_ip"] = device.gateway_ip

        replay = False
        if device.last_boot is None:
            pass
        elif payload["boot"] != device.last_boot:
            meta["boot_changed"] = True
        elif device.last_seq is not None and payload["seq"] <= device.last_seq:
            replay = True
            meta["seq_anomaly"] = "replay"
        elif (
            device.last_seq is not None
            and payload["seq"] > device.last_seq + 1
        ):
            meta["seq_anomaly"] = "gap"
            meta["seq_gap"] = payload["seq"] - device.last_seq - 1

        event_time = received_at
        if "ts" in payload:
            device_timestamp = datetime.fromisoformat(
                payload["ts"].replace("Z", "+00:00")
            )
            clock_drift_seconds = int(
                (device_timestamp - received_at).total_seconds()
            )
            if abs(clock_drift_seconds) > settings.DEVICE_CLOCK_DRIFT_SECONDS:
                meta["clock_drift_flag"] = True
                meta["clock_drift_seconds"] = clock_drift_seconds
                meta["device_ts"] = payload["ts"]
            else:
                event_time = device_timestamp

        baseline = device.baseline or {}
        readings = payload.get("readings", {})
        baseline_violations = [
            name
            for name, value in readings.items()
            if (
                not isinstance(value, bool)
                and isinstance(value, (int, float))
                and name in baseline
                and (
                    value < baseline[name]["min"]
                    or value > baseline[name]["max"]
                )
            )
        ]
        if baseline_violations:
            meta["out_of_baseline"] = True
            meta["baseline_violations"] = baseline_violations

        if not replay:
            device.last_seen = received_at
            device.last_boot = payload["boot"]
            device.last_seq = payload["seq"]
            if "fw" in payload:
                device.firmware = payload["fw"]
            if "battery_pct" in payload:
                device.last_battery_pct = payload["battery_pct"]
            if "rssi" in payload:
                device.last_rssi = payload["rssi"]

            update_fields = [
                "last_seen",
                "last_boot",
                "last_seq",
                "firmware",
                "last_battery_pct",
                "last_rssi",
            ]
            if device.status == Device.Status.SILENT:
                device.status = Device.Status.HEALTHY
                device.silent_since = None
                meta["recovered"] = True
                update_fields.extend(["status", "silent_since"])
            device.save(update_fields=update_fields)

        record = {
            "message": raw_text,
            "host": device.device_id,
            "timestamp": event_time.isoformat(),
            "meta": meta,
        }
        transaction.on_commit(
            lambda: process_raw_events.delay(source.id, [record])
        )
