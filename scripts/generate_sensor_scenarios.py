import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCENARIO_DIR = ROOT / "tests" / "replay" / "scenarios"
LOG_DIR = ROOT / "tests" / "replay" / "logs"
BASE_TIME = datetime(2026, 1, 15, 12, 0, tzinfo=timezone.utc)
BASELINE = {"tilt_deg": {"min": -10, "max": 15}}
SCENARIO_NAMES = (
    "sensor_normal",
    "sensor_tamper",
    "sensor_tamper_burst",
    "sensor_silence",
    "sensor_replay",
    "sensor_gap",
    "sensor_drift",
    "sensor_baseline",
    "cross_domain_tamper_login",
    "cross_domain_login_before_tamper",
    "cross_domain_too_late",
    "cross_domain_wrong_host",
)


def _time(offset_seconds=0):
    return (BASE_TIME + timedelta(seconds=offset_seconds)).isoformat()


def _device(device_id):
    is_north = device_id == "gw-node-01"
    return {
        "device_id": device_id,
        "gateway_host": "NetworkSec-Lab",
        "site": "north-yard" if is_north else "south-yard",
        "location": "north-gate" if is_north else "south-gate",
        "heartbeat_interval_seconds": 60,
        "baseline": BASELINE,
    }


def _sensor_record(
    device_id,
    received_offset,
    seq,
    *,
    message_type="heartbeat",
    event=None,
    ts_offset=None,
    readings=None,
):
    received_time = BASE_TIME + timedelta(seconds=received_offset)
    if ts_offset is None:
        ts_offset = received_offset
    body = {
        "device_id": device_id,
        "boot": 1,
        "seq": seq,
        "ts": _time(ts_offset),
        "type": message_type,
    }
    if event is not None:
        body["event"] = event
    body.update(
        {
            "readings": readings or {"tilt_deg": 2},
            "battery_pct": 90,
            "rssi": -48,
            "fw": "1.0.0",
        }
    )
    return {
        "source": "sensor",
        "device": device_id,
        "recv": received_time.isoformat(),
        "body": body,
    }


def _linux_record(offset_seconds, host="NetworkSec-Lab"):
    line = (
        f"{_time(offset_seconds)} {host} sshd[100]: "
        "Accepted password for labuser from 192.0.2.10 port 54321 ssh2"
    )
    return {"source": "linux_auth", "line": line}


def _scenario(name, description, device_id, entries, expect_alerts):
    return {
        "format": "mixed",
        "name": name,
        "description": description,
        "devices": [_device(device_id)],
        "log": f"{name}.jsonl",
        "expect_alerts": [
            {"rule_id": rule_id, "group_key": group_key}
            for rule_id, group_key in expect_alerts
        ],
    }, entries


def build_scenarios():
    scenarios = {}
    normal_entries = [
        _sensor_record(
            "gw-node-01",
            offset,
            seq,
            ts_offset=offset + 3,
        )
        for seq, offset in enumerate(range(0, 30 * 60 + 1, 60))
    ]
    normal_entries.append(
        _sensor_record(
            "gw-node-01",
            31 * 60,
            31,
            message_type="event",
            event="tilt",
            readings={"tilt_deg": 4},
        )
    )
    scenarios["sensor_normal"] = _scenario(
        "sensor_normal",
        "Thirty minutes of normal heartbeats and a single non-tamper tilt.",
        "gw-node-01",
        normal_entries,
        [],
    )
    scenarios["sensor_tamper"] = _scenario(
        "sensor_tamper",
        "A single device tamper event.",
        "gw-node-02",
        [
            _sensor_record(
                "gw-node-02",
                0,
                0,
                message_type="event",
                event="tamper",
            )
        ],
        [("PHY-002", "host_or_device=gw-node-02")],
    )
    scenarios["sensor_tamper_burst"] = _scenario(
        "sensor_tamper_burst",
        "Three tamper events from one device over four minutes.",
        "gw-node-01",
        [
            _sensor_record(
                "gw-node-01",
                offset,
                seq,
                message_type="event",
                event="tamper",
            )
            for seq, offset in enumerate((0, 120, 240))
        ],
        [
            ("PHY-002", "host_or_device=gw-node-01"),
            ("PHY-003", "host_or_device=gw-node-01"),
        ],
    )
    scenarios["sensor_silence"] = _scenario(
        "sensor_silence",
        "A device stops reporting and is checked twice for silence.",
        "gw-node-02",
        [
            _sensor_record("gw-node-02", 0, 0),
            {"health_check": _time(120)},
            {"health_check": _time(600)},
        ],
        [("PHY-001", "host_or_device=gw-node-02")],
    )
    scenarios["sensor_replay"] = _scenario(
        "sensor_replay",
        "A sensor repeats an already accepted sequence number.",
        "gw-node-01",
        [
            _sensor_record("gw-node-01", 0, 0),
            _sensor_record("gw-node-01", 60, 0),
        ],
        [("PHY-005", "host_or_device=gw-node-01")],
    )
    scenarios["sensor_gap"] = _scenario(
        "sensor_gap",
        "Three separate sensor sequence gaps occur within fifteen minutes.",
        "gw-node-02",
        [
            _sensor_record("gw-node-02", offset, seq)
            for seq, offset in ((0, 0), (2, 180), (4, 360), (6, 540))
        ],
        [("PHY-006", "host_or_device=gw-node-02")],
    )
    scenarios["sensor_drift"] = _scenario(
        "sensor_drift",
        "A sensor reports a timestamp ten minutes ahead of receipt.",
        "gw-node-01",
        [
            _sensor_record(
                "gw-node-01",
                0,
                0,
                ts_offset=10 * 60,
            )
        ],
        [("PHY-007", "host_or_device=gw-node-01")],
    )
    scenarios["sensor_baseline"] = _scenario(
        "sensor_baseline",
        "A tilt reading exceeds the device's configured baseline range.",
        "gw-node-02",
        [
            _sensor_record(
                "gw-node-02",
                0,
                0,
                message_type="event",
                event="tilt",
                readings={"tilt_deg": 40},
            )
        ],
        [("PHY-004", "host_or_device=gw-node-02")],
    )
    scenarios["cross_domain_tamper_login"] = _scenario(
        "cross_domain_tamper_login",
        "A physical tamper is followed by a login on its gateway.",
        "gw-node-01",
        [
            _sensor_record(
                "gw-node-01",
                0,
                0,
                message_type="event",
                event="tamper",
            ),
            _linux_record(4 * 60),
        ],
        [
            ("PHY-002", "host_or_device=gw-node-01"),
            ("XDM-001", "gateway=NetworkSec-Lab"),
        ],
    )
    scenarios["cross_domain_login_before_tamper"] = _scenario(
        "cross_domain_login_before_tamper",
        "A gateway login occurs before a physical tamper event.",
        "gw-node-01",
        [
            _linux_record(0),
            _sensor_record(
                "gw-node-01",
                4 * 60,
                0,
                message_type="event",
                event="tamper",
            ),
        ],
        [("PHY-002", "host_or_device=gw-node-01")],
    )
    scenarios["cross_domain_too_late"] = _scenario(
        "cross_domain_too_late",
        "A gateway login occurs twenty minutes after a physical tamper.",
        "gw-node-01",
        [
            _sensor_record(
                "gw-node-01",
                0,
                0,
                message_type="event",
                event="tamper",
            ),
            _linux_record(20 * 60),
        ],
        [("PHY-002", "host_or_device=gw-node-01")],
    )
    scenarios["cross_domain_wrong_host"] = _scenario(
        "cross_domain_wrong_host",
        "A login on another host does not correlate with the sensor tamper.",
        "gw-node-01",
        [
            _sensor_record(
                "gw-node-01",
                0,
                0,
                message_type="event",
                event="tamper",
            ),
            _linux_record(4 * 60, host="NetworkSec-Other"),
        ],
        [("PHY-002", "host_or_device=gw-node-01")],
    )
    return scenarios


def generate_sensor_scenarios():
    SCENARIO_DIR.mkdir(parents=True, exist_ok=True)
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    scenarios = build_scenarios()
    for scenario_id in SCENARIO_NAMES:
        scenario, entries = scenarios[scenario_id]
        scenario_path = SCENARIO_DIR / f"{scenario_id}.yml"
        log_path = LOG_DIR / f"{scenario_id}.jsonl"
        with scenario_path.open("w", encoding="utf-8", newline="\n") as output:
            output.write(json.dumps(scenario, ensure_ascii=False, indent=2))
            output.write("\n")
        with log_path.open("w", encoding="utf-8", newline="\n") as output:
            for entry in entries:
                output.write(
                    json.dumps(entry, ensure_ascii=False, separators=(",", ":"))
                )
                output.write("\n")


if __name__ == "__main__":
    generate_sensor_scenarios()
