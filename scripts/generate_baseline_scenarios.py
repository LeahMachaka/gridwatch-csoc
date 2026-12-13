import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
SCENARIO_DIR = ROOT / "tests" / "replay" / "scenarios"
LOG_DIR = ROOT / "tests" / "replay" / "logs"
HOST = "NetworkSec-Lab"
HISTORY_START = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)
BASELINE_UPDATE = datetime(2026, 1, 15, 3, 10, tzinfo=timezone.utc)
VOLUME_START = datetime(2026, 1, 15, 12, 0, tzinfo=timezone.utc)
VOLUME_NOW = datetime(2026, 1, 16, 12, 7, tzinfo=timezone.utc)
SCENARIO_NAMES = (
    "base_unusual_hour",
    "base_new_ip",
    "base_immature",
    "base_benign",
    "base_volume_spike",
    "base_volume_drop",
)


def _iso(value):
    return value.isoformat(timespec="seconds").replace("+00:00", "Z")


def _login_entry(value, user, src_ip):
    line = (
        f"{_iso(value)} {HOST} sshd[100]: Accepted password for {user} "
        f"from {src_ip} port 5000 ssh2"
    )
    return {"source": "linux_auth", "line": line}


def _web_entry(
    value,
    *,
    repeat=1,
    bucket_count=None,
    bucket_minutes=None,
):
    access_time = value.strftime("%d/%b/%Y:%H:%M:%S +0000")
    line = (
        f"{_iso(value)} {HOST} 203.0.113.60 - - [{access_time}] "
        '"GET /baseline HTTP/1.1" 200 128 "-" "GridWatch-Baseline/1.0"'
    )
    entry = {"source": "web_access", "line": line}
    if repeat != 1:
        entry["repeat"] = repeat
    if bucket_count is not None:
        entry["bucket_count"] = bucket_count
    if bucket_minutes is not None:
        entry["bucket_minutes"] = bucket_minutes
    return entry


def _login_history():
    entries = []
    for day in range(14):
        day_start = HISTORY_START + timedelta(days=day)
        if day == 0:
            hours = (12, 17)
        elif day == 13:
            hours = (8, 10, 12, 17)
        else:
            hours = (10, 12)
        for hour in hours:
            entries.append(
                _login_entry(
                    day_start.replace(hour=hour),
                    "alice",
                    "203.0.113.10",
                )
            )
    return entries


def _login_scenario(name, description, entries, expected):
    return {
        "format": "mixed",
        "name": name,
        "description": description,
        "log": f"{name}.jsonl",
        "expect_alerts": [
            {"rule_id": rule_id, "group_key": group_key}
            for rule_id, group_key in expected
        ],
    }, entries


def _volume_entries(*, spike=False):
    entries = [
        _web_entry(
            VOLUME_START,
            repeat=5,
            bucket_count=288,
            bucket_minutes=5,
        )
    ]
    if spike:
        entries.append(
            _web_entry(
                VOLUME_START + timedelta(minutes=5 * 288),
                repeat=400,
            )
        )
    return entries


def build_scenarios():
    scenarios = {}
    history = _login_history()

    unusual_entries = [
        *history,
        {"baseline_update": _iso(BASELINE_UPDATE)},
        _login_entry(
            datetime(2026, 1, 15, 3, 10, tzinfo=timezone.utc),
            "alice",
            "203.0.113.10",
        ),
        _login_entry(
            datetime(2026, 1, 16, 10, 0, tzinfo=timezone.utc),
            "alice",
            "203.0.113.10",
        ),
        {"baseline_scan": _iso(datetime(2026, 1, 16, 10, 1, tzinfo=timezone.utc))},
    ]
    scenarios["base_unusual_hour"] = _login_scenario(
        "base_unusual_hour",
        "A mature login profile detects an unusual hour.",
        unusual_entries,
        [("BASE-001", "user=alice")],
    )

    new_ip_entries = [
        *history,
        {"baseline_update": _iso(BASELINE_UPDATE)},
        _login_entry(
            datetime(2026, 1, 15, 10, 0, tzinfo=timezone.utc),
            "alice",
            "198.51.100.99",
        ),
        {"baseline_scan": _iso(datetime(2026, 1, 15, 10, 1, tzinfo=timezone.utc))},
    ]
    scenarios["base_new_ip"] = _login_scenario(
        "base_new_ip",
        "A mature login profile detects a new source address.",
        new_ip_entries,
        [("BASE-002", "user=alice,src_ip=198.51.100.99")],
    )

    immature_history = [
        _login_entry(
            datetime(2026, 1, 10 + index, 10, 0, tzinfo=timezone.utc),
            "bob",
            "203.0.113.10",
        )
        for index in range(5)
    ]
    immature_entries = [
        *immature_history,
        {"baseline_update": _iso(BASELINE_UPDATE)},
        _login_entry(
            datetime(2026, 1, 15, 3, 10, tzinfo=timezone.utc),
            "bob",
            "203.0.113.10",
        ),
        _login_entry(
            datetime(2026, 1, 15, 10, 0, tzinfo=timezone.utc),
            "bob",
            "198.51.100.99",
        ),
        {"baseline_scan": _iso(datetime(2026, 1, 15, 10, 1, tzinfo=timezone.utc))},
    ]
    scenarios["base_immature"] = _login_scenario(
        "base_immature",
        "An immature profile does not produce deviations.",
        immature_entries,
        [],
    )

    benign_entries = [
        *history,
        {"baseline_update": _iso(BASELINE_UPDATE)},
        _login_entry(
            datetime(2026, 1, 15, 10, 0, tzinfo=timezone.utc),
            "alice",
            "203.0.113.10",
        ),
        _login_entry(
            datetime(2026, 1, 15, 12, 0, tzinfo=timezone.utc),
            "alice",
            "203.0.113.10",
        ),
        {"baseline_scan": _iso(datetime(2026, 1, 15, 12, 1, tzinfo=timezone.utc))},
    ]
    scenarios["base_benign"] = _login_scenario(
        "base_benign",
        "A normal login does not produce a deviation.",
        benign_entries,
        [],
    )

    spike_entries = [
        *_volume_entries(spike=True),
        {"volume_check": _iso(VOLUME_NOW)},
    ]
    scenarios["base_volume_spike"] = _login_scenario(
        "base_volume_spike",
        "A bucket above the learned volume range produces a spike.",
        spike_entries,
        [("BASE-003", "extra.source_type=web_access")],
    )

    drop_entries = [
        *_volume_entries(),
        {"volume_check": _iso(VOLUME_NOW)},
    ]
    scenarios["base_volume_drop"] = _login_scenario(
        "base_volume_drop",
        "An empty complete bucket produces a volume drop.",
        drop_entries,
        [("BASE-004", "extra.source_type=web_access")],
    )
    return scenarios


def generate_baseline_scenarios():
    SCENARIO_DIR.mkdir(parents=True, exist_ok=True)
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    scenarios = build_scenarios()
    for scenario_name in SCENARIO_NAMES:
        scenario, entries = scenarios[scenario_name]
        (SCENARIO_DIR / f"{scenario_name}.yml").write_text(
            yaml.safe_dump(
                scenario,
                sort_keys=False,
                allow_unicode=False,
                default_flow_style=False,
            ),
            encoding="utf-8",
            newline="\n",
        )
        (LOG_DIR / f"{scenario_name}.jsonl").write_text(
            "".join(
                json.dumps(entry, ensure_ascii=False, separators=(",", ":")) + "\n"
                for entry in entries
            ),
            encoding="utf-8",
            newline="\n",
        )


if __name__ == "__main__":
    generate_baseline_scenarios()
