import json
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
SCENARIO_DIR = ROOT / "tests" / "replay" / "scenarios"
LOG_DIR = ROOT / "tests" / "replay" / "logs"
SCENARIO_NAMES = (
    "health_source_silent",
    "health_queue_backlog",
    "health_worker_lag",
    "health_benign",
)


def _iso(value):
    return value.isoformat(timespec="seconds").replace("+00:00", "Z")


def _scenario(name, description, entries, expected, sources=None):
    data = {
        "format": "mixed",
        "name": name,
        "description": description,
        "log": f"{name}.jsonl",
        "expect_alerts": [
            {"rule_id": rule_id, "group_key": group_key}
            for rule_id, group_key in expected
        ],
    }
    if sources:
        data["sources"] = sources
    return data, entries


def build_scenarios():
    source = {
        "name": "source-silent",
        "source_type": "linux_auth",
        "silent_after_seconds": 60,
        "last_seen": "2026-01-15T12:00:00Z",
    }
    scenarios = {}
    scenarios["health_source_silent"] = _scenario(
        "health_source_silent",
        "A monitored source exceeds its silence threshold.",
        [{"source_check": "2026-01-15T12:02:00Z"}],
        [("SYS-001", "host_or_device=source-silent")],
        [source],
    )
    scenarios["health_queue_backlog"] = _scenario(
        "health_queue_backlog",
        "A processing queue reaches its backlog threshold.",
        [{"queue_depth": 500, "at": "2026-01-15T12:00:00Z"}],
        [("SYS-002", "host_or_device=gridwatch")],
    )
    scenarios["health_worker_lag"] = _scenario(
        "health_worker_lag",
        "A worker execution exceeds the lag threshold.",
        [{"worker_lag": 61, "at": "2026-01-15T12:00:00Z"}],
        [("SYS-003", "host_or_device=gridwatch")],
    )
    scenarios["health_benign"] = _scenario(
        "health_benign",
        "Healthy source, queue and worker values produce no alerts.",
        [
            {"source_check": "2026-01-15T12:00:30Z"},
            {"queue_depth": 499, "at": "2026-01-15T12:00:00Z"},
            {"worker_lag": 59, "at": "2026-01-15T12:00:00Z"},
        ],
        [],
        [
            {
                "name": "source-healthy",
                "source_type": "linux_auth",
                "silent_after_seconds": 60,
                "last_seen": "2026-01-15T12:00:00Z",
            }
        ],
    )
    return scenarios


def generate_health_scenarios():
    SCENARIO_DIR.mkdir(parents=True, exist_ok=True)
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    for scenario_name in SCENARIO_NAMES:
        scenario, entries = build_scenarios()[scenario_name]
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
    generate_health_scenarios()
