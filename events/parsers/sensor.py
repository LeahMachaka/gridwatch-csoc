import json
from typing import Any


def parse(raw: str, host: str | None) -> dict[str, Any] | None:
    if not isinstance(raw, str):
        return None

    try:
        payload = json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return None

    if not isinstance(payload, dict):
        return None

    message_type = payload.get("type")
    if message_type == "event":
        action = payload.get("event")
        if action not in {"tilt", "motion", "tamper"}:
            return None
    elif message_type in {"heartbeat", "boot"}:
        action = message_type
    else:
        return None

    if action == "tamper":
        category = "tamper"
        severity = 6
    elif action in {"tilt", "motion"}:
        category = "device_activity"
        severity = 2
    else:
        category = "device_health"
        severity = 0

    return {
        "host_or_device": payload.get("device_id"),
        "category": category,
        "action": action,
        "outcome": "unknown",
        "severity": severity,
        "extra": {
            key: payload.get(key)
            for key in (
                "type",
                "boot",
                "seq",
                "readings",
                "battery_pct",
                "rssi",
                "fw",
            )
        },
    }
