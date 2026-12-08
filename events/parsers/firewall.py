import ipaddress
import re
from datetime import datetime, timezone
from typing import Any

UFW_LINE_RE = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}"
    r"(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})) "
    r"(?P<host>[A-Za-z0-9][A-Za-z0-9._-]{0,254}) "
    r".*\[UFW (?P<action>BLOCK|ALLOW)\](?P<fields>.*)$"
)
FIELD_RE = re.compile(r"(?P<name>[A-Z]+)=(?P<value>\S+)")


def _ip_address(value: str | None) -> str | None:
    if value is None:
        return None
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def parse(raw: str, host: str | None) -> dict[str, Any] | None:
    if not isinstance(raw, str):
        return None
    match = UFW_LINE_RE.fullmatch(raw.strip())
    if match is None:
        return None

    try:
        event_time = datetime.fromisoformat(
            match["timestamp"].replace("Z", "+00:00")
        ).astimezone(timezone.utc)
    except ValueError:
        return None

    fields = {
        field["name"]: field["value"]
        for field in FIELD_RE.finditer(match["fields"])
    }
    source_ip = _ip_address(fields.get("SRC"))
    destination_ip = _ip_address(fields.get("DST"))
    if source_ip is None or destination_ip is None:
        return None

    destination_port = fields.get("DPT")
    if destination_port is not None and destination_port.isdigit():
        destination_port = int(destination_port)

    blocked = match["action"] == "BLOCK"
    return {
        "event_time": event_time,
        "host_or_device": match["host"],
        "category": "network",
        "action": "blocked" if blocked else "allowed",
        "outcome": "failure" if blocked else "success",
        "severity": 4 if blocked else 0,
        "src_ip": source_ip,
        "dst_ip": destination_ip,
        "extra": {
            "interface_in": fields.get("IN"),
            "interface_out": fields.get("OUT"),
            "protocol": fields.get("PROTO"),
            "src_port": fields.get("SPT"),
            "dst_port": destination_port,
        },
    }
