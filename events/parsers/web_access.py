import ipaddress
import re
from datetime import datetime, timezone
from typing import Any

ACCESS_LOG_RE = re.compile(
    r'^(?P<src_ip>[A-Fa-f0-9:.]{1,45}) - '
    r'(?P<user>[^ \r\n]{1,255}) '
    r'\[(?P<timestamp>\d{2}/[A-Z][a-z]{2}/\d{4}:'
    r'\d{2}:\d{2}:\d{2} [+-]\d{4})\] '
    r'"(?P<request>[^"\r\n]{0,4096})" '
    r'(?P<status>\d{3}) (?P<bytes>\d{1,10}|-) '
    r'"(?P<referrer>(?:\\.|[^"\\\r\n]){0,2048})" '
    r'"(?P<user_agent>(?:\\.|[^"\\\r\n]){0,512})"$'
)
SYSLOG_RE = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}"
    r"(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})) "
    r"(?P<host>[A-Za-z0-9][A-Za-z0-9._-]{0,254}) "
    r"(?P<message>[^\r\n]{1,4096})$"
)
REQUEST_RE = re.compile(
    r"^(?P<method>[A-Za-z!#$%&'*+.^_`|~-]{1,32}) "
    r"(?P<path>\S{1,2048}) (?P<protocol>HTTP/\d(?:\.\d)?)$"
)


def parse(raw: str, host: str | None) -> dict[str, Any] | None:
    if not isinstance(raw, str):
        return None

    syslog_match = SYSLOG_RE.fullmatch(raw)
    syslog_time = None
    if syslog_match is not None:
        try:
            syslog_time = datetime.fromisoformat(
                syslog_match["timestamp"].replace("Z", "+00:00")
            ).astimezone(timezone.utc)
        except (ValueError, OverflowError):
            return None
        host = host or syslog_match["host"]
        raw = syslog_match["message"]

    match = ACCESS_LOG_RE.fullmatch(raw)
    if match is None:
        return None

    try:
        event_time = syslog_time or datetime.strptime(
            match["timestamp"], "%d/%b/%Y:%H:%M:%S %z"
        ).astimezone(timezone.utc)
        src_ip = str(ipaddress.ip_address(match["src_ip"]))
        status = int(match["status"])
        byte_count = int(match["bytes"]) if match["bytes"] != "-" else None
    except (ValueError, OverflowError):
        return None

    request = REQUEST_RE.fullmatch(match["request"])
    method = request["method"][:32] if request is not None else None
    path = request["path"][:2048] if request is not None else None

    if status < 400:
        severity = 0
    elif status < 500:
        severity = 1
    else:
        severity = 2

    return {
        "event_time": event_time,
        "host_or_device": host[:255] if isinstance(host, str) and host else "unknown",
        "category": "web",
        "action": "request",
        "outcome": "success" if status < 400 else "failure",
        "user": None if match["user"] == "-" else match["user"][:255],
        "src_ip": src_ip,
        "severity": severity,
        "extra": {
            "method": method,
            "path": path,
            "status": status,
            "bytes": byte_count,
            "referrer": match["referrer"][:2048],
            "user_agent": match["user_agent"][:512],
        },
    }
