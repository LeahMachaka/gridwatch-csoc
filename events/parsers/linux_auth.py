import ipaddress
import re
from datetime import datetime, timezone
from typing import Any

ISO_LOG_RE = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}"
    r"(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})) "
    r"(?P<host>[A-Za-z0-9][A-Za-z0-9._-]{0,254}) "
    r"(?P<message>[^\r\n]{1,4096})$"
)
TRADITIONAL_LOG_RE = re.compile(
    r"^(?P<timestamp>[A-Z][a-z]{2} {1,2}\d{1,2} "
    r"\d{2}:\d{2}:\d{2}) "
    r"(?P<host>[A-Za-z0-9][A-Za-z0-9._-]{0,254}) "
    r"(?P<message>[^\r\n]{1,4096})$"
)
SSHD_PREFIX = r"^sshd(?:\[\d{1,10}\])?: "
FAILED_PASSWORD_RE = re.compile(
    SSHD_PREFIX
    + r"Failed password for (?:(?P<invalid_user>invalid user) )?"
    r"(?P<user>[A-Za-z0-9_.@-]{1,255}) from "
    r"(?P<src_ip>[A-Fa-f0-9:.]{1,45}) port \d{1,5} ssh2$"
)
ACCEPTED_LOGIN_RE = re.compile(
    SSHD_PREFIX
    + r"Accepted (?P<method>password|publickey) for "
    r"(?P<user>[A-Za-z0-9_.@-]{1,255}) from "
    r"(?P<src_ip>[A-Fa-f0-9:.]{1,45}) port \d{1,5}(?: ssh2)?$"
)
INVALID_USER_RE = re.compile(
    SSHD_PREFIX
    + r"Invalid user (?P<user>[A-Za-z0-9_.@-]{1,255}) from "
    r"(?P<src_ip>[A-Fa-f0-9:.]{1,45})(?: port \d{1,5})?$"
)
SUDO_COMMAND_RE = re.compile(
    r"^sudo(?:\[\d{1,10}\])?: "
    r"(?P<user>[A-Za-z0-9_.@-]{1,255}) : "
    r"TTY=[^;\r\n]{0,256} ; PWD=[^;\r\n]{0,1024} ; "
    r"USER=(?P<target_user>[A-Za-z0-9_.@-]{1,255}) ; "
    r"COMMAND=(?P<command>[^\r\n]{1,2048})$"
)
SUDO_AUTH_FAILURE_RE = re.compile(
    r"^sudo(?:\[\d{1,10}\])?: [^\r\n]{0,2048}"
    r"\bauthentication failure\b[^\r\n]{0,2048}$"
)
SUDO_FAILURE_USER_RE = re.compile(
    r"(?:^|[ ;])user=(?P<user>[A-Za-z0-9_.@-]{1,255})(?:[ ;]|$)"
)
USERADD_RE = re.compile(
    r"^useradd(?:\[\d{1,10}\])?: new user: "
    r"name=(?P<user>[A-Za-z0-9_.@-]{1,255}), UID=\d{1,10}"
    r"(?:, [^\r\n]{1,2048})?$"
)


def _event_time(value: str, traditional: bool) -> datetime | None:
    try:
        if traditional:
            # Traditional syslog timestamps omit both the year and timezone.
            parsed = datetime.strptime(
                f"{datetime.now(timezone.utc).year} {value}",
                "%Y %b %d %H:%M:%S",
            ).replace(tzinfo=timezone.utc)
        else:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (ValueError, OverflowError):
        return None

    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(timezone.utc)


def _valid_ip(value: str) -> str | None:
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def parse(raw: str, host: str | None) -> dict[str, Any] | None:
    if not isinstance(raw, str):
        return None

    match = ISO_LOG_RE.fullmatch(raw)
    traditional = False
    if match is None:
        match = TRADITIONAL_LOG_RE.fullmatch(raw)
        traditional = True
    if match is None:
        return None

    event_time = _event_time(match["timestamp"], traditional)
    if event_time is None:
        return None

    message = match["message"]
    parsed: dict[str, Any] = {
        "event_time": event_time,
        "host_or_device": match["host"][:255],
    }

    result = FAILED_PASSWORD_RE.fullmatch(message)
    if result is not None:
        src_ip = _valid_ip(result["src_ip"])
        if src_ip is None:
            return None
        parsed.update(
            category="authentication",
            action="login_failed",
            outcome="failure",
            severity=3,
            user=result["user"][:255],
            src_ip=src_ip,
            extra={
                "method": "password",
                "invalid_user": result["invalid_user"] is not None,
            },
        )
        return parsed

    result = ACCEPTED_LOGIN_RE.fullmatch(message)
    if result is not None:
        src_ip = _valid_ip(result["src_ip"])
        if src_ip is None:
            return None
        parsed.update(
            category="authentication",
            action="login_success",
            outcome="success",
            severity=1,
            user=result["user"][:255],
            src_ip=src_ip,
            extra={"method": result["method"]},
        )
        return parsed

    result = INVALID_USER_RE.fullmatch(message)
    if result is not None:
        src_ip = _valid_ip(result["src_ip"])
        if src_ip is None:
            return None
        parsed.update(
            category="authentication",
            action="invalid_user",
            outcome="failure",
            severity=3,
            user=result["user"][:255],
            src_ip=src_ip,
            extra={},
        )
        return parsed

    result = SUDO_COMMAND_RE.fullmatch(message)
    if result is not None:
        parsed.update(
            category="authentication",
            action="sudo",
            outcome="success",
            severity=2,
            user=result["user"][:255],
            extra={
                "target_user": result["target_user"][:255],
                "command": result["command"][:2048],
            },
        )
        return parsed

    if SUDO_AUTH_FAILURE_RE.fullmatch(message) is not None:
        user_match = SUDO_FAILURE_USER_RE.search(message)
        parsed.update(
            category="authentication",
            action="sudo_failed",
            outcome="failure",
            severity=4,
            user=user_match["user"][:255] if user_match is not None else None,
            extra={},
        )
        return parsed

    result = USERADD_RE.fullmatch(message)
    if result is not None:
        parsed.update(
            category="system",
            action="user_created",
            outcome="success",
            severity=5,
            user=result["user"][:255],
            extra={},
        )
        return parsed

    return None
