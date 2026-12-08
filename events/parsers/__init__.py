from collections.abc import Callable
from typing import Any

from events.parsers import firewall, generic, linux_auth, sensor, web_access, windows

Parser = Callable[[str, str | None], dict[str, Any] | None]

PARSERS: dict[str, Parser] = {
    "linux_auth": linux_auth.parse,
    "sensor": sensor.parse,
    "windows_security": windows.parse,
    "sysmon": windows.parse,
    "firewall": firewall.parse,
    "web_access": web_access.parse,
}


def get_parser(source_type: str) -> Parser:
    return PARSERS.get(source_type, generic.parse)
