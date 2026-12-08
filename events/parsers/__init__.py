from collections.abc import Callable
from typing import Any

from events.parsers import generic, linux_auth, sensor, web_access

Parser = Callable[[str, str | None], dict[str, Any] | None]

PARSERS: dict[str, Parser] = {
    "linux_auth": linux_auth.parse,
    "sensor": sensor.parse,
    "web_access": web_access.parse,
}


def get_parser(source_type: str) -> Parser:
    return PARSERS.get(source_type, generic.parse)
