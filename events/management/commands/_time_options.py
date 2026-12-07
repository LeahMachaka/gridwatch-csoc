import re
from datetime import timedelta

from django.core.management.base import CommandError

_DURATION_RE = re.compile(r"^([1-9]\d*)([smhd])$")
_DURATION_UNITS = {
    "s": 1,
    "m": 60,
    "h": 3600,
    "d": 86400,
}


def parse_duration(value: str, option: str) -> timedelta:
    match = _DURATION_RE.fullmatch(value)
    if match is None:
        raise CommandError(
            f"{option} must be a positive duration such as 30s, 5m, 2h, or 1d."
        )
    amount = int(match.group(1))
    return timedelta(seconds=amount * _DURATION_UNITS[match.group(2)])
