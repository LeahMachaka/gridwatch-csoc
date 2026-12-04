from collections.abc import Mapping
from typing import Any

ALLOWED_TOP_LEVEL_FIELDS = frozenset(
    {
        "event_time",
        "domain",
        "source_type",
        "host_or_device",
        "category",
        "action",
        "outcome",
        "user",
        "src_ip",
        "dst_ip",
        "severity",
        "raw",
    }
)


def is_valid_field_path(path: str) -> bool:
    if path in ALLOWED_TOP_LEVEL_FIELDS:
        return True
    if not path.startswith("extra."):
        return False
    return all(path_part for path_part in path.split(".")[1:])


def get_field(event: Any, path: str) -> Any:
    if not isinstance(path, str) or not is_valid_field_path(path):
        return None

    if path.startswith("extra."):
        value = (
            event.get("extra")
            if isinstance(event, Mapping)
            else getattr(event, "extra", None)
        )
        for part in path.split(".")[1:]:
            if not isinstance(value, Mapping):
                return None
            value = value.get(part)
            if value is None:
                return None
        return value

    if isinstance(event, Mapping):
        return event.get(path)
    return getattr(event, path, None)
