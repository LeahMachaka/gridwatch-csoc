import re
from collections.abc import Callable, Mapping
from typing import Any

from events.detection.fields import get_field, is_valid_field_path

EventMatcher = Callable[[Any], bool]

_OPERATORS = {
    "in",
    "not",
    "contains",
    "icontains",
    "regex",
    "iregex",
    "gte",
    "lte",
    "exists",
}
_MAX_REGEX_LENGTH = 300


class MatchValidationError(ValueError):
    pass


def compile_match(match_dict: Mapping[str, Any]) -> EventMatcher:
    if not isinstance(match_dict, Mapping):
        raise MatchValidationError("Match must be a mapping.")
    if not match_dict:
        raise MatchValidationError("Match must contain at least one condition.")

    conditions = []
    for path, definition in match_dict.items():
        if not isinstance(path, str) or not is_valid_field_path(path):
            raise MatchValidationError(f"Unknown field path: {path!r}.")

        if isinstance(definition, Mapping):
            if len(definition) != 1:
                raise MatchValidationError(
                    f"Field {path!r} must have exactly one operator."
                )
            operator, expected = next(iter(definition.items()))
            if operator not in _OPERATORS:
                raise MatchValidationError(
                    f"Unknown operator {operator!r} for field {path!r}."
                )
        else:
            if isinstance(definition, (Mapping, list, tuple, set)):
                raise MatchValidationError(
                    f"Field {path!r} must use a supported operator mapping "
                    "for non-scalar values."
                )
            operator, expected = "eq", definition

        compiled_regex = None
        if operator == "in" and not isinstance(expected, list):
            raise MatchValidationError(
                f"Operator 'in' for field {path!r} requires a list."
            )
        if operator == "exists" and not isinstance(expected, bool):
            raise MatchValidationError(
                f"Operator 'exists' for field {path!r} requires a boolean."
            )
        if operator in {"regex", "iregex"}:
            if not isinstance(expected, str):
                raise MatchValidationError(
                    f"Operator {operator!r} for field {path!r} requires text."
                )
            if len(expected) > _MAX_REGEX_LENGTH:
                raise MatchValidationError(
                    f"Regex for field {path!r} exceeds {_MAX_REGEX_LENGTH} characters."
                )
            flags = re.IGNORECASE if operator == "iregex" else 0
            try:
                compiled_regex = re.compile(expected, flags)
            except re.error as exc:
                raise MatchValidationError(
                    f"Invalid regex for field {path!r}: {exc}."
                ) from exc

        conditions.append((path, operator, expected, compiled_regex))

    def matches(event: Any) -> bool:
        for path, operator, expected, compiled_regex in conditions:
            actual = get_field(event, path)
            if operator == "exists":
                if (actual is not None) != expected:
                    return False
                continue
            if actual is None:
                return False

            try:
                if operator == "eq":
                    matched = actual == expected
                elif operator == "in":
                    matched = actual in expected
                elif operator == "not":
                    matched = actual != expected
                elif operator == "contains":
                    matched = (
                        isinstance(actual, (str, list, tuple, set, frozenset, dict))
                        and expected in actual
                    )
                elif operator == "icontains":
                    matched = (
                        isinstance(actual, str)
                        and isinstance(expected, str)
                        and expected.casefold() in actual.casefold()
                    )
                elif operator in {"regex", "iregex"}:
                    matched = (
                        isinstance(actual, str)
                        and compiled_regex is not None
                        and compiled_regex.search(actual) is not None
                    )
                elif operator == "gte":
                    matched = actual >= expected
                elif operator == "lte":
                    matched = actual <= expected
                else:
                    matched = False
            except (TypeError, ValueError):
                return False

            if not matched:
                return False

        return True

    return matches
