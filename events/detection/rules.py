import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from events.detection.fields import is_valid_field_path
from events.detection.matcher import EventMatcher, MatchValidationError, compile_match
from events.models import SourceType

_TECHNIQUE_ID = re.compile(r"^T\d{4}(?:\.\d{3})?$")
ATTACK_TACTICS = (
    "Reconnaissance",
    "Resource Development",
    "Initial Access",
    "Execution",
    "Persistence",
    "Privilege Escalation",
    "Defense Evasion",
    "Credential Access",
    "Discovery",
    "Lateral Movement",
    "Collection",
    "Command and Control",
    "Exfiltration",
    "Impact",
)
_DURATION = re.compile(r"^(\d+)([smh])$")
_DURATION_MULTIPLIERS = {"s": 1, "m": 60, "h": 3600}
_SEVERITIES = {"low", "medium", "high", "critical"}
_RULE_KEYS = {
    "id",
    "title",
    "description",
    "severity",
    "enabled",
    "attack",
    "source_types",
    "type",
    "match",
    "group_by",
    "group_names",
    "threshold",
    "steps",
    "window",
    "suppress",
    "tags",
    "false_positives",
    "recommendations",
}


class RuleValidationError(ValueError):
    pass


@dataclass(frozen=True)
class AttackMapping:
    technique_id: str
    tactic: str
    name: str


@dataclass(frozen=True)
class ThresholdConfig:
    count: int
    window_seconds: int
    distinct: str | None = None


@dataclass(frozen=True)
class SequenceStep:
    name: str
    match: EventMatcher
    count: int | None = None
    group_by: tuple[str, ...] | None = None
    source_types: tuple[str, ...] | None = None


@dataclass(frozen=True)
class DetectionRule:
    id: str
    title: str
    description: str
    severity: str
    enabled: bool
    attack: AttackMapping | None
    source_types: tuple[str, ...]
    type: str
    match: EventMatcher | None
    group_by: tuple[str, ...] | None
    group_names: tuple[str, ...] | None
    threshold: ThresholdConfig | None
    steps: tuple[SequenceStep, ...]
    window_seconds: int | None
    suppress_seconds: int
    tags: tuple[str, ...]
    false_positives: str
    recommendations: tuple[str, ...]


def _error(location: str, message: str) -> RuleValidationError:
    return RuleValidationError(f"{location}: {message}")


def _text(value: Any, location: str, *, non_empty: bool = True) -> str:
    if not isinstance(value, str) or (non_empty and not value.strip()):
        raise _error(location, "must be non-empty text.")
    return value


def _positive_integer(value: Any, location: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise _error(location, "must be a positive integer.")
    return value


def parse_duration(value: Any, location: str = "duration") -> int:
    if not isinstance(value, str):
        raise _error(location, "must be a duration such as 30s, 5m, or 2h.")
    match = _DURATION.fullmatch(value)
    if match is None:
        raise _error(location, "must be a duration such as 30s, 5m, or 2h.")
    digits = match.group(1).lstrip("0") or "0"
    if len(digits) > 5:
        raise _error(location, "must be greater than zero and at most 24h.")
    amount = int(digits)
    seconds = amount * _DURATION_MULTIPLIERS[match.group(2)]
    if seconds <= 0 or seconds > 24 * 60 * 60:
        raise _error(location, "must be greater than zero and at most 24h.")
    return seconds


def _field_paths(value: Any, location: str) -> tuple[str, ...]:
    if isinstance(value, str):
        paths = (value,)
    elif isinstance(value, list) and value:
        paths = tuple(value)
    else:
        raise _error(location, "must be a field path or non-empty list of paths.")
    for path in paths:
        if not isinstance(path, str) or not is_valid_field_path(path):
            raise _error(location, f"unknown field path {path!r}.")
    if len(set(paths)) != len(paths):
        raise _error(location, "must not contain duplicate field paths.")
    return paths


def _compile_rule_match(value: Any, location: str) -> EventMatcher:
    try:
        return compile_match(value)
    except MatchValidationError as exc:
        raise _error(location, str(exc)) from exc


def _validate_attack(value: Any) -> AttackMapping:
    if not isinstance(value, Mapping):
        raise _error("attack", "must be a mapping.")
    required = {"technique_id", "tactic", "name"}
    if set(value) != required:
        raise _error(
            "attack",
            "must contain exactly technique_id, tactic, and name.",
        )
    technique_id = _text(value["technique_id"], "attack.technique_id")
    if _TECHNIQUE_ID.fullmatch(technique_id) is None:
        raise _error(
            "attack.technique_id",
            "must match T followed by four digits and an optional . plus three digits.",
        )
    tactic = _text(value["tactic"], "attack.tactic")
    if tactic not in ATTACK_TACTICS:
        raise _error(
            "attack.tactic",
            "must be one of the Enterprise ATT&CK tactic names.",
        )
    return AttackMapping(
        technique_id=technique_id,
        tactic=tactic,
        name=_text(value["name"], "attack.name"),
    )


def _validate_sequence_steps(
    value: Any,
    rule_source_types: tuple[str, ...],
) -> tuple[SequenceStep, ...]:
    if not isinstance(value, list) or len(value) != 2:
        raise _error("steps", "must contain exactly two steps.")

    steps = []
    for index, step in enumerate(value):
        location = f"steps[{index}]"
        if not isinstance(step, Mapping):
            raise _error(location, "must be a mapping.")
        expected_keys = {"name", "match"}
        if index == 0:
            expected_keys.add("count")
        allowed_keys = expected_keys | {"group_by", "source_types"}
        unknown_keys = set(step) - allowed_keys
        if unknown_keys:
            key = sorted(str(item) for item in unknown_keys)[0]
            raise _error(f"{location}.{key}", "unknown step field.")
        missing_keys = expected_keys - set(step)
        if missing_keys:
            key = sorted(missing_keys)[0]
            raise _error(f"{location}.{key}", "is required.")

        count = (
            _positive_integer(step["count"], f"{location}.count")
            if index == 0
            else None
        )
        group_by = (
            _field_paths(step["group_by"], f"{location}.group_by")
            if "group_by" in step
            else None
        )
        step_source_types = None
        if "source_types" in step:
            values = step["source_types"]
            if not isinstance(values, list) or not values:
                raise _error(
                    f"{location}.source_types",
                    "must be a non-empty list.",
                )
            valid_source_types = {value for value, _ in SourceType.choices}
            if any(
                not isinstance(item, str) or item not in valid_source_types
                for item in values
            ):
                raise _error(
                    f"{location}.source_types",
                    "contains an unknown source type.",
                )
            if len(set(values)) != len(values):
                raise _error(
                    f"{location}.source_types",
                    "must not contain duplicate source types.",
                )
            if not set(values).issubset(rule_source_types):
                raise _error(
                    f"{location}.source_types",
                    "must be a subset of the rule source_types.",
                )
            step_source_types = tuple(values)

        steps.append(
            SequenceStep(
                name=_text(step["name"], f"{location}.name"),
                match=_compile_rule_match(step["match"], f"{location}.match"),
                count=count,
                group_by=group_by,
                source_types=step_source_types,
            )
        )
    if steps[0].name == steps[1].name:
        raise _error("steps", "step names must be distinct.")
    return tuple(steps)


def _validate_rule(data: Any) -> DetectionRule:
    if not isinstance(data, Mapping):
        raise _error("rule", "must be a YAML mapping.")
    unknown_keys = set(data) - _RULE_KEYS
    if unknown_keys:
        key = sorted(str(item) for item in unknown_keys)[0]
        raise _error(key, "unknown rule field.")

    required_fields = (
        "id",
        "title",
        "description",
        "severity",
        "source_types",
        "type",
        "false_positives",
    )
    for required in required_fields:
        if required not in data:
            raise _error(required, "is required.")

    rule_id = _text(data["id"], "id")
    title = _text(data["title"], "title")
    description = _text(data["description"], "description")
    severity = _text(data["severity"], "severity").lower()
    if severity not in _SEVERITIES:
        raise _error("severity", "must be low, medium, high, or critical.")

    enabled = data.get("enabled", True)
    if not isinstance(enabled, bool):
        raise _error("enabled", "must be a boolean.")

    source_types = data["source_types"]
    valid_source_types = {value for value, _ in SourceType.choices}
    if not isinstance(source_types, list) or not source_types:
        raise _error("source_types", "must be a non-empty list.")
    if any(
        not isinstance(item, str) or item not in valid_source_types
        for item in source_types
    ):
        raise _error("source_types", "contains an unknown source type.")
    if len(set(source_types)) != len(source_types):
        raise _error("source_types", "must not contain duplicate source types.")

    rule_type = _text(data["type"], "type")
    if rule_type not in {"match", "threshold", "sequence"}:
        raise _error("type", "must be match, threshold, or sequence.")

    attack = _validate_attack(data["attack"]) if "attack" in data else None
    group_by = (
        _field_paths(data["group_by"], "group_by") if "group_by" in data else None
    )
    if rule_type == "threshold" and group_by is None:
        raise _error("group_by", "is required for threshold rules.")
    group_names = None

    match = None
    if rule_type in {"match", "threshold"}:
        if "match" not in data:
            raise _error("match", f"is required for {rule_type} rules.")
        match = _compile_rule_match(data["match"], "match")
    elif "match" in data:
        raise _error("match", "is not used by sequence rules.")

    threshold = None
    if rule_type == "threshold":
        value = data.get("threshold")
        if not isinstance(value, Mapping):
            raise _error("threshold", "must be a mapping.")
        if set(value) - {"count", "window", "distinct"}:
            raise _error("threshold", "contains an unknown field.")
        if "count" not in value or "window" not in value:
            raise _error("threshold", "requires count and window.")
        if "distinct" in value:
            distinct_value = value["distinct"]
            if not isinstance(distinct_value, str):
                raise _error("threshold.distinct", "must be a field path.")
            distinct = _field_paths(distinct_value, "threshold.distinct")[0]
        else:
            distinct = None
        threshold = ThresholdConfig(
            count=_positive_integer(value["count"], "threshold.count"),
            window_seconds=parse_duration(value["window"], "threshold.window"),
            distinct=distinct,
        )
    elif "threshold" in data:
        raise _error("threshold", f"is not used by {rule_type} rules.")

    steps: tuple[SequenceStep, ...] = ()
    window_seconds = None
    if rule_type == "sequence":
        if "steps" not in data:
            raise _error("steps", "is required for sequence rules.")
        steps = _validate_sequence_steps(data["steps"], tuple(source_types))
        step_groupings = [step.group_by for step in steps]
        has_step_grouping = any(grouping is not None for grouping in step_groupings)
        if has_step_grouping:
            if any(grouping is None for grouping in step_groupings):
                raise _error(
                    "steps.group_by",
                    "every sequence step must define group_by when any step does.",
                )
            group_lengths = {len(grouping) for grouping in step_groupings}
            if len(group_lengths) != 1:
                raise _error(
                    "steps.group_by",
                    "all step group_by values must have the same number of paths.",
                )
            if "group_names" not in data:
                raise _error(
                    "group_names",
                    "is required when sequence steps define group_by.",
                )
            names = data["group_names"]
            if (
                not isinstance(names, list)
                or not names
                or any(not isinstance(name, str) or not name.strip() for name in names)
            ):
                raise _error("group_names", "must be a list of non-empty labels.")
            if len(names) != next(iter(group_lengths)):
                raise _error(
                    "group_names",
                    "must have the same length as the step group_by values.",
                )
            group_names = tuple(names)
        else:
            if group_by is None:
                raise _error("group_by", "is required for sequence rules.")
            if "group_names" in data:
                raise _error(
                    "group_names",
                    "is only used when sequence steps define group_by.",
                )
        if "window" not in data:
            raise _error("window", "is required for sequence rules.")
        window_seconds = parse_duration(data["window"], "window")
    elif "steps" in data or "window" in data or "group_names" in data:
        unexpected = "steps" if "steps" in data else "window"
        if "group_names" in data and "steps" not in data and "window" not in data:
            unexpected = "group_names"
        raise _error(unexpected, f"is not used by {rule_type} rules.")

    suppress_seconds = parse_duration(data.get("suppress", "10m"), "suppress")
    tags = data.get("tags", [])
    if not isinstance(tags, list) or any(
        not isinstance(tag, str) or not tag.strip() for tag in tags
    ):
        raise _error("tags", "must be a list of non-empty strings.")
    false_positives = _text(data["false_positives"], "false_positives")
    recommendations = data.get("recommendations", [])
    if "recommendations" in data:
        if not isinstance(recommendations, list) or not 1 <= len(recommendations) <= 5:
            raise _error("recommendations", "must be a list of 1 to 5 short strings.")
        if any(
            not isinstance(item, str) or not item.strip() or len(item) >= 250
            for item in recommendations
        ):
            raise _error(
                "recommendations",
                "must contain non-empty strings under 250 characters.",
            )

    return DetectionRule(
        id=rule_id,
        title=title,
        description=description,
        severity=severity,
        enabled=enabled,
        attack=attack,
        source_types=tuple(source_types),
        type=rule_type,
        match=match,
        group_by=group_by,
        group_names=group_names,
        threshold=threshold,
        steps=steps,
        window_seconds=window_seconds,
        suppress_seconds=suppress_seconds,
        tags=tuple(tags),
        false_positives=false_positives,
        recommendations=tuple(recommendations),
    )


def load_rules(directory: str | Path) -> list[DetectionRule]:
    rules_directory = Path(directory)
    if not rules_directory.is_dir():
        raise RuleValidationError(f"{rules_directory}: rules directory does not exist.")

    rule_files = sorted(
        path
        for path in rules_directory.rglob("*")
        if path.is_file() and path.suffix.lower() in {".yml", ".yaml"}
    )
    loaded_rules = []
    seen_ids: dict[str, Path] = {}

    for path in rule_files:
        try:
            with path.open(encoding="utf-8") as rule_file:
                data = yaml.safe_load(rule_file)
            rule = _validate_rule(data)
        except (OSError, UnicodeError, yaml.YAMLError, RuleValidationError) as exc:
            raise RuleValidationError(f"{path}: {exc}") from exc

        if rule.id in seen_ids:
            raise RuleValidationError(
                f"{path}: duplicate rule id {rule.id!r}, already defined in "
                f"{seen_ids[rule.id]}."
            )
        seen_ids[rule.id] = path
        loaded_rules.append(rule)

    return loaded_rules
