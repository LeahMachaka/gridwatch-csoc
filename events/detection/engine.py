from dataclasses import dataclass
from datetime import datetime
from typing import Any

from django.conf import settings

from events.detection.fields import get_field
from events.detection.rules import DetectionRule, load_rules
from events.detection.state import WindowStore, get_store


@dataclass(frozen=True)
class Detection:
    rule: DetectionRule
    group_key: str
    triggering_event: Any
    summary: str
    evidence_event_ids: tuple[int, ...] = ()
    event_count: int = 1


class DetectionEngine:
    def __init__(
        self,
        rules: list[DetectionRule],
        store: WindowStore | None = None,
    ) -> None:
        self.rules = rules
        self.store = store if store is not None else get_store()

    def evaluate(self, event: Any) -> list[Detection]:
        detections = []
        for rule in self.rules:
            if not rule.enabled or event.source_type not in rule.source_types:
                continue
            if rule.type == "sequence":
                detections.extend(self._evaluate_sequence(rule, event))
                continue

            group_key = self._group_key(rule, event)
            if group_key is None:
                continue

            if rule.type == "match":
                if rule.match is not None and rule.match(event):
                    detections.append(self._detection(rule, group_key, event, 1))
            elif rule.type == "threshold":
                detection = self._evaluate_threshold(rule, group_key, event)
                if detection is not None:
                    detections.append(detection)
        return detections

    def _group_key(self, rule: DetectionRule, event: Any) -> str | None:
        if rule.group_by is None:
            event_id = getattr(event, "pk", None) or getattr(event, "id", None)
            return f"event={event_id if event_id is not None else id(event)}"
        return self._group_key_for_fields(event, rule.group_by)

    @staticmethod
    def _group_key_for_fields(
        event: Any,
        fields: tuple[str, ...],
        names: tuple[str, ...] | None = None,
    ) -> str | None:
        values = []
        labels = names if names is not None else fields
        for field_path, label in zip(fields, labels, strict=True):
            value = get_field(event, field_path)
            if value is None:
                return None
            values.append(f"{label}={value}")
        return ",".join(values)

    @staticmethod
    def _event_score(event: Any) -> float:
        event_time = event.event_time
        if isinstance(event_time, datetime):
            return event_time.timestamp()
        raise TypeError("Detection events require a datetime event_time.")

    @staticmethod
    def _event_id(event: Any) -> int | None:
        event_id = getattr(event, "pk", None) or getattr(event, "id", None)
        return int(event_id) if event_id is not None else None

    def _base_key(self, rule: DetectionRule, name: str, group_key: str) -> str:
        return f"{rule.id}:{name}:{group_key}"

    def _detection(
        self,
        rule: DetectionRule,
        group_key: str,
        event: Any,
        count: int,
        evidence_event_ids: tuple[int, ...] = (),
        detail: str | None = None,
    ) -> Detection:
        if detail is None:
            detail = f"{count} {event.action} event"
            if count != 1:
                detail += "s"
            detail += f" for {group_key}"
        if rule.type == "threshold" and rule.threshold is not None:
            detail += f" within {self._format_duration(rule.threshold.window_seconds)}"
        elif rule.type == "sequence" and rule.window_seconds is not None:
            detail += f" within {self._format_duration(rule.window_seconds)}"
        return Detection(
            rule=rule,
            group_key=group_key,
            triggering_event=event,
            summary=f"{detail}.",
            evidence_event_ids=evidence_event_ids,
            event_count=count,
        )

    @staticmethod
    def _format_duration(seconds: int) -> str:
        if seconds % 3600 == 0:
            return f"{seconds // 3600}h"
        if seconds % 60 == 0:
            return f"{seconds // 60}m"
        return f"{seconds}s"

    def _evaluate_threshold(
        self,
        rule: DetectionRule,
        group_key: str,
        event: Any,
    ) -> Detection | None:
        threshold = rule.threshold
        if threshold is None or rule.match is None or not rule.match(event):
            return None

        event_id = self._event_id(event)
        if event_id is None:
            return None
        score = self._event_score(event)
        cutoff = score - threshold.window_seconds
        evidence_key = self._base_key(rule, "evidence", group_key)
        ttl = threshold.window_seconds * 2
        self.store.add(evidence_key, str(event_id), score, ttl)
        self.store.trim(evidence_key, cutoff)

        count_key = evidence_key
        if threshold.distinct is not None:
            distinct_value = get_field(event, threshold.distinct)
            if distinct_value is None:
                return None
            count_key = self._base_key(rule, "distinct", group_key)
            self.store.add(count_key, str(distinct_value), score, ttl)
            self.store.trim(count_key, cutoff)
            count = self.store.count(count_key)
        else:
            count = self.store.count(evidence_key)

        if count < threshold.count:
            return None

        evidence_ids = tuple(
            int(member)
            for member in self.store.members(evidence_key, 100)
            if member.isdigit()
        )
        event_total = self.store.count(evidence_key)
        detail = None
        if threshold.distinct is not None:
            detail = (
                f"{count} distinct {threshold.distinct} values across "
                f"{event_total} {event.action} events for {group_key}"
            )
        return self._detection(
            rule,
            group_key,
            event,
            event_total,
            evidence_ids,
            detail=detail,
        )

    def _evaluate_sequence(self, rule: DetectionRule, event: Any) -> list[Detection]:
        if len(rule.steps) != 2 or rule.window_seconds is None:
            return []

        score = self._event_score(event)
        cutoff = score - rule.window_seconds
        ttl = rule.window_seconds * 2
        detections = []

        step_groups = []
        for step in rule.steps:
            allowed_sources = step.source_types or rule.source_types
            if event.source_type not in allowed_sources:
                step_groups.append(None)
                continue

            if step.group_by is None:
                group_key = self._group_key(rule, event)
            else:
                group_key = self._group_key_for_fields(
                    event,
                    step.group_by,
                    rule.group_names,
                )
            step_groups.append(group_key)
            if group_key is None or not step.match(event):
                continue

            event_id = self._event_id(event)
            if event_id is not None:
                step_key = self._base_key(rule, step.name, group_key)
                self.store.add(step_key, str(event_id), score, ttl)
                self.store.trim(step_key, cutoff)

        first, second = rule.steps
        second_group_key = step_groups[1]
        if second_group_key is not None and second.match(event):
            first_key = self._base_key(rule, first.name, second_group_key)
            self.store.trim(first_key, cutoff)
            first_count = self.store.count(first_key)
            if first_count >= (first.count or 1):
                evidence_ids = tuple(
                    int(member)
                    for member in self.store.members(first_key, 99)
                    if member.isdigit()
                )
                event_id = self._event_id(event)
                if event_id is not None:
                    evidence_ids = (*evidence_ids, event_id)
                detections.append(
                    self._detection(
                        rule,
                        second_group_key,
                        event,
                        first_count + 1,
                        evidence_ids[:100],
                        detail=(
                            f"{first_count} {first.name} events followed by "
                            f"{second.name} for {second_group_key}"
                        ),
                    )
                )
        return detections


_engine: DetectionEngine | None = None


def get_engine() -> DetectionEngine:
    global _engine
    if _engine is None:
        _engine = DetectionEngine(load_rules(settings.RULES_DIR), get_store())
    return _engine


def reset_engine() -> None:
    global _engine
    _engine = None
