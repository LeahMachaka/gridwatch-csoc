from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import yaml

from events.detection.rules import DetectionRule, load_rules


def build_rule(
    directory: Path,
    rule_type: str = "match",
    *,
    group_by: str | list[str] | None = "src_ip",
    match: dict | None = None,
    threshold_count: int = 2,
    window: str = "5m",
    distinct: str | None = None,
    first_step_count: int = 2,
    second_match: dict | None = None,
    enabled: bool = True,
    rule_id: str = "TEST-001",
    suppress: str = "10m",
) -> DetectionRule:
    rule = {
        "id": rule_id,
        "title": "Test detection rule",
        "description": "A test rule for the detection engine.",
        "severity": "high",
        "enabled": enabled,
        "source_types": ["linux_auth"],
        "type": rule_type,
        "false_positives": "Expected test activity.",
        "suppress": suppress,
    }
    if group_by is not None:
        rule["group_by"] = group_by
    if rule_type in {"match", "threshold"}:
        rule["match"] = match or {"action": "login_failed"}
    if rule_type == "threshold":
        rule["threshold"] = {"count": threshold_count, "window": window}
        if distinct is not None:
            rule["threshold"]["distinct"] = distinct
    if rule_type == "sequence":
        rule["window"] = window
        rule["steps"] = [
            {
                "name": "failed",
                "count": first_step_count,
                "match": {"action": "login_failed"},
            },
            {
                "name": "success",
                "match": second_match or {"action": "login_success"},
            },
        ]
    path = directory / f"{rule_id}.yml"
    path.write_text(yaml.safe_dump(rule), encoding="utf-8")
    return load_rules(directory)[0]


def make_event(
    event_id: int,
    event_time: datetime,
    *,
    action: str = "login_failed",
    source_type: str = "linux_auth",
    src_ip: str | None = "203.0.113.50",
    user: str | None = "root",
    host_or_device: str = "lab-linux-01",
    extra: dict | None = None,
) -> SimpleNamespace:
    return SimpleNamespace(
        pk=event_id,
        id=event_id,
        event_time=event_time.astimezone(timezone.utc),
        domain="it",
        source_type=source_type,
        host_or_device=host_or_device,
        category="authentication",
        action=action,
        outcome="failure" if action == "login_failed" else "success",
        user=user,
        src_ip=src_ip,
        dst_ip=None,
        severity=3,
        raw=f"{action} from {src_ip}",
        extra=extra or {},
    )


def timestamp(seconds: int) -> datetime:
    return datetime.fromtimestamp(seconds, tz=timezone.utc)
