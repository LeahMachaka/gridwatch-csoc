import yaml
from django.test import override_settings

from events.detection.engine import DetectionEngine
from events.detection.rules import load_rules
from tests.detection.utils import build_rule, make_event, timestamp


def build_cross_source_sequence_rule(directory, *, window="5m"):
    rule = {
        "id": "CROSS-001",
        "title": "Tamper followed by gateway login",
        "description": "Correlates a device tamper with a gateway login.",
        "severity": "high",
        "source_types": ["sensor", "linux_auth"],
        "type": "sequence",
        "group_names": ["gateway"],
        "window": window,
        "steps": [
            {
                "name": "tamper",
                "count": 1,
                "match": {"action": "tamper"},
                "group_by": "extra.gateway_host",
                "source_types": ["sensor"],
            },
            {
                "name": "login",
                "match": {"action": "login_success"},
                "group_by": "host_or_device",
                "source_types": ["linux_auth"],
            },
        ],
        "false_positives": "Expected test events.",
    }
    (directory / "cross-source.yml").write_text(
        yaml.safe_dump(rule),
        encoding="utf-8",
    )
    return load_rules(directory)[0]


def test_match_rule_fires_and_ungrouped_events_get_unique_keys(tmp_path):
    rule = build_rule(
        tmp_path,
        group_by=None,
        match={"action": "login_failed"},
    )
    engine = DetectionEngine([rule])
    first = make_event(1, timestamp(1))
    second = make_event(2, timestamp(2))

    first_detection = engine.evaluate(first)[0]
    second_detection = engine.evaluate(second)[0]

    assert first_detection.group_key == "event=1"
    assert second_detection.group_key == "event=2"
    assert "login_failed" in first_detection.summary


def test_rules_filter_disabled_and_non_matching_source_types(tmp_path):
    rule = build_rule(tmp_path, enabled=False)
    engine = DetectionEngine([rule])

    assert engine.evaluate(make_event(1, timestamp(1))) == []


def test_get_engine_loads_rules_once_per_process(tmp_path, monkeypatch):
    import events.detection.engine as engine_module

    build_rule(tmp_path)
    original_load_rules = engine_module.load_rules
    load_count = 0

    def counting_load_rules(directory):
        nonlocal load_count
        load_count += 1
        return original_load_rules(directory)

    monkeypatch.setattr(engine_module, "load_rules", counting_load_rules)
    with override_settings(RULES_DIR=tmp_path):
        first_engine = engine_module.get_engine()
        second_engine = engine_module.get_engine()

    assert first_engine is second_engine
    assert load_count == 1
    rule = build_rule(tmp_path, rule_id="TEST-002")
    assert (
        DetectionEngine([rule]).evaluate(
            make_event(2, timestamp(2), source_type="web_access")
        )
        == []
    )


def test_threshold_does_not_fire_below_count_and_fires_at_count(tmp_path):
    rule = build_rule(tmp_path, "threshold", threshold_count=2)
    engine = DetectionEngine([rule])

    assert engine.evaluate(make_event(1, timestamp(100))) == []
    detections = engine.evaluate(make_event(2, timestamp(101)))

    assert len(detections) == 1
    assert detections[0].event_count == 2
    assert detections[0].evidence_event_ids == (1, 2)
    assert "within 5m" in detections[0].summary


def test_threshold_expires_events_outside_the_window(tmp_path):
    rule = build_rule(tmp_path, "threshold", threshold_count=2, window="5s")
    engine = DetectionEngine([rule])

    assert engine.evaluate(make_event(1, timestamp(100))) == []
    assert engine.evaluate(make_event(2, timestamp(106))) == []
    detections = engine.evaluate(make_event(3, timestamp(107)))

    assert len(detections) == 1
    assert detections[0].evidence_event_ids == (2, 3)


def test_threshold_state_is_isolated_by_group(tmp_path):
    rule = build_rule(tmp_path, "threshold", threshold_count=2)
    engine = DetectionEngine([rule])

    assert engine.evaluate(make_event(1, timestamp(100), src_ip="203.0.113.1")) == []
    assert engine.evaluate(make_event(2, timestamp(101), src_ip="203.0.113.2")) == []
    detection = engine.evaluate(make_event(3, timestamp(102), src_ip="203.0.113.1"))[0]
    assert detection.group_key == "src_ip=203.0.113.1"
    assert detection.evidence_event_ids == (1, 3)


def test_threshold_can_count_distinct_values(tmp_path):
    rule = build_rule(
        tmp_path,
        "threshold",
        threshold_count=2,
        distinct="user",
    )
    engine = DetectionEngine([rule])

    assert engine.evaluate(make_event(1, timestamp(100), user="root")) == []
    assert engine.evaluate(make_event(2, timestamp(101), user="root")) == []
    detection = engine.evaluate(make_event(3, timestamp(102), user="admin"))[0]

    assert detection.event_count == 3
    assert detection.evidence_event_ids == (1, 2, 3)
    assert "2 distinct user values across 3 login_failed events" in detection.summary


def test_threshold_skips_events_missing_group_or_distinct_field(tmp_path):
    rule = build_rule(
        tmp_path,
        "threshold",
        threshold_count=1,
        distinct="extra.client",
    )
    engine = DetectionEngine([rule])

    assert engine.evaluate(make_event(1, timestamp(100), src_ip=None)) == []
    assert engine.evaluate(make_event(2, timestamp(101), extra={})) == []


def test_sequence_fires_after_enough_first_step_events(tmp_path):
    rule = build_rule(tmp_path, "sequence", first_step_count=2)
    engine = DetectionEngine([rule])

    assert engine.evaluate(make_event(1, timestamp(100))) == []
    assert engine.evaluate(make_event(2, timestamp(101))) == []
    detections = engine.evaluate(make_event(3, timestamp(102), action="login_success"))

    assert len(detections) == 1
    assert detections[0].event_count == 3
    assert detections[0].evidence_event_ids == (1, 2, 3)


def test_sequence_does_not_fire_after_too_few_first_step_events(tmp_path):
    rule = build_rule(tmp_path, "sequence", first_step_count=2)
    engine = DetectionEngine([rule])

    engine.evaluate(make_event(1, timestamp(100)))

    assert engine.evaluate(make_event(2, timestamp(101), action="login_success")) == []


def test_sequence_state_is_isolated_by_group(tmp_path):
    rule = build_rule(tmp_path, "sequence", first_step_count=1)
    engine = DetectionEngine([rule])

    engine.evaluate(make_event(1, timestamp(100), src_ip="203.0.113.1"))
    detections = engine.evaluate(
        make_event(
            2,
            timestamp(101),
            action="login_success",
            src_ip="203.0.113.2",
        )
    )

    assert detections == []


def test_sequence_window_expires_first_step_events(tmp_path):
    rule = build_rule(
        tmp_path,
        "sequence",
        first_step_count=1,
        window="5s",
    )
    engine = DetectionEngine([rule])

    engine.evaluate(make_event(1, timestamp(100)))
    assert engine.evaluate(make_event(2, timestamp(106), action="login_success")) == []


def test_sequence_links_different_source_fields_with_named_group_key(tmp_path):
    rule = build_cross_source_sequence_rule(tmp_path)
    engine = DetectionEngine([rule])
    tamper = make_event(
        1,
        timestamp(100),
        action="tamper",
        source_type="sensor",
        host_or_device="sensor-01",
        extra={"gateway_host": "gw-a"},
    )
    login = make_event(
        2,
        timestamp(101),
        action="login_success",
        source_type="linux_auth",
        host_or_device="gw-a",
    )

    assert engine.evaluate(tamper) == []
    detections = engine.evaluate(login)

    assert len(detections) == 1
    assert detections[0].group_key == "gateway=gw-a"
    assert detections[0].evidence_event_ids == (1, 2)


def test_sequence_does_not_link_different_gateway_values(tmp_path):
    rule = build_cross_source_sequence_rule(tmp_path)
    engine = DetectionEngine([rule])
    engine.evaluate(
        make_event(
            1,
            timestamp(100),
            action="tamper",
            source_type="sensor",
            extra={"gateway_host": "gw-a"},
        )
    )

    assert engine.evaluate(
        make_event(
            2,
            timestamp(101),
            action="login_success",
            source_type="linux_auth",
            host_or_device="gw-b",
        )
    ) == []


def test_sequence_does_not_fire_when_events_are_reversed(tmp_path):
    rule = build_cross_source_sequence_rule(tmp_path)
    engine = DetectionEngine([rule])

    assert engine.evaluate(
        make_event(
            1,
            timestamp(100),
            action="login_success",
            source_type="linux_auth",
            host_or_device="gw-a",
        )
    ) == []
    assert engine.evaluate(
        make_event(
            2,
            timestamp(101),
            action="tamper",
            source_type="sensor",
            extra={"gateway_host": "gw-a"},
        )
    ) == []


def test_cross_source_sequence_expires_by_event_time(tmp_path):
    rule = build_cross_source_sequence_rule(tmp_path, window="5s")
    engine = DetectionEngine([rule])
    engine.evaluate(
        make_event(
            1,
            timestamp(100),
            action="tamper",
            source_type="sensor",
            extra={"gateway_host": "gw-a"},
        )
    )

    assert engine.evaluate(
        make_event(
            2,
            timestamp(106),
            action="login_success",
            source_type="linux_auth",
            host_or_device="gw-a",
        )
    ) == []


def test_sequence_step_source_types_filter_matching_events(tmp_path):
    rule = build_cross_source_sequence_rule(tmp_path)
    engine = DetectionEngine([rule])

    assert engine.evaluate(
        make_event(
            1,
            timestamp(100),
            action="tamper",
            source_type="linux_auth",
            extra={"gateway_host": "gw-a"},
        )
    ) == []
    assert engine.evaluate(
        make_event(
            2,
            timestamp(101),
            action="login_success",
            source_type="sensor",
            host_or_device="gw-a",
        )
    ) == []
