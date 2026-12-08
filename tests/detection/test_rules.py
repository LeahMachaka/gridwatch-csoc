from copy import deepcopy
from io import StringIO
from pathlib import Path

import pytest
import yaml
from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import override_settings

from events.detection.rules import RuleValidationError, load_rules

FIXTURES = Path(__file__).parent / "fixtures"
VALID_RULE_PATH = FIXTURES / "valid_match.yml"


def load_fixture_data():
    return yaml.safe_load(VALID_RULE_PATH.read_text(encoding="utf-8"))


def write_rule(directory, rule, filename="rule.yml"):
    path = directory / filename
    path.write_text(yaml.safe_dump(rule, sort_keys=False), encoding="utf-8")
    return path


def assert_invalid_rule(tmp_path, rule, problem):
    path = write_rule(tmp_path, rule)

    with pytest.raises(RuleValidationError, match=problem) as error:
        load_rules(tmp_path)

    assert str(path) in str(error.value)


def test_valid_sample_rule_loads_correctly(tmp_path):
    sample_data = load_fixture_data()
    write_rule(tmp_path, sample_data)

    rules = load_rules(tmp_path)

    assert len(rules) == 1
    rule = rules[0]
    assert rule.id == "LNX-001"
    assert rule.title == "Repeated failed SSH logins"
    assert rule.type == "threshold"
    assert rule.severity == "high"
    assert rule.enabled
    assert rule.attack.technique_id == "T1110"
    assert rule.source_types == ("linux_auth",)
    assert rule.group_by == ("host_or_device", "user")
    assert rule.threshold.count == 5
    assert rule.threshold.window_seconds == 300
    assert rule.threshold.distinct == "src_ip"
    assert rule.suppress_seconds == 600
    assert rule.match({"action": "login_failed", "outcome": "failure"})
    assert rule.recommendations == ()


def test_missing_id_is_rejected(tmp_path):
    rule = load_fixture_data()
    del rule["id"]
    assert_invalid_rule(tmp_path, rule, "id: is required")


def test_duplicate_ids_are_rejected(tmp_path):
    rule = load_fixture_data()
    write_rule(tmp_path, rule, "one.yml")
    write_rule(tmp_path, deepcopy(rule), "two.yaml")

    with pytest.raises(RuleValidationError, match="duplicate rule id") as error:
        load_rules(tmp_path)

    assert "two.yaml" in str(error.value)


def test_bad_duration_is_rejected(tmp_path):
    rule = load_fixture_data()
    rule["threshold"]["window"] = "25h"
    assert_invalid_rule(tmp_path, rule, "threshold.window")


def test_bad_technique_id_is_rejected(tmp_path):
    rule = load_fixture_data()
    rule["attack"]["technique_id"] = "T123"
    assert_invalid_rule(tmp_path, rule, "attack.technique_id")


def test_unknown_match_field_is_rejected(tmp_path):
    rule = load_fixture_data()
    rule["match"] = {"unknown_field": "value"}
    assert_invalid_rule(tmp_path, rule, "Unknown field path")


def test_bad_regex_is_rejected(tmp_path):
    rule = load_fixture_data()
    rule["match"] = {"raw": {"regex": "["}}
    assert_invalid_rule(tmp_path, rule, "Invalid regex")


def test_sequence_with_three_steps_is_rejected(tmp_path):
    rule = load_fixture_data()
    rule["type"] = "sequence"
    rule.pop("match")
    rule.pop("threshold")
    rule["window"] = "5m"
    rule["steps"] = [
        {"name": "first", "count": 2, "match": {"action": "login_failed"}},
        {"name": "second", "match": {"action": "sudo"}},
        {"name": "third", "match": {"action": "login_success"}},
    ]
    assert_invalid_rule(tmp_path, rule, "steps: must contain exactly two steps")


def test_threshold_without_group_by_is_rejected(tmp_path):
    rule = load_fixture_data()
    del rule["group_by"]
    assert_invalid_rule(tmp_path, rule, "group_by: is required")


def test_missing_false_positives_is_rejected(tmp_path):
    rule = load_fixture_data()
    del rule["false_positives"]
    assert_invalid_rule(tmp_path, rule, "false_positives: is required")


@pytest.mark.parametrize(
    "recommendations",
    [
        [],
        ["valid"] * 6,
        [""],
        ["x" * 250],
        ["valid", 3],
    ],
)
def test_invalid_recommendations_are_rejected(tmp_path, recommendations):
    rule = load_fixture_data()
    rule["recommendations"] = recommendations
    assert_invalid_rule(tmp_path, rule, "recommendations")


def test_recommendations_load_as_short_strings(tmp_path):
    rule = load_fixture_data()
    rule["recommendations"] = ["Review related events.", "Block the source."]
    write_rule(tmp_path, rule)

    loaded_rule = load_rules(tmp_path)[0]

    assert loaded_rule.recommendations == (
        "Review related events.",
        "Block the source.",
    )


def test_builtin_rules_all_define_recommendations(settings):
    rules = load_rules(settings.RULES_DIR)

    assert len(rules) >= 16
    assert all(1 <= len(rule.recommendations) <= 5 for rule in rules)
    assert all(
        isinstance(recommendation, str)
        and recommendation.strip()
        and len(recommendation) < 250
        for rule in rules
        for recommendation in rule.recommendations
    )


def test_match_rule_can_omit_attack_and_group_by(tmp_path):
    rule = load_fixture_data()
    rule["type"] = "match"
    rule.pop("attack")
    rule.pop("threshold")
    rule.pop("group_by")
    write_rule(tmp_path, rule)

    loaded_rule = load_rules(tmp_path)[0]

    assert loaded_rule.attack is None
    assert loaded_rule.group_by is None
    assert loaded_rule.enabled


def test_valid_sequence_rule_loads_two_compiled_steps(tmp_path):
    rule = load_fixture_data()
    rule["type"] = "sequence"
    rule.pop("match")
    rule.pop("threshold")
    rule["window"] = "15m"
    rule["steps"] = [
        {
            "name": "failed-logins",
            "count": 5,
            "match": {"action": "login_failed"},
        },
        {"name": "success", "match": {"action": "login_success"}},
    ]
    write_rule(tmp_path, rule)

    loaded_rule = load_rules(tmp_path)[0]

    assert loaded_rule.window_seconds == 900
    assert len(loaded_rule.steps) == 2
    assert loaded_rule.steps[0].count == 5
    assert loaded_rule.steps[0].match({"action": "login_failed"})
    assert loaded_rule.steps[1].count is None


def _sequence_rule_with_step_groups():
    rule = load_fixture_data()
    rule["type"] = "sequence"
    rule.pop("match")
    rule.pop("threshold")
    rule.pop("group_by")
    rule["source_types"] = ["sensor", "linux_auth"]
    rule["window"] = "5m"
    rule["group_names"] = ["gateway"]
    rule["steps"] = [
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
    ]
    return rule


def test_sequence_steps_load_with_own_grouping_and_source_types(tmp_path):
    rule = _sequence_rule_with_step_groups()
    write_rule(tmp_path, rule)

    loaded_rule = load_rules(tmp_path)[0]

    assert loaded_rule.group_names == ("gateway",)
    assert loaded_rule.steps[0].group_by == ("extra.gateway_host",)
    assert loaded_rule.steps[0].source_types == ("sensor",)
    assert loaded_rule.steps[1].group_by == ("host_or_device",)
    assert loaded_rule.steps[1].source_types == ("linux_auth",)


@pytest.mark.parametrize(
    ("change", "problem"),
    [
        (
            lambda rule: rule["steps"][1].pop("group_by"),
            "every sequence step must define group_by",
        ),
        (
            lambda rule: rule["steps"][1].update(
                group_by=["host_or_device", "user"]
            ),
            "same number of paths",
        ),
        (
            lambda rule: rule.pop("group_names"),
            "group_names: is required",
        ),
        (
            lambda rule: rule.update(group_names=["one", "two"]),
            "group_names: must have the same length",
        ),
        (
            lambda rule: rule["steps"][0].update(source_types=["web_access"]),
            "must be a subset of the rule source_types",
        ),
    ],
)
def test_invalid_sequence_step_grouping_or_source_types_are_rejected(
    tmp_path,
    change,
    problem,
):
    rule = _sequence_rule_with_step_groups()
    change(rule)
    assert_invalid_rule(tmp_path, rule, problem)


def test_loader_searches_nested_rule_directories(tmp_path):
    nested = tmp_path / "nested"
    nested.mkdir()
    write_rule(nested, load_fixture_data())

    assert [rule.id for rule in load_rules(tmp_path)] == ["LNX-001"]


def test_check_rules_command_prints_rule_table(tmp_path):
    write_rule(tmp_path, load_fixture_data())
    output = StringIO()

    with override_settings(RULES_DIR=tmp_path):
        call_command("check_rules", stdout=output)

    assert "ID" in output.getvalue()
    assert "Technique" in output.getvalue()
    assert "LNX-001" in output.getvalue()
    assert "T1110" in output.getvalue()


def test_check_rules_command_reports_validation_error(tmp_path):
    invalid_rule = load_fixture_data()
    invalid_rule.pop("id")
    path = write_rule(tmp_path, invalid_rule, "broken.yml")

    with override_settings(RULES_DIR=tmp_path):
        with pytest.raises(CommandError, match="id: is required") as error:
            call_command("check_rules")

    assert str(path) in str(error.value)
