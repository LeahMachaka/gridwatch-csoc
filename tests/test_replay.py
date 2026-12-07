from io import StringIO
from pathlib import Path

import pytest
import yaml
from django.conf import settings
from django.core.management import call_command

from events.detection.engine import get_engine, reset_engine
from events.detection.state import MemoryWindowStore
from events.models import Alert, Source
from events.tasks import process_raw_events

REPLAY_DIR = Path(__file__).parent / "replay"
SCENARIO_FILES = sorted((REPLAY_DIR / "scenarios").glob("*.yml"))


def load_scenario(path):
    with path.open(encoding="utf-8") as scenario_file:
        return yaml.safe_load(scenario_file)


@pytest.mark.django_db
@pytest.mark.parametrize(
    "scenario_path",
    SCENARIO_FILES,
    ids=lambda path: path.stem,
)
def test_replay_scenario_matches_expected_alerts(
    scenario_path,
    monkeypatch,
    memory_detection_store,
):
    from events.detection import state

    scenario = load_scenario(scenario_path)
    store = MemoryWindowStore()
    monkeypatch.setattr(state, "_store_override", store)
    reset_engine()
    rules = get_engine().rules
    assert rules

    source = Source.objects.create(
        name=f"replay-{scenario_path.stem}",
        source_type=scenario["source_type"],
        token_hash="0" * 64,
    )
    log_path = REPLAY_DIR / "logs" / scenario["log"]
    lines = log_path.read_text(encoding="utf-8").splitlines()
    settings.CELERY_TASK_ALWAYS_EAGER = True
    for offset in range(0, len(lines), 50):
        records = [
            {"message": line, "host": scenario["host"]}
            for line in lines[offset : offset + 50]
        ]
        process_raw_events.delay(source.pk, records)

    actual = set(
        Alert.objects.values_list("rule_id", "group_key")
    )
    expected = {
        (item["rule_id"], item["group_key"])
        for item in scenario["expect_alerts"]
    }
    assert actual == expected


def test_every_enabled_rule_is_covered_by_a_scenario():
    from events.detection.rules import load_rules

    expected_rule_ids = {
        item["rule_id"]
        for scenario_path in SCENARIO_FILES
        for item in load_scenario(scenario_path)["expect_alerts"]
    }
    enabled_rule_ids = {
        rule.id for rule in load_rules(settings.RULES_DIR) if rule.enabled
    }

    assert enabled_rule_ids <= expected_rule_ids


def test_replay_log_command_groups_detections_without_database_writes():
    output = StringIO()
    call_command(
        "replay_log",
        str(REPLAY_DIR / "logs" / "ssh_bruteforce.log"),
        source_type="linux_auth",
        host="NetworkSec-Lab",
        stdout=output,
    )

    text = output.getvalue()
    assert "LNX-001" in text
    assert "src_ip=203.0.113.10,user=alice" in text
    assert "  4  2026-01-15T12:00:24+00:00  2026-01-15T12:00:42+00:00" in text


@pytest.mark.django_db
@pytest.mark.parametrize(
    "scenario_path",
    [
        path
        for path in SCENARIO_FILES
        if not load_scenario(path)["expect_alerts"]
    ],
    ids=lambda path: path.stem,
)
def test_benign_scenarios_produce_no_alerts(
    scenario_path,
    monkeypatch,
    memory_detection_store,
):
    from events.detection import state

    scenario = load_scenario(scenario_path)
    settings.CELERY_TASK_ALWAYS_EAGER = True
    monkeypatch.setattr(state, "_store_override", MemoryWindowStore())
    reset_engine()
    source = Source.objects.create(
        name=f"benign-replay-{scenario_path.stem}",
        source_type=scenario["source_type"],
        token_hash="0" * 64,
    )
    lines = (REPLAY_DIR / "logs" / scenario["log"]).read_text(
        encoding="utf-8"
    ).splitlines()
    for offset in range(0, len(lines), 50):
        process_raw_events.delay(
            source.pk,
            [
                {"message": line, "host": scenario["host"]}
                for line in lines[offset : offset + 50]
            ],
        )

    assert Alert.objects.count() == 0
