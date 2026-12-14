import json
import shutil
from collections import Counter
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
SITE_DIR = ROOT / "site"
RULES_DIR = ROOT / "rules"
REPLAY_RESULTS = ROOT / "docs" / "generated" / "replay_suite.json"
OUTPUT_DIR = ROOT / "_site"


def _read_rules():
    rules = []
    for path in sorted(RULES_DIR.rglob("*.yml")):
        rule = yaml.safe_load(path.read_text(encoding="utf-8"))
        if not isinstance(rule, dict) or not isinstance(rule.get("id"), str):
            raise ValueError(f"Invalid rule definition in {path}.")
        severity = rule.get("severity")
        if not isinstance(severity, str):
            raise ValueError(f"Missing rule severity in {path}.")
        rules.append(
            {
                "id": rule["id"],
                "family": path.parent.name,
                "severity": severity.lower(),
            }
        )
    return rules


def _read_replay_scenarios():
    document = json.loads(REPLAY_RESULTS.read_text(encoding="utf-8"))
    scenarios = document.get("scenarios")
    if not isinstance(scenarios, list):
        raise ValueError("Replay results must contain a scenarios list.")

    fields = (
        "scenario",
        "source_types",
        "expected_rules",
        "detected",
        "failed",
        "time_to_detect",
        "events_posted",
        "unexpected_alerts",
    )
    cleaned = []
    for item in scenarios:
        if not isinstance(item, dict) or not isinstance(item.get("scenario"), str):
            raise ValueError("Replay results contain an invalid scenario.")
        cleaned.append({field: item.get(field) for field in fields})
    return document.get("generated_at"), cleaned


def build_site(output_dir=OUTPUT_DIR):
    rules = _read_rules()
    generated_at, scenarios = _read_replay_scenarios()
    if not rules:
        raise ValueError("No rules were found for the static portfolio.")

    family_counts = Counter(rule["family"] for rule in rules)
    severity_counts = Counter(rule["severity"] for rule in rules)
    source_counts = Counter(
        source_type
        for scenario in scenarios
        for source_type in scenario["source_types"]
    )
    events_posted = [
        scenario["events_posted"]
        for scenario in scenarios
        if isinstance(scenario["events_posted"], int)
        and not isinstance(scenario["events_posted"], bool)
    ]
    passed_scenarios = sum(
        not scenario["failed"] and scenario["detected"]
        for scenario in scenarios
    )

    overview = {
        "generated_at": generated_at,
        "rules": {
            "total": len(rules),
            "physical": sum(rule["id"].startswith("PHY-") for rule in rules),
            "cross_domain": sum(rule["id"].startswith("XDM-") for rule in rules),
            "families": dict(sorted(family_counts.items())),
            "severities": dict(sorted(severity_counts.items())),
        },
        "replay": {
            "scenario_count": len(scenarios),
            "passed_count": passed_scenarios,
            "events_posted": sum(events_posted),
            "source_counts": dict(sorted(source_counts.items())),
            "scenarios": scenarios,
        },
    }

    output_dir = Path(output_dir)
    shutil.copytree(SITE_DIR, output_dir, dirs_exist_ok=True)
    data_dir = output_dir / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    (data_dir / "overview.json").write_text(
        json.dumps(overview, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    (output_dir / ".nojekyll").write_text("", encoding="utf-8")
    return overview


if __name__ == "__main__":
    build_site()
