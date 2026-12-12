from collections import defaultdict
from datetime import timedelta
from pathlib import Path

import yaml
from django.conf import settings
from django.db.models import Count, Max
from django.utils import timezone

from events.detection.rules import ATTACK_TACTICS, load_rules
from events.models import Alert

NAVIGATOR_VERSION = "5.1.0"
LAYER_VERSION = "4.5"


def _scenario_rule_counts():
    counts = defaultdict(int)
    scenario_dir = Path(settings.BASE_DIR) / "tests" / "replay" / "scenarios"
    for path in sorted(scenario_dir.glob("*.yml")):
        with path.open(encoding="utf-8") as scenario_file:
            scenario = yaml.safe_load(scenario_file)
        if not isinstance(scenario, dict):
            raise ValueError(f"{path}: scenario must be a YAML mapping.")
        expectations = scenario.get("expect_alerts", [])
        if not isinstance(expectations, list):
            raise ValueError(f"{path}: expect_alerts must be a list.")
        expected_rules = {
            item.get("rule_id")
            for item in expectations
            if isinstance(item, dict) and isinstance(item.get("rule_id"), str)
        }
        for rule_id in expected_rules:
            counts[rule_id] += 1
    return counts


def build_coverage(now=None):
    now = now or timezone.now()
    scenario_counts = _scenario_rule_counts()
    rules = load_rules(settings.RULES_DIR)
    techniques_by_tactic = {tactic: {} for tactic in ATTACK_TACTICS}
    mapped_rules = []
    custom_rules = []

    for rule in rules:
        rule_data = {
            "id": rule.id,
            "title": rule.title,
            "severity": rule.severity,
            "scenario_count": scenario_counts.get(rule.id, 0),
        }
        if rule.attack is None:
            custom_rules.append(rule_data)
            continue

        mapped_rules.append(rule)
        technique = techniques_by_tactic[rule.attack.tactic].setdefault(
            rule.attack.technique_id,
            {
                "id": rule.attack.technique_id,
                "name": rule.attack.name,
                "rules": [],
                "alert_count": 0,
                "last_alert_at": None,
            },
        )
        technique["rules"].append(rule_data)

    technique_ids = {
        technique_id
        for techniques in techniques_by_tactic.values()
        for technique_id in techniques
    }
    alert_data = {}
    if technique_ids:
        alert_data = {
            item["attack_technique"]: item
            for item in Alert.objects.filter(
                attack_technique__in=technique_ids,
                created_at__gte=now - timedelta(days=30),
                created_at__lte=now,
            )
            .values("attack_technique")
            .annotate(
                alert_count=Count("pk"),
                last_alert_at=Max("created_at"),
            )
        }

    tactics = []
    for tactic_name in ATTACK_TACTICS:
        techniques = []
        for technique in sorted(
            techniques_by_tactic[tactic_name].values(),
            key=lambda item: item["id"],
        ):
            technique["rules"].sort(key=lambda item: item["id"])
            alert = alert_data.get(technique["id"])
            if alert:
                technique["alert_count"] = alert["alert_count"]
                technique["last_alert_at"] = alert["last_alert_at"]
            technique["url"] = (
                "https://attack.mitre.org/techniques/"
                f"{technique['id'].replace('.', '/')}/"
            )
            techniques.append(technique)

        rule_count = sum(len(item["rules"]) for item in techniques)
        tactics.append(
            {
                "name": tactic_name,
                "techniques": techniques,
                "rule_count": rule_count,
                "intensity": min(rule_count, 5),
            }
        )

    custom_rules.sort(key=lambda item: item["id"])
    all_rules = [
        {
            "id": rule.id,
            "title": rule.title,
            "severity": rule.severity,
            "scenario_count": scenario_counts.get(rule.id, 0),
        }
        for rule in rules
    ]
    return {
        "tactics": tactics,
        "custom_rules": custom_rules,
        "rules": all_rules,
        "totals": {
            "techniques": len(technique_ids),
            "tactics": sum(bool(item["techniques"]) for item in tactics),
            "mapped_rules": len(mapped_rules),
            "custom_rules": len(custom_rules),
        },
    }


def build_navigator_layer(coverage=None):
    coverage = coverage or build_coverage()
    techniques = {}
    for tactic in coverage["tactics"]:
        for technique in tactic["techniques"]:
            entry = techniques.setdefault(
                technique["id"],
                {"rules": {}},
            )
            for rule in technique["rules"]:
                entry["rules"][rule["id"]] = rule

    entries = []
    for technique_id in sorted(techniques):
        technique = techniques[technique_id]
        rule_ids = sorted(technique["rules"])
        entries.append(
            {
                "techniqueID": technique_id,
                "score": len(rule_ids),
                "comment": "Mapped rules: " + ", ".join(rule_ids),
            }
        )

    return {
        "name": "GridWatch coverage",
        "versions": {
            "attack": settings.ATTACK_VERSION,
            "navigator": NAVIGATOR_VERSION,
            "layer": LAYER_VERSION,
        },
        "domain": "enterprise-attack",
        "description": (
            "Rule coverage from GridWatch. Scores indicate mapped rule counts."
        ),
        "filters": {"platforms": []},
        "sorting": 0,
        "layout": {
            "layout": "side",
            "aggregateFunction": "average",
            "showID": False,
            "showName": True,
        },
        "hideDisabled": False,
        "techniques": entries,
        "gradient": {
            "colors": ["#ff6666", "#ffe766", "#8ec843"],
            "minValue": 0,
            "maxValue": max((item["score"] for item in entries), default=1),
        },
        "legendItems": [],
        "metadata": [],
        "links": [],
        "showTacticRowBackground": True,
        "tacticRowBackground": "#dddddd",
        "selectTechniquesAcrossTactics": True,
        "selectSubtechniquesWithParent": False,
        "selectVisibleTechniques": False,
        "selectUntil": 0,
    }
