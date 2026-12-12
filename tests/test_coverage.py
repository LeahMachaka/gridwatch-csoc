import json
from datetime import timedelta

import pytest
from django.conf import settings
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from django.urls import reverse
from django.utils import timezone

from events.coverage import ATTACK_TACTICS, build_coverage, build_navigator_layer
from events.detection.rules import RuleValidationError, _validate_attack
from events.models import Alert


def _technique(coverage, tactic_name, technique_id):
    tactic = next(item for item in coverage["tactics"] if item["name"] == tactic_name)
    return next(
        item for item in tactic["techniques"] if item["id"] == technique_id
    )


def _create_alert(rule_id, technique_id):
    now = timezone.now()
    return Alert.objects.create(
        rule_id=rule_id,
        rule_title=rule_id,
        severity=Alert.Severity.HIGH,
        attack_technique=technique_id,
        group_key="host_or_device=host-01",
        summary="Coverage test alert",
        first_event_time=now,
        last_event_time=now,
        event_count=1,
    )


@pytest.mark.django_db
def test_techniques_are_grouped_and_shared_technique_lists_both_rules():
    coverage = build_coverage()

    initial_access = _technique(coverage, "Initial Access", "T1190")
    assert {rule["id"] for rule in initial_access["rules"]} == {
        "WEB-002",
        "WEB-003",
    }
    assert _technique(coverage, "Credential Access", "T1110.001")["id"] == (
        "T1110.001"
    )
    assert [item["name"] for item in coverage["tactics"]] == list(ATTACK_TACTICS)
    win_bruteforce = next(
        rule for rule in coverage["rules"] if rule["id"] == "WIN-001"
    )
    assert win_bruteforce["scenario_count"] == 2


@pytest.mark.django_db
def test_custom_rules_are_listed_separately():
    coverage = build_coverage()

    custom_ids = {rule["id"] for rule in coverage["custom_rules"]}
    assert {"PHY-001", "XDM-001"} <= custom_ids
    mapped_ids = {
        rule["id"]
        for tactic in coverage["tactics"]
        for technique in tactic["techniques"]
        for rule in technique["rules"]
    }
    assert not custom_ids & mapped_ids


def test_navigator_layer_handles_single_multiple_and_custom_rules():
    coverage = {
        "tactics": [
            {
                "name": "Initial Access",
                "techniques": [
                    {
                        "id": "T1190",
                        "rules": [{"id": "WEB-002"}, {"id": "WEB-003"}],
                    },
                    {"id": "T1204", "rules": [{"id": "WEB-004"}]},
                ],
            }
        ],
        "custom_rules": [{"id": "PHY-001"}],
    }

    layer = build_navigator_layer(coverage)
    entries = {item["techniqueID"]: item for item in layer["techniques"]}

    assert layer["versions"]["layer"] == "4.5"
    assert entries == {
        "T1190": {
            "techniqueID": "T1190",
            "score": 2,
            "comment": "Mapped rules: WEB-002, WEB-003",
        },
        "T1204": {
            "techniqueID": "T1204",
            "score": 1,
            "comment": "Mapped rules: WEB-004",
        },
    }


@pytest.mark.django_db
def test_alert_counts_and_last_alert_time_use_the_last_30_days():
    now = timezone.now()
    recent = _create_alert("WEB-002", "T1190")
    newest = _create_alert("WEB-003", "T1190")
    old = _create_alert("WEB-002", "T1190")
    Alert.objects.filter(pk=recent.pk).update(
        created_at=now - timedelta(days=8)
    )
    Alert.objects.filter(pk=newest.pk).update(
        created_at=now - timedelta(days=2)
    )
    Alert.objects.filter(pk=old.pk).update(
        created_at=now - timedelta(days=31)
    )

    coverage = build_coverage(now=now)
    technique = _technique(coverage, "Initial Access", "T1190")

    assert technique["alert_count"] == 2
    assert technique["last_alert_at"] == now - timedelta(days=2)


@pytest.mark.django_db
@pytest.mark.parametrize("role", ["Viewer", "Analyst", "Admin"])
def test_coverage_page_loads_for_each_role(client, role):
    user = get_user_model().objects.create_user(username=f"coverage-{role.lower()}")
    user.groups.add(Group.objects.get(name=role))
    client.force_login(user)

    response = client.get(reverse("coverage"))

    assert response.status_code == 200
    assert b"Custom detections (not mapped to ATT&CK)" in response.content
    assert (
        b"Coverage means a rule exists and has a tested scenario. It does not mean "
        b"the technique is fully detected."
        in response.content
    )


@pytest.mark.parametrize("route_name", ["coverage", "coverage-navigator"])
def test_anonymous_coverage_endpoints_redirect_to_login(client, route_name):
    response = client.get(reverse(route_name))

    assert response.status_code == 302
    assert response.url.startswith(reverse("login"))


@pytest.mark.django_db
def test_navigator_layer_is_json_with_expected_scores_and_attachment(client):
    user = get_user_model().objects.create_user(username="coverage-viewer")
    user.groups.add(Group.objects.get(name="Viewer"))
    client.force_login(user)

    response = client.get(reverse("coverage-navigator"))

    assert response.status_code == 200
    assert response["Content-Type"] == "application/json"
    assert response["Content-Disposition"] == (
        'attachment; filename="gridwatch_layer.json"'
    )
    layer = json.loads(response.content)
    assert layer["name"] == "GridWatch coverage"
    assert layer["domain"] == "enterprise-attack"
    assert layer["versions"] == {
        "attack": settings.ATTACK_VERSION,
        "navigator": "5.1.0",
        "layer": "4.5",
    }
    assert layer["selectSubtechniquesWithParent"] is False
    t1190 = next(
        item for item in layer["techniques"] if item["techniqueID"] == "T1190"
    )
    assert t1190["score"] == 2
    assert "WEB-002" in t1190["comment"]
    assert "WEB-003" in t1190["comment"]


def test_attack_validator_rejects_noncanonical_tactic():
    with pytest.raises(RuleValidationError, match="attack.tactic"):
        _validate_attack(
            {
                "technique_id": "T1110",
                "tactic": "Command & Control",
                "name": "Brute Force",
            }
        )


@pytest.mark.parametrize(
    "tactic",
    [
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
    ],
)
def test_attack_validator_accepts_enterprise_tactic_names(tactic):
    mapping = _validate_attack(
        {
            "technique_id": "T1110.001",
            "tactic": tactic,
            "name": "Technique name",
        }
    )

    assert mapping.tactic == tactic
