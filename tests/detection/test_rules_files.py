from io import StringIO
from pathlib import Path

from django.core.management import call_command

from events.detection.rules import load_rules

RULES_DIR = Path(__file__).parents[2] / "rules"
SQLI_POSITIVE_PATHS = [
    "/products?id=1%20UNION%20SELECT%20username,password%20FROM%20users",
    "/products?id=1+union+select+1,2,3",
    "/login?user=admin%27--",
    "/item?id=1%20OR%201=1",
    "/item?id=1%27%20OR%20%271%27=%271",
    "/q?x=1;SELECT%20SLEEP(5)",
    "/q?x=information_schema.tables",
]
SQLI_NEGATIVE_PATHS = [
    "/products?id=42",
    "/blog/how-to-select-a-union-job",
    "/docs/sql-intro.html",
    "/search?q=select+a+color",
]
TRAVERSAL_POSITIVE_PATHS = [
    "/../../../../etc/passwd",
    "/files?name=..%2f..%2f..%2fetc%2fpasswd",
    "/download?f=%2e%2e%2f%2e%2e%2fwindows%2fwin.ini",
    "/x?p=..%5c..%5cboot.ini",
    "/a/..%252f..%252fetc/passwd",
]
TRAVERSAL_NEGATIVE_PATHS = [
    "/files/my..notes.txt",
    "/images/a..b.png",
    "/about",
]


def test_real_rules_load_and_have_expected_ids():
    rules = load_rules(RULES_DIR)

    assert {rule.id for rule in rules} == {
        "LNX-001",
        "LNX-002",
        "LNX-003",
        "LNX-004",
        "LNX-005",
        "WEB-001",
        "WEB-002",
        "WEB-003",
        "PHY-001",
        "PHY-002",
        "PHY-003",
        "PHY-004",
        "PHY-005",
        "PHY-006",
        "PHY-007",
        "XDM-001",
    }


def test_all_physical_rules_have_required_metadata_and_no_attack_mapping():
    rules = {
        rule.id: rule
        for rule in load_rules(RULES_DIR)
        if rule.id.startswith(("PHY-", "XDM-"))
    }

    assert len(rules) == 8
    for rule in rules.values():
        assert rule.description
        assert rule.false_positives
        assert 2 <= len(rule.recommendations) <= 4
        assert "physical" in rule.tags
        assert rule.attack is None


def test_check_rules_lists_all_sixteen_rules():
    output = StringIO()

    call_command("check_rules", stdout=output)

    rule_lines = output.getvalue().splitlines()[2:]
    listed_ids = {line.split()[0] for line in rule_lines if line.strip()}
    assert len(listed_ids) >= 16
    assert {
        "LNX-001",
        "LNX-002",
        "LNX-003",
        "LNX-004",
        "LNX-005",
        "WEB-001",
        "WEB-002",
        "WEB-003",
        "PHY-001",
        "PHY-002",
        "PHY-003",
        "PHY-004",
        "PHY-005",
        "PHY-006",
        "PHY-007",
        "XDM-001",
    }.issubset(listed_ids)


def test_web_sql_injection_regex_positive_and_negative_examples():
    rules = {rule.id: rule for rule in load_rules(RULES_DIR)}
    matcher = rules["WEB-002"].match
    assert matcher is not None

    for path in SQLI_POSITIVE_PATHS:
        assert matcher({"extra": {"path": path}}), path
    for path in SQLI_NEGATIVE_PATHS:
        assert not matcher({"extra": {"path": path}}), path


def test_web_directory_traversal_regex_positive_and_negative_examples():
    rules = {rule.id: rule for rule in load_rules(RULES_DIR)}
    matcher = rules["WEB-003"].match
    assert matcher is not None

    for path in TRAVERSAL_POSITIVE_PATHS:
        assert matcher({"extra": {"path": path}}), path
    for path in TRAVERSAL_NEGATIVE_PATHS:
        assert not matcher({"extra": {"path": path}}), path
