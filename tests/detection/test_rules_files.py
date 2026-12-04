from pathlib import Path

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
    }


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
