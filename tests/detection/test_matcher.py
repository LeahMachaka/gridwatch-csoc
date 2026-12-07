from types import SimpleNamespace

import pytest

from events.detection.fields import ALLOWED_TOP_LEVEL_FIELDS, get_field
from events.detection.matcher import MatchValidationError, compile_match


@pytest.fixture
def event():
    return SimpleNamespace(
        event_time="2026-12-04T20:00:00Z",
        domain="it",
        source_type="linux_auth",
        host_or_device="server-01",
        category="authentication",
        action="login_failed",
        outcome="failure",
        user=None,
        src_ip="192.0.2.10",
        dst_ip=None,
        severity=5,
        raw="Failed password for admin",
        extra={
            "status": 404,
            "path": "/Admin/Login",
            "labels": ["ssh", "auth"],
            "nested": {"value": "present"},
        },
    )


@pytest.mark.parametrize(
    ("path", "definition", "expected"),
    [
        ("action", "login_failed", True),
        ("action", {"in": ["login_success", "login_failed"]}, True),
        ("action", {"not": "login_success"}, True),
        ("raw", {"contains": "password"}, True),
        ("extra.path", {"icontains": "/admin"}, True),
        ("action", {"regex": r"login_failed$"}, True),
        ("action", {"iregex": r"LOGIN_FAILED$"}, True),
        ("severity", {"gte": 5}, True),
        ("severity", {"lte": 5}, True),
        ("action", {"exists": True}, True),
    ],
)
def test_matcher_operators(path, definition, expected, event):
    assert compile_match({path: definition})(event) is expected


def test_matcher_operators_return_false_when_condition_does_not_match(event):
    definitions = [
        {"action": "login_success"},
        {"action": {"in": ["sudo"]}},
        {"action": {"not": "login_failed"}},
        {"raw": {"contains": "accepted"}},
        {"action": {"icontains": "LOGIN_SUCCESS"}},
        {"action": {"regex": r"^sudo"}},
        {"action": {"iregex": r"^SUDO"}},
        {"severity": {"gte": 6}},
        {"severity": {"lte": 4}},
    ]

    for definition in definitions:
        assert not compile_match(definition)(event)

    with pytest.raises(MatchValidationError):
        compile_match({"missing": {"exists": True}})


def test_exists_false_matches_missing_and_none_fields(event):
    assert compile_match({"extra.absent": {"exists": False}})(event)
    assert compile_match({"user": {"exists": False}})(event)
    assert not compile_match({"user": {"exists": True}})(event)


def test_missing_fields_do_not_match_other_operators(event):
    assert not compile_match({"extra.absent": "value"})(event)
    assert not compile_match({"extra.absent": {"not": "value"}})(event)
    assert not compile_match({"user": None})(event)


def test_type_mismatches_do_not_raise(event):
    assert not compile_match({"severity": {"contains": "5"}})(event)
    assert not compile_match({"severity": {"icontains": "5"}})(event)
    assert not compile_match({"severity": {"regex": "5"}})(event)
    assert not compile_match({"severity": {"gte": "5"}})(event)
    assert not compile_match({"extra.labels": {"in": [["ssh"]]}})(event)


def test_nested_extra_paths_are_resolved(event):
    assert get_field(event, "extra.nested.value") == "present"
    assert get_field(event, "extra.nested.missing") is None
    assert get_field(event, "extra.status") == 404
    assert compile_match({"extra.nested.value": "present"})(event)
    assert (
        get_field(
            {"extra": {"nested": {"value": "from mapping"}}},
            "extra.nested.value",
        )
        == "from mapping"
    )


def test_all_match_conditions_must_match(event):
    assert compile_match(
        {
            "action": "login_failed",
            "source_type": "linux_auth",
            "severity": {"gte": 5},
        }
    )(event)
    assert not compile_match(
        {
            "action": "login_failed",
            "source_type": "web_access",
        }
    )(event)


def test_allowed_top_level_fields_are_exposed():
    assert "event_time" in ALLOWED_TOP_LEVEL_FIELDS
    assert "raw" in ALLOWED_TOP_LEVEL_FIELDS
    assert "extra" not in ALLOWED_TOP_LEVEL_FIELDS


@pytest.mark.parametrize(
    "definition",
    [
        {"unknown": "value"},
        {"action": {"unknown": "value"}},
        {"action": {"in": [], "not": "x"}},
        {"action": {"in": "login_failed"}},
        {"action": {"exists": "true"}},
        {"action": {"regex": "["}},
        {"action": {"regex": "x" * 301}},
        {"action": ["login_failed"]},
        {},
        [],
    ],
)
def test_invalid_matcher_definitions_are_rejected(definition):
    with pytest.raises(MatchValidationError):
        compile_match(definition)


def test_regex_is_compiled_when_matcher_is_created(event, monkeypatch):
    import events.detection.matcher as matcher_module

    original_compile = matcher_module.re.compile
    calls = []

    def track_compile(pattern, flags=0):
        calls.append(pattern)
        return original_compile(pattern, flags)

    monkeypatch.setattr(matcher_module.re, "compile", track_compile)
    matcher = compile_match({"action": {"regex": "login"}})

    assert calls == ["login"]
    assert matcher(event)
    assert calls == ["login"]
