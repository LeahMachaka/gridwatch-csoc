from datetime import datetime, timezone
from pathlib import Path

import pytest

from events.parsers import PARSERS

FIXTURES = Path(__file__).parent / "fixtures"
TRADITIONAL_YEAR = datetime.now(timezone.utc).year

LINUX_EXPECTED = [
    ("login_failed", "failure", "admin", "203.0.113.10", 3, 14, 26, 8, 123456),
    ("login_failed", "failure", "guest", "198.51.100.20", 3, 14, 26, 9, 0),
    ("login_success", "success", "alice", "203.0.113.11", 1, 14, 27, 10, 0),
    ("login_success", "success", "bob", "198.51.100.21", 1, 14, 28, 11, 0),
    ("invalid_user", "failure", "nosuch", "203.0.113.12", 3, 14, 29, 12, 1),
    ("sudo", "success", "alice", None, 2, 14, 30, 13, 0),
    ("sudo_failed", "failure", "alice", None, 4, 14, 31, 14, 0),
    ("user_created", "success", "servicebot", None, 5, 14, 32, 15, 0),
    ("login_failed", "failure", "root", "198.51.100.22", 3, 14, 33, 16, 0),
    ("login_success", "success", "carol", "203.0.113.13", 1, 14, 34, 17, 0),
    ("user_created", "success", "analyst", None, 5, 14, 35, 18, 0),
]
WEB_EXPECTED = [
    ("request", "success", "alice", "203.0.113.10", 0, 14, 26, 8, 0),
    ("request", "success", None, "198.51.100.20", 0, 14, 27, 9, 0),
    ("request", "success", "bob", "203.0.113.11", 0, 14, 28, 10, 0),
    ("request", "failure", None, "198.51.100.21", 1, 14, 29, 11, 0),
    ("request", "success", "carol", "203.0.113.12", 0, 14, 30, 12, 0),
    ("request", "failure", None, "198.51.100.22", 2, 14, 31, 13, 0),
    ("request", "success", None, "203.0.113.13", 0, 14, 32, 14, 0),
    ("request", "failure", "dave", "198.51.100.23", 1, 14, 33, 15, 0),
    ("request", "failure", None, "203.0.113.14", 1, 14, 34, 16, 0),
    ("request", "failure", None, "198.51.100.24", 1, 14, 35, 17, 0),
    ("request", "success", "eve", "203.0.113.15", 0, 14, 36, 18, 0),
]


def _fixture_lines(name):
    return (FIXTURES / name).read_text(encoding="utf-8").splitlines()


@pytest.mark.parametrize(
    ("raw", "expected"),
    list(zip(_fixture_lines("linux_auth_sample.log"), LINUX_EXPECTED, strict=True)),
)
def test_linux_auth_fixture_lines(raw, expected):
    action, outcome, user, src_ip, severity, hour, minute, second, microsecond = (
        expected
    )

    parsed = PARSERS["linux_auth"](raw, None)

    assert parsed is not None
    assert parsed["action"] == action
    assert parsed["outcome"] == outcome
    assert parsed.get("user") == user
    assert parsed.get("src_ip") == src_ip
    assert parsed["severity"] == severity
    expected_year = TRADITIONAL_YEAR if raw.startswith("Nov ") else 2026
    assert parsed["event_time"] == datetime(
        expected_year,
        11,
        6,
        hour,
        minute,
        second,
        microsecond,
        tzinfo=timezone.utc,
    )


@pytest.mark.parametrize(
    ("raw", "expected"),
    list(zip(_fixture_lines("web_access_sample.log"), WEB_EXPECTED, strict=True)),
)
def test_web_access_fixture_lines(raw, expected):
    action, outcome, user, src_ip, severity, hour, minute, second, microsecond = (
        expected
    )

    parsed = PARSERS["web_access"](raw, "web-01")

    assert parsed is not None
    assert parsed["action"] == action
    assert parsed["outcome"] == outcome
    assert parsed.get("user") == user
    assert parsed.get("src_ip") == src_ip
    assert parsed["severity"] == severity
    assert parsed["event_time"] == datetime(
        2026, 11, 6, hour, minute, second, microsecond, tzinfo=timezone.utc
    )


def test_linux_auth_exposes_source_specific_fields():
    lines = _fixture_lines("linux_auth_sample.log")

    failed = PARSERS["linux_auth"](lines[0], None)
    invalid_user = PARSERS["linux_auth"](lines[1], None)
    accepted_password = PARSERS["linux_auth"](lines[2], None)
    accepted_key = PARSERS["linux_auth"](lines[3], None)
    sudo = PARSERS["linux_auth"](lines[5], None)

    assert failed is not None
    assert failed["extra"] == {"method": "password", "invalid_user": False}
    assert invalid_user is not None
    assert invalid_user["extra"] == {"method": "password", "invalid_user": True}
    assert accepted_password is not None
    assert accepted_password["extra"] == {"method": "password"}
    assert accepted_key is not None
    assert accepted_key["extra"] == {"method": "publickey"}
    assert sudo is not None
    assert sudo["extra"] == {
        "target_user": "root",
        "command": "/usr/bin/id",
    }


def test_malformed_web_request_keeps_the_access_record():
    parsed = PARSERS["web_access"](
        _fixture_lines("web_access_sample.log")[8],
        "web-01",
    )

    assert parsed is not None
    assert parsed["extra"]["method"] is None
    assert parsed["extra"]["path"] is None


@pytest.mark.parametrize("source_type", ["linux_auth", "web_access"])
@pytest.mark.parametrize("raw", ["garbage", "", None, 123])
def test_garbage_input_returns_none_without_raising(source_type, raw):
    assert PARSERS[source_type](raw, None) is None


@pytest.mark.django_db
def test_linux_auth_failure_is_saved_through_event_pipeline():
    from events.ingest import enqueue_raw_events
    from events.models import Event, Source, SourceType

    source = Source.objects.create(
        name="auth-parser-pipeline",
        source_type=SourceType.LINUX_AUTH,
        token_hash="b" * 64,
    )
    raw = (
        "2026-11-06T14:26:08.123456+00:00 lab-linux-01 "
        "sshd[1234]: Failed password for admin from 203.0.113.10 "
        "port 54321 ssh2"
    )

    enqueue_raw_events(source, [{"message": raw}])

    event = Event.objects.get(source=source)
    assert event.event_time == datetime(
        2026, 11, 6, 14, 26, 8, 123456, tzinfo=timezone.utc
    )
    assert event.host_or_device == "lab-linux-01"
    assert event.category == "authentication"
    assert event.action == "login_failed"
    assert event.outcome == "failure"
    assert event.user == "admin"
    assert event.src_ip == "203.0.113.10"
    assert event.severity == 3
