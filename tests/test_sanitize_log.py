import re

from scripts.sanitize_log import sanitize_lines


def test_sanitizer_maps_ipv4_in_first_appearance_order_and_warns():
    lines = [
        "2026-01-15T12:00:00+00:00 other-host sshd: "
        "login from 198.51.100.4 user someone@example.org",
        "2026-01-15T12:00:01+00:00 NetworkSec-Lab sshd: "
        "login from 203.0.113.9",
        "2026-01-15T12:00:02+00:00 other-host sshd: "
        "login from 198.51.100.4",
    ]

    output, mapping, warnings = sanitize_lines(lines, None)

    assert mapping == {
        "198.51.100.4": "203.0.113.50",
        "203.0.113.9": "203.0.113.51",
    }
    assert "someone@example.org" in output[0]
    assert "203.0.113.50" in output[0]
    assert "203.0.113.51" in output[1]
    assert len([warning for warning in warnings if "email address" in warning]) == 1
    assert len([warning for warning in warnings if "hostname" in warning]) == 2


def test_sanitizer_grep_filters_lines_before_mapping():
    lines = [
        "keep 198.51.100.1",
        "skip 203.0.113.1",
    ]

    output, mapping, warnings = sanitize_lines(lines, re.compile("keep"))

    assert output == ["keep 203.0.113.50"]
    assert mapping == {"198.51.100.1": "203.0.113.50"}
    assert warnings == []
