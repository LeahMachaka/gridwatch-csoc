import json

import pytest

from events.parsers.windows import STRING_INSERT_FIELDS, parse

EVENT_DATA = {
    4624: {
        "SubjectUserName": "source-user",
        "TargetUserName": "analyst",
        "LogonType": "10",
        "WorkstationName": "laptop-01",
        "IpAddress": "203.0.113.8",
        "IpPort": "51420",
    },
    4625: {
        "SubjectUserName": "operator",
        "TargetUserName": "baduser",
        "LogonType": "3",
        "Status": "0xC000006D",
        "SubStatus": "0xC000006A",
        "WorkstationName": "laptop-02",
        "IpAddress": "::ffff:198.51.100.8",
        "IpPort": "51421",
    },
    4698: {
        "SubjectUserName": "task-owner",
        "TaskName": "\\Maintenance\\daily",
        "TaskContent": "<Task>daily task</Task>",
    },
    4720: {
        "TargetUserName": "newuser",
        "SubjectUserName": "account-admin",
    },
    4732: {
        "MemberName": "CN=analyst,OU=Users,DC=example,DC=test",
        "MemberSid": "S-1-5-21-1001",
        "TargetUserName": "Administrators",
        "TargetSid": "S-1-5-32-544",
        "SubjectUserName": "group-admin",
    },
    1102: {"SubjectUserName": "audit-admin"},
    1: {
        "User": "EXAMPLE\\analyst",
        "Image": "C:\\Windows\\System32\\example.exe",
        "CommandLine": "example.exe --check",
        "ParentImage": "C:\\Windows\\explorer.exe",
        "ParentCommandLine": "explorer.exe",
        "IntegrityLevel": "Medium",
        "ProcessId": "4120",
    },
}

EXPECTED_EVENTS = {
    4624: ("authentication", "login_success", "success", 1, "analyst"),
    4625: ("authentication", "login_failed", "failure", 3, "baduser"),
    4698: ("system", "scheduled_task_created", "success", 3, "task-owner"),
    4720: ("system", "user_created", "success", 5, "newuser"),
    4732: ("authentication", "group_member_added", "success", 4, "group-admin"),
    1102: ("system", "log_cleared", "success", 6, "audit-admin"),
    1: ("process", "process_create", "success", 1, "EXAMPLE\\analyst"),
}


def build_record(event_id, data, *, string_inserts=False):
    record = {
        "EventID": event_id,
        "Computer": "windows-host-01",
    }
    if string_inserts:
        record["StringInserts"] = [
            data.get(field_name)
            for field_name in STRING_INSERT_FIELDS[event_id]
        ]
    elif event_id == 1102:
        record["UserData"] = {"AuditLogCleared": data}
    else:
        record["EventData"] = data
    return json.dumps(record)


@pytest.mark.parametrize("event_id", sorted(EVENT_DATA))
@pytest.mark.parametrize("string_inserts", [False, True])
def test_supported_event_shapes_map_to_normalized_events(event_id, string_inserts):
    parsed = parse(
        build_record(
            event_id,
            EVENT_DATA[event_id],
            string_inserts=string_inserts,
        ),
        "ignored-host",
    )

    assert parsed is not None
    category, action, outcome, severity, user = EXPECTED_EVENTS[event_id]
    assert parsed["host_or_device"] == "windows-host-01"
    assert parsed["category"] == category
    assert parsed["action"] == action
    assert parsed["outcome"] == outcome
    assert parsed["severity"] == severity
    assert parsed["user"] == user


def test_windows_logon_event_fields_are_mapped():
    failed = parse(build_record(4625, EVENT_DATA[4625]), None)
    successful = parse(build_record(4624, EVENT_DATA[4624]), None)

    assert failed is not None
    assert failed["src_ip"] == "198.51.100.8"
    assert failed["extra"] == {
        "logon_type": "3",
        "status": "0xC000006D",
        "sub_status": "0xC000006A",
        "workstation": "laptop-02",
        "src_port": "51421",
        "event_id": 4625,
    }
    assert successful is not None
    assert successful["src_ip"] == "203.0.113.8"
    assert successful["extra"] == {
        "logon_type": "10",
        "workstation": "laptop-01",
        "src_port": "51420",
        "event_id": 4624,
        "human_logon": True,
    }


def test_system_and_sysmon_event_fields_are_mapped():
    task = parse(build_record(4698, EVENT_DATA[4698]), None)
    user_created = parse(build_record(4720, EVENT_DATA[4720]), None)
    group_member = parse(build_record(4732, EVENT_DATA[4732]), None)
    audit_cleared = parse(build_record(1102, EVENT_DATA[1102]), None)
    process = parse(build_record(1, EVENT_DATA[1]), None)

    assert task is not None
    assert task["extra"] == {
        "task_name": "\\Maintenance\\daily",
        "task_content": "<Task>daily task</Task>",
    }
    assert user_created is not None
    assert user_created["extra"] == {"actor": "account-admin"}
    assert group_member is not None
    assert group_member["extra"] == {
        "group": "Administrators",
        "group_sid": "S-1-5-32-544",
        "member_sid": "S-1-5-21-1001",
    }
    assert audit_cleared is not None
    assert audit_cleared["extra"] == {}
    assert process is not None
    assert process["extra"] == {
        "image": "C:\\Windows\\System32\\example.exe",
        "command_line": "example.exe --check",
        "parent_image": "C:\\Windows\\explorer.exe",
        "parent_command_line": "explorer.exe",
        "integrity_level": "Medium",
        "process_id": "4120",
    }


@pytest.mark.parametrize(
    ("logon_type", "user", "expected"),
    [
        ("2", "analyst", True),
        ("3", "analyst", True),
        ("7", "analyst", True),
        ("10", "analyst", True),
        ("11", "analyst", True),
        ("5", "analyst", False),
        ("2", "SYSTEM", False),
        ("2", "system", False),
        ("2", "node$", False),
        ("2", "DWM-1", False),
        ("2", "UMFD-1", False),
    ],
)
def test_human_logon_classification(logon_type, user, expected):
    data = {
        **EVENT_DATA[4624],
        "LogonType": logon_type,
        "TargetUserName": user,
    }

    parsed = parse(build_record(4624, data), None)

    assert parsed is not None
    assert parsed["extra"]["human_logon"] is expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("-", None),
        ("", None),
        ("  ", None),
        ("203.0.113.9", "203.0.113.9"),
        ("::ffff:198.51.100.9", "198.51.100.9"),
        ("not-an-ip", None),
    ],
)
def test_ip_address_normalization(value, expected):
    data = {**EVENT_DATA[4624], "IpAddress": value}

    parsed = parse(build_record(4624, data), None)

    assert parsed is not None
    assert parsed["src_ip"] == expected


def test_task_and_process_command_fields_are_truncated():
    task_content = "T" * 600
    task = parse(
        build_record(4698, {**EVENT_DATA[4698], "TaskContent": task_content}),
        None,
    )
    process = parse(
        build_record(
            1,
            {
                **EVENT_DATA[1],
                "CommandLine": "C" * 2200,
                "ParentCommandLine": "P" * 600,
            },
        ),
        None,
    )

    assert task is not None
    assert len(task["extra"]["task_content"]) == 500
    assert process is not None
    assert len(process["extra"]["command_line"]) == 2000
    assert len(process["extra"]["parent_command_line"]) == 500


@pytest.mark.parametrize(
    "raw",
    [
        None,
        123,
        "",
        "{",
        "[]",
        json.dumps({"EventID": 4624, "EventData": EVENT_DATA[4624]}),
        json.dumps({"EventID": 9000, "Computer": "host", "EventData": {}}),
        json.dumps({"EventID": 4624, "Computer": "host"}),
        json.dumps(
            {
                "EventID": 4624,
                "Computer": "host",
                "EventData": [],
            }
        ),
    ],
)
def test_malformed_or_unsupported_windows_input_returns_none(raw):
    assert parse(raw, None) is None
