import ipaddress
import json
from typing import Any


STRING_INSERT_FIELDS = {
    4624: (
        "SubjectUserSid",
        "SubjectUserName",
        "SubjectDomainName",
        "SubjectLogonId",
        "TargetUserSid",
        "TargetUserName",
        "TargetDomainName",
        "TargetLogonId",
        "LogonType",
        "LogonProcessName",
        "AuthenticationPackageName",
        "WorkstationName",
        "LogonGuid",
        "TransmittedServices",
        "LmPackageName",
        "KeyLength",
        "ProcessId",
        "ProcessName",
        "IpAddress",
        "IpPort",
    ),
    4625: (
        "SubjectUserSid",
        "SubjectUserName",
        "SubjectDomainName",
        "SubjectLogonId",
        "TargetUserSid",
        "TargetUserName",
        "TargetDomainName",
        "Status",
        "FailureReason",
        "SubStatus",
        "LogonType",
        "LogonProcessName",
        "AuthenticationPackageName",
        "WorkstationName",
        "TransmittedServices",
        "LmPackageName",
        "KeyLength",
        "ProcessId",
        "ProcessName",
        "IpAddress",
        "IpPort",
    ),
    4698: (
        "SubjectUserSid",
        "SubjectUserName",
        "SubjectDomainName",
        "SubjectLogonId",
        "TaskName",
        "TaskContent",
    ),
    4720: (
        "TargetUserName",
        "TargetDomainName",
        "TargetSid",
        "SubjectUserSid",
        "SubjectUserName",
        "SubjectDomainName",
        "SubjectLogonId",
    ),
    4732: (
        "MemberName",
        "MemberSid",
        "TargetUserName",
        "TargetDomainName",
        "TargetSid",
        "SubjectUserSid",
        "SubjectUserName",
        "SubjectDomainName",
        "SubjectLogonId",
    ),
    1102: (
        "SubjectUserSid",
        "SubjectUserName",
        "SubjectDomainName",
        "SubjectLogonId",
    ),
    1: (
        "RuleName",
        "UtcTime",
        "ProcessGuid",
        "ProcessId",
        "Image",
        "FileVersion",
        "Description",
        "Product",
        "Company",
        "OriginalFileName",
        "CommandLine",
        "CurrentDirectory",
        "User",
        "LogonGuid",
        "LogonId",
        "TerminalSessionId",
        "IntegrityLevel",
        "Hashes",
        "ParentProcessGuid",
        "ParentProcessId",
        "ParentImage",
        "ParentCommandLine",
        "ParentUser",
    ),
}

_SUPPORTED_WINDOWS_IDS = {4624, 4625, 4698, 4720, 4732, 1102}
_MISSING = object()
_INTERACTIVE_LOGON_TYPES = {"2", "3", "7", "10", "11"}
_NON_HUMAN_USERS = {
    "SYSTEM",
    "LOCAL SERVICE",
    "NETWORK SERVICE",
    "ANONYMOUS LOGON",
}


def _event_id(value):
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.isdigit():
        return int(value)
    return None


def _named_values(record, event_id):
    event_data = record.get("EventData")
    if isinstance(event_data, dict):
        return event_data

    if event_id == 1102:
        user_data = record.get("UserData")
        if isinstance(user_data, dict):
            return _flatten_named_data(user_data)
        if isinstance(user_data, list):
            return None

    string_inserts = record.get("StringInserts")
    field_names = STRING_INSERT_FIELDS.get(event_id)
    if isinstance(string_inserts, list) and field_names is not None:
        return dict(zip(field_names, string_inserts))
    return None


def _flatten_named_data(value):
    flattened = {}
    if not isinstance(value, dict):
        return flattened
    for key, item in value.items():
        if isinstance(item, dict):
            flattened.update(_flatten_named_data(item))
        else:
            flattened[key] = item
    return flattened


def _text(data, key):
    value = data.get(key)
    return value if isinstance(value, str) else None


def _ip_address(value):
    if not isinstance(value, str):
        return None
    value = value.strip()
    if not value or value == "-":
        return None
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        return str(address.ipv4_mapped)
    return str(address)


def _computer(record):
    value = record.get("Computer")
    if value is None:
        system = record.get("System")
        if isinstance(system, dict):
            value = system.get("Computer")
    return value if isinstance(value, str) and value else None


def _human_logon(logon_type, user):
    if str(logon_type) not in _INTERACTIVE_LOGON_TYPES:
        return False
    if not isinstance(user, str) or not user:
        return False
    normalized_user = user.upper()
    if normalized_user.endswith("$") or normalized_user in _NON_HUMAN_USERS:
        return False
    return not normalized_user.startswith(("DWM-", "UMFD-"))


def _parsed_event(event_id, data, computer):
    user = _text(data, "TargetUserName")
    if event_id == 4625:
        return {
            "host_or_device": computer,
            "category": "authentication",
            "action": "login_failed",
            "outcome": "failure",
            "severity": 3,
            "user": user,
            "src_ip": _ip_address(data.get("IpAddress")),
            "extra": {
                "logon_type": data.get("LogonType"),
                "status": data.get("Status"),
                "sub_status": data.get("SubStatus"),
                "workstation": data.get("WorkstationName"),
                "src_port": data.get("IpPort"),
                "event_id": event_id,
            },
        }

    if event_id == 4624:
        logon_type = data.get("LogonType")
        return {
            "host_or_device": computer,
            "category": "authentication",
            "action": "login_success",
            "outcome": "success",
            "severity": 1,
            "user": user,
            "src_ip": _ip_address(data.get("IpAddress")),
            "extra": {
                "logon_type": logon_type,
                "workstation": data.get("WorkstationName"),
                "src_port": data.get("IpPort"),
                "event_id": event_id,
                "human_logon": _human_logon(logon_type, user),
            },
        }

    if event_id == 4698:
        task_content = _text(data, "TaskContent")
        return {
            "host_or_device": computer,
            "category": "system",
            "action": "scheduled_task_created",
            "outcome": "success",
            "severity": 3,
            "user": _text(data, "SubjectUserName"),
            "extra": {
                "task_name": data.get("TaskName"),
                "task_content": (
                    task_content[:500] if task_content is not None else None
                ),
            },
        }

    if event_id == 4720:
        return {
            "host_or_device": computer,
            "category": "system",
            "action": "user_created",
            "outcome": "success",
            "severity": 5,
            "user": user,
            "extra": {"actor": data.get("SubjectUserName")},
        }

    if event_id == 4732:
        return {
            "host_or_device": computer,
            "category": "authentication",
            "action": "group_member_added",
            "outcome": "success",
            "severity": 4,
            "user": _text(data, "SubjectUserName"),
            "extra": {
                "group": data.get("TargetUserName"),
                "group_sid": data.get("TargetSid"),
                "member_sid": data.get("MemberSid"),
            },
        }

    if event_id == 1102:
        return {
            "host_or_device": computer,
            "category": "system",
            "action": "log_cleared",
            "outcome": "success",
            "severity": 6,
            "user": _text(data, "SubjectUserName"),
            "extra": {},
        }

    if event_id == 1:
        command_line = _text(data, "CommandLine")
        parent_command_line = _text(data, "ParentCommandLine")
        return {
            "host_or_device": computer,
            "category": "process",
            "action": "process_create",
            "outcome": "success",
            "severity": 1,
            "user": _text(data, "User"),
            "extra": {
                "image": data.get("Image"),
                "command_line": (
                    command_line[:2000] if command_line is not None else None
                ),
                "parent_image": data.get("ParentImage"),
                "parent_command_line": (
                    parent_command_line[:500]
                    if parent_command_line is not None
                    else None
                ),
                "integrity_level": data.get("IntegrityLevel"),
                "process_id": data.get("ProcessId"),
            },
        }
    return None


def parse(raw: str, host: str | None) -> dict[str, Any] | None:
    if not isinstance(raw, str):
        return None
    try:
        record = json.loads(raw)
        if not isinstance(record, dict):
            return None

        event_id = _event_id(record.get("EventID", record.get("event_id")))
        if event_id is None:
            system = record.get("System")
            if isinstance(system, dict):
                event_id = _event_id(
                    system.get("EventID", system.get("event_id"))
                )
        if event_id not in _SUPPORTED_WINDOWS_IDS and event_id != 1:
            return None

        computer = _computer(record)
        if computer is None:
            return None
        data = _named_values(record, event_id)
        if data is None:
            return None
        return _parsed_event(event_id, data, computer)
    except Exception:
        return None
