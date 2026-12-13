# Common event schema

Every log source is parsed into this one schema so that detection rules and search work the same on all sources.

| Field | Type | Required | Description | Example |
|---|---|---|---|---|
| `event_time` | datetime UTC | Yes | Time the event occurred. | `2026-11-04T18:25:00Z` |
| `ingest_time` | datetime UTC | No, set by the server | Time the server received the event. | `2026-11-04T18:25:02Z` |
| `domain` | string | Yes | Event domain. Allowed values: `it`, `physical`. | `it` |
| `source_type` | string | Yes | Source format or collector type. Allowed values: `linux_auth`, `web_access`, `windows_security`, `sysmon`, `firewall`, `sensor`, `internal`. | `linux_auth` |
| `host_or_device` | string | Yes | Name or identifier of the originating host or device. | `server-01` |
| `category` | string | Yes | Broad event category. Allowed values: `authentication`, `web`, `process`, `network`, `device_health`, `device_activity`, `tamper`, `system`. | `authentication` |
| `action` | string | Yes | Specific event action. Sensor actions include `heartbeat`, `boot`, `tilt`, `motion`, and `tamper`. Baseline actions include `login_unusual_hour`, `login_new_source_ip`, `volume_spike`, and `volume_drop`. | `login_failed` |
| `outcome` | string | Yes | Result of the action. Allowed values: `success`, `failure`, `unknown`. | `failure` |
| `user` | string | No | User associated with the event. | `admin` |
| `src_ip` | IP address | No | Source IP address, when available. | `192.0.2.10` |
| `dst_ip` | IP address | No | Destination IP address, when available. | `192.0.2.20` |
| `severity` | integer from 0 to 10 | Yes | Normalised severity, from lowest (`0`) to highest (`10`). | `5` |
| `raw` | string | Yes | Original source text, stored untouched. | `Failed password for admin from 192.0.2.10 port 54321 ssh2` |
| `extra` | JSON object | Yes | Source-specific fields that do not have a common schema field. Sensor extras include `type`, `boot`, `seq`, `readings`, `battery_pct`, `rssi`, and `fw`, plus trusted device metadata. | `{"port": 54321}` |

## Design rules

- Store `raw` untouched as received from the source.
- Represent all timestamps in UTC.
- Represent unknown values as `null` or `"unknown"` rather than guessing.
- Put new source-specific fields in `extra` first.

## Windows and Sysmon structured events

Sources of type `windows_security` or `sysmon` submit structured JSON objects
to `/api/ingest/`, either as a bare list or as an `events` list. Their records
are not message-string records. The API accepts between 1 and 500 objects per
batch, each with at most 100 keys and a maximum nesting depth of 4. Each object
is limited by `STRUCTURED_MAX_EVENT_BYTES`, which defaults to 16,384 bytes.

The default `WINDOWS_ALLOWED_EVENTS` allowlist is:

```text
Security:4624,Security:4625,Security:4698,Security:4720,Security:4732,Security:1102,Microsoft-Windows-Sysmon/Operational:1
```

Only records whose `Channel` and numeric `EventID` pair is on this list are
queued. Others are counted as ignored and are not stored. Oversize or
non-serializable records are rejected. The settings can be overridden with
environment variables. The API response reports accepted and ignored counts.
The ingester parses `TimeCreated` as ISO 8601 or a Windows-style
`YYYY-MM-DD HH:MM:SS` timestamp. Timestamps without a zone are treated as UTC.
If the field is missing or invalid, the supplied receive time is used as the
event time.

The parser reads the named `EventData` object, `UserData` for event 1102, or a
positional `StringInserts` list. The positional field order for each event ID
is defined in `events/parsers/windows.py`. Structured events map as follows:

| Channel event | Category and action | Outcome, severity | User and additional fields |
|---|---|---|---|
| Security 4624 | `authentication`, `login_success` | success, 1 | User is `TargetUserName`; `src_ip` comes from `IpAddress`; `extra` contains `logon_type`, `workstation`, `src_port`, `event_id`, and `human_logon`. |
| Security 4625 | `authentication`, `login_failed` | failure, 3 | User is `TargetUserName`; `src_ip` comes from `IpAddress`; `extra` contains `logon_type`, `status`, `sub_status`, `workstation`, `src_port`, and `event_id`. |
| Security 4698 | `system`, `scheduled_task_created` | success, 3 | User is `SubjectUserName`; `extra` contains `task_name` and `task_content`, limited to 500 characters. |
| Security 4720 | `system`, `user_created` | success, 5 | User is the new `TargetUserName`; `extra.actor` is `SubjectUserName`. |
| Security 4732 | `authentication`, `group_member_added` | success, 4 | User is `SubjectUserName`; `extra` contains `group` from `TargetUserName`, `group_sid` from `TargetSid`, and `member_sid` from `MemberSid`. |
| Security 1102 | `system`, `log_cleared` | success, 6 | User is `SubjectUserName`. |
| Sysmon 1 | `process`, `process_create` | success, 1 | User is `User`; `extra` contains `image`, `command_line` limited to 2,000 characters, `parent_image`, `parent_command_line` limited to 500 characters, `integrity_level`, and `process_id`. |

For event 4624, `extra.human_logon` is true only for logon types 2, 3, 7, 10,
or 11 and an account that is not a machine account ending in `$`, `SYSTEM`,
`LOCAL SERVICE`, `NETWORK SERVICE`, or `ANONYMOUS LOGON`, and does not start
with `DWM-` or `UMFD-`. Other successful logons have `human_logon` false.

For events 4624 and 4625, an empty or `-` `IpAddress` becomes null. IPv4-mapped
IPv6 addresses are normalized to IPv4, and invalid addresses become null.
`host_or_device` always comes from the record's `Computer` field.

## Worked example

Raw sshd log line:

```text
Nov  4 18:25:00 server-01 sshd[1234]: Failed password for admin from 192.0.2.10 port 54321 ssh2
```

Normalised event:

```json
{
  "event_time": "2026-11-04T18:25:00Z",
  "ingest_time": "2026-11-04T18:25:02Z",
  "domain": "it",
  "source_type": "linux_auth",
  "host_or_device": "server-01",
  "category": "authentication",
  "action": "login_failed",
  "outcome": "failure",
  "user": "admin",
  "src_ip": "192.0.2.10",
  "dst_ip": null,
  "severity": 5,
  "raw": "Nov  4 18:25:00 server-01 sshd[1234]: Failed password for admin from 192.0.2.10 port 54321 ssh2",
  "extra": {
    "port": 54321,
    "protocol": "ssh2"
  }
}
```
