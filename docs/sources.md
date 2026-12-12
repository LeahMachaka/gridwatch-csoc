# Log source catalogue

This catalogue describes the source types implemented by the project.

| Source type | How it is collected | What is collected and why | Parser | Rules that use it |
|---|---|---|---|---|
| Linux auth | Fluent Bit tails the authentication log and sends batches to the ingest API. | SSH authentication and sudo activity, used to detect account attacks and privilege abuse. | `events.parsers.linux_auth.parse` | LNX-001, LNX-002, LNX-003, LNX-004, LNX-005, XDM-001 |
| Web access | Fluent Bit tails the web access log and sends batches to the ingest API. | HTTP request paths and status codes, used to detect scans, injection, and traversal. | `events.parsers.web_access.parse` | WEB-001, WEB-002, WEB-003 |
| Windows Security | Fluent Bit uses the winevtlog input to submit structured Security events to the ingest API. | Security event IDs 4624, 4625, 4698, 4720, 4732, and 1102, used for authentication, task, account, group, and audit-log activity. | `events.parsers.windows.parse` | WIN-001, WIN-002, WIN-003, WIN-004, WIN-005, WIN-006, WIN-007 |
| Sysmon | Fluent Bit uses the winevtlog input to submit structured Sysmon events to the ingest API. | Sysmon event 1, used for process creation and command-line detection. | `events.parsers.windows.parse` | WIN-008, WIN-009 |
| Firewall | Fluent Bit tails UFW output and sends batches to the ingest API. | UFW BLOCK and ALLOW lines, used to detect blocked port scans and high-volume blocked traffic. | `events.parsers.firewall.parse` | FW-001, FW-002, XDM-002 |
| Sensor | Physical nodes submit JSON to the authenticated sensor API. | Heartbeats, boot, readings, tamper, replay, sequence, and clock data, used for device health and physical monitoring. | `events.parsers.sensor.parse` | PHY-001, PHY-002, PHY-003, PHY-004, PHY-005, PHY-006, PHY-007, XDM-001, XDM-002 |

## Windows and Sysmon reproduction notes

These notes are not yet run end to end in this project. They are a reproduction guide for a future live lab.

Enable the audit categories needed by the six collected Security event types. Run these commands from an elevated shell:

```sh
auditpol /set /subcategory:"Logon" /success:enable /failure:enable
auditpol /set /subcategory:"User Account Management" /success:enable /failure:enable
auditpol /set /subcategory:"Security Group Management" /success:enable /failure:enable
auditpol /set /subcategory:"Other Object Access Events" /success:enable /failure:enable
```

Use a minimal Sysmon configuration that includes only process creation event 1. This keeps collection aligned with the parser and avoids collecting event types that the project does not yet parse. Install the configuration with the normal Sysmon install or update command, using `<MINIMAL_CONFIG>` as the local configuration path.

Configure separate Fluent Bit winevtlog inputs for Security and Sysmon. The example uses placeholder source tokens and placeholder host values:

```ini
[INPUT]
    Name              winevtlog
    Channels          Security
    Tag               gridwatch.windows_security
    Interval_Sec      1
    Read_From_Head    true

[INPUT]
    Name              winevtlog
    Channels          Microsoft-Windows-Sysmon/Operational
    Tag               gridwatch.sysmon
    Interval_Sec      1
    Read_From_Head    true

[OUTPUT]
    Name                http
    Match               gridwatch.windows_security
    Host                <GRIDWATCH_HOST>
    Port                8000
    URI                 /api/ingest/
    Format              json
    Header              Authorization Bearer <WINDOWS_SECURITY_SOURCE_TOKEN>

[OUTPUT]
    Name                http
    Match               gridwatch.sysmon
    Host                <GRIDWATCH_HOST>
    Port                8000
    URI                 /api/ingest/
    Format              json
    Header              Authorization Bearer <SYSMON_SOURCE_TOKEN>
```

The default `WINDOWS_ALLOWED_EVENTS` allowlist is:

```text
Security:4624,Security:4625,Security:4698,Security:4720,Security:4732,Security:1102,Microsoft-Windows-Sysmon/Operational:1
```

The allowlist rejects unsupported channel and event ID pairs before they are queued. This keeps the ingestion path explicit and prevents unsupported events from being stored as generic records.

## UFW reproduction notes

These notes are not yet run end to end in this project. Add a host-only adapter to the lab VM. Allow SSH and web ports before enabling UFW:

```sh
sudo ufw allow 22/tcp
sudo ufw allow 80/tcp
sudo ufw logging low
sudo ufw enable
```

UFW's default logging level is rate limited. A fast scan can produce fewer log lines than packets. For a scan test, set the logging level to high, run the test, and set it back to low afterwards:

```sh
sudo ufw logging high
sudo ufw logging low
```

Configure Fluent Bit to tail `/var/log/ufw.log` and send the records to the ingest API with a placeholder firewall source token:

```ini
[INPUT]
    Name              tail
    Path              /var/log/ufw.log
    Tag               gridwatch.firewall
    Key               message
    DB                /var/lib/fluent-bit/ufw.db
    Read_from_Head    true

[FILTER]
    Name    record_modifier
    Match   gridwatch.firewall
    Record  host <VM_REAL_HOSTNAME>

[OUTPUT]
    Name                http
    Match               gridwatch.firewall
    Host                <GRIDWATCH_HOST>
    Port                8000
    URI                 /api/ingest/
    Format              json
    Header              Authorization Bearer <FIREWALL_SOURCE_TOKEN>
```

From the host, run a short PowerShell loop against the VM's host-only address and ports 1000 through 1024. Check that FW-001 appears in GridWatch. The Fluent Bit host field must equal the VM's real host name for cross-domain rules to link.

## Limitations

- Windows and firewall detection has been validated on synthetic data only through replay tests and the live replay command. It has not been validated on a live Windows machine or a live firewall.
- Only seven Windows event types are collected. Sysmon event 1 is synthetic only.
- The allowlist is configuration and not a user interface.
- Group rules use the Administrators SID so they work in any language.
- The firewall source is a host firewall using UFW. Network firewalls such as pfSense or OPNsense are not parsed.
- UFW's default logging level is rate limited, so a fast scan can produce fewer log lines than packets. The high level removes that limit for blocked packets but should not be left on.
- Abbreviated PowerShell parameter forms other than `-e` and `-enc` are not detected.
- Cross-domain rules depend on the shipper's host field and the registered gateway host matching exactly.
- Coverage counts rules with tested scenarios. It does not mean complete detection.
