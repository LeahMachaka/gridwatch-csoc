# Results

## Method

Attacks were run with real tools from inside the lab VM against its local services. The VM and host clocks may drift slightly.

| Attack | Command | Rule(s) | Detected (Y/N) | Time to detect (s) | False positives | Notes |
|---|---|---|---|---|---|---|
| A1: New local user | Not recorded in report | LNX-005 | Y | 5.20803 | Report count baseline: 1 | New local account creation alert. |
| A2: SSH brute force | Not recorded in report | LNX-001 | Y | 3.58589 | Report count baseline: 9 | A separate LNX-001 alert for another account group is listed under A3. |
| A3: SSH brute force | Not recorded in report | LNX-001 | Y | 3.49384 | Report count baseline: 7 | Additional LNX-001 group from the SSH testing. |
| A4: Successful login after failures | Not recorded in report | LNX-003 | Y | 4.24803 | Report count baseline: 8 | Successful login after repeated failures. |
| A5: Repeated sudo failures | Not recorded in report | LNX-004 | Y | 4.39455 | Report count baseline: 3 | Repeated sudo authentication failures. |
| A6: Web scanner burst | Not recorded in report | WEB-001, `src_ip=127.0.0.1` | Y | 5.55024 | Report count baseline: 848 | WEB-003 also alerted during web scanning. |
| A7: Directory traversal | Not recorded in report | WEB-003, `src_ip=127.0.0.1` | Y | 11.4339 | Report count baseline: 90 | Extra WEB-003 alert during the web scanner activity is noted under A6. |
| A8: SQL injection | Not recorded in report | WEB-002, `src_ip=127.0.0.1` | Y | 4.06165 | Report count baseline: 3 | SQL injection pattern alert. |

## Windows and firewall results

These results come from synthetic scenarios built from records and log lines shaped like real Windows events and real UFW output, replayed through the live HTTP API, queue, worker and detection engine with the replay_live command. Time to detect reflects the real pipeline, but the data does not come from real machines. The lab VM used for the earlier recorded evidence was not used for this phase. The parser field mapping follows documented layouts. Only seven Windows event types are collected. Coverage claims refer to rules that have a tested scenario.

| Scenario | Replay command | Rule(s) | Data | Detected (Y/N) | Time to detect (s) | False positives | Notes |
|---|---|---|---|---|---|---|---|
| Windows idle baseline (win_benign) | `python manage.py replay_live win_benign` | Expected zero alerts | synthetic, live pipeline |  |  |  |  |
| repeated failed logons (win_bruteforce) | `python manage.py replay_live win_bruteforce` | WIN-001 | synthetic, live pipeline |  |  |  |  |
| success after failures (win_success_after_failures) | `python manage.py replay_live win_success_after_failures` | WIN-001 and WIN-003 | synthetic, live pipeline |  |  |  |  |
| encoded PowerShell (win_encoded_powershell) | `python manage.py replay_live win_encoded_powershell` | WIN-008 | synthetic, live pipeline |  |  |  |  |
| port scan (fw_port_scan) | `python manage.py replay_live fw_port_scan` | FW-001 | synthetic, live pipeline |  |  |  |  |
| blocked traffic flood (fw_flood) | `python manage.py replay_live fw_flood` | FW-002 | synthetic, live pipeline |  |  |  |  |
| password spraying (win_spraying) | `python manage.py replay_live win_spraying` | WIN-002 | synthetic, live pipeline |  | see replay test |  |  |
| Security log cleared (win_log_cleared) | `python manage.py replay_live win_log_cleared` | WIN-004 | synthetic, live pipeline |  | see replay test |  |  |
| scheduled task (win_scheduled_task) | `python manage.py replay_live win_scheduled_task` | WIN-005 | synthetic, live pipeline |  | see replay test |  |  |
| new user in Administrators (win_persistence) | `python manage.py replay_live win_persistence` | WIN-006 and WIN-007 | synthetic, live pipeline |  | see replay test |  |  |
| certutil download (win_certutil_download) | `python manage.py replay_live win_certutil_download` | WIN-009 | synthetic, live pipeline |  | see replay test |  |  |
