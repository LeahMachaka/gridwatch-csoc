# Results

## Method

Attacks were run with real tools against a lab VM from the same machine. The VM and host clocks may drift slightly.

| Attack | Command | Rule(s) | Detected (Y/N) | Time to detect (s) | False positives | Notes |
|---|---|---|---|---|---|---|
| A1: New local user | Not recorded in report | LNX-005, `user=testuser` | Y | 5.20803 | Report count baseline: 1 | New local account creation alert. |
| A2: SSH brute force, fakeuser | Not recorded in report | LNX-001, `src_ip=127.0.0.1,user=fakeuser` | Y | 3.58589 | Report count baseline: 9 | Separate LNX-001 alert for testuser is listed under A3. |
| A3: SSH brute force, testuser | Not recorded in report | LNX-001, `src_ip=127.0.0.1,user=testuser` | Y | 3.49384 | Report count baseline: 7 | Additional LNX-001 user group from the SSH testing. |
| A4: Successful login after failures | Not recorded in report | LNX-003, `src_ip=127.0.0.1,user=testuser` | Y | 4.24803 | Report count baseline: 8 | Successful login after repeated failures. |
| A5: Repeated sudo failures | Not recorded in report | LNX-004, `user=leahvbox` | Y | 4.39455 | Report count baseline: 3 | Repeated sudo authentication failures. |
| A6: Web scanner burst | Not recorded in report | WEB-001, `src_ip=127.0.0.1` | Y | 5.55024 | Report count baseline: 848 | WEB-003 also alerted during web scanning. |
| A7: Directory traversal | Not recorded in report | WEB-003, `src_ip=127.0.0.1` | Y | 11.4339 | Report count baseline: 90 | Extra WEB-003 alert during the web scanner activity is noted under A6. |
| A8: SQL injection | Not recorded in report | WEB-002, `src_ip=127.0.0.1` | Y | 4.06165 | Report count baseline: 3 | SQL injection pattern alert. |
