# Replay suite results

Generated at: `2026-12-13T17:27:22Z`

This data is synthetic and replayed through the live pipeline.

| Scenario | Source types | Expected rule(s) | Detected (Y/N) | Time to detect (s) | Unexpected alerts | Events posted | Notes |
| --- | --- | --- | --- | --- | --- | --- | --- |
| fw_benign | firewall | no alerts expected | Y |  | none | 8 | Synthetic replay completed. |
| fw_flood | firewall | FW-002 | Y | 1.376 | none | 120 | Synthetic replay completed. |
| fw_port_scan | firewall | FW-001 | Y | 0.181 | none | 25 | Synthetic replay completed. |
| win_benign | sysmon, windows_security | no alerts expected | Y |  | none | 11 | Synthetic replay completed. |
| win_bruteforce | windows_security | WIN-001 | Y | 0.110 | none | 8 | Synthetic replay completed. |
| win_certutil_download | sysmon | WIN-009 | Y | 0.072 | none | 1 | Synthetic replay completed. |
| win_encoded_powershell | sysmon | WIN-008 | Y | 0.077 | none | 1 | Synthetic replay completed. |
| win_log_cleared | windows_security | WIN-004 | Y | 0.094 | none | 1 | Synthetic replay completed. |
| win_persistence | windows_security | WIN-006, WIN-007 | Y | 0.124 | none | 2 | Synthetic replay completed. |
| win_scheduled_task | windows_security | WIN-005 | Y | 0.073 | none | 1 | Synthetic replay completed. |
| win_spraying | windows_security | WIN-002 | Y | 0.102 | none | 7 | Synthetic replay completed. |
| win_success_after_failures | windows_security | WIN-001, WIN-003 | Y | 0.137 | none | 7 | Synthetic replay completed. |
