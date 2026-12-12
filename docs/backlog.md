# Backlog

Ideas outside the locked scope go here, not into code.

- Run live labs (a Windows host with Sysmon and Fluent Bit, a UFW host, and the real ESP32 node) when a stable lab machine is available, and add real results next to the synthetic ones.
- Add Sigma rule import.
- Add pfSense or OPNsense syslog parsing.
- Add Windows event 4688 with command line auditing.
- Add more Sysmon events (network connections, file creation, registry changes).
- Add Windows Event Forwarding instead of an agent.
- Add a Navigator layer import to track gaps.
- Add configurable allowlists in the UI.
- Add Linux auditd as a source.
- Add learned baselines.

- Connect the prototype ESP32 node to the sensor API (firmware, wiring notes, a real tamper test, and update docs/results.md with real results).
- Add an MQTT adapter that feeds the same event pipeline.
- Add per-message HMAC signing with a replay window.
- Add TLS through the Nginx proxy.
- Add learned per-device baselines (Phase 6).
- Add leakage and continuity sensing.
- Add LoRa transport.
- Add over-the-air firmware updates.
- Add a device enrolment workflow.
- Map physical detections to the ATT&CK for ICS matrix where a technique genuinely fits.
- Add a device offline buffer.
- Add a PostgreSQL trigram index for text search.
- Add a durable queue or Redis persistence.
- Add rate limiting to the ingest API.
- Add a separate attacker VM on a host-only network for realistic source addresses.
- Add Fluent Bit disk buffering.
- Export detection rules to ATT&CK Navigator.
- Support N-step sequences with different group keys per step for cross-domain rules.
- Add rule hot reload.
- Add per-rule enable and disable controls in the UI.
- Add multi-factor authentication and single sign-on.
- Add login rate limiting.
- Add database-level protection for the audit log, for example a hash chain.
- Add comments to alerts and cases, including mentions.
- Add service-level timers for alerts and cases.
- Add evidence file attachments.
- Add HTMX live updates.
- Add a richer charting option, such as Chart.js or an alternative.
- Add per-team access separation for alerts and cases.
