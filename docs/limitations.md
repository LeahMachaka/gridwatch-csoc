# Limitations

This list consolidates limitations stated in the existing project documents.
It does not add new capabilities or claims.

## Project scope and maturity

- GridWatch is an early-stage project and is not production ready.
  [README](../README.md), [scope](scope.md)
- The project does not use machine learning.
  [scope](scope.md)
- It does not automate response through SOAR.
  [scope](scope.md)
- It does not support multi-tenancy.
  [scope](scope.md)
- It does not support every device or log format.
  [scope](scope.md)
- The project scope is locked to the listed source and detection work.
  [scope](scope.md)

## Deployment and service

- Redis is not durable, so queued events can be lost if Redis crashes.
  [README](../README.md)
- The ingest API uses plain HTTP in the lab.
  [README](../README.md), [lab](lab.md), [sensors](sensors.md)
- The lab does not have TLS through a reverse proxy.
  [sensors](sensors.md)
- The health endpoint described in the README checks database and Redis
  connectivity only.
  [README](../README.md)
- The lab uses plain HTTP and cookies are not secure unless
  `SECURE_COOKIES` is set.
  [workflow](workflow.md)
- Notifications are best effort, retry a few times, and have no delivery
  guarantee.
  [workflow](workflow.md)
- Redis persistence and a durable queue are planned gaps.
  [backlog](backlog.md)
- Fluent Bit disk buffering is a planned gap.
  [backlog](backlog.md)
- TLS through a reverse proxy is a planned gap.
  [backlog](backlog.md)
- Rate limiting for the ingest API is a planned gap.
  [backlog](backlog.md)

## Detection and rules

- Detection window state is stored in Redis and is lost if Redis restarts.
  [detection](detection.md)
- Events arriving out of order beyond a rule window can be missed.
  [detection](detection.md)
- Parallel workers can process events slightly out of order.
  [detection](detection.md)
- Sequences are limited to two steps.
  [detection](detection.md)
- Rules are signature based and can be evaded by encoding tricks not covered
  by their patterns.
  [detection](detection.md)
- A scenario count proves that a rule has a tested scenario, not complete
  detection.
  [detection](detection.md), [sources](sources.md)
- N-step sequences with different group keys per step are a planned gap.
  [backlog](backlog.md)
- Rule hot reload is a planned gap.
  [backlog](backlog.md)
- Per-rule enable and disable controls in the UI are a planned gap.
  [backlog](backlog.md)
- Sigma rule import is a planned gap.
  [backlog](backlog.md)
- Learned baselines are a planned gap.
  [backlog](backlog.md)
- Learned per-device baselines are a planned gap.
  [backlog](backlog.md)
- Navigator layer import for gap tracking is a planned gap.
  [backlog](backlog.md)
- Exporting detection rules to ATT&CK Navigator is a planned gap.
  [backlog](backlog.md)

## Source coverage and collection

- Linux authentication, web access, and sensor parsers are implemented.
  Other source support remains planned.
  [README](../README.md)
- Windows and firewall detection is validated on synthetic data only.
  [README](../README.md), [sources](sources.md), [results](results.md)
- Windows and firewall reproduction notes are not yet run end to end.
  [sources](sources.md)
- Only seven Windows event types are collected.
  [sources](sources.md), [results](results.md)
- Sysmon event 1 is synthetic only.
  [sources](sources.md)
- The Windows allowlist is configuration, not a UI.
  [sources](sources.md)
- The firewall parser supports UFW, not network firewalls such as pfSense or
  OPNsense.
  [sources](sources.md)
- UFW logging is rate limited by default, so a fast scan can produce fewer
  lines than packets.
  [sources](sources.md), [lab](lab.md)
- Abbreviated PowerShell parameter forms other than `-e` and `-enc` are not
  detected.
  [sources](sources.md)
- The shipper's host field and the registered gateway host must match exactly
  for cross-domain rules.
  [sources](sources.md)
- Fluent Bit uses the shipper's default buffering.
  [README](../README.md)
- Windows event 4688 with command line auditing is a planned gap.
  [backlog](backlog.md)
- More Sysmon events are a planned gap.
  [backlog](backlog.md)
- Windows Event Forwarding is a planned gap.
  [backlog](backlog.md)
- pfSense and OPNsense parsing is a planned gap.
  [backlog](backlog.md)
- Linux auditd is a planned gap.
  [backlog](backlog.md)
- A configurable allowlist in the UI is a planned gap.
  [backlog](backlog.md)
- An MQTT adapter is a planned gap.
  [backlog](backlog.md)

## Lab and real-world evidence

- The lab VM produced recorded evidence for earlier phases but was unstable on
  the available hardware during Phase 5.
  [lab](lab.md)
- The lab contains one VM.
  [lab](lab.md)
- Traffic and test events are generated manually.
  [lab](lab.md)
- The current lab parsers cover Linux authentication and Nginx web access only.
  [lab](lab.md)
- NAT makes VM logins appear to come from the host address rather than the
  original client address.
  [lab](lab.md)
- The lab attacks run from the same machine as the target, so the recorded
  source address is loopback.
  [detection](detection.md)
- A separate attacker VM on a host-only network is a planned gap.
  [backlog](backlog.md)
- Live Windows, UFW, and real sensor results are planned when a stable lab
  machine is available.
  [backlog](backlog.md)
- The Windows and firewall results table contains synthetic replay data.
  [results](results.md)
- The sensor prototype is not yet connected to the API, so physical results
  come from the simulator.
  [sensors](sensors.md)

## Physical sensor monitoring

- There is no result from real hardware yet.
  [sensors](sensors.md)
- Sensor credentials authenticate a device, but sensor messages are not signed.
  [sensors](sensors.md)
- A holder of a valid credential can impersonate that device.
  [sensors](sensors.md)
- Replay protection relies on sequence numbers within one boot.
  [sensors](sensors.md)
- Sensor baselines are configured ranges, not learned values.
  [sensors](sensors.md)
- Silence detection depends on the beat scheduler and a worker running.
  [sensors](sensors.md)
- Cross-domain linking depends on the gateway host name matching exactly.
  [sensors](sensors.md)
- Sequence rules assume events arrive in roughly the right order.
  [sensors](sensors.md)
- Leakage and continuity sensing and LoRa are planned and not built.
  [sensors](sensors.md)
- Per-message HMAC signing with a replay window is a planned gap.
  [backlog](backlog.md)
- Connecting the prototype node to the API is a planned gap.
  [backlog](backlog.md)
- Device offline buffering is a planned gap.
  [backlog](backlog.md)
- Device enrolment workflow is a planned gap.
  [backlog](backlog.md)
- Leakage and continuity sensing and LoRa are planned gaps.
  [backlog](backlog.md)
- Over-the-air firmware updates are a planned gap.
  [backlog](backlog.md)
- ATT&CK for ICS mapping is a planned gap.
  [backlog](backlog.md)

## Workflow, access, and audit

- There is no multi-factor authentication.
  [workflow](workflow.md), [security](security.md)
- There is no single sign-on.
  [workflow](workflow.md)
- All users can see all alerts and cases. There is no per-team separation.
  [workflow](workflow.md)
- The audit log is append-only only at the application level.
  [workflow](workflow.md), [security](security.md)
- A database administrator can still alter or remove audit rows.
  [workflow](workflow.md)
- Database-level audit protection, such as a hash chain, is a planned gap.
  [backlog](backlog.md)
- Per-team access separation is a planned gap.
  [backlog](backlog.md)
- Login rate limiting is a planned gap.
  [backlog](backlog.md)

## Reports, search, and notifications

- Free-text search uses substring matching and will not scale to very large
  volumes.
  [README](../README.md)
- Reports reflect the data available at the moment of export.
  [workflow](workflow.md)
- Notifications fire only when an alert is created, not when it is updated.
  [workflow](workflow.md)
- Notification delivery has no guarantee.
  [workflow](workflow.md)
- A PostgreSQL trigram index for text search is a planned gap.
  [backlog](backlog.md)
- Comments, mentions, service-level timers, and evidence attachments are
  planned gaps.
  [backlog](backlog.md)
- HTMX live updates and a richer charting option are planned gaps.
  [backlog](backlog.md)

## Demo and evidence

- Demo data is synthetic.
  [workflow](workflow.md)
- The sample report is pending and is not included in this checkout.
  [README](../README.md)
- Screenshot files are not present in this checkout.
  [README](../README.md)
